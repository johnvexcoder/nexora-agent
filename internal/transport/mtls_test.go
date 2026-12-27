package transport

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/pki"
	"github.com/johnvexcoder/nexora-agent/internal/pki/pkitest"
	"github.com/johnvexcoder/nexora-agent/internal/protocol"
)

type mtlsRig struct {
	client  *Client
	mtls    *httptest.Server
	keySrv  *httptest.Server
	refuse  atomic.Bool
	mu      sync.Mutex
	mtlsLog []string // "CN key-header" per request
	keyLog  []string
	clock   time.Time
}

func newRig(t *testing.T) *mtlsRig {
	t.Helper()
	r := &mtlsRig{clock: time.Now()}
	ca := pkitest.NewCA(t)
	r.mtls = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		cn := req.TLS.PeerCertificates[0].Subject.CommonName
		r.mu.Lock()
		r.mtlsLog = append(r.mtlsLog, cn+" "+req.Header.Get("X-Agent-Key"))
		r.mu.Unlock()
		if r.refuse.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"unknown_agent_certificate"}`)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	r.mtls.TLS = ca.ServerTLS(t)
	r.mtls.StartTLS()
	t.Cleanup(r.mtls.Close)
	r.keySrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.keyLog = append(r.keyLog, req.Header.Get("X-Agent-Key")+" "+req.Header.Get("X-Protocol-Version"))
		r.mu.Unlock()
		_, _ = io.WriteString(w, `{"ok":true,"rotateCertificate":true}`)
	}))
	t.Cleanup(r.keySrv.Close)

	key, _, _ := pki.GenerateKey()
	b, err := pki.New(key, ca.IssueClient(t, &key.PublicKey, "agent-7", time.Hour), ca.PEM, pki.Meta{AgentID: "agent-7"})
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := pki.NewHolder(b).TLSConfig()
	r.client = New(r.keySrv.URL+"/api", "test", protocol.V1, func() (string, error) { return "hl_k", nil }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.client.now = func() time.Time { return r.clock }
	// Dial the listener by IP: the certificate is verified as "nexora-core".
	if err := r.client.EnableMTLS(r.mtls.URL+"/api", cfg); err != nil {
		t.Fatal(err)
	}
	if r.client.EnableMTLS("http://127.0.0.1:1/api", cfg) == nil {
		t.Fatal("a plain-HTTP mTLS endpoint was accepted")
	}
	return r
}

func (r *mtlsRig) counts() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.mtlsLog), len(r.keyLog)
}

func TestMTLSPreferredAndKeyNeverSent(t *testing.T) {
	r := newRig(t)
	res := r.client.Send(context.Background(), protocol.HostInfo{HostID: "h"}, "/agent/report", map[string]any{}, 1)
	if !res.OK || r.client.LastVia() != ViaMTLS {
		t.Fatalf("want mTLS, got %+v via %q", res, r.client.LastVia())
	}
	if r.mtlsLog[0] != "agent-7 " {
		t.Fatalf("mTLS request carried %q (the API key must not travel on mTLS)", r.mtlsLog[0])
	}
}

func TestFallsBackToKeyAndCoolsDown(t *testing.T) {
	r := newRig(t)
	r.refuse.Store(true)
	res := r.client.Send(context.Background(), protocol.HostInfo{HostID: "h"}, "/agent/report", map[string]any{}, 1)
	if !res.OK || r.client.LastVia() != ViaKey {
		t.Fatalf("want key fallback, got %+v via %q", res, r.client.LastVia())
	}
	if m, k := r.counts(); m != 1 || k != 1 {
		t.Fatalf("requests mtls=%d key=%d", m, k)
	}
	// Within the cooldown mTLS isn't tried again.
	r.client.Send(context.Background(), protocol.HostInfo{HostID: "h"}, "/agent/report", map[string]any{}, 1)
	if m, k := r.counts(); m != 1 || k != 2 {
		t.Fatalf("cooldown ignored: mtls=%d key=%d", m, k)
	}
	if got := r.client.StreamTargets(); len(got) != 1 || got[0].Via != ViaKey {
		t.Fatalf("stream targets during cooldown: %+v", got)
	}
	// After the cooldown it is retried; on recovery it is used again.
	r.refuse.Store(false)
	r.clock = r.clock.Add(61 * time.Second)
	r.client.Send(context.Background(), protocol.HostInfo{HostID: "h"}, "/agent/report", map[string]any{}, 1)
	if m, _ := r.counts(); m != 2 || r.client.LastVia() != ViaMTLS {
		t.Fatalf("mTLS not retried after the cooldown (mtls=%d, via %s)", m, r.client.LastVia())
	}
}

func TestCooldownDoublesAndResetClearsIt(t *testing.T) {
	r := newRig(t)
	for i, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute} {
		r.client.MTLSFailed("test")
		if got := r.client.mtls.downUntil.Sub(r.clock); got != want {
			t.Fatalf("failure %d: cooldown %s, want %s", i+1, got, want)
		}
	}
	r.client.ResetConnections()
	if r.client.activeMTLS() == nil {
		t.Fatal("ResetConnections did not clear the cooldown")
	}
}

func TestStreamTargetsAndRawPost(t *testing.T) {
	r := newRig(t)
	got := r.client.StreamTargets()
	if len(got) != 2 || got[0].Via != ViaMTLS || got[1].Via != ViaKey {
		t.Fatalf("targets: %+v", got)
	}
	if !strings.HasPrefix(got[0].URL, "wss://127.0.0.1:") || !strings.HasSuffix(got[0].URL, "/api/agent/stream") || got[0].Header.Get("X-Agent-Key") != "" {
		t.Fatalf("mTLS target: %+v", got[0])
	}
	if !strings.HasPrefix(got[1].URL, "ws://127.0.0.1:") || got[1].Header.Get("X-Agent-Key") != "hl_k" || got[1].TLS != nil {
		t.Fatalf("key target: %+v", got[1])
	}

	r.refuse.Store(true)
	res := r.client.PostRaw(context.Background(), "/agent/cert/renew", map[string]string{"publicKey": "x"})
	if !res.OK || !WantsRotation(res.Body) {
		t.Fatalf("raw post: %+v", res)
	}
	if r.keyLog[len(r.keyLog)-1] != "hl_k " {
		t.Fatalf("raw post sent a protocol header: %q", r.keyLog[len(r.keyLog)-1])
	}
	if WantsRotation([]byte(`{"ok":true}`)) || WantsRotation([]byte(`nope`)) {
		t.Fatal("WantsRotation false positive")
	}
}

func TestTheKeyStaysOffPlainHTTPOnceMTLSHasWorked(t *testing.T) {
	r := newRig(t)
	proven := false
	r.client.Proven = func() bool { return proven }
	r.client.OnMTLS = func() { proven = true }
	r.client.BaseURL = "http://core.lan/api" // reachable for nobody: any request to it would fail
	keyAsked := 0
	r.client.Key = func() (string, error) { keyAsked++; return "hl_k", nil }
	send := func() Result {
		return r.client.Send(context.Background(), protocol.HostInfo{HostID: "h"}, "/agent/report", map[string]any{}, 1)
	}
	if res := send(); !res.OK || !proven {
		t.Fatalf("%+v", res)
	}

	// The port is blocked: no key, and no waiting out a cooldown either
	up := r.client.mtls.baseURL
	r.client.mtls.baseURL = "https://127.0.0.1:1/api"
	for range 2 {
		if res := send(); res.OK || res.Err == nil {
			t.Fatalf("%+v", res)
		}
	}
	if got := r.client.StreamTargets(); keyAsked != 0 || len(got) != 1 || got[0].Via != ViaMTLS {
		t.Fatalf("key asked for %d times, targets %+v", keyAsked, got)
	}
	r.client.mtls.baseURL = up
	if res := send(); !res.OK || r.client.LastVia() != ViaMTLS {
		t.Fatalf("not back on mTLS: %+v", res)
	}

	// The Core itself turning the certificate down is no attack
	r.refuse.Store(true)
	send()
	if got := r.client.StreamTargets(); keyAsked != 2 || len(got) != 1 || got[0].Via != ViaKey {
		t.Fatalf("key asked for %d times, targets %+v", keyAsked, got)
	}
}

func TestInClear(t *testing.T) {
	for base, want := range map[string]bool{
		"https://core.lan/api": false, "http://localhost:3000/api": false, "http://127.0.0.1/api": false, "http://[::1]:3000/api": false,
		"http://core.lan/api": true, "http://192.168.1.4:3000/api": true, "http://127.0.0.1.evil.lan/api": true,
	} {
		if got := InClear(base); got != want {
			t.Errorf("InClear(%s) = %v", base, got)
		}
	}
}
