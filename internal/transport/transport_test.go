package transport

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/johnvexcoder/nexora-agent/internal/protocol"
)

type seen struct {
	path, key, agentVersion, protocol string
	body                              map[string]any
}

func fakeCore(t *testing.T, status func(n int, s seen) int) (*httptest.Server, *[]seen) {
	var mu sync.Mutex
	var log []seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body map[string]any
		json.Unmarshal(b, &body)
		s := seen{r.URL.Path, r.Header.Get("X-Agent-Key"), r.Header.Get("X-Agent-Version"), r.Header.Get("X-Protocol-Version"), body}
		mu.Lock()
		log = append(log, s)
		n := len(log)
		mu.Unlock()
		code := status(n, s)
		w.WriteHeader(code)
		if code == 200 {
			w.Write([]byte(`{"ok":true,"hostId":"core-node"}`))
		} else {
			w.Write([]byte("bad\r\n\x1b[31mX-Agent-Key: hl_secret\tdone"))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &log
}

func key() (string, error) { return "hl_test", nil }

var host = protocol.HostInfo{HostID: "agent-abc", HostName: "pve0", MAC: "aa:bb"}

func TestV0SendsFlatBody(t *testing.T) {
	srv, log := fakeCore(t, func(int, seen) int { return 200 })
	c := New(srv.URL+"/api", "3.0.0", 0, key, nil)
	res := c.Send(context.Background(), host, "/agent/report", map[string]any{"a": 1}, 42)
	if !res.OK || EchoedHostID(res.Body) != "core-node" {
		t.Fatalf("%+v", res)
	}
	s := (*log)[0]
	if s.path != "/api/agent/report" || s.key != "hl_test" || s.agentVersion != "3.0.0" || s.protocol != "" {
		t.Fatalf("%+v", s)
	}
	if s.body["a"] != float64(1) || s.body["payload"] != nil {
		t.Fatalf("v0 must be flat: %v", s.body)
	}
}

func TestV1WrapsInEnvelope(t *testing.T) {
	srv, log := fakeCore(t, func(int, seen) int { return 200 })
	c := New(srv.URL+"/api", "3.0.0", 1, key, nil)
	c.Send(context.Background(), host, "/agent/events", map[string]any{"hostId": "agent-abc"}, 42)
	s := (*log)[0]
	if s.protocol != "1" {
		t.Fatalf("header %q", s.protocol)
	}
	b := s.body
	if b["protocolVersion"] != float64(1) || b["agentVersion"] != "3.0.0" || b["nodeId"] != "agent-abc" || b["hostname"] != "pve0" || b["mac"] != "aa:bb" || b["timestamp"] != float64(42) {
		t.Fatalf("envelope: %v", b)
	}
	if p, ok := b["payload"].(map[string]any); !ok || p["hostId"] != "agent-abc" {
		t.Fatalf("payload: %v", b["payload"])
	}
}

func TestEnvelopeOmitsEmptyMAC(t *testing.T) {
	b, _ := json.Marshal(protocol.Wrap(1, "3", protocol.HostInfo{HostID: "x"}, struct{}{}, 1))
	if strings.Contains(string(b), "mac") {
		t.Fatal(string(b))
	}
}

func TestDowngradesOnceOnEnvelopeRejection(t *testing.T) {
	for _, code := range []int{400, 404, 406, 415, 422, 501} {
		srv, log := fakeCore(t, func(_ int, s seen) int {
			if s.protocol == "1" {
				return code
			}
			return 200
		})
		c := New(srv.URL+"/api", "3", 1, key, nil)
		res := c.Send(context.Background(), host, "/agent/report", map[string]any{}, 1)
		if !res.OK || res.Version != 0 || c.Version() != 0 || len(*log) != 2 {
			t.Fatalf("%d: %+v version=%d calls=%d", code, res, c.Version(), len(*log))
		}
		// The downgrade sticks for the life of the process.
		c.Send(context.Background(), host, "/agent/report", map[string]any{}, 1)
		if (*log)[2].protocol != "" {
			t.Fatalf("%d: retried v1 after downgrade", code)
		}
	}
}

func TestNeverDowngradesOnAuthOrServerError(t *testing.T) {
	for _, code := range []int{401, 403, 409, 500, 502, 503} {
		srv, log := fakeCore(t, func(int, seen) int { return code })
		c := New(srv.URL+"/api", "3", 1, key, nil)
		res := c.Send(context.Background(), host, "/agent/report", map[string]any{}, 1)
		if res.OK || res.Status != code || c.Version() != 1 || len(*log) != 1 {
			t.Fatalf("%d: %+v version=%d calls=%d", code, res, c.Version(), len(*log))
		}
	}
}

func TestV0RejectionIsNotRetried(t *testing.T) {
	srv, log := fakeCore(t, func(int, seen) int { return 400 })
	c := New(srv.URL+"/api", "3", 0, key, nil)
	if res := c.Send(context.Background(), host, "/agent/report", map[string]any{}, 1); res.OK || len(*log) != 1 {
		t.Fatalf("%+v calls=%d", res, len(*log))
	}
}

func TestDoesNotFollowRedirects(t *testing.T) {
	var hit bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c := New(srv.URL+"/api", "3", 0, key, nil)
	res := c.Send(context.Background(), host, "/agent/report", map[string]any{}, 1)
	if res.OK || hit {
		t.Fatalf("redirect followed: %+v hit=%v", res, hit)
	}
}

func TestKeyErrorStopsTheRequest(t *testing.T) {
	srv, log := fakeCore(t, func(int, seen) int { return 200 })
	c := New(srv.URL+"/api", "3", 0, func() (string, error) { return "", io.ErrUnexpectedEOF }, nil)
	if res := c.Send(context.Background(), host, "/x", nil, 1); res.Err == nil || len(*log) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestSanitizeLogBody(t *testing.T) {
	got := SanitizeLogBody("a\r\nb\x1b[31mc\td\x7f", 300)
	if got != "ab[31mc d" {
		t.Fatalf("%q", got)
	}
	if n := len([]rune(SanitizeLogBody(strings.Repeat("é", 1000), 300))); n != 300 {
		t.Fatal(n)
	}
}

func TestResponseLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, MaxResponseBytes+10))
	}))
	defer srv.Close()
	c := New(srv.URL+"/api", "3", 0, key, nil)
	if res := c.Send(context.Background(), host, "/x", nil, 1); res.Err == nil {
		t.Fatal("oversized response accepted")
	}
}
