package network

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/hostfs"
)

func TestParsePing(t *testing.T) {
	iputils := `PING 192.168.1.1 (192.168.1.1) 56(84) bytes of data.
64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=1.84 ms

--- 192.168.1.1 ping statistics ---
4 packets transmitted, 3 received, 25% packet loss, time 3004ms
rtt min/avg/max/mdev = 1.512/2.046/2.871/0.512 ms
`
	lat, loss := ParsePing(iputils)
	if lat == nil || *lat != 2 || loss == nil || *loss != 25 {
		t.Fatalf("iputils %v %v", lat, loss)
	}
	busybox := `PING 10.0.0.1 (10.0.0.1): 56 data bytes

--- 10.0.0.1 ping statistics ---
4 packets transmitted, 4 packets received, 0% packet loss
round-trip min/avg/max = 0.311/0.456/0.702 ms
`
	lat, loss = ParsePing(busybox)
	if lat == nil || *lat != 0.5 || loss == nil || *loss != 0 {
		t.Fatalf("busybox %v %v", lat, loss)
	}
	// Nothing answered: loss is known, latency isn't.
	lat, loss = ParsePing("4 packets transmitted, 0 received, 100% packet loss, time 3060ms\n")
	if lat != nil || loss == nil || *loss != 100 {
		t.Fatalf("down %v %v", lat, loss)
	}
	if lat, loss := ParsePing(""); lat != nil || loss != nil {
		t.Fatal("no output must give nils")
	}
	if lat, loss := Ping(context.Background(), "not-an-ip; rm -rf /"); lat != nil || loss != nil {
		t.Fatal("non-IP target must be refused")
	}
}

func TestNameservers(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/resolv.conf"), []byte("# generated\nsearch lan\nnameserver 127.0.0.53\nnameserver  1.1.1.1 \noptions edns0\n"), 0o644)
	old := hostfs.Root()
	hostfs.SetRoot(root)
	defer hostfs.SetRoot(old)
	ns := nameservers()
	if len(ns) != 2 || ns[0] != "127.0.0.53" || ns[1] != "1.1.1.1" {
		t.Fatalf("%v", ns)
	}
}

func TestPublicIPFallbackAndCache(t *testing.T) {
	var hits atomic.Int32
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("<html>captive portal</html>"))
	}))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("203.0.113.7\n"))
	}))
	defer good.Close()
	p := New()
	p.ipServices = []string{bad.URL, good.URL}
	ctx := context.Background()
	if ip := p.publicAddress(ctx); ip != "203.0.113.7" {
		t.Fatalf("ip %q", ip)
	}
	if ip := p.publicAddress(ctx); ip != "203.0.113.7" || hits.Load() != 2 {
		t.Fatalf("second lookup must be cached: %q hits=%d", ip, hits.Load())
	}
	off := New()
	off.publicIP = false
	if off.publicAddress(ctx) != "" {
		t.Fatal("PUBLIC_IP_CHECK=false must not look up")
	}
}

func TestGatewayEventsFromLastSample(t *testing.T) {
	p := New()
	loss := func(v float64) *float64 { return &v }
	p.last = &Data{Gateway: "192.168.1.1", PacketLoss: loss(0)}
	p.dnsOK, p.dnsAt = new(bool), farFuture
	*p.dnsOK = true
	if ev, _ := p.CheckEvents(context.Background()); len(ev) != 0 {
		t.Fatalf("first sight: %v", ev)
	}
	p.last = &Data{Gateway: "192.168.1.1", PacketLoss: loss(100)}
	ev, _ := p.CheckEvents(context.Background())
	if len(ev) != 1 || ev[0].CurrentState != "unreachable" || ev[0].Severity != "critical" {
		t.Fatalf("%+v", ev)
	}
}

var farFuture = func() (t time.Time) { return time.Now().Add(time.Hour) }()
