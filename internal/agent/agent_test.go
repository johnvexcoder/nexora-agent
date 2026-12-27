package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/config"
	"github.com/johnvexcoder/nexora-agent/internal/identity"
	"github.com/johnvexcoder/nexora-agent/internal/logs"
	"github.com/johnvexcoder/nexora-agent/internal/plugin"
	"github.com/johnvexcoder/nexora-agent/internal/protocol"
	"github.com/johnvexcoder/nexora-agent/internal/queue"
	"github.com/johnvexcoder/nexora-agent/internal/transport"
)

func TestBackoff(t *testing.T) {
	cases := []struct {
		n      int
		jitter float64
		want   time.Duration
	}{
		{0, 0, time.Second},
		{1, 0, time.Second},
		{2, 0, 2 * time.Second},
		{4, 0, 8 * time.Second},
		{20, 0, MaxBackoff},
		{1, 0.999, time.Second + 249*time.Millisecond}, // floor(0.999·250ms)
		{20, 0.5, MaxBackoff + 30*time.Second},         // 20% of 300 s, half of it
	}
	for _, c := range cases {
		got := Backoff(c.n, c.jitter)
		if c.n == 1 && c.jitter > 0.9 {
			if got < time.Second+249*time.Millisecond || got >= time.Second+250*time.Millisecond {
				t.Errorf("Backoff(%d,%v)=%v", c.n, c.jitter, got)
			}
			continue
		}
		if got != c.want {
			t.Errorf("Backoff(%d,%v)=%v want %v", c.n, c.jitter, got, c.want)
		}
	}
	prev := time.Duration(0)
	for n := 1; n <= 12; n++ {
		d := Backoff(n, 0)
		if d < prev {
			t.Fatalf("backoff shrank at %d", n)
		}
		prev = d
	}
}

func TestShouldDemote(t *testing.T) {
	if ShouldDemote(true, 9) || !ShouldDemote(true, 10) || ShouldDemote(false, 10) {
		t.Fatal("demotion rule")
	}
}

// fake collector
type fake struct {
	plugin.Base
	events []protocol.Event
	mu     sync.Mutex
}

func (f *fake) Meta() plugin.Meta {
	return plugin.Meta{ID: plugin.Linux, Name: "Linux", Version: "1", Capabilities: []string{"cpu", "memory"}, PollEvery: time.Millisecond, EventEvery: time.Millisecond}
}
func (f *fake) Detect(context.Context) bool    { return true }
func (f *fake) Probe(context.Context) []string { return []string{"cpu"} }
func (f *fake) Collect(context.Context) (any, error) {
	return map[string]any{"cpu": map[string]any{"usagePercent": 12.5, "cores": 4}}, nil
}
func (f *fake) CheckEvents(context.Context) ([]protocol.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e := f.events
	f.events = nil
	return e, nil
}

type core struct {
	mu       sync.Mutex
	calls    []string
	bodies   map[string][]map[string]any
	register func(n int) (int, string)
	report   int
	events   int
	regN     int
}

func (c *core) handler(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var body map[string]any
	json.Unmarshal(b, &body)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, r.URL.Path)
	if c.bodies == nil {
		c.bodies = map[string][]map[string]any{}
	}
	c.bodies[r.URL.Path] = append(c.bodies[r.URL.Path], body)
	switch r.URL.Path {
	case "/api/agent/register":
		c.regN++
		code, resp := 200, `{"ok":true}`
		if c.register != nil {
			code, resp = c.register(c.regN)
		}
		w.WriteHeader(code)
		w.Write([]byte(resp))
	case "/api/agent/report":
		w.WriteHeader(c.report)
	case "/api/agent/events":
		w.WriteHeader(c.events)
	}
}

func setup(t *testing.T, c *core, id identity.Identity) (*Agent, *fake, *config.Config) {
	srv := httptest.NewServer(http.HandlerFunc(c.handler))
	t.Cleanup(srv.Close)
	cfg := &config.Config{DashboardURL: srv.URL + "/api", StateDir: t.TempDir(), PollInterval: time.Hour, EventCheckInterval: time.Millisecond, MaxEventsPerReport: 50}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	f := &fake{}
	reg := plugin.NewRegistry(log, f)
	reg.Init(context.Background(), plugin.Context{})
	client := transport.New(cfg.DashboardURL, "3.0.0", 0, func() (string, error) { return "hl_k", nil }, log)
	a := New(cfg, reg, client, id, protocol.HostInfo{HostID: id.NodeID, HostName: "h", IP: "10.0.0.2"}, "3.0.0", log)
	a.jitter = func() float64 { return 0 }
	return a, f, cfg
}

func TestRegisterReportAndAdoptCoreIdentity(t *testing.T) {
	c := &core{report: 200, events: 200, register: func(int) (int, string) { return 200, `{"ok":true,"hostId":"core-canonical"}` }}
	a, _, cfg := setup(t, c, identity.Identity{NodeID: "agent-derived", Source: identity.Derived})
	ctx := context.Background()
	a.reg.CollectDue(ctx, time.Second)
	if !a.registerWithRecovery(ctx) {
		t.Fatal("register failed")
	}
	if a.hostInfo().HostID != "core-canonical" {
		t.Fatalf("not adopted: %s", a.hostInfo().HostID)
	}
	if id, _ := identity.Load(cfg.StateDir); id == nil || id.NodeID != "core-canonical" || id.Source != identity.Core {
		t.Fatalf("adoption not persisted: %+v", id)
	}
	reg := c.bodies["/api/agent/register"][0]
	if reg["agentVersion"] != "3.0.0" || reg["capabilityDetails"] != nil {
		t.Fatalf("registration body must fit the strict Core schema: %v", reg)
	}
	if caps, _ := reg["capabilities"].([]any); len(caps) != 1 || caps[0] != "cpu" {
		t.Fatalf("capabilities: %v", reg["capabilities"])
	}

	a.pollCycle(ctx)
	rep := c.bodies["/api/agent/report"][0]
	hi := rep["hostInfo"].(map[string]any)
	if hi["hostId"] != "core-canonical" || rep["agentVersion"] != "3.0.0" {
		t.Fatalf("report: %v", rep)
	}
	details, _ := rep["capabilityDetails"].([]any)
	if len(details) != 2 {
		t.Fatalf("capabilityDetails on report: %v", rep["capabilityDetails"])
	}
	plugins := rep["plugins"].([]any)
	if plugins[0].(map[string]any)["plugin"] != "linux" {
		t.Fatalf("plugins: %v", plugins)
	}
}

func TestRotatesIdentityOnceOn409(t *testing.T) {
	c := &core{report: 200, register: func(n int) (int, string) {
		return 409, `{"error":"conflict"}`
	}}
	a, _, cfg := setup(t, c, identity.Identity{NodeID: "agent-clone", Source: identity.Derived})
	ctx := context.Background()
	if a.registerWithRecovery(ctx) {
		t.Fatal("should fail")
	}
	first := a.hostInfo().HostID
	if first == "agent-clone" {
		t.Fatal("identity not rotated")
	}
	if id, _ := identity.Load(cfg.StateDir); id == nil || id.NodeID != first || id.Source != identity.Rotated {
		t.Fatalf("rotation not persisted: %+v", id)
	}
	a.registerWithRecovery(ctx)
	if a.hostInfo().HostID != first || c.regN != 3 {
		t.Fatalf("rotated more than once: %s, %d register calls", a.hostInfo().HostID, c.regN)
	}
}

func TestPinnedIdentityNeverRotates(t *testing.T) {
	c := &core{register: func(int) (int, string) { return 409, `{}` }}
	a, _, _ := setup(t, c, identity.Identity{NodeID: "pinned", Source: identity.Configured, Pinned: true})
	a.registerWithRecovery(context.Background())
	if a.hostInfo().HostID != "pinned" || c.regN != 1 {
		t.Fatalf("pinned rotated: %s %d", a.hostInfo().HostID, c.regN)
	}
}

func TestReportBackoffAndDemotion(t *testing.T) {
	c := &core{report: 503}
	a, _, _ := setup(t, c, identity.Identity{NodeID: "n", Source: identity.Derived})
	clock := time.Unix(1_000_000, 0)
	a.now = func() time.Time { return clock }
	ctx := context.Background()
	a.registerWithRecovery(ctx)
	for i := 1; i <= MaxReportFailures; i++ {
		a.pollCycle(ctx)
		want := clock.Add(Backoff(i, 0))
		if !a.nextReportAt.Equal(want) {
			t.Fatalf("failure %d: next=%v want %v", i, a.nextReportAt, want)
		}
		// Until the backoff elapses, no new report is attempted.
		n := len(c.calls)
		a.pollCycle(ctx)
		if len(c.calls) != n {
			t.Fatalf("report sent during backoff")
		}
		clock = a.nextReportAt
	}
	if a.registered {
		t.Fatal("not demoted after sustained failures")
	}
}

func TestEventsQueueDurablyUntilAcked(t *testing.T) {
	c := &core{report: 200, events: 500}
	a, f, cfg := setup(t, c, identity.Identity{NodeID: "n", Source: identity.Derived})
	ctx := context.Background()
	a.registerWithRecovery(ctx)
	f.events = []protocol.Event{{ID: "e1", Severity: "warning", Plugin: "linux", Message: "x"}}
	a.eventCycle(ctx)
	if q, _ := queue.Load(cfg.StateDir); len(q) != 1 {
		t.Fatalf("not persisted before delivery: %v", q)
	}
	if len(a.pending) != 1 || a.eventFailures != 1 {
		t.Fatalf("failed delivery must keep the event: %d %d", len(a.pending), a.eventFailures)
	}
	c.mu.Lock()
	c.events = 200
	c.mu.Unlock()
	a.nextEventsAt = time.Time{}
	a.eventCycle(ctx)
	if len(a.pending) != 0 {
		t.Fatal("acked event not removed")
	}
	if q, _ := queue.Load(cfg.StateDir); len(q) != 0 {
		t.Fatalf("queue file not cleared: %v", q)
	}
	body := c.bodies["/api/agent/events"][1]
	if body["hostId"] != "n" || len(body["events"].([]any)) != 1 {
		t.Fatalf("events body: %v", body)
	}
}

func TestEventBatchRespectsCoreLimit(t *testing.T) {
	c := &core{events: 200}
	a, f, cfg := setup(t, c, identity.Identity{NodeID: "n", Source: identity.Derived})
	cfg.MaxEventsPerReport = 1000
	a.registerWithRecovery(context.Background())
	for i := 0; i < 150; i++ {
		f.events = append(f.events, protocol.Event{ID: string(rune('a'+i%26)) + string(rune('0'+i/26)), Severity: "info", Plugin: "linux"})
	}
	a.eventCycle(context.Background())
	if n := len(c.bodies["/api/agent/events"][0]["events"].([]any)); n != MaxEventBatch {
		t.Fatalf("batch of %d", n)
	}
	if len(a.pending) != 50 {
		t.Fatalf("pending %d", len(a.pending))
	}
}

func TestLogsOnAnOlderCoreKeepTheProtocol(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	a, _, _ := setup(t, &core{}, identity.Identity{NodeID: "n1"})
	a.client = transport.New(srv.URL+"/api", "3.0.0", 1, func() (string, error) { return "hl_k", nil }, a.log)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if res := a.deliverLogs(ctx, &logs.Batch{}); res.Err == nil {
		t.Fatal("sent before the host was registered")
	}
	a.registered = true
	b := &logs.Batch{}
	if res := a.deliverLogs(context.Background(), b); res.Status != http.StatusNotFound || b.HostID != "n1" {
		t.Fatalf("%+v host %q", res, b.HostID)
	}
	if v := a.client.Version(); v != 1 {
		t.Fatalf("a missing log endpoint downgraded reports to v%d", v)
	}
}
