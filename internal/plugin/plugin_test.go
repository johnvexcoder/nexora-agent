package plugin

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"
)

type stub struct {
	Base
	meta    Meta
	detect  bool
	probe   []string
	collect func() (any, error)
	panicky bool
}

func (s *stub) Meta() Meta { return s.meta }
func (s *stub) Detect(context.Context) bool {
	if s.panicky {
		panic("boom")
	}
	return s.detect
}
func (s *stub) Probe(context.Context) []string { return s.probe }
func (s *stub) Collect(context.Context) (any, error) {
	if s.collect != nil {
		return s.collect()
	}
	return map[string]any{"ok": true}, nil
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestInitCapabilities(t *testing.T) {
	linux := &stub{meta: Meta{ID: Linux, Name: "Linux", Capabilities: []string{"cpu", "memory", "swap"}}, detect: true, probe: []string{"memory", "cpu", "bogus"}}
	docker := &stub{meta: Meta{ID: Docker, Name: "Docker", Capabilities: []string{"containers"}}, detect: false}
	smart := &stub{meta: Meta{ID: Smart, Name: "SMART", Capabilities: []string{"disk_health"}}, detect: true} // nil probe → all declared
	broken := &stub{meta: Meta{ID: Proxmox, Name: "Proxmox", Capabilities: []string{"node_telemetry"}}, panicky: true}
	// Detected but nothing usable (smartctl without root): reported unavailable, not enabled.
	unusable := &stub{meta: Meta{ID: Sensors, Name: "Sensors", Capabilities: []string{"temperature"}}, detect: true, probe: []string{}}
	r := NewRegistry(quiet, linux, docker, smart, broken, unusable)
	r.Init(context.Background(), Context{})

	caps := r.Capabilities()
	if len(caps) != 3 || caps[0] != "memory" || caps[1] != "cpu" || caps[2] != "disk_health" {
		t.Fatalf("caps %v", caps)
	}
	if got := r.Enabled(); len(got) != 2 || got[0] != Linux || got[1] != Smart {
		t.Fatalf("enabled %v", got)
	}
	avail := map[string]bool{}
	for _, d := range r.CapabilityDetails() {
		avail[d.Plugin+"/"+d.Capability] = d.Available
		if d.ProbedAt == 0 {
			t.Fatal("probedAt missing")
		}
	}
	want := map[string]bool{"linux/cpu": true, "linux/memory": true, "linux/swap": false, "docker/containers": false, "smart/disk_health": true, "proxmox/node_telemetry": false, "sensors/temperature": false}
	for k, v := range want {
		if got, ok := avail[k]; !ok || got != v {
			t.Errorf("%s: got %v (present %v) want %v", k, got, ok, v)
		}
	}
	if len(avail) != len(want) {
		t.Fatalf("details %v", avail)
	}
}

func TestCollectDueHonoursIntervalsAndErrors(t *testing.T) {
	fast := &stub{meta: Meta{ID: Linux, Name: "Linux", PollEvery: time.Second}, detect: true}
	slow := &stub{meta: Meta{ID: Smart, Name: "SMART", PollEvery: time.Hour}, detect: true}
	failing := &stub{meta: Meta{ID: Network, Name: "Network"}, detect: true, collect: func() (any, error) { return nil, errors.New("nope") }}
	panics := &stub{meta: Meta{ID: Sensors, Name: "Sensors"}, detect: true, collect: func() (any, error) { panic("bad sensor") }}
	r := NewRegistry(quiet, fast, slow, failing, panics)
	clock := time.Unix(1_000, 0)
	r.now = func() time.Time { return clock }
	r.Init(context.Background(), Context{})

	fresh := r.CollectDue(context.Background(), time.Minute)
	if len(fresh) != 2 {
		t.Fatalf("first round %v", fresh)
	}
	clock = clock.Add(2 * time.Second)
	fresh = r.CollectDue(context.Background(), time.Minute)
	if len(fresh) != 1 || fresh[0].Plugin != Linux || fresh[0].CollectedAt != clock.UnixMilli() {
		t.Fatalf("second round %+v", fresh)
	}
	// A collector slower than the wait finishes in the background.
	slowOne := &stub{meta: Meta{ID: Docker, Name: "Docker"}, detect: true, collect: func() (any, error) {
		time.Sleep(150 * time.Millisecond)
		return map[string]any{"late": true}, nil
	}}
	r2 := NewRegistry(quiet, slowOne)
	r2.Init(context.Background(), Context{})
	if got := r2.CollectDue(context.Background(), 10*time.Millisecond); len(got) != 0 {
		t.Fatalf("slow collector should not be waited for: %v", got)
	}
	time.Sleep(300 * time.Millisecond)
	if c := r2.Cached(); len(c) != 1 || c[0].Plugin != Docker {
		t.Fatalf("late result not cached: %v", c)
	}
	cached := r.Cached()
	if len(cached) != 2 || cached[0].Plugin != Linux || cached[1].Plugin != Smart {
		t.Fatalf("cache order %+v", cached)
	}
}

func TestThresholdHysteresis(t *testing.T) {
	s := NewStates(Linux)
	steps := []struct {
		v     float64
		event string // "" = no event
	}{
		{50, ""},           // first sight: recorded only
		{81, "elevated"},   // crosses warn (80)
		{79.5, ""},         // inside the dead-band: still elevated
		{80.2, ""},         // flaps back: no event
		{77.9, "normal"},   // clear of the dead-band
		{96, "high"},       // straight to crit (95)
		{94, ""},           // dead-band holds high
		{92.9, "elevated"}, // leaves high, still above warn
		{70, "normal"},
	}
	for i, st := range steps {
		e := s.Threshold("cpu_high", st.v, "%", 80, 95)
		got := ""
		if e != nil {
			got = e.CurrentState
		}
		if got != st.event {
			t.Fatalf("step %d (%v): event %q, want %q", i, st.v, got, st.event)
		}
	}
}
