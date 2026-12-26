// Package plugin defines collectors and the registry that schedules them.
//
// Collectors only gather data. The agent core does all networking, auth and
// retries. Each collector runs at its own interval; the registry keeps the
// latest result per collector and the capability map the Core reads.
package plugin

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/protocol"
)

// Plugin IDs accepted by the Core's event schema.
const (
	Linux   = "linux"
	Docker  = "docker"
	Proxmox = "proxmox"
	Sensors = "sensors"
	Smart   = "smart"
	Network = "network"
)

// Meta describes a collector.
type Meta struct {
	ID           string
	Name         string
	Description  string
	Version      string
	Capabilities []string
	PollEvery    time.Duration
	EventEvery   time.Duration
}

// Context is what a collector learns about its host at start-up.
type Context struct {
	HostID       string
	HostName     string
	DockerSocket string
	Log          *slog.Logger
}

// Plugin is one collector.
type Plugin interface {
	Meta() Meta
	// Init receives host context before Detect.
	Init(Context)
	// Detect reports whether the collector applies to this host.
	Detect(ctx context.Context) bool
	// Probe returns the capabilities actually available. Returning nil
	// means "all declared capabilities".
	Probe(ctx context.Context) []string
	// Collect gathers one sample. The result is marshalled as plugin data.
	Collect(ctx context.Context) (any, error)
	// CheckEvents returns state changes since the last check.
	CheckEvents(ctx context.Context) ([]protocol.Event, error)
}

// Base supplies no-op defaults; collectors embed it.
type Base struct{ Ctx Context }

func (b *Base) Init(c Context)                                        { b.Ctx = c }
func (b *Base) Probe(context.Context) []string                        { return nil }
func (b *Base) CheckEvents(context.Context) ([]protocol.Event, error) { return nil, nil }

// CollectTimeout bounds one collector run so a hung command can't stall the agent.
const CollectTimeout = 25 * time.Second

type entry struct {
	p         Plugin
	enabled   bool
	available []string
	lastPoll  time.Time
	lastEvent time.Time
	polling   bool
	checking  bool
	data      *protocol.PluginData
}

// Registry owns the collectors, their schedule and their latest data.
type Registry struct {
	mu       sync.Mutex
	entries  []*entry
	details  []protocol.CapabilityDetail
	caps     []string
	eventBuf []protocol.Event
	log      *slog.Logger
	now      func() time.Time
}

// NewRegistry registers plugins in order; order is preserved in reports.
func NewRegistry(log *slog.Logger, plugins ...Plugin) *Registry {
	r := &Registry{log: log, now: time.Now}
	for _, p := range plugins {
		r.entries = append(r.entries, &entry{p: p})
	}
	return r
}

// Init detects and probes every collector.
func (r *Registry) Init(ctx context.Context, pc Context) {
	r.log.Info(fmt.Sprintf("Probing %d plugin(s)...", len(r.entries)), "module", "registry")
	seen := map[string]bool{}
	for _, e := range r.entries {
		m := e.p.Meta()
		probedAt := r.now().UnixMilli()
		e.p.Init(pc)
		ok := safeDetect(ctx, e.p)
		e.enabled = ok
		if !ok {
			r.log.Info(fmt.Sprintf("  ✗ %s: not applicable", m.Name), "module", "registry")
			for _, c := range m.Capabilities {
				r.details = append(r.details, protocol.CapabilityDetail{Capability: c, Plugin: m.ID, Available: false, ProbedAt: probedAt})
			}
			continue
		}
		probed := safeProbe(ctx, e.p)
		if probed == nil {
			probed = m.Capabilities
		}
		declared := map[string]bool{}
		for _, c := range m.Capabilities {
			declared[c] = true
		}
		avail := map[string]bool{}
		for _, c := range probed {
			if declared[c] && !avail[c] {
				avail[c] = true
				e.available = append(e.available, c)
			}
		}
		for _, c := range m.Capabilities {
			r.details = append(r.details, protocol.CapabilityDetail{Capability: c, Plugin: m.ID, Available: avail[c], ProbedAt: probedAt})
		}
		if len(e.available) == 0 && len(m.Capabilities) > 0 {
			// Present but unusable (e.g. smartctl without root): don't
			// report an empty plugin as if it were working.
			e.enabled = false
			r.log.Info(fmt.Sprintf("  ✗ %s: detected, but no capability is usable (missing privileges?)", m.Name), "module", "registry")
			continue
		}
		for _, c := range e.available {
			if !seen[c] {
				seen[c] = true
				r.caps = append(r.caps, c)
			}
		}
		r.log.Info(fmt.Sprintf("  ✓ %s v%s: %v", m.Name, m.Version, e.available), "module", "registry")
	}
	r.log.Info(fmt.Sprintf("%d/%d plugin(s) enabled, %d capability(ies)", len(r.Enabled()), len(r.entries), len(r.caps)), "module", "registry")
}

func safeDetect(ctx context.Context, p Plugin) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	c, cancel := context.WithTimeout(ctx, CollectTimeout)
	defer cancel()
	return p.Detect(c)
}

func safeProbe(ctx context.Context, p Plugin) (caps []string) {
	defer func() {
		if recover() != nil {
			caps = nil
		}
	}()
	c, cancel := context.WithTimeout(ctx, CollectTimeout)
	defer cancel()
	return p.Probe(c)
}

// CollectDue starts every enabled collector whose interval has elapsed and
// waits up to `wait` for them. Collectors run independently: one that is
// still running after `wait` keeps going and lands in the cache when done,
// so a slow collector (pings, smartctl) never delays the fast ones. It
// returns the results that finished within `wait`.
func (r *Registry) CollectDue(ctx context.Context, wait time.Duration) []protocol.PluginData {
	r.mu.Lock()
	now := r.now()
	var due []*entry
	for _, e := range r.entries {
		if e.enabled && !e.polling && now.Sub(e.lastPoll) >= e.p.Meta().PollEvery {
			e.lastPoll = now
			e.polling = true
			due = append(due, e)
		}
	}
	r.mu.Unlock()
	if len(due) == 0 {
		return nil
	}

	done := make(chan protocol.PluginData, len(due))
	failed := make(chan struct{}, len(due))
	for _, e := range due {
		go func(e *entry) {
			m := e.p.Meta()
			data, err := r.collectOne(ctx, e.p)
			r.mu.Lock()
			e.polling = false
			if err != nil {
				r.mu.Unlock()
				if ctx.Err() == nil {
					r.log.Error(fmt.Sprintf("%s collect failed: %v", m.Name, err), "module", "registry")
				}
				failed <- struct{}{}
				return
			}
			pd := protocol.PluginData{Plugin: m.ID, CollectedAt: r.now().UnixMilli(), Data: data}
			e.data = &pd
			r.mu.Unlock()
			done <- pd
		}(e)
	}

	var fresh []protocol.PluginData
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for n := 0; n < len(due); n++ {
		select {
		case pd := <-done:
			fresh = append(fresh, pd)
		case <-failed:
		case <-timer.C:
			return r.ordered(fresh)
		case <-ctx.Done():
			return r.ordered(fresh)
		}
	}
	return r.ordered(fresh)
}

// ordered sorts results into registration order.
func (r *Registry) ordered(in []protocol.PluginData) []protocol.PluginData {
	if len(in) < 2 {
		return in
	}
	pos := map[string]int{}
	for i, e := range r.entries {
		pos[e.p.Meta().ID] = i
	}
	out := append([]protocol.PluginData(nil), in...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && pos[out[j].Plugin] < pos[out[j-1].Plugin]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func (r *Registry) collectOne(ctx context.Context, p Plugin) (data any, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("panic: %v", rec)
		}
	}()
	c, cancel := context.WithTimeout(ctx, CollectTimeout)
	defer cancel()
	return p.Collect(c)
}

// CheckEventsDue starts every due event check and waits up to `wait`.
// Checks that finish later deliver their events on a following call.
func (r *Registry) CheckEventsDue(ctx context.Context, wait time.Duration) []protocol.Event {
	r.mu.Lock()
	now := r.now()
	var due []*entry
	for _, e := range r.entries {
		if e.enabled && !e.checking && now.Sub(e.lastEvent) >= e.p.Meta().EventEvery {
			e.lastEvent = now
			e.checking = true
			due = append(due, e)
		}
	}
	r.mu.Unlock()

	var wg sync.WaitGroup
	for _, e := range due {
		wg.Add(1)
		go func(e *entry) {
			defer wg.Done()
			var evts []protocol.Event
			func() {
				defer func() {
					if rec := recover(); rec != nil {
						r.log.Error(fmt.Sprintf("%s event check panicked: %v", e.p.Meta().Name, rec), "module", "registry")
					}
				}()
				c, cancel := context.WithTimeout(ctx, CollectTimeout)
				defer cancel()
				var err error
				evts, err = e.p.CheckEvents(c)
				if err != nil && ctx.Err() == nil {
					r.log.Error(fmt.Sprintf("%s event check failed: %v", e.p.Meta().Name, err), "module", "registry")
				}
			}()
			r.mu.Lock()
			e.checking = false
			r.eventBuf = append(r.eventBuf, evts...)
			r.mu.Unlock()
		}(e)
	}
	finished := make(chan struct{})
	go func() { wg.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(wait):
	case <-ctx.Done():
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.eventBuf
	r.eventBuf = nil
	return out
}

// Cached returns the latest data from every collector that has reported,
// in registration order.
func (r *Registry) Cached() []protocol.PluginData {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []protocol.PluginData
	for _, e := range r.entries {
		if e.data != nil {
			out = append(out, *e.data)
		}
	}
	return out
}

// Capabilities lists available capabilities in discovery order.
func (r *Registry) Capabilities() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string{}, r.caps...)
}

// CapabilityDetails lists every probed capability with its availability.
func (r *Registry) CapabilityDetails() []protocol.CapabilityDetail {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]protocol.CapabilityDetail(nil), r.details...)
}

// Enabled lists enabled collector IDs in order.
func (r *Registry) Enabled() []string {
	var out []string
	for _, e := range r.entries {
		if e.enabled {
			out = append(out, e.p.Meta().ID)
		}
	}
	return out
}

// Count is the number of registered collectors.
func (r *Registry) Count() int { return len(r.entries) }
