// Package agent is the agent core: it schedules collectors, registers with
// the Core, reports metrics, delivers events and keeps health state.
//
// Behaviour mirrors the TypeScript agent (src/core/agent.ts) so either can
// run against the same Core:
//   - registration recovers from a 409 by rotating an unpinned identity once
//     per process, and adopts a canonical hostId echoed by the Core;
//   - reports go out every POLL_INTERVAL with exponential backoff and jitter
//     on failure (1 s → 300 s), and after 10 consecutive failures the agent
//     re-registers to refresh identity and key alignment;
//   - events are queued durably on disk and only removed once the Core
//     acknowledges them.
package agent

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/config"
	"github.com/johnvexcoder/nexora-agent/internal/health"
	"github.com/johnvexcoder/nexora-agent/internal/identity"
	"github.com/johnvexcoder/nexora-agent/internal/logs"
	"github.com/johnvexcoder/nexora-agent/internal/pki"
	"github.com/johnvexcoder/nexora-agent/internal/plugin"
	"github.com/johnvexcoder/nexora-agent/internal/protocol"
	"github.com/johnvexcoder/nexora-agent/internal/queue"
	"github.com/johnvexcoder/nexora-agent/internal/stream"
	"github.com/johnvexcoder/nexora-agent/internal/transport"
)

const (
	// MaxReportFailures is how many consecutive failures demote registration.
	MaxReportFailures = 10
	// BaseBackoff and MaxBackoff bound report retry delays.
	BaseBackoff = time.Second
	MaxBackoff  = 300 * time.Second
	// startupWait bounds how long registration waits for first data.
	startupWait = 5 * time.Second
	// MaxEventBatch is the Core's per-request event limit.
	MaxEventBatch = 100
	// tick is the global scheduling tick; collectors skip ticks per their own interval.
	tick = time.Second
	// cycleWait is how long a cycle waits for fresh collector results
	// before reporting what's cached; slower collectors finish later.
	cycleWait = 250 * time.Millisecond
	// healthEvery bounds health.json writes (fsync) on SD-card hosts.
	healthEvery = 15 * time.Second
)

// Backoff returns the delay after `failures` consecutive failures
// (1-indexed): base·2^(n-1) capped at max, plus up to max(250 ms, 20%) jitter.
// jitter is in [0,1).
func Backoff(failures int, jitter float64) time.Duration {
	if failures < 1 {
		failures = 1
	}
	base := float64(BaseBackoff) * math.Pow(2, float64(failures-1))
	if base > float64(MaxBackoff) {
		base = float64(MaxBackoff)
	}
	spread := math.Max(float64(250*time.Millisecond), base*0.2)
	return time.Duration(base + math.Floor(jitter*spread))
}

// ShouldDemote reports whether a registered agent should re-register.
func ShouldDemote(registered bool, failures int) bool {
	return registered && failures >= MaxReportFailures
}

// Agent is the running core.
type Agent struct {
	cfg     *config.Config
	reg     *plugin.Registry
	client  *transport.Client
	log     *slog.Logger
	version string
	now     func() time.Time
	jitter  func() float64

	// Uptime refreshes hostInfo.uptimeSeconds on every report. Optional.
	Uptime func() int64
	// Certs is the mTLS identity; nil when MTLS=off.
	Certs *pki.Holder
	// Stream is the persistent channel; nil when STREAM=off.
	Stream *stream.Client
	// Logs selects the log sources to ship; nil when LOG_SHIPPING=off.
	Logs *logs.Config

	renewReq       chan string
	bootstrapAfter time.Time
	// renewRefusedNoted keeps a renewal the Core refuses over the API key
	// (it wants mTLS) to one log line until it succeeds.
	renewRefusedNoted bool
	// mtlsUsed is set once mTLS has worked with this host's certificate.
	mtlsUsed atomic.Bool

	mu              sync.Mutex
	host            protocol.HostInfo
	id              identity.Identity
	registered      bool
	identityRotated bool
	reportFailures  int
	nextReportAt    time.Time
	lastSuccessAt   time.Time
	lastHealthWrite time.Time
	authWarned      bool

	qmu           sync.Mutex
	pending       []protocol.Event
	eventFailures int
	nextEventsAt  time.Time
}

// New builds an agent.
func New(cfg *config.Config, reg *plugin.Registry, client *transport.Client, id identity.Identity, host protocol.HostInfo, version string, log *slog.Logger) *Agent {
	return &Agent{
		cfg: cfg, reg: reg, client: client, id: id, host: host, version: version, log: log,
		now: time.Now, jitter: rand.Float64, renewReq: make(chan string, 1),
	}
}

// Run blocks until ctx is cancelled, then flushes the event queue to disk.
func (a *Agent) Run(ctx context.Context) error {
	pending, err := queue.Load(a.cfg.StateDir)
	if err != nil {
		a.log.Warn("unable to load durable event queue: "+err.Error(), "module", "events")
	}
	a.pending = pending
	if len(a.pending) > 0 {
		a.log.Info(fmt.Sprintf("Recovered %d queued event(s) from disk", len(a.pending)), "module", "events")
	}

	// Initial collection and registration. Registration doesn't carry plugin
	// data, so a slow collector (rpm, ping) only delays it by startupWait;
	// its result lands in the cache for the first report.
	a.reg.CollectDue(ctx, startupWait)
	if a.registerWithRecovery(ctx) {
		a.log.Info("Registration successful", "module", "agent")
	} else {
		a.log.Warn("Registration failed; will retry on the next report", "module", "agent")
	}
	a.pollCycle(ctx)

	a.log.Info(fmt.Sprintf("Capabilities: %v", a.reg.Capabilities()), "module", "agent")
	a.log.Info("Agent running", "module", "agent", "protocol", a.client.Version(), "poll", a.cfg.PollInterval.String(), "events", a.cfg.EventCheckInterval.String())

	var wg sync.WaitGroup
	if a.Stream != nil {
		wg.Add(2)
		go func() { defer wg.Done(); a.Stream.Run(ctx) }()
		go func() { defer wg.Done(); a.commandLoop(ctx, a.Stream) }()
	}
	if a.Certs != nil {
		wg.Add(1)
		go func() { defer wg.Done(); a.certLoop(ctx) }()
	}
	if a.Logs != nil {
		shipper := logs.New(*a.Logs, a.deliverLogs, a.log)
		wg.Add(1)
		go func() { defer wg.Done(); shipper.Run(ctx) }()
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		t := time.NewTicker(tick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				a.pollCycle(ctx)
			}
		}
	}()
	go func() {
		defer wg.Done()
		t := time.NewTicker(a.cfg.EventCheckInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				a.eventCycle(ctx)
			}
		}
	}()
	wg.Wait()

	a.qmu.Lock()
	defer a.qmu.Unlock()
	if err := queue.Save(a.cfg.StateDir, a.pending); err != nil {
		a.log.Error("unable to persist event queue: "+err.Error(), "module", "events")
	}
	a.log.Info("Agent stopped", "module", "agent")
	return nil
}

func (a *Agent) hostInfo() protocol.HostInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.host
}

func (a *Agent) pollCycle(ctx context.Context) {
	defer a.writeHealth(false)
	fresh := a.reg.CollectDue(ctx, cycleWait)
	cached := a.reg.Cached()
	if len(cached) == 0 || ctx.Err() != nil {
		return
	}

	a.mu.Lock()
	due := !a.now().Before(a.nextReportAt)
	registered := a.registered
	a.mu.Unlock()
	if !due {
		return
	}
	if !registered {
		if !a.registerWithRecovery(ctx) {
			a.scheduleReportRetry()
			return
		}
	}

	host := a.hostInfo()
	if a.Uptime != nil {
		if up := a.Uptime(); up > 0 {
			host.UptimeSeconds = up
		}
	}
	now := a.now().UnixMilli()
	report := protocol.Report{
		HostInfo:          host,
		Capabilities:      a.reg.Capabilities(),
		CapabilityDetails: a.reg.CapabilityDetails(),
		Plugins:           cached,
		Events:            []protocol.Event{},
		ReportedAt:        now,
		AgentVersion:      a.version,
	}
	res := a.deliver(ctx, "report", host, "/agent/report", report, now)
	if res.OK {
		if transport.WantsRotation(res.Body) {
			a.requestRenewal("certificate rotation requested from the Core")
		}
		a.mu.Lock()
		a.reportFailures = 0
		a.nextReportAt = a.now().Add(a.cfg.PollInterval)
		a.lastSuccessAt = a.now()
		a.authWarned = false
		a.mu.Unlock()
		a.writeHealth(true)
		ids := make([]string, len(fresh))
		for i, p := range fresh {
			ids[i] = p.Plugin
		}
		a.log.Debug(fmt.Sprintf("Reported %d plugin(s), %d fresh %v", len(cached), len(fresh), ids), "module", "agent")
		return
	}
	if ctx.Err() != nil {
		return
	}
	a.logAuth(res)
	a.log.Error("Report failed "+res.Describe(), "module", "api")
	a.scheduleReportRetry()
}

// deliver sends a report or events batch over the stream when it is up,
// else over HTTP. A stream acknowledgement is final (a 400 there would be a
// 400 over HTTP too); only a stream failure falls back to HTTP.
func (a *Agent) deliver(ctx context.Context, typ string, host protocol.HostInfo, path string, payload any, ts int64) transport.Result {
	if a.Stream != nil {
		if up, _ := a.Stream.Connected(); up {
			ack, err := a.Stream.Send(ctx, typ, payload)
			if err == nil {
				return transport.Result{OK: ack.OK(), Status: ack.Status, Body: ack.Body, Version: a.client.Version()}
			}
			if ctx.Err() != nil {
				return transport.Result{Err: ctx.Err()}
			}
			a.log.Debug("stream send failed ("+err.Error()+"); using HTTP", "module", "stream")
		}
	}
	return a.client.Send(ctx, host, path, payload, ts)
}

func (a *Agent) logAuth(res transport.Result) {
	if res.Status != http.StatusUnauthorized && res.Status != http.StatusForbidden {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.authWarned {
		return
	}
	a.authWarned = true
	a.log.Error("The Core rejected the agent key (HTTP "+fmt.Sprint(res.Status)+"). Check API_KEY / API_KEY_FILE, or re-issue the key in Settings → Agents.", "module", "api")
}

func (a *Agent) scheduleReportRetry() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reportFailures = min(a.reportFailures+1, MaxReportFailures)
	delay := Backoff(a.reportFailures, a.jitter())
	a.nextReportAt = a.now().Add(delay)
	a.log.Warn(fmt.Sprintf("Reporting paused for %ds after %d consecutive failure(s)", int(math.Ceil(delay.Seconds())), a.reportFailures), "module", "agent")
	if ShouldDemote(a.registered, a.reportFailures) {
		a.registered = false
		a.log.Warn(fmt.Sprintf("Sustained failures (%d); re-registering on the next cycle to refresh identity and key alignment", MaxReportFailures), "module", "agent")
	}
}

func (a *Agent) registration() protocol.Registration {
	h := a.hostInfo()
	return protocol.Registration{
		AgentVersion: a.version,
		HostID:       h.HostID,
		HostName:     h.HostName,
		IP:           h.IP,
		OS:           h.OS,
		OSID:         h.OSID,
		Kernel:       h.Kernel,
		Arch:         h.Arch,
		HostType:     h.HostType,
		Hypervisor:   h.Hypervisor,
		Platform:     h.Platform,
		Manufacturer: h.Manufacturer,
		Product:      h.Product,
		MachineID:    h.MachineID,
		Capabilities: a.reg.Capabilities(),
		Plugins:      a.reg.Enabled(),
	}
}

func (a *Agent) register(ctx context.Context) transport.Result {
	res := a.client.Send(ctx, a.hostInfo(), "/agent/register", a.registration(), a.now().UnixMilli())
	if res.OK {
		a.log.Info("Registered with the Core", "module", "api")
	} else if ctx.Err() == nil {
		a.logAuth(res)
		a.log.Error("Register failed "+res.Describe(), "module", "api")
	}
	return res
}

// registerWithRecovery registers, rotating an unpinned identity once on 409
// and adopting a canonical hostId the Core echoes back.
func (a *Agent) registerWithRecovery(ctx context.Context) bool {
	res := a.register(ctx)
	a.mu.Lock()
	rotate := !res.OK && res.Status == http.StatusConflict && !a.id.Pinned && !a.identityRotated
	if rotate {
		a.identityRotated = true
		old := a.host.HostID
		a.id = identity.Identity{NodeID: identity.Rotate(), Source: identity.Rotated, PersistedAt: a.now().UnixMilli()}
		a.host.HostID = a.id.NodeID
		if err := identity.Persist(a.cfg.StateDir, a.id); err != nil {
			a.log.Warn("unable to persist rotated node identity: "+err.Error(), "module", "identity")
		}
		a.log.Error(fmt.Sprintf("The Core rejected node identity %q as already in use (409). Rotated to %q. Re-provision the template if this host was cloned.", old, a.id.NodeID), "module", "identity")
	}
	a.mu.Unlock()
	if rotate {
		res = a.register(ctx)
	}

	if res.OK {
		if echoed := transport.EchoedHostID(res.Body); echoed != "" {
			a.mu.Lock()
			if identity.ShouldAdoptCore(a.id, echoed) {
				a.id = identity.Identity{NodeID: echoed, Source: identity.Core, PersistedAt: a.now().UnixMilli()}
				a.host.HostID = echoed
				if err := identity.Persist(a.cfg.StateDir, a.id); err != nil {
					a.log.Warn("unable to persist adopted node identity: "+err.Error(), "module", "identity")
				}
				a.log.Info(fmt.Sprintf("Adopted canonical node identity %q from the Core", echoed), "module", "identity")
			}
			a.mu.Unlock()
		}
	}
	a.mu.Lock()
	a.registered = res.OK
	a.mu.Unlock()
	return res.OK
}

func (a *Agent) eventCycle(ctx context.Context) {
	events := a.reg.CheckEventsDue(ctx, cycleWait)

	a.qmu.Lock()
	defer a.qmu.Unlock()
	if len(events) > 0 {
		a.pending = append(a.pending, events...)
		if len(a.pending) > queue.Max {
			a.log.Warn("Event queue exceeded its bound; dropping the oldest events", "module", "events")
			a.pending = queue.Trim(a.pending)
		}
		if err := queue.Save(a.cfg.StateDir, a.pending); err != nil {
			a.log.Error("unable to persist event queue: "+err.Error(), "module", "events")
		}
		msgs := make([]string, len(events))
		for i, e := range events {
			msgs[i] = e.Message
		}
		a.log.Info(fmt.Sprintf("%d new event(s): %v", len(events), msgs), "module", "events")
	}

	a.mu.Lock()
	registered := a.registered
	a.mu.Unlock()
	if !registered || len(a.pending) == 0 || a.now().Before(a.nextEventsAt) || ctx.Err() != nil {
		return
	}
	n := min(len(a.pending), a.cfg.MaxEventsPerReport, MaxEventBatch)
	batch := append([]protocol.Event(nil), a.pending[:n]...)
	host := a.hostInfo()
	res := a.deliver(ctx, "events", host, "/agent/events", protocol.EventBatch{HostID: host.HostID, Events: batch}, a.now().UnixMilli())
	if res.OK {
		a.eventFailures = 0
		a.nextEventsAt = time.Time{}
		a.pending = a.pending[n:]
		if err := queue.Save(a.cfg.StateDir, a.pending); err != nil {
			a.log.Error("unable to persist event queue: "+err.Error(), "module", "events")
		}
		return
	}
	if ctx.Err() != nil {
		return
	}
	a.eventFailures = min(a.eventFailures+1, 10)
	delay := min(MaxBackoff, time.Second*time.Duration(1<<a.eventFailures)) + time.Duration(a.jitter()*float64(time.Second))
	a.nextEventsAt = a.now().Add(delay)
	a.log.Warn(fmt.Sprintf("Failed to deliver %d event(s) (%s); keeping them queued (%d pending)", len(batch), res.Describe(), len(a.pending)), "module", "events")
}

// writeHealth persists health.json, at most every healthEvery unless forced.
func (a *Agent) writeHealth(force bool) {
	a.mu.Lock()
	now := a.now()
	if !force && now.Sub(a.lastHealthWrite) < healthEvery {
		a.mu.Unlock()
		return
	}
	a.lastHealthWrite = now
	s := health.State{CheckedAt: now.UnixMilli(), PollInterval: a.cfg.PollInterval.Milliseconds()}
	if !a.lastSuccessAt.IsZero() {
		s.LastSuccessAt = a.lastSuccessAt.UnixMilli()
	}
	a.mu.Unlock()
	if err := health.Write(a.cfg.StateDir, s); err != nil {
		a.log.Error("unable to persist health: "+err.Error(), "module", "health")
	}
}
