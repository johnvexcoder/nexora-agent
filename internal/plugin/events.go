package plugin

import (
	"crypto/rand"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/protocol"
)

// Core event schema limits.
const (
	maxResource = 512
	maxMessage  = 2048
	maxState    = 512
)

// States tracks the last observed state per resource and turns changes into
// events. The first observation of a resource only records it.
type States struct {
	plugin string
	mu     sync.Mutex
	last   map[string]string
	now    func() time.Time
}

// NewStates returns a tracker for one plugin.
func NewStates(plugin string) *States {
	return &States{plugin: plugin, last: map[string]string{}, now: time.Now}
}

// Observe records state for resource and returns an event if it changed.
func (s *States) Observe(resource, state, severity, message string) *protocol.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, seen := s.last[resource]
	s.last[resource] = state
	if !seen || prev == state {
		return nil
	}
	return &protocol.Event{
		ID:            newID(),
		Timestamp:     s.now().UnixMilli(),
		Severity:      severity,
		Plugin:        s.plugin,
		Resource:      clip(resource, maxResource),
		Message:       clip(message, maxMessage),
		PreviousState: clip(prev, maxState),
		CurrentState:  clip(state, maxState),
	}
}

// Forget drops a resource so its next observation is treated as new.
func (s *States) Forget(resource string) {
	s.mu.Lock()
	delete(s.last, resource)
	s.mu.Unlock()
}

// Known lists tracked resources.
func (s *States) Known() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]string, len(s.last))
	for k, v := range s.last {
		out[k] = v
	}
	return out
}

// Threshold classifies value against warn/crit and observes the result,
// with the Node.js agent's message format: "cpu_high is 96.2% (high)".
//
// Unlike the Node.js agent it has a dead-band: a level is entered at its
// threshold but only left once the value falls Hysteresis below it, so a
// value hovering on a boundary doesn't emit an event every check.
func (s *States) Threshold(resource string, value float64, unit string, warn, crit float64) *protocol.Event {
	s.mu.Lock()
	prev := s.last[resource]
	s.mu.Unlock()
	level := func(v float64) int {
		switch {
		case v >= crit:
			return 2
		case v >= warn:
			return 1
		}
		return 0
	}
	cur := level(value)
	if p := map[string]int{"elevated": 1, "high": 2}[prev]; p > cur && level(value+Hysteresis) >= p {
		cur = p // not yet clear of the dead-band: hold the higher level
	}
	state, sev := [3]string{"normal", "elevated", "high"}[cur], [3]string{"info", "warning", "critical"}[cur]
	return s.Observe(resource, state, sev, fmt.Sprintf("%s is %s%s (%s)", resource, Num(value), unit, state))
}

// Hysteresis is the Threshold dead-band, in the value's own unit.
const Hysteresis = 2.0

// Num formats a number like JavaScript's Number#toString for plain values.
func Num(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

// Collect appends non-nil events.
func Collect(dst []protocol.Event, evts ...*protocol.Event) []protocol.Event {
	for _, e := range evts {
		if e != nil {
			dst = append(dst, *e)
		}
	}
	return dst
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// Cut on a rune boundary.
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
