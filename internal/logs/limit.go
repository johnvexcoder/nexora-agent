package logs

import (
	"sync"
	"time"
)

// burstSeconds is how many seconds of its limit a source may log at once.
const burstSeconds = 10

// limiter keeps one source from drowning the rest. Its clock is the lines'
// own timestamps, not the time they are read: catching up after an outage
// reads hours of lines at once without tripping it, while a program stuck in
// a loop does.
type limiter struct {
	rate float64

	mu      sync.Mutex
	buckets map[Stream]*bucket
}

type bucket struct {
	tokens  float64
	last    time.Time
	skipped int
}

func newLimiter(perSecond int) *limiter {
	return &limiter{rate: float64(perSecond), buckets: map[Stream]*bucket{}}
}

// allow reports whether a line passes, and how many were skipped right
// before it if it is the first to pass again.
func (l *limiter) allow(s Stream, at time.Time) (ok bool, skipped int) {
	if l.rate <= 0 {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	full := l.rate * burstSeconds
	b := l.buckets[s]
	if b == nil {
		if len(l.buckets) > 5000 { // short-lived units come and go
			clear(l.buckets)
		}
		b = &bucket{tokens: full, last: at}
		l.buckets[s] = b
	}
	if d := at.Sub(b.last).Seconds(); d > 0 {
		b.tokens = min(full, b.tokens+d*l.rate)
		b.last = at
	}
	// After running dry, wait for a second's worth: one note per second
	// rather than one per line
	need := 1.0
	if b.skipped > 0 {
		need = max(1, l.rate)
	}
	if b.tokens < need {
		b.skipped++
		return false, 0
	}
	b.tokens--
	skipped, b.skipped = b.skipped, 0
	return true, skipped
}
