// Package logs ships the host's journal and container logs to the Core.
//
// Nothing is copied to disk here. The journal and the container engine
// already keep the lines, so the shipper only remembers how far the Core has
// acknowledged each source (log-positions.json) and stops reading while a
// batch can't be delivered. An outage or a restart therefore resumes where
// it left off, bounded by the engine's own retention and by MaxBackfill.
//
// A batch may be sent twice (a lost acknowledgement, a crash before the
// position was saved). The Core drops lines it already has.
package logs

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"
)

const (
	// SourceJournal and SourceContainer are the values of Stream.Source.
	SourceJournal   = "journal"
	SourceContainer = "container"

	// MaxMessageBytes caps one line; longer ones are cut and marked.
	MaxMessageBytes = 8 << 10
	// MaxBatchLines and MaxBatchBytes bound one delivery.
	MaxBatchLines = 500
	MaxBatchBytes = 512 << 10
	// MaxBackfill is how far back a resumed source reads.
	MaxBackfill = 24 * time.Hour

	bufferLines   = 2000
	flushEvery    = time.Second
	batchSpacing  = 150 * time.Millisecond
	statusEvery   = 5 * time.Minute
	saveEvery     = 5 * time.Second
	minRetry      = time.Second
	maxRetry      = time.Minute
	refusedRetry  = 5 * time.Minute
	unsupportedIn = 10 * time.Minute
)

// Stream says where a line came from.
type Stream struct {
	Source    string `json:"source"`
	Unit      string `json:"unit,omitempty"`
	Container string `json:"container,omitempty"`
	Image     string `json:"image,omitempty"`
	Project   string `json:"project,omitempty"`
	Service   string `json:"service,omitempty"`
}

func (s Stream) name() string {
	if s.Source == SourceContainer {
		return s.Container
	}
	return s.Unit
}

// Entry is one log line.
type Entry struct {
	Stream  Stream
	Time    time.Time
	Level   int // syslog severity, 0 (emergency) to 7 (debug)
	Message string

	pos position
}

// position is what acknowledging an entry moves forward.
type position struct {
	cursor      string // journal
	containerID string // container
}

// Batch is the wire format of one delivery.
type Batch struct {
	HostID  string            `json:"hostId"`
	Streams []Stream          `json:"streams"`
	Entries []Line            `json:"entries"`
	Status  map[string]string `json:"status"`
}

// Line is [stream index, unix microseconds, severity, message].
type Line struct {
	Stream  int
	Micros  int64
	Level   int
	Message string
}

func (l Line) MarshalJSON() ([]byte, error) {
	return json.Marshal([4]any{l.Stream, l.Micros, l.Level, l.Message})
}

// Result is the Core's answer to a batch.
type Result struct {
	Status int
	Err    error
}

// Deliver sends one batch. It fills in the host id.
type Deliver func(ctx context.Context, b *Batch) Result

// Config selects what to ship.
type Config struct {
	Journal      bool
	Containers   bool
	Exclude      []string // unit or container name patterns (path.Match)
	RateLimit    int      // lines per second and source
	StateDir     string
	DockerSocket string
	HostRoot     string
}

// Source states reported to the Core.
const (
	StatusOff         = "off"
	StatusOK          = "ok"
	StatusDenied      = "denied"      // no permission to read it
	StatusUnavailable = "unavailable" // not present on this host
	StatusError       = "error"
)

// Shipper reads the enabled sources and delivers their lines.
type Shipper struct {
	cfg     Config
	deliver Deliver
	log     *slog.Logger
	now     func() time.Time

	in      chan Entry
	changed chan struct{}
	limit   *limiter

	mu     sync.Mutex
	status map[string]string
	pos    *positions
}

// New builds a shipper; call Run to start it.
func New(cfg Config, deliver Deliver, log *slog.Logger) *Shipper {
	s := &Shipper{
		cfg: cfg, deliver: deliver, log: log, now: time.Now,
		in: make(chan Entry, bufferLines), changed: make(chan struct{}, 1),
		limit:  newLimiter(cfg.RateLimit),
		status: map[string]string{SourceJournal: StatusOff, "containers": StatusOff},
	}
	return s
}

// Run ships until ctx ends, then saves its positions.
func (s *Shipper) Run(ctx context.Context) {
	pos, err := loadPositions(s.cfg.StateDir)
	if err != nil {
		s.log.Warn("unable to read the saved log positions, starting from now: "+err.Error(), "module", "logs")
	}
	s.pos = pos

	var wg sync.WaitGroup
	if s.cfg.Containers {
		c := newContainers(s)
		c.refresh(ctx) // before the journal starts, so it knows which lines are covered here
		wg.Add(1)
		go func() { defer wg.Done(); c.run(ctx) }()
	}
	if s.cfg.Journal {
		wg.Add(1)
		go func() { defer wg.Done(); newJournal(s).run(ctx) }()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(saveEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.savePositions()
			}
		}
	}()

	for ctx.Err() == nil {
		entries := s.collect(ctx)
		if ctx.Err() != nil {
			break
		}
		s.send(ctx, entries)
		if len(entries) == MaxBatchLines {
			sleep(ctx, batchSpacing) // catching up: leave the Core room for others
		}
	}
	wg.Wait()
	s.savePositions()
}

// Probe describes each enabled source without shipping anything.
func Probe(ctx context.Context, cfg Config) []string {
	s := New(cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var out []string
	add := func(name, status, detail string) {
		if detail != "" {
			status += " (" + detail + ")"
		}
		out = append(out, name+" "+status)
	}
	if cfg.Journal {
		status, detail := newJournal(s).probe()
		add("journal", status, detail)
	}
	if cfg.Containers {
		_, err := newContainers(s).list(ctx)
		status, detail := containersStatus(err, cfg.DockerSocket)
		add("containers", status, detail)
	}
	return out
}

func (s *Shipper) savePositions() {
	if err := s.pos.save(); err != nil {
		s.log.Warn("unable to save log positions: "+err.Error(), "module", "logs")
	}
}

// emit hands a line to the shipper, blocking while deliveries are stuck.
func (s *Shipper) emit(ctx context.Context, e Entry) bool {
	e.Message = clean(e.Message)
	if e.Message == "" || s.excluded(e.Stream.name()) {
		return true
	}
	pass, skipped := s.limit.allow(e.Stream, e.Time)
	if skipped > 0 {
		note := e
		note.Level = 4
		note.Message = fmt.Sprintf("nexora-agent: %d lines skipped here, this source logged more than %d a second", skipped, s.cfg.RateLimit)
		if !s.put(ctx, note) {
			return false
		}
	}
	if !pass {
		return true
	}
	return s.put(ctx, e)
}

func (s *Shipper) put(ctx context.Context, e Entry) bool {
	select {
	case s.in <- e:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *Shipper) excluded(name string) bool {
	for _, p := range s.cfg.Exclude {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	return false
}

// collect waits for lines, or for a status worth reporting without any.
func (s *Shipper) collect(ctx context.Context) []Entry {
	idle := time.NewTimer(statusEvery)
	defer idle.Stop()
	var out []Entry
	select {
	case <-ctx.Done():
		return nil
	case <-s.changed:
		return nil
	case <-idle.C:
		return nil
	case e := <-s.in:
		out = append(out, e)
	}
	size := len(out[0].Message)
	flush := time.NewTimer(flushEvery)
	defer flush.Stop()
	for len(out) < MaxBatchLines && size < MaxBatchBytes {
		select {
		case <-ctx.Done():
			return nil
		case <-flush.C:
			return out
		case e := <-s.in:
			out = append(out, e)
			size += len(e.Message)
		}
	}
	return out
}

func (s *Shipper) batch(entries []Entry) *Batch {
	b := &Batch{Streams: []Stream{}, Entries: make([]Line, 0, len(entries)), Status: s.Status()}
	index := map[Stream]int{}
	for _, e := range entries {
		i, ok := index[e.Stream]
		if !ok {
			i = len(b.Streams)
			index[e.Stream] = i
			b.Streams = append(b.Streams, e.Stream)
		}
		b.Entries = append(b.Entries, Line{Stream: i, Micros: e.Time.UnixMicro(), Level: e.Level, Message: e.Message})
	}
	return b
}

// send delivers entries, retrying until the Core takes or refuses them.
// While it retries nothing else is read, which is what holds the sources back.
func (s *Shipper) send(ctx context.Context, entries []Entry) {
	failures := 0
	for ctx.Err() == nil {
		res := s.deliver(ctx, s.batch(entries))
		switch {
		case ctx.Err() != nil:
			return
		case res.Err == nil && res.Status >= 200 && res.Status < 300:
			if failures > 0 {
				s.log.Info("Log shipping resumed", "module", "logs")
			}
			s.pos.advance(entries)
			return
		case res.Status == http.StatusRequestEntityTooLarge && len(entries) > 1:
			// Escaping can inflate a batch past the Core's limit
			half := len(entries) / 2
			s.send(ctx, entries[:half])
			s.send(ctx, entries[half:])
			return
		case res.Status == http.StatusRequestEntityTooLarge, res.Status == http.StatusUnprocessableEntity:
			s.log.Warn(fmt.Sprintf("The Core refused %d log line(s) (HTTP %d); skipping them", len(entries), res.Status), "module", "logs")
			s.pos.advance(entries)
			return
		}

		failures++
		delay, why := retryDelay(failures), "HTTP "+fmt.Sprint(res.Status)
		if res.Err != nil {
			why = res.Err.Error()
		}
		level := slog.LevelDebug
		if failures == 1 {
			level = slog.LevelWarn
		}
		switch res.Status {
		case http.StatusBadRequest, http.StatusNotFound:
			// An older Core knows neither the message type nor the endpoint
			delay, why = unsupportedIn, "this Core has no log support yet; upgrade it"
		case http.StatusUnauthorized, http.StatusForbidden:
			delay = refusedRetry
		}
		s.log.Log(ctx, level, fmt.Sprintf("Log shipping paused (%s); retrying in %s. The host keeps the lines meanwhile.", why, delay), "module", "logs")
		sleep(ctx, delay)
	}
}

func retryDelay(failures int) time.Duration {
	return min(maxRetry, minRetry<<min(failures-1, 6))
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// Status is the state of each source, by name.
func (s *Shipper) Status() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]string, len(s.status))
	for k, v := range s.status {
		out[k] = v
	}
	return out
}

func (s *Shipper) setStatus(source, status, detail string) {
	s.mu.Lock()
	was := s.status[source]
	s.status[source] = status
	s.mu.Unlock()
	if was == status {
		return
	}
	level := slog.LevelInfo
	if status != StatusOK {
		level = slog.LevelWarn
	}
	msg := fmt.Sprintf("Log source %s: %s", source, status)
	if detail != "" {
		msg += " (" + detail + ")"
	}
	s.log.Log(context.Background(), level, msg, "module", "logs")
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

// containersCovered reports whether container lines arrive from the engine,
// so the journal's copies of them (Podman's default log driver) are skipped.
func (s *Shipper) containersCovered() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status["containers"] == StatusOK
}

// clean strips terminal colours and control characters and caps the length.
func clean(msg string) string {
	msg = strings.TrimRight(msg, " \t\r\n")
	plain := true
	for i := 0; i < len(msg); i++ {
		if c := msg[i]; c < 0x20 && c != '\t' && c != '\n' || c >= 0x7f {
			plain = false
			break
		}
	}
	if !plain {
		msg = strings.Map(func(r rune) rune {
			if r < 0x20 && r != '\t' && r != '\n' || r >= 0x7f && r < 0xa0 {
				return -1
			}
			return r
		}, stripANSI(strings.ToValidUTF8(msg, "�")))
	}
	if len(msg) > MaxMessageBytes {
		cut := MaxMessageBytes
		for cut > 0 && msg[cut]&0xC0 == 0x80 { // don't split a rune
			cut--
		}
		msg = fmt.Sprintf("%s… (%d more bytes)", msg[:cut], len(msg)-cut)
	}
	return msg
}

// stripANSI removes CSI (colours, cursor moves) and OSC (titles, links) sequences.
func stripANSI(s string) string {
	if !strings.Contains(s, "\x1b") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != 0x1b {
			b.WriteByte(s[i])
			continue
		}
		if i+1 >= len(s) {
			break
		}
		i++
		switch s[i] {
		case '[':
			for i++; i < len(s) && (s[i] < 0x40 || s[i] > 0x7e); i++ {
			}
		case ']':
			for i++; i < len(s) && s[i] != 0x07; i++ {
				if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
					i++
					break
				}
			}
		}
	}
	return b.String()
}
