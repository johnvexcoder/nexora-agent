package logs

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// core records delivered batches and answers with the queued results first.
type core struct {
	mu      sync.Mutex
	answers []Result
	lines   []string
	batches []*Batch
	got     chan struct{}
}

func newCore(answers ...Result) *core { return &core{answers: answers, got: make(chan struct{}, 1000)} }

func (c *core) deliver(_ context.Context, b *Batch) Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	res := Result{Status: 200}
	if len(c.answers) > 0 {
		res, c.answers = c.answers[0], c.answers[1:]
	}
	c.batches = append(c.batches, b)
	if res.Err == nil && res.Status == 200 {
		for _, l := range b.Entries {
			c.lines = append(c.lines, l.Message)
		}
	}
	c.got <- struct{}{}
	return res
}

func (c *core) waitFor(t *testing.T, want ...string) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		c.mu.Lock()
		ok := true
		for _, w := range want {
			ok = ok && slices.Contains(c.lines, w)
		}
		lines := slices.Clone(c.lines)
		c.mu.Unlock()
		if ok {
			return
		}
		select {
		case <-c.got:
		case <-deadline:
			t.Fatalf("missing lines: want %q, have %q", want, lines)
		}
	}
}

func shipper(t *testing.T, cfg Config, c *core) *Shipper {
	t.Helper()
	if cfg.StateDir == "" {
		cfg.StateDir = t.TempDir()
	}
	s := New(cfg, c.deliver, quiet)
	s.pos, _ = loadPositions(cfg.StateDir)
	return s
}

func TestDetectLevel(t *testing.T) {
	cases := map[string]int{
		`{"level":"error","msg":"boom"}`:                                3,
		`{"time":"…","severity": "WARNING","message":"x"}`:              4,
		`{"level":50,"time":1700000000,"msg":"pino"}`:                   3,
		`time="2026-12-27T10:00:00Z" level=warning msg="slow"`:          4,
		`ts=2026 lvl=dbug msg=x`:                                        6, // unknown spelling
		`2026/12/27 10:00:00 [error] 29#29: *1 open() failed`:           3,
		`2026-12-27 10:00:00.123 UTC [57] ERROR:  relation "x" missing`: 3,
		`2026-12-27 10:00:00.123 UTC [57] LOG:  checkpoint complete`:    6,
		`[Info] [Radarr] started`:                                       6,
		`[10:00:00.000] [WARN ] [api] Report failed`:                    4,
		`E0912 12:00:00.000 1 server.go:10] klog`:                       3,
		`error: could not open lock file`:                               3,
		`FATAL password authentication failed`:                          2,
		// Mentions, not levels
		`Finished with 0 errors, no error reported`:         6,
		`GET /api/error/42 200`:                             6,
		`ERROR_LOG=/var/log/nginx/error.log`:                6,
		`user warn logged in`:                               6,
		`The previous error: message was only a repetition`: 6,
		``: 6,
	}
	for msg, want := range cases {
		if got := DetectLevel(msg, 6); got != want {
			t.Errorf("DetectLevel(%q) = %d, want %d", msg, got, want)
		}
	}
}

func TestClean(t *testing.T) {
	cases := map[string]string{
		"plain line\n":                              "plain line",
		"\x1b[31mred\x1b[0m text":                   "red text",
		"\x1b]0;title\x07after":                     "after",
		"\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\!": "link!",
		"bell\x07 and nul\x00":                      "bell and nul",
		"tab\tkept\nsecond line":                    "tab\tkept\nsecond line",
		"caf\xe9":                                   "caf�",
		"żółć ✓":                                    "żółć ✓",
		"cut\x1b":                                   "cut",
		"  \n":                                      "",
	}
	for in, want := range cases {
		if got := clean(in); got != want {
			t.Errorf("clean(%q) = %q, want %q", in, got, want)
		}
	}
	long := clean(strings.Repeat("é", MaxMessageBytes))
	if len(long) > MaxMessageBytes+40 || !strings.HasSuffix(long, "more bytes)") || strings.ContainsRune(long, '�') {
		t.Errorf("long line cut badly: …%q", long[len(long)-40:])
	}
}

func TestLimiterUsesLineTime(t *testing.T) {
	l := newLimiter(10)
	s := Stream{Unit: "loop"}
	base := time.UnixMilli(1_700_000_000_000)

	// An hour of one line a second, read in one go: a backlog, not a flood
	for i := range 3600 {
		if ok, _ := l.allow(s, base.Add(time.Duration(i)*time.Second)); !ok {
			t.Fatalf("backlog line %d was dropped", i)
		}
	}
	// A thousand lines in the same second
	at := base.Add(2 * time.Hour)
	passed := 0
	for range 1000 {
		if ok, _ := l.allow(s, at); ok {
			passed++
		}
	}
	if passed != 10*burstSeconds {
		t.Fatalf("passed %d lines of a burst, want %d", passed, 10*burstSeconds)
	}
	if ok, _ := l.allow(Stream{Unit: "other"}, at); !ok {
		t.Fatal("another source was held back")
	}
	ok, skipped := l.allow(s, at.Add(2*time.Second))
	if !ok || skipped != 900 {
		t.Fatalf("after the flood: ok=%v skipped=%d, want true 900", ok, skipped)
	}
}

func journalLine(cursor string, us int64, fields map[string]any) string {
	rec := map[string]any{"__CURSOR": cursor, "__REALTIME_TIMESTAMP": fmt.Sprint(us), "_TRANSPORT": "journal", "PRIORITY": "6"}
	for k, v := range fields {
		rec[k] = v
	}
	b, _ := json.Marshal(rec)
	return string(b)
}

func TestJournalParse(t *testing.T) {
	s := shipper(t, Config{}, newCore())
	j := newJournal(s)
	bytesOf := func(s string) []int {
		var out []int
		for _, b := range []byte(s) {
			out = append(out, int(b))
		}
		return out
	}
	cases := []struct {
		name   string
		fields map[string]any
		unit   string
		level  int
		msg    string
	}{
		{"service", map[string]any{"MESSAGE": "hi", "_SYSTEMD_UNIT": "nginx.service", "PRIORITY": "4"}, "nginx", 4, "hi"},
		{"systemd about a unit", map[string]any{"MESSAGE": "Failed", "_SYSTEMD_UNIT": "init.scope", "_PID": "1", "UNIT": "backup.timer", "PRIORITY": "3"}, "backup.timer", 3, "Failed"},
		{"a service can't claim another unit", map[string]any{"MESSAGE": "x", "_SYSTEMD_UNIT": "evil.service", "_PID": "77", "UNIT": "sshd.service"}, "evil", 6, "x"},
		{"login session", map[string]any{"MESSAGE": "opened", "_SYSTEMD_UNIT": "session-3.scope", "SYSLOG_IDENTIFIER": "sudo", "PRIORITY": "5"}, "sudo", 5, "opened"},
		{"user service", map[string]any{"MESSAGE": "x", "_SYSTEMD_UNIT": "user@1000.service", "_SYSTEMD_USER_UNIT": "pipewire.service"}, "pipewire", 6, "x"},
		{"desktop app", map[string]any{"MESSAGE": "x", "_SYSTEMD_UNIT": "user@1000.service", "_SYSTEMD_USER_UNIT": "app-x-123.scope", "SYSLOG_IDENTIFIER": "firefox"}, "firefox", 6, "x"},
		{"template instance", map[string]any{"MESSAGE": "x", "_SYSTEMD_UNIT": "getty@tty1.service"}, "getty@tty1", 6, "x"},
		{"started by D-Bus", map[string]any{"MESSAGE": "x", "_SYSTEMD_UNIT": "user@1000.service", "_SYSTEMD_USER_UNIT": "dbus-:1.2-org.gnome.Calendar@14.service"}, "org.gnome.Calendar", 6, "x"},
		{"systemd about a login", map[string]any{"MESSAGE": "Started session 2", "_SYSTEMD_UNIT": "init.scope", "_PID": "1", "UNIT": "session-2.scope", "SYSLOG_IDENTIFIER": "systemd"}, "systemd", 6, "Started session 2"},
		{"transient unit", map[string]any{"MESSAGE": "x", "_SYSTEMD_UNIT": "run-r8f1.service", "_COMM": "bash"}, "bash", 6, "x"},
		{"kernel", map[string]any{"MESSAGE": "oom", "_TRANSPORT": "kernel", "SYSLOG_IDENTIFIER": "kernel", "PRIORITY": "2"}, "kernel", 2, "oom"},
		{"stdout level", map[string]any{"MESSAGE": "level=error boom", "_TRANSPORT": "stdout", "_SYSTEMD_UNIT": "app.service"}, "app", 3, "level=error boom"},
		{"stated level wins", map[string]any{"MESSAGE": "ERROR in name only", "_SYSTEMD_UNIT": "app.service"}, "app", 6, "ERROR in name only"},
		{"binary message", map[string]any{"MESSAGE": bytesOf("caf\xe9"), "_SYSTEMD_UNIT": "app.service"}, "app", 6, "caf\xe9"},
		{"repeated field", map[string]any{"MESSAGE": []string{"first", "second"}, "_SYSTEMD_UNIT": "app.service"}, "app", 6, "first"},
		{"no priority", map[string]any{"MESSAGE": "SERVICE_STOP", "PRIORITY": nil, "SYSLOG_IDENTIFIER": "audit"}, "audit", 6, "SERVICE_STOP"},
	}
	for _, c := range cases {
		e, ok := j.parse([]byte(journalLine("c1", 1_700_000_000_123_456, c.fields)))
		if !ok || e.Stream.Unit != c.unit || e.Level != c.level || e.Message != c.msg {
			t.Errorf("%s: got %+v ok=%v", c.name, e, ok)
		}
		if e.Time.UnixMicro() != 1_700_000_000_123_456 || e.pos.cursor != "c1" {
			t.Errorf("%s: time %d cursor %q", c.name, e.Time.UnixMicro(), e.pos.cursor)
		}
	}

	// Podman logs containers to the journal, marking stderr as errors
	line := []byte(journalLine("c", 1, map[string]any{"MESSAGE": "listening", "PRIORITY": "3", "CONTAINER_NAME": "web", "IMAGE_NAME": "nginx"}))
	e, ok := j.parse(line)
	if !ok || e.Stream != (Stream{Source: SourceContainer, Container: "web", Image: "nginx"}) || e.Level != 6 {
		t.Errorf("container line: %+v ok=%v", e, ok)
	}
	s.setStatus("containers", StatusOK, "")
	if _, ok := j.parse(line); ok {
		t.Error("the journal's copy of a followed container was shipped twice")
	}
	// A user's word for it neither hides a line nor passes for root's container
	line = []byte(journalLine("c", 1, map[string]any{"MESSAGE": "x", "CONTAINER_NAME": "web", "_UID": "1000"}))
	if e, ok := j.parse(line); !ok || e.Stream.Container != "web@1000" {
		t.Errorf("a user's container: %+v ok=%v", e, ok)
	}
}

func TestJournalArgs(t *testing.T) {
	s := shipper(t, Config{}, newCore())
	now := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return now }
	j := newJournal(s)
	last := func(cursor string, at time.Time) string {
		a := j.args(cursor, at)
		return strings.Join(a[len(a)-2:], " ")
	}
	if got := last("", time.Time{}); !strings.HasSuffix(got, "--lines=1000") {
		t.Error("first run:", got)
	}
	if got := last("c9", now.Add(-time.Hour)); got != "--no-tail --after-cursor=c9" {
		t.Error("resume:", got)
	}
	if got := last("", now.Add(-time.Hour)); got != "--no-tail --since=@1799996400" {
		t.Error("cursor lost:", got)
	}
	if got := last("c9", now.Add(-72*time.Hour)); got != "--no-tail --since=@1799913600" {
		t.Error("too old:", got)
	}
}

// fakeJournal installs a journalctl that logs its arguments and runs script.
func fakeJournal(t *testing.T, j *journal, script string) (argsLog string) {
	t.Helper()
	dir := t.TempDir()
	argsLog = filepath.Join(dir, "args")
	j.bin = filepath.Join(dir, "journalctl")
	if err := os.WriteFile(j.bin, []byte("#!/bin/sh\necho \"$*\" >> "+argsLog+"\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(dir, "log", "m1"), 0o755)
	os.WriteFile(filepath.Join(dir, "log", "m1", "system.journal"), []byte("x"), 0o644)
	j.dirs = []string{filepath.Join(dir, "log")}
	return argsLog
}

func run(t *testing.T, s *Shipper, source func(context.Context)) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); source(ctx) }()
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			if entries := s.collect(ctx); ctx.Err() == nil {
				s.send(ctx, entries)
			}
		}
	}()
	stop = func() { cancel(); wg.Wait(); s.savePositions() }
	t.Cleanup(stop)
	return stop
}

func TestJournalResumesAfterCursor(t *testing.T) {
	c := newCore()
	dir := t.TempDir()
	s := shipper(t, Config{StateDir: dir, Exclude: []string{"noisy*"}}, c)
	j := newJournal(s)
	us := time.Now().UnixMicro()
	fakeJournal(t, j, fmt.Sprintf("cat <<'X'\n%s\n%s\nnot json\n%s\nX\nexec sleep 60",
		journalLine("c1", us, map[string]any{"MESSAGE": "one", "_SYSTEMD_UNIT": "a.service"}),
		journalLine("c2", us+1, map[string]any{"MESSAGE": "hidden", "_SYSTEMD_UNIT": "noisy-thing.service"}),
		journalLine("c3", us+2, map[string]any{"MESSAGE": "two", "_SYSTEMD_UNIT": "a.service"})))
	stop := run(t, s, j.run)
	c.waitFor(t, "one", "two")
	if st := s.Status()[SourceJournal]; st != StatusOK {
		t.Errorf("status %q", st)
	}
	stop()
	if slices.Contains(c.lines, "hidden") {
		t.Error("an excluded unit was shipped")
	}

	again := shipper(t, Config{StateDir: dir}, c)
	j2 := newJournal(again)
	args := fakeJournal(t, j2, "exec sleep 60")
	run(t, again, j2.run)
	for range 100 {
		if b, _ := os.ReadFile(args); strings.Contains(string(b), "--after-cursor=c3") {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	b, _ := os.ReadFile(args)
	t.Fatalf("did not resume after c3: %s", b)
}

func TestJournalForgetsBadCursor(t *testing.T) {
	c := newCore()
	s := shipper(t, Config{}, c)
	at := time.Now().Add(-time.Minute)
	s.pos.advance([]Entry{{Time: at, pos: position{cursor: "stale"}}})
	j := newJournal(s)
	args := fakeJournal(t, j, `case "$*" in *after-cursor*) echo "Failed to seek to cursor: Invalid argument" >&2; exit 1;; esac
echo '`+journalLine("n1", time.Now().UnixMicro(), map[string]any{"MESSAGE": "back", "_SYSTEMD_UNIT": "a.service"})+`'
exec sleep 60`)
	run(t, s, j.run)
	c.waitFor(t, "back")
	b, _ := os.ReadFile(args)
	if !strings.Contains(string(b), fmt.Sprintf("--since=@%d", at.Unix())) {
		t.Fatalf("args: %s", b)
	}
}

func TestJournalProbe(t *testing.T) {
	s := shipper(t, Config{}, newCore())
	j := newJournal(s)
	fakeJournal(t, j, "")
	if st, _ := j.probe(); st != StatusOK {
		t.Errorf("readable journal: %s", st)
	}
	if os.Geteuid() != 0 {
		os.Chmod(filepath.Join(j.dirs[0], "m1", "system.journal"), 0)
		if st, _ := j.probe(); st != StatusDenied {
			t.Errorf("unreadable journal: %s", st)
		}
	}
	j.dirs = []string{t.TempDir()}
	if st, _ := j.probe(); st != StatusUnavailable {
		t.Errorf("no journal: %s", st)
	}
	s.cfg.HostRoot = "/host"
	if st, _ := j.probe(); st != StatusUnavailable {
		t.Errorf("in a container: %s", st)
	}
}

func TestSendRetriesThenAdvances(t *testing.T) {
	c := newCore(Result{Status: 503}, Result{Err: errors.New("refused")})
	s := shipper(t, Config{}, c)
	entries := []Entry{{Time: time.Now(), Message: "kept", pos: position{cursor: "c1"}}}
	start := time.Now()
	s.send(context.Background(), entries)
	if len(c.batches) != 3 || time.Since(start) < 3*time.Second {
		t.Fatalf("%d attempts in %s", len(c.batches), time.Since(start))
	}
	if cur, _ := s.pos.journal(); cur != "c1" {
		t.Fatalf("cursor %q", cur)
	}
}

func TestSendSplitsAndSkips(t *testing.T) {
	big := Result{Status: http.StatusRequestEntityTooLarge}
	c := newCore(big, big) // the batch, then its first half, a single line
	s := shipper(t, Config{}, c)
	s.send(context.Background(), []Entry{
		{Time: time.Now(), Message: "too big", pos: position{cursor: "c1"}},
		{Time: time.Now(), Message: "fine", pos: position{cursor: "c2"}},
	})
	if !slices.Equal(c.lines, []string{"fine"}) {
		t.Fatalf("lines %q", c.lines)
	}
	if cur, _ := s.pos.journal(); cur != "c2" {
		t.Fatalf("cursor %q", cur)
	}
}

func TestWireFormat(t *testing.T) {
	s := shipper(t, Config{}, newCore())
	a, b := Stream{Source: SourceJournal, Unit: "nginx"}, Stream{Source: SourceContainer, Container: "web", Project: "shop"}
	at := time.UnixMicro(1_800_000_000_000_001)
	got, err := json.Marshal(s.batch([]Entry{{a, at, 6, "x", position{}}, {b, at, 3, `say "hi"`, position{}}, {a, at, 4, "y", position{}}}))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"hostId":"","streams":[{"source":"journal","unit":"nginx"},{"source":"container","container":"web","project":"shop"}],` +
		`"entries":[[0,1800000000000001,6,"x"],[1,1800000000000001,3,"say \"hi\""],[0,1800000000000001,4,"y"]],"status":{"containers":"off","journal":"off"}}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

// engine is a minimal Docker API: containers with canned logs.
type engine struct {
	mu   sync.Mutex
	list []containerInfo
	tty  map[string]bool
	logs map[string]func(w http.ResponseWriter, r *http.Request)
}

func (e *engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	list, tty := slices.Clone(e.list), e.tty
	parts := strings.Split(r.URL.Path, "/")
	var logs func(http.ResponseWriter, *http.Request)
	if len(parts) == 4 && parts[3] == "logs" {
		logs = e.logs[parts[2]]
	}
	e.mu.Unlock()
	switch {
	case r.URL.Path == "/containers/json":
		json.NewEncoder(w).Encode(list)
	case strings.HasSuffix(r.URL.Path, "/json"):
		json.NewEncoder(w).Encode(map[string]any{"Config": map[string]any{"Tty": tty[parts[2]]}})
	case logs != nil:
		logs(w, r)
	default:
		http.NotFound(w, r)
	}
}

func startEngine(t *testing.T, e *engine) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "lg")
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: e}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close(); os.RemoveAll(dir) })
	return sock
}

func frame(stream byte, payload string) []byte {
	head := make([]byte, 8)
	head[0] = stream
	binary.BigEndian.PutUint32(head[4:], uint32(len(payload)))
	return append(head, payload...)
}

func TestContainerLogs(t *testing.T) {
	now := time.Now().UTC()
	stamp := func(d time.Duration, msg string) string {
		return now.Add(d).Format(time.RFC3339Nano) + " " + msg + "\n"
	}
	var webQuery string
	hold := func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}
	e := &engine{
		list: []containerInfo{
			{ID: "web", Names: []string{"/web"}, Image: "nginx", State: "running", Labels: map[string]string{"com.docker.compose.project": "shop", "com.docker.compose.service": "front"}},
			{ID: "tty", Names: []string{"/shell"}, State: "running"},
			{ID: "secret", Names: []string{"/vault"}, State: "running", Labels: map[string]string{optOutLabel: "false"}},
			{ID: "syslog", Names: []string{"/remote"}, State: "running"},
			{ID: "old", Names: []string{"/old"}, State: "exited", Created: now.Add(-time.Hour).Unix()},
			{ID: "job", Names: []string{"/job"}, State: "exited", Created: now.Add(time.Minute).Unix()},
		},
		tty: map[string]bool{"tty": true},
	}
	e.logs = map[string]func(http.ResponseWriter, *http.Request){
		"web": func(w http.ResponseWriter, r *http.Request) {
			e.mu.Lock()
			webQuery = r.URL.RawQuery
			e.mu.Unlock()
			whole := stamp(2*time.Millisecond, "split line")
			w.Write(frame(1, stamp(0, "GET /")))
			w.Write(frame(1, whole[:40]))
			w.Write(frame(2, stamp(time.Millisecond, "[error] upstream"))) // interleaved
			w.Write(frame(1, whole[40:]))
			hold(w, r)
		},
		"tty": func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, stamp(0, "\x1b[1mprompt\x1b[0m"))
			hold(w, r)
		},
		"syslog": func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, `{"message":"configured logging driver does not support reading"}`, 501)
		},
		"job":    func(w http.ResponseWriter, r *http.Request) { w.Write(frame(1, stamp(0, "done"))) },
		"old":    func(w http.ResponseWriter, r *http.Request) { w.Write(frame(1, stamp(0, "ancient"))) },
		"secret": func(w http.ResponseWriter, r *http.Request) { w.Write(frame(1, stamp(0, "password"))) },
	}
	c := newCore()
	dir := t.TempDir()
	cfg := Config{StateDir: dir, DockerSocket: startEngine(t, e), RateLimit: 100}
	s := shipper(t, cfg, c)
	src := newContainers(s)
	stop := run(t, s, func(ctx context.Context) { src.refresh(ctx); src.run(ctx) })
	c.waitFor(t, "GET /", "[error] upstream", "split line", "prompt", "done")
	settled := func() bool {
		src.mu.Lock()
		defer src.mu.Unlock()
		return !src.unreadable["syslog"].IsZero() && src.finished["job"]
	}
	for i := 0; !settled(); i++ {
		if i == 200 {
			t.Fatal("the unreadable or the finished container is still being followed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s.Status()["containers"] != StatusOK {
		t.Error("status", s.Status())
	}
	c.mu.Lock()
	if slices.Contains(c.lines, "ancient") || slices.Contains(c.lines, "password") {
		t.Errorf("shipped what it shouldn't: %q", c.lines)
	}
	for _, b := range c.batches {
		for _, l := range b.Entries {
			if l.Message == "[error] upstream" && (l.Level != 3 || b.Streams[l.Stream] != Stream{Source: SourceContainer, Container: "web", Image: "nginx", Project: "shop", Service: "front"}) {
				t.Errorf("line %+v from %+v", l, b.Streams[l.Stream])
			}
		}
	}
	c.mu.Unlock()
	if !strings.Contains(webQuery, "tail=200") {
		t.Error("first read:", webQuery)
	}
	stop()

	// A restarted agent asks from the last acknowledged line and skips it
	c2 := newCore()
	s2 := shipper(t, cfg, c2)
	src2 := newContainers(s2)
	e.mu.Lock()
	e.logs["web"] = func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		webQuery = r.URL.RawQuery
		e.mu.Unlock()
		w.Write(frame(1, stamp(2*time.Millisecond, "split line")))
		w.Write(frame(1, stamp(time.Second, "after restart")))
		hold(w, r)
	}
	e.mu.Unlock()
	run(t, s2, func(ctx context.Context) { src2.refresh(ctx); src2.run(ctx) })
	c2.waitFor(t, "after restart")
	c2.mu.Lock()
	defer c2.mu.Unlock()
	last := now.Add(2 * time.Millisecond)
	if slices.Contains(c2.lines, "split line") || !strings.Contains(webQuery, fmt.Sprintf("since=%d.%09d", last.Unix(), last.Nanosecond())) {
		t.Fatalf("lines %q, query %s", c2.lines, webQuery)
	}
}

func TestContainersStatus(t *testing.T) {
	s := shipper(t, Config{DockerSocket: filepath.Join(t.TempDir(), "none.sock")}, newCore())
	newContainers(s).refresh(context.Background())
	if st := s.Status()["containers"]; st != StatusUnavailable {
		t.Errorf("status %q", st)
	}
}

func TestDemuxRejectsUnframedOutput(t *testing.T) {
	err := demux(bytes.NewBufferString("2026-12-27T10:00:00Z plain text"), func([]byte) bool { return true })
	if err == nil {
		t.Fatal("unframed output accepted")
	}
}

func TestFloodIsNoted(t *testing.T) {
	s := shipper(t, Config{RateLimit: 5}, newCore())
	ctx := context.Background()
	at := time.Now()
	st := Stream{Source: SourceJournal, Unit: "loop"}
	for range 100 {
		s.emit(ctx, Entry{Stream: st, Time: at, Level: 6, Message: "again"})
	}
	s.emit(ctx, Entry{Stream: st, Time: at.Add(3 * time.Second), Level: 6, Message: "calm"})
	close(s.in)
	var msgs []string
	for e := range s.in {
		msgs = append(msgs, e.Message)
	}
	if len(msgs) != 52 || msgs[50] != "nexora-agent: 50 lines skipped here, this source logged more than 5 a second" || msgs[51] != "calm" {
		t.Fatalf("%d lines, last %q", len(msgs), msgs[max(0, len(msgs)-2):])
	}
}
