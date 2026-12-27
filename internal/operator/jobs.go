package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/atomicfile"
)

// A job is one action being carried out. It has a directory, so its output
// and outcome outlive the connection that asked for it, and even this
// process: updates may well replace and restart the operator itself. Work that
// must not be cut short runs in a process of its own (see RunJob).
const (
	jobFile    = "job.json"
	stepsFile  = "steps.json"
	outputFile = "output"
	resultFile = "result.json"
	lockFile   = "lock"

	maxOutput   = 4 << 20
	keepJobs    = 100
	keepJobsFor = 14 * 24 * time.Hour
)

var (
	jobID      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{7,63}$`)
	scriptName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// Result is how a job ended.
type Result struct {
	OK bool `json:"ok"`
	// Exit is the exit status of the command that decided it, if there was one.
	Exit    int    `json:"exit"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
	// Unknown means the job was cut off before it could say.
	Unknown bool  `json:"unknown,omitempty"`
	EndedAt int64 `json:"endedAt"`
}

func failed(format string, a ...any) Result { return Result{Message: fmt.Sprintf(format, a...)} }
func done(format string, a ...any) Result {
	return Result{OK: true, Message: fmt.Sprintf(format, a...)}
}

// Record is what is noted about a job when it starts.
type Record struct {
	ID        string          `json:"id"`
	Action    string          `json:"action"`
	Args      json.RawMessage `json:"args,omitempty"`
	By        string          `json:"by"`
	StartedAt int64           `json:"startedAt"`
}

// step is one command of a detached job.
type step struct {
	Argv []string `json:"argv"`
	Env  []string `json:"env,omitempty"`
	// Fine lists exit statuses besides 0 that are no failure.
	Fine []int `json:"fine,omitempty"`
}

type steps struct {
	Steps   []step        `json:"steps"`
	Timeout time.Duration `json:"timeout"`
	Success string        `json:"success"`
}

// job is a running job.
type job struct {
	Record
	dir string
	out *cappedFile
}

// cappedFile keeps the first maxOutput bytes and says that it stopped.
type cappedFile struct {
	mu   sync.Mutex
	f    *os.File
	n    int
	over bool
}

func openOutput(dir string) (*cappedFile, error) {
	f, err := os.OpenFile(filepath.Join(dir, outputFile), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	c := &cappedFile{f: f}
	if st, err := f.Stat(); err == nil {
		c.n = int(st.Size())
	}
	return c, nil
}

func (c *cappedFile) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.over {
		return len(b), nil
	}
	keep := b
	if c.n+len(b) > maxOutput {
		keep, c.over = b[:max(0, maxOutput-c.n)], true
	}
	n, err := c.f.Write(keep)
	c.n += n
	if c.over {
		_, _ = c.f.WriteString("\n[more output was left out]\n")
	}
	return len(b), err
}

func (j *job) printf(format string, a ...any) { _, _ = fmt.Fprintf(j.out, format, a...) }

// command runs one command with its output in the job's.
func (j *job) command(ctx context.Context, timeout time.Duration, argv ...string) (exit int, err error) {
	return run(ctx, timeout, j.out, step{Argv: argv})
}

// commandEnv is the environment commands get: a fixed one, so nothing depends
// on how the operator was started.
func commandEnv(extra ...string) []string {
	env := []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C.UTF-8", "HOME=/root", "TERM=dumb"}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return append(env, extra...)
}

func run(ctx context.Context, timeout time.Duration, out io.Writer, s step) (int, error) {
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, _ = fmt.Fprintf(out, "$ %s\n", strings.Join(s.Argv, " "))
	cmd := exec.CommandContext(c, s.Argv[0], s.Argv[1:]...)
	cmd.Env = commandEnv(s.Env...)
	cmd.Dir = "/"
	cmd.Stdout, cmd.Stderr = out, out
	// Its own process group, asked to stop before being made to
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = 20 * time.Second
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case c.Err() != nil:
		return -1, fmt.Errorf("%s did not finish within %s", s.Argv[0], timeout)
	case errors.As(err, &exit):
		if slices.Contains(s.Fine, exit.ExitCode()) {
			return exit.ExitCode(), nil
		}
		return exit.ExitCode(), fmt.Errorf("%s failed (exit status %d)", filepath.Base(s.Argv[0]), exit.ExitCode())
	case err != nil:
		return -1, err
	}
	return 0, nil
}

/* ── Storage ────────────────────────────────────────────────────────── */

func (s *Server) jobDir(id string) string { return filepath.Join(s.StateDir, "jobs", id) }

func (s *Server) newJob(req Request) (*job, error) {
	s.pruneJobs()
	dir := s.jobDir(req.ID)
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return nil, err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err // fs.ErrExist: it ran already
	}
	j := &job{Record: Record{ID: req.ID, Action: req.Action, Args: req.Args, By: req.By, StartedAt: time.Now().UnixMilli()}, dir: dir}
	var err error
	if j.out, err = openOutput(dir); err != nil {
		return nil, err
	}
	b, err := json.Marshal(j.Record)
	if err != nil {
		return nil, err
	}
	return j, atomicfile.Write(filepath.Join(dir, jobFile), b)
}

func writeResult(dir string, r Result) error {
	r.EndedAt = time.Now().UnixMilli()
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(dir, resultFile), b)
}

func readResult(dir string) (Result, bool) {
	var r Result
	b, err := os.ReadFile(filepath.Join(dir, resultFile))
	if err != nil || json.Unmarshal(b, &r) != nil {
		return Result{}, false
	}
	return r, true
}

// alive reports whether something still works on the job in dir: this process
// or the one RunJob runs in.
func (s *Server) alive(id string) bool {
	s.mu.Lock()
	mine := s.running[id]
	s.mu.Unlock()
	return mine || locked(filepath.Join(s.jobDir(id), lockFile))
}

func locked(file string) bool {
	f, err := os.Open(file)
	if err != nil {
		return false
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.Is(err, syscall.EWOULDBLOCK)
	}
	return false
}

func (s *Server) pruneJobs() {
	dir := filepath.Join(s.StateDir, "jobs")
	entries, _ := os.ReadDir(dir)
	type old struct {
		id string
		at time.Time
	}
	var ended []old
	for _, e := range entries {
		if st, err := os.Stat(filepath.Join(dir, e.Name(), jobFile)); err == nil && !s.alive(e.Name()) {
			ended = append(ended, old{e.Name(), st.ModTime()})
		}
	}
	slices.SortFunc(ended, func(a, b old) int { return b.at.Compare(a.at) })
	for i, o := range ended {
		if i >= keepJobs || time.Since(o.at) > keepJobsFor {
			_ = os.RemoveAll(filepath.Join(dir, o.id))
		}
	}
}

/* ── Permission taken back ──────────────────────────────────────────── */

// jobRefused says why the output of a job isn't for the Core any more.
func (s *Server) jobRefused(cfg *Config, id string) string {
	r, ok := readRecord(s.jobDir(id))
	if !ok {
		return "" // follow says that there is none
	}
	return r.refused(s, cfg)
}

func readRecord(dir string) (Record, bool) {
	var r Record
	b, err := os.ReadFile(filepath.Join(dir, jobFile))
	return r, err == nil && json.Unmarshal(b, &r) == nil
}

func (r Record) refused(s *Server, cfg *Config) string {
	act, ok := actions[r.Action]
	if !ok {
		return "This version of the agent doesn't know that kind of job."
	}
	var args Args
	_ = json.Unmarshal(r.Args, &args)
	return act.refused(&task{s: s, cfg: cfg, args: args})
}

// EndDenied stops the scripts that are still running although cfg doesn't
// allow them any more, and says which. Other jobs, like an update half way
// through, do more harm when they are cut off than when they finish.
func EndDenied(stateDir string, cfg *Config) []string {
	jobs := filepath.Join(stateDir, "jobs")
	entries, _ := os.ReadDir(jobs)
	var ended []string
	for _, e := range entries {
		dir := filepath.Join(jobs, e.Name())
		r, ok := readRecord(dir)
		if !ok || r.Action != "script.run" || r.refused(nil, cfg) == "" || !locked(filepath.Join(dir, lockFile)) {
			continue
		}
		// Whoever holds the lock has put its number there
		b, err := os.ReadFile(filepath.Join(dir, lockFile))
		if err != nil {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil || pid <= 1 || syscall.Kill(pid, syscall.SIGTERM) != nil {
			continue
		}
		var args Args
		_ = json.Unmarshal(r.Args, &args)
		ended = append(ended, args.Name)
	}
	return ended
}

/* ── A process of its own ───────────────────────────────────────────── */

// detach runs commands in a process that a restart of the operator leaves
// alone, and waits for it.
func (s *Server) detach(ctx context.Context, j *job, st steps) Result {
	b, err := json.Marshal(st)
	if err != nil {
		return failed("%s", err)
	}
	if err := atomicfile.Write(filepath.Join(j.dir, stepsFile), b); err != nil {
		return failed("%s", err)
	}
	cmd := exec.Command(s.Self, "operator", "job", j.dir)
	cmd.Env = commandEnv()
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return failed("the job could not be started: %s", err)
	}
	_ = cmd.Wait()
	if r, ok := readResult(j.dir); ok {
		return r
	}
	return Result{Unknown: true, Message: "The job was cut off before it finished; look at the host."}
}

// RunJob is `nexora-agent operator job DIR`: it carries out the steps left in
// dir and notes the outcome there.
func RunJob(dir string) error {
	lock, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("the job is already running")
	}
	if _, ended := readResult(dir); ended {
		return errors.New("the job has already ended")
	}
	if err := errors.Join(lock.Truncate(0), writePID(lock)); err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(dir, stepsFile))
	if err != nil {
		return err
	}
	var st steps
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	out, err := openOutput(dir)
	if err != nil {
		return err
	}
	told, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(told, st.Timeout)
	defer cancel()
	for _, one := range st.Steps {
		if exit, err := run(ctx, st.Timeout, out, one); err != nil {
			if told.Err() != nil {
				return writeResult(dir, failed("Stopped, because this host doesn't allow it any more."))
			}
			return writeResult(dir, Result{Exit: exit, Message: err.Error()})
		}
	}
	return writeResult(dir, done("%s", st.Success))
}

func writePID(f *os.File) error {
	_, err := f.WriteAt([]byte(strconv.Itoa(os.Getpid())+"\n"), 0)
	return err
}

/* ── Following ──────────────────────────────────────────────────────── */

// follow sends a job's output from offset on, then its result. It returns
// when the job is over or the channel is gone; the job doesn't care.
func (s *Server) follow(ctx context.Context, ch *Channel, id string, offset int64, credit *credits) error {
	dir := s.jobDir(id)
	f, err := os.Open(filepath.Join(dir, outputFile))
	if errors.Is(err, fs.ErrNotExist) {
		return ch.SendJSON(FrameResult, Result{Unknown: true, Message: "This host has no record of the job."})
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return err
	}
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	buf := make([]byte, chunk)
	for {
		// Looked at before the output is read to its end, so none is missed
		live := s.alive(id)
		result, ended := readResult(dir)
		for {
			n, err := f.Read(buf)
			if n > 0 {
				if !credit.take(ctx, n) {
					return ctx.Err()
				}
				if err := ch.Send(FrameOutput, buf[:n]); err != nil {
					return err
				}
			}
			if err != nil {
				break
			}
		}
		switch {
		case ended:
			return ch.SendJSON(FrameResult, result)
		case !live:
			if result, ended = readResult(dir); !ended {
				result = Result{Unknown: true, Message: "The job was cut off before it finished; look at the host."}
			}
			return ch.SendJSON(FrameResult, result)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}
