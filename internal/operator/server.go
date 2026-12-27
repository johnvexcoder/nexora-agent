package operator

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/atomicfile"
)

const (
	// chunk is the most output one frame carries.
	chunk = 16 << 10
	// maxChannels bounds what runs at once, maxTerminals the shells.
	maxChannels  = 32
	maxTerminals = 8
)

// Request is what the Core asks for, once opened.
type Request struct {
	// ID names the job; asking twice for the same one never runs it twice.
	ID     string          `json:"id"`
	Action string          `json:"action"`
	Args   json.RawMessage `json:"args"`
	// By says for whom, for this host's log.
	By string `json:"by"`
	// Attach follows a job that was started before, from Offset on.
	Attach bool  `json:"attach"`
	Offset int64 `json:"offset"`
	// Credit is how many bytes of output may be sent before more is granted.
	Credit int `json:"credit"`
}

// Server is the operator.
type Server struct {
	ConfigFile string
	KeyFile    string
	ScriptsDir string
	StateDir   string
	Version    string
	// Self is this program, started again for jobs of their own.
	Self string
	Log  *slog.Logger

	// Shell is the command of a terminal; nil means a login shell of the
	// allowed user through su.
	Shell func(user string) ([]string, error)
	// Down carries out a restart or shutdown; nil means for real.
	Down func(action string) error

	key       ed25519.PrivateKey
	mu        sync.Mutex
	running   map[string]bool
	busy      map[string]bool
	channels  int
	terminals int
}

// Listen opens the socket, reachable for root and owner's group.
func Listen(socket string, owner *atomicfile.Owner) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(socket), 0o750); err != nil {
		return nil, err
	}
	if owner != nil {
		if err := os.Lchown(filepath.Dir(socket), owner.UID, owner.GID); err != nil {
			return nil, err
		}
	}
	if err := os.Remove(socket); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		return nil, err
	}
	if owner != nil {
		if err := os.Lchown(socket, owner.UID, owner.GID); err != nil {
			l.Close()
			return nil, err
		}
	}
	return l, os.Chmod(socket, 0o660)
}

// Serve answers on l until ctx ends.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	key, err := LoadKey(s.KeyFile)
	if err != nil {
		return err
	}
	s.key = key
	s.running, s.busy = map[string]bool{}, map[string]bool{}
	if err := os.MkdirAll(filepath.Join(s.StateDir, "jobs"), 0o700); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		s.mu.Lock()
		full := s.channels >= maxChannels
		if !full {
			s.channels++
		}
		s.mu.Unlock()
		if full {
			conn.Close()
			continue
		}
		go func() {
			defer func() {
				conn.Close()
				s.mu.Lock()
				s.channels--
				s.mu.Unlock()
			}()
			s.serve(ctx, conn)
		}()
	}
}

// refusal is sent in clear when no sealed channel could be agreed on.
type refusal struct {
	Refused string `json:"refused"`
}

func (s *Server) serve(ctx context.Context, conn net.Conn) {
	ch, body, cfg, err := accept(conn, s.key, func() (*Config, error) { return Load(s.ConfigFile) }, time.Now)
	if err != nil {
		var ne net.Error
		if !errors.Is(err, net.ErrClosed) && !(errors.As(err, &ne) && ne.Timeout()) && err.Error() != "EOF" {
			s.Log.Warn("Refused a request: "+err.Error(), "module", "operator")
			b, _ := json.Marshal(refusal{err.Error()})
			_ = writeFrame(conn, b)
		}
		return
	}
	var req Request
	if err := json.Unmarshal(body, &req); err != nil || !jobID.MatchString(req.ID) || req.Offset < 0 {
		_ = ch.SendJSON(FrameResult, failed("The request makes no sense to this version of the agent."))
		return
	}
	if len(req.Args) == 0 {
		req.Args = json.RawMessage("{}")
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	credit := newCredits(req.Credit)
	input := make(chan frame, 64)
	go func() {
		defer cancel() // the Core or the agent hung up
		for {
			kind, p, err := ch.Receive()
			if err != nil {
				return
			}
			if kind == FrameCredit {
				if len(p) == 4 {
					credit.add(int(binary.BigEndian.Uint32(p)))
				}
				continue
			}
			select {
			case input <- frame{kind, p}:
			case <-ctx.Done():
				return
			}
		}
	}()

	if req.Attach {
		_ = s.follow(ctx, ch, req.ID, req.Offset, credit)
		return
	}
	act, ok := actions[req.Action]
	if !ok {
		s.Log.Warn("Refused an unknown action", "module", "operator", "action", req.Action, "by", req.By)
		_ = ch.SendJSON(FrameResult, failed("This version of the agent doesn't know how to do that. Update the agent."))
		return
	}
	var args Args
	if err := json.Unmarshal(req.Args, &args); err != nil {
		_ = ch.SendJSON(FrameResult, failed("The request makes no sense to this version of the agent."))
		return
	}
	t := &task{s: s, cfg: cfg, args: args, by: req.By}
	if why := act.refused(t); why != "" {
		s.Log.Warn("Refused: "+why, "module", "operator", "action", req.Action, "args", string(req.Args), "by", req.By)
		_ = ch.SendJSON(FrameResult, failed("%s", why))
		return
	}
	if act.look != nil {
		_ = ch.SendJSON(FrameResult, act.look(ctx, t))
		return
	}
	if act.terminal != nil {
		s.terminal(ctx, ch, act, t, req, credit, input)
		return
	}

	j, err := s.newJob(req)
	if errors.Is(err, fs.ErrExist) {
		_ = s.follow(ctx, ch, req.ID, req.Offset, credit)
		return
	}
	if err != nil {
		_ = ch.SendJSON(FrameResult, failed("The job could not be started: %s", err))
		return
	}
	t.job = j
	s.start(req, act, t)
	_ = s.follow(ctx, ch, req.ID, 0, credit)
}

// start carries out a job whether or not anyone goes on listening.
func (s *Server) start(req Request, act action, t *task) {
	s.mu.Lock()
	taken := act.alone != "" && s.busy[act.alone]
	if !taken {
		s.busy[act.alone] = true
	}
	s.running[req.ID] = true
	s.mu.Unlock()
	log := s.Log.With("module", "operator", "action", req.Action, "args", string(req.Args), "by", req.By, "job", req.ID)
	go func() {
		var r Result
		if taken {
			r = failed("Another job of this kind is still running on this host.")
		} else {
			log.Info("Started")
			r = act.run(context.Background(), t)
		}
		// A job of its own has noted its result itself
		if _, ended := readResult(t.job.dir); !ended {
			if err := writeResult(t.job.dir, r); err != nil {
				log.Error("The outcome could not be saved: " + err.Error())
			}
		}
		if r.OK {
			log.Info("Finished: " + r.Message)
		} else {
			log.Warn("Failed: " + r.Message)
		}
		_ = t.job.out.f.Close()
		s.mu.Lock()
		delete(s.running, req.ID)
		if !taken {
			delete(s.busy, act.alone)
		}
		s.mu.Unlock()
		if r.OK && t.after != nil {
			t.after()
		}
	}()
}

type frame struct {
	kind    byte
	payload []byte
}

// credits is how much output the Core is ready to take.
type credits struct {
	mu   sync.Mutex
	n    int
	more chan struct{}
}

func newCredits(n int) *credits {
	return &credits{n: max(0, min(n, 16<<20)), more: make(chan struct{}, 1)}
}

func (c *credits) add(n int) {
	c.mu.Lock()
	c.n = min(c.n+n, 16<<20)
	c.mu.Unlock()
	select {
	case c.more <- struct{}{}:
	default:
	}
}

// take waits until the Core wants more, then uses up n. It may overdraw by
// one chunk, which keeps it simple and bounded.
func (c *credits) take(ctx context.Context, n int) bool {
	for {
		c.mu.Lock()
		if c.n > 0 {
			c.n -= n
			c.mu.Unlock()
			return true
		}
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return false
		case <-c.more:
		}
	}
}
