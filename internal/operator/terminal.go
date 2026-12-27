package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"slices"
	"syscall"
	"time"
	"unsafe"
)

// session is an open shell.
type session interface {
	io.ReadWriteCloser
	Resize(cols, rows int) error
	// End closes it and says how it ended.
	End() (exit int, message string)
}

type size struct {
	Cols int `json:"cols"`
	Rows int `json:"rows"`
}

func (s size) sane() size {
	return size{max(2, min(s.Cols, 1000)), max(2, min(s.Rows, 1000))}
}

// terminal connects a shell to the channel until either ends.
func (s *Server) terminal(ctx context.Context, ch *Channel, act action, t *task, req Request, credit *credits, input <-chan frame) {
	s.mu.Lock()
	full := s.terminals >= maxTerminals
	if !full {
		s.terminals++
	}
	s.mu.Unlock()
	if full {
		_ = ch.SendJSON(FrameResult, failed("Too many terminals are open on this host."))
		return
	}
	defer func() {
		s.mu.Lock()
		s.terminals--
		s.mu.Unlock()
	}()
	log := s.Log.With("module", "operator", "action", req.Action, "args", string(req.Args), "by", req.By)
	sh, err := act.terminal(ctx, t)
	if err != nil {
		log.Warn("The terminal could not be opened: " + err.Error())
		_ = ch.SendJSON(FrameResult, failed("%s", err))
		return
	}
	first := size{t.args.Cols, t.args.Rows}.sane()
	_ = sh.Resize(first.Cols, first.Rows)
	log.Info("Terminal opened")
	opened := time.Now()
	_ = ch.SendJSON(FrameNote, map[string]any{"opened": true, "user": t.cfg.TerminalUser})

	over := make(chan struct{})
	go func() {
		defer close(over)
		buf := make([]byte, chunk)
		for {
			n, err := sh.Read(buf)
			if n > 0 {
				if !credit.take(ctx, n) || ch.Send(FrameOutput, buf[:n]) != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	again := time.NewTicker(recheck)
	defer again.Stop()
	denied := ""
loop:
	for {
		select {
		case <-over:
			break loop
		case <-again.C:
			// Taking the permission back ends what is open, too
			now, err := Load(s.ConfigFile)
			if err != nil {
				denied = "This host's list of what is allowed can't be read any more."
			} else if denied = act.refused(&task{s: s, cfg: now, args: t.args}); denied == "" && act.capability == Terminal && now.TerminalUser != t.cfg.TerminalUser {
				denied = "Terminals on this host are for another user now."
			}
			if denied != "" {
				break loop
			}
		case <-ctx.Done():
			break loop
		case f := <-input:
			switch f.kind {
			case FrameInput:
				if _, err := sh.Write(f.payload); err != nil {
					break loop
				}
			case FrameResize:
				var z size
				if json.Unmarshal(f.payload, &z) == nil {
					z = z.sane()
					_ = sh.Resize(z.Cols, z.Rows)
				}
			case FrameHangup:
				break loop
			}
		}
	}
	exit, message := sh.End()
	if denied != "" {
		message = denied
	}
	log.Info(fmt.Sprintf("Terminal closed after %s", time.Since(opened).Round(time.Second)))
	_ = ch.SendJSON(FrameResult, Result{OK: true, Exit: exit, Message: message, EndedAt: time.Now().UnixMilli()})
}

/* ── A shell on the host ────────────────────────────────────────────── */

var userName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)

// CheckTerminalUser says whether name can be given a terminal.
func CheckTerminalUser(name string) error {
	if !userName.MatchString(name) {
		return fmt.Errorf("%q is not a user name", name)
	}
	if _, err := user.Lookup(name); err != nil {
		return fmt.Errorf("there is no user %q on this host", name)
	}
	return nil
}

// rootGroups are groups whose members can usually become root.
var rootGroups = []string{"root", "sudo", "wheel", "admin", "docker", "lxd", "incus-admin", "libvirt", "disk"}

// RootThrough says what lets name become root on this host, as far as its
// groups tell: nothing for an ordinary user.
func RootThrough(name string) []string {
	u, err := user.Lookup(name)
	if err != nil {
		return nil
	}
	if u.Uid == "0" {
		return []string{"it is root"}
	}
	var out []string
	ids, _ := u.GroupIds()
	for _, id := range ids {
		if g, err := user.LookupGroupId(id); err == nil && slices.Contains(rootGroups, g.Name) {
			out = append(out, "group "+g.Name)
		}
	}
	return out
}

// loginShell goes through su, so the login is a normal one: the user's own
// shell, limits and groups, and an account that is locked stays locked.
func loginShell(name string) ([]string, error) {
	if err := CheckTerminalUser(name); err != nil {
		return nil, err
	}
	su, err := exec.LookPath("su")
	if err != nil {
		return nil, errors.New("this host has no su")
	}
	return []string{su, "-l", name}, nil
}

func hostShell(_ context.Context, t *task) (session, error) {
	shell := t.s.Shell
	if shell == nil {
		shell = loginShell
	}
	argv, err := shell(t.cfg.TerminalUser)
	if err != nil {
		return nil, err
	}
	return startPTY(argv)
}

type ptySession struct {
	*os.File
	cmd    *exec.Cmd
	exited chan struct{}
}

func ioctl(f *os.File, req uintptr, arg unsafe.Pointer) error {
	raw, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var errno syscall.Errno
	if err := raw.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(arg))
	}); err != nil {
		return err
	}
	if errno != 0 {
		return errno
	}
	return nil
}

func startPTY(argv []string) (*ptySession, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var n, unlock int32
	if err := errors.Join(ioctl(master, syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)), ioctl(master, syscall.TIOCGPTN, unsafe.Pointer(&n))); err != nil {
		master.Close()
		return nil, err
	}
	tty, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		master.Close()
		return nil, err
	}
	defer tty.Close()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(commandEnv(), "TERM=xterm-256color")
	cmd.Dir = "/"
	cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		master.Close()
		return nil, err
	}
	s := &ptySession{File: master, cmd: cmd, exited: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(s.exited) }()
	return s, nil
}

func (s *ptySession) Resize(cols, rows int) error {
	ws := struct{ Row, Col, X, Y uint16 }{Row: uint16(rows), Col: uint16(cols)}
	return ioctl(s.File, syscall.TIOCSWINSZ, unsafe.Pointer(&ws))
}

func (s *ptySession) End() (int, string) {
	// Closing it hangs up on everything that runs in the terminal
	select {
	case <-s.exited:
	case <-time.After(50 * time.Millisecond):
	}
	s.File.Close()
	select {
	case <-s.exited:
	case <-time.After(3 * time.Second):
		_ = syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL)
		<-s.exited
	}
	return s.cmd.ProcessState.ExitCode(), "Closed"
}
