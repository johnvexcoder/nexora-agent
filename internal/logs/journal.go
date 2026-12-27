package logs

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// firstRunLines is what a newly enabled host sends from its past.
	firstRunLines = 1000
	// maxRecordBytes caps one journal record; coredumps can carry megabytes.
	maxRecordBytes = 256 << 10
	journalRecheck = 5 * time.Minute
)

// journalFields keeps journalctl from printing the other fifty.
const journalFields = "MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,UNIT,USER_UNIT,_COMM,_PID,_UID,_SYSTEMD_UNIT,_SYSTEMD_USER_UNIT,_TRANSPORT,CONTAINER_NAME,IMAGE_NAME"

// journal follows the systemd journal through journalctl. Reading the files
// directly would need libsystemd, and the agent is a static binary.
type journal struct {
	s   *Shipper
	bin string
	// dirs are where the journal's files live, for the permission check.
	dirs []string
}

func newJournal(s *Shipper) *journal {
	return &journal{s: s, bin: "journalctl", dirs: []string{"/var/log/journal", "/run/log/journal"}}
}

func (j *journal) run(ctx context.Context) {
	failures := 0
	for ctx.Err() == nil {
		status, detail := j.probe()
		if status != StatusOK {
			j.s.setStatus(SourceJournal, status, detail)
			sleep(ctx, journalRecheck)
			continue
		}
		cursor, at := j.s.pos.journal()
		started := j.s.now()
		read, err := j.follow(ctx, j.args(cursor, at))
		if ctx.Err() != nil {
			return
		}
		if read == 0 && cursor != "" && j.s.now().Sub(started) < 5*time.Second {
			// The journal no longer knows this cursor; fall back to the time
			j.s.pos.dropCursor()
		}
		if read > 0 {
			failures = 0
		}
		failures++
		if failures > 2 {
			j.s.setStatus(SourceJournal, StatusError, err.Error())
		}
		sleep(ctx, retryDelay(failures))
	}
}

// probe checks that the journal exists and that this user may read the
// system's part of it. Without permission journalctl still succeeds, showing
// only the user's own lines.
func (j *journal) probe() (status, detail string) {
	if j.s.cfg.HostRoot != "" && j.s.cfg.HostRoot != "/" {
		return StatusUnavailable, "the agent runs in a container; install it on the host to read the journal"
	}
	if _, err := exec.LookPath(j.bin); err != nil {
		return StatusUnavailable, "journalctl not found"
	}
	denied := false
	for _, dir := range j.dirs {
		files, _ := filepath.Glob(filepath.Join(dir, "*", "system.journal"))
		if _, err := os.ReadDir(dir); errors.Is(err, os.ErrPermission) {
			denied = true
		}
		for _, name := range files {
			f, err := os.Open(name)
			if err == nil {
				f.Close()
				return StatusOK, ""
			}
			denied = denied || errors.Is(err, os.ErrPermission)
		}
	}
	if denied {
		return StatusDenied, "add the agent to the systemd-journal group (journal.conf drop-in)"
	}
	return StatusUnavailable, "no journal files found"
}

func (j *journal) args(cursor string, at time.Time) []string {
	args := []string{"--follow", "--output=json", "--all", "--no-pager", "--quiet", "--output-fields=" + journalFields}
	oldest := j.s.now().Add(-MaxBackfill)
	switch {
	case at.IsZero():
		return append(args, "--lines="+strconv.Itoa(firstRunLines))
	case at.Before(oldest):
		at = oldest
	case cursor != "":
		return append(args, "--no-tail", "--after-cursor="+cursor)
	}
	return append(args, "--no-tail", fmt.Sprintf("--since=@%d", at.Unix()))
}

// follow runs journalctl until it exits. A blocked emit stops reading its
// pipe, which stops journalctl, so an outage costs no memory.
func (j *journal) follow(ctx context.Context, args []string) (read int, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, j.bin, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "SYSTEMD_COLORS=0")
	cmd.WaitDelay = 2 * time.Second
	var stderr tail
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	r := bufio.NewReaderSize(out, 64<<10)
	var line []byte
	for {
		var whole bool
		line, whole, err = readLine(r, line[:0], maxRecordBytes)
		if err != nil {
			break
		}
		if !whole {
			continue
		}
		if read == 0 {
			j.s.setStatus(SourceJournal, StatusOK, "")
		}
		read++
		if e, ok := j.parse(line); ok && !j.s.emit(ctx, e) {
			break
		}
	}
	cancel()
	_ = cmd.Wait()
	if msg := strings.TrimSpace(stderr.String()); msg != "" {
		return read, errors.New(msg)
	}
	return read, errors.New("journalctl stopped")
}

// record is one journal entry. A field is a string, an array of byte values
// when it isn't valid text, an array of strings when it occurs twice, or
// null.
type record map[string]json.RawMessage

func (r record) str(key string) string {
	raw := r[key]
	if len(raw) == 0 {
		return ""
	}
	if raw[0] == '"' {
		var s string
		_ = json.Unmarshal(raw, &s)
		return s
	}
	if raw[0] != '[' {
		return ""
	}
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) != nil || len(list) == 0 {
		return ""
	}
	if list[0][0] == '"' || list[0][0] == '[' {
		return record{key: list[0]}.str(key)
	}
	b := make([]byte, 0, len(list))
	for _, v := range list {
		n, err := strconv.ParseUint(string(v), 10, 8)
		if err != nil {
			return ""
		}
		b = append(b, byte(n))
	}
	return string(b)
}

func (j *journal) parse(line []byte) (Entry, bool) {
	var r record
	if json.Unmarshal(line, &r) != nil {
		return Entry{}, false
	}
	us, err := strconv.ParseInt(r.str("__REALTIME_TIMESTAMP"), 10, 64)
	if err != nil {
		return Entry{}, false
	}
	e := Entry{Time: time.UnixMicro(us), Message: r.str("MESSAGE"), Level: 6, pos: position{cursor: r.str("__CURSOR")}}

	if name := r.str("CONTAINER_NAME"); name != "" {
		// Anyone who may write to the journal can put a container's name on a
		// line. Only root's word counts; what a user's own containers log
		// (rootless Podman) carries the number of that user.
		if uid := r.str("_UID"); uid != "" && uid != "0" {
			name += "@" + uid
		} else if j.s.containersCovered() {
			return Entry{}, false
		}
		// The journal log driver marks everything on stderr as an error
		e.Stream = Stream{Source: SourceContainer, Container: name, Image: r.str("IMAGE_NAME")}
		e.Level = DetectLevel(e.Message, 6)
		return e, true
	}

	e.Stream = Stream{Source: SourceJournal, Unit: r.unit()}
	if p, err := strconv.Atoi(r.str("PRIORITY")); err == nil && p >= 0 && p <= 7 {
		e.Level = p
	}
	if e.Level == 6 && r.str("_TRANSPORT") == "stdout" {
		e.Level = DetectLevel(e.Message, 6) // 6 is only the default for stdout
	}
	return e, true
}

// unit names what a line belongs to: the unit it is about (systemd reporting
// on a service), the service that logged it, or the program's own name for
// everything that runs in a login session or a scope.
func (r record) unit() string {
	if u := r.str("UNIT"); isUnit(u) && r.str("_PID") == "1" {
		return unitName(u)
	}
	if u := r.str("USER_UNIT"); u != "" && r.str("_COMM") == "systemd" && isUnit(u) {
		return unitName(u)
	}
	if u := r.str("_SYSTEMD_USER_UNIT"); isUnit(u) {
		return unitName(u)
	}
	if u := r.str("_SYSTEMD_UNIT"); isUnit(u) && !strings.HasPrefix(u, "user@") {
		return unitName(u)
	}
	for _, key := range [...]string{"SYSLOG_IDENTIFIER", "_COMM", "_TRANSPORT"} {
		if v := r.str(key); v != "" {
			return v
		}
	}
	return "unknown"
}

// isUnit leaves out scopes and slices, and transient units, whose names
// carry a counter and are never seen twice.
func isUnit(u string) bool {
	return u != "" && !strings.HasSuffix(u, ".scope") && !strings.HasSuffix(u, ".slice") && !strings.HasPrefix(u, "run-")
}

// dbusUnit matches services started by D-Bus on demand. Their names carry the
// bus's connection and a counter: dbus-:1.2-org.gnome.Calendar@0.service.
var dbusUnit = regexp.MustCompile(`^dbus-:[0-9.]+-(.+)@[0-9]+$`)

func unitName(u string) string {
	u = strings.TrimSuffix(u, ".service")
	if m := dbusUnit.FindStringSubmatch(u); m != nil {
		return m[1]
	}
	return u
}

// readLine appends the next line to buf, without its newline. A line over
// max is consumed but reported as not whole.
func readLine(r *bufio.Reader, buf []byte, max int) (line []byte, whole bool, err error) {
	whole = true
	for {
		part, err := r.ReadSlice('\n')
		if whole && len(buf)+len(part) > max {
			whole = false
		}
		if whole {
			buf = append(buf, part...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) && whole && len(buf) > 0 {
				return buf, true, nil // the last line, unterminated
			}
			return buf, false, err
		}
		return bytes.TrimRight(buf, "\r\n"), whole, nil
	}
}

// tail keeps the last few hundred bytes written to it.
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > 300 {
		t.b = t.b[len(t.b)-300:]
	}
	return len(p), nil
}

func (t *tail) String() string { return string(t.b) }
