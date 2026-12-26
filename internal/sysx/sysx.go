// Package sysx holds small helpers shared by the collectors: JS-compatible
// rounding, shell-free command execution and host file parsing.
package sysx

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"math"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/hostfs"
)

// Round rounds n to d decimals the way the Node.js agent does
// (Math.round: halves go toward +∞) and never returns -0 or NaN.
func Round(n float64, d int) float64 {
	if math.IsNaN(n) || math.IsInf(n, 0) {
		return 0
	}
	f := math.Pow(10, float64(d))
	x := n * f
	r := math.Floor(x)
	if x-r >= 0.5 {
		r++
	}
	v := r / f
	if v == 0 {
		return 0 // normalises -0
	}
	return v
}

// RoundPtr rounds a nullable value.
func RoundPtr(n *float64, d int) *float64 {
	if n == nil || math.IsNaN(*n) || math.IsInf(*n, 0) {
		return nil
	}
	v := Round(*n, d)
	return &v
}

// F returns a pointer to v, for nullable JSON numbers.
func F(v float64) *float64 { return &v }

// MaxOutput caps captured command output.
const MaxOutput = 1 << 20

// Result is a finished command.
type Result struct {
	Stdout   string
	ExitCode int
	Err      error // start failure, timeout or output overflow
}

// OK reports a clean exit.
func (r Result) OK() bool { return r.Err == nil && r.ExitCode == 0 }

type capped struct {
	buf  bytes.Buffer
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if c.buf.Len()+len(p) > MaxOutput {
		c.over = true
		return 0, errors.New("output limit exceeded")
	}
	return c.buf.Write(p)
}

// Run executes name with args directly (no shell), bounded by timeout and
// ctx. Non-zero exits still return stdout: several tools (smartctl, ping)
// report useful data with a non-zero status.
func Run(ctx context.Context, timeout time.Duration, name string, args ...string) Result {
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(c, name, args...)
	var out capped
	cmd.Stdout = &out
	cmd.Stderr = nil
	cmd.Env = append(os.Environ(), "LC_ALL=C.UTF-8")
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	res := Result{Stdout: strings.TrimSpace(out.buf.String())}
	if out.over {
		res.Err = errors.New("output limit exceeded")
		return res
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit) && c.Err() == nil:
		res.ExitCode = exit.ExitCode()
	default:
		if c.Err() != nil {
			res.Err = c.Err()
		} else {
			res.Err = err
		}
		res.ExitCode = -1
	}
	return res
}

// Has reports whether a program is on PATH.
func Has(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// ReadDirNames lists a host directory, byte-sorted. Errors give nil.
func ReadDirNames(p string) []string {
	ents, err := os.ReadDir(hostfs.Path(p))
	if err != nil {
		return nil
	}
	names := make([]string, len(ents))
	for i, e := range ents {
		names[i] = e.Name()
	}
	sort.Strings(names)
	return names
}

// Number parses a trimmed numeric string; ok is false for empty or invalid input.
func Number(s string) (float64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	return v, true
}

// ReadNumber reads a host file holding one number.
func ReadNumber(p string) (float64, bool) {
	return Number(hostfs.ReadString(p))
}

// KeyValues parses "key: value" or "key value" lines (e.g. /proc/meminfo)
// into a map of the first numeric field.
func KeyValues(p string) map[string]float64 {
	out := map[string]float64{}
	b, err := hostfs.ReadFile(p)
	if err != nil {
		return out
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		i := strings.IndexByte(line, ':')
		if i < 0 {
			continue
		}
		fields := strings.Fields(line[i+1:])
		if len(fields) == 0 {
			continue
		}
		if v, err := strconv.ParseFloat(fields[0], 64); err == nil {
			out[line[:i]] = v
		}
	}
	return out
}

// OSRelease parses /etc/os-release (falling back to /usr/lib/os-release).
func OSRelease() map[string]string {
	out := map[string]string{}
	raw := hostfs.ReadString("/etc/os-release")
	if raw == "" {
		raw = hostfs.ReadString("/usr/lib/os-release")
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		out[k] = v
	}
	return out
}

// NodeArch maps Go's GOARCH to the names Node.js reports (os.arch()), which
// the Core already stores for existing agents.
func NodeArch(goarch string) string {
	switch goarch {
	case "amd64":
		return "x64"
	case "386":
		return "ia32"
	case "ppc64le":
		return "ppc64"
	case "mipsle":
		return "mipsel"
	}
	return goarch
}

// Unescape decodes the octal escapes /proc/mounts uses for spaces and tabs.
func Unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
