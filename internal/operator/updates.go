package operator

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/sysx"
)

type packageManager string

const (
	apt    packageManager = "apt"
	dnf    packageManager = "dnf"
	zypper packageManager = "zypper"
	pacman packageManager = "pacman"
	apk    packageManager = "apk"
)

func manager() packageManager {
	for _, m := range []struct {
		m  packageManager
		in string
		p  string
	}{
		{apt, "apt-get", "/var/lib/dpkg/status"},
		{pacman, "pacman", "/var/lib/pacman/local"},
		{apk, "apk", "/lib/apk/db/installed"},
		{zypper, "zypper", "/etc/zypp"},
		{dnf, "dnf", "/etc/dnf"},
	} {
		if _, err := os.Stat(m.p); err == nil && sysx.Has(m.in) {
			return m.m
		}
	}
	return ""
}

// Update is one package that can be updated.
type Update struct {
	Name string `json:"name"`
	From string `json:"from,omitempty"`
	To   string `json:"to"`
	// Security is set where the distribution says so.
	Security bool `json:"security,omitempty"`
	// Severity is critical, important, moderate or low, where it is given.
	Severity string `json:"severity,omitempty"`
}

// UpdateList is the outcome of a check.
type UpdateList struct {
	Manager  string   `json:"manager"`
	Packages []Update `json:"packages"`
	// TellsSecurity is whether this distribution marks security updates.
	TellsSecurity bool `json:"tellsSecurity"`
	// Restart means updates already installed wait for a restart.
	Restart bool `json:"restart"`
}

// output runs a command for its output alone.
func output(ctx context.Context, timeout time.Duration, fine []int, argv ...string) (string, error) {
	var out, noise bytes.Buffer
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(c, argv[0], argv[1:]...)
	cmd.Env = commandEnv("DEBIAN_FRONTEND=noninteractive")
	cmd.Dir = "/"
	cmd.Stdout, cmd.Stderr = &out, &noise
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	if err != nil && cmd.ProcessState != nil && slices.Contains(fine, cmd.ProcessState.ExitCode()) {
		err = nil
	}
	return out.String(), err
}

func checkUpdates(ctx context.Context, t *task) Result {
	m := manager()
	if m == "" {
		return failed("Nexora doesn't know how this host installs packages.")
	}
	db := filepath.Join(t.s.StateDir, "pacman")
	if t.args.Refresh {
		var err error
		exit := 0
		switch m {
		case apt:
			exit, err = t.job.command(ctx, 10*time.Minute, "apt-get", "-q", "update")
		case dnf:
			exit, err = t.job.command(ctx, 10*time.Minute, "dnf", "-q", "makecache", "--refresh")
		case zypper:
			exit, err = t.job.command(ctx, 10*time.Minute, "zypper", "--non-interactive", "refresh")
		case apk:
			exit, err = t.job.command(ctx, 10*time.Minute, "apk", "update")
		case pacman:
			// Into a copy: refreshing the real one without upgrading would
			// leave the host open to a half upgrade by the next pacman -S.
			if err = pacmanCopy(db); err == nil {
				exit, err = t.job.command(ctx, 10*time.Minute, "pacman", "-Sy", "--dbpath", db, "--logfile", "/dev/null")
			}
		}
		if err != nil {
			return Result{Exit: exit, Message: err.Error()}
		}
	}
	list, err := pending(ctx, m, db)
	if err != nil {
		return failed("The list of updates could not be read: %s", err)
	}
	u := UpdateList{Manager: string(m), Packages: list, TellsSecurity: m == apt || m == dnf, Restart: needsRestart(ctx, m)}
	security := 0
	for _, p := range list {
		if p.Security {
			security++
		}
	}
	r := done("%d updates", len(list))
	switch {
	case len(list) == 0:
		r = done("Everything is up to date")
	case security > 0:
		r = done("%d updates, %d of them for security", len(list), security)
	}
	r.Data = u
	return r
}

func pacmanCopy(db string) error {
	if err := os.MkdirAll(filepath.Join(db, "sync"), 0o755); err != nil {
		return err
	}
	link := filepath.Join(db, "local")
	if _, err := os.Lstat(link); err == nil {
		return nil
	}
	return os.Symlink("/var/lib/pacman/local", link)
}

func pending(ctx context.Context, m packageManager, db string) ([]Update, error) {
	switch m {
	case apt:
		out, err := output(ctx, 3*time.Minute, nil, "apt-get", "-s", "-o", "Debug::NoLocking=true", "--with-new-pkgs", "upgrade")
		return parseApt(out), err
	case dnf:
		out, err := output(ctx, 5*time.Minute, []int{100}, "dnf", "-q", "check-update")
		if err != nil {
			return nil, err
		}
		list := parseDnf(out)
		if len(list) == 0 {
			return list, nil
		}
		// dnf 4 and dnf 5 spell it differently
		adv, err := output(ctx, 5*time.Minute, nil, "dnf", "-q", "updateinfo", "list", "--updates", "--security")
		if err != nil {
			adv, _ = output(ctx, 5*time.Minute, nil, "dnf", "-q", "advisory", "list", "--updates", "--security")
		}
		markDnf(list, adv)
		return list, nil
	case zypper:
		out, err := output(ctx, 5*time.Minute, nil, "zypper", "--non-interactive", "--quiet", "list-updates")
		return parseZypper(out), err
	case pacman:
		args := []string{"pacman", "-Qu"}
		if _, err := os.Stat(filepath.Join(db, "local")); err == nil {
			args = append(args, "--dbpath", db)
		}
		out, err := output(ctx, time.Minute, []int{1}, args...) // 1: nothing to update
		return parsePacman(out), err
	case apk:
		out, err := output(ctx, time.Minute, nil, "apk", "version", "-l", "<")
		return parseApk(out), err
	}
	return []Update{}, nil
}

// Inst libssl3 [3.0.11-1] (3.0.13-1 Debian-Security:12/stable-security [amd64])
var aptLine = regexp.MustCompile(`^Inst (\S+) (?:\[([^\]]+)\] )?\((\S+) ([^)]*)\)`)

func parseApt(s string) []Update {
	out := []Update{}
	for _, l := range strings.Split(s, "\n") {
		if m := aptLine.FindStringSubmatch(l); m != nil {
			out = append(out, Update{Name: m[1], From: m[2], To: m[3], Security: strings.Contains(strings.ToLower(m[4]), "security")})
		}
	}
	return out
}

// openssl-libs.x86_64    1:3.2.2-3.fc40    updates
func parseDnf(s string) []Update {
	out := []Update{}
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "Obsoleting") {
			break
		}
		f := strings.Fields(l)
		if len(f) != 3 || strings.HasPrefix(l, " ") {
			continue
		}
		name, arch, ok := cutLast(f[0], ".")
		if !ok || arch == "" {
			continue
		}
		out = append(out, Update{Name: name, To: f[1]})
	}
	return out
}

func cutLast(s, sep string) (string, string, bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

var severities = []string{"critical", "important", "moderate", "low"}

// markDnf reads the list of security advisories, which looks different in
// dnf 4 ("FEDORA-… Important/Sec. openssl-1:3.2.2-3.fc40.x86_64") and dnf 5
// ("FEDORA-… security Important openssl-1:3.2.2-3.fc40.x86_64 2024-06-01").
func markDnf(list []Update, advisories string) {
	for _, l := range strings.Split(advisories, "\n") {
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		severity := ""
		for _, w := range f {
			for _, s := range severities {
				if strings.HasPrefix(strings.ToLower(w), s) {
					severity = s
				}
			}
		}
		for i := range list {
			p := &list[i]
			for _, w := range f[1:] {
				if strings.HasPrefix(w, p.Name+"-") && strings.HasPrefix(w[len(p.Name)+1:], p.To+".") {
					p.Security = true
					if p.Severity == "" || slices.Index(severities, severity) >= 0 && slices.Index(severities, severity) < slices.Index(severities, p.Severity) {
						p.Severity = severity
					}
				}
			}
		}
	}
}

// v | repo-oss | openssl | 3.1.4-1.1 | 3.1.4-2.1 | x86_64
func parseZypper(s string) []Update {
	out := []Update{}
	for _, l := range strings.Split(s, "\n") {
		f := strings.Split(l, "|")
		if len(f) < 6 || strings.TrimSpace(f[0]) != "v" {
			continue
		}
		out = append(out, Update{Name: strings.TrimSpace(f[2]), From: strings.TrimSpace(f[3]), To: strings.TrimSpace(f[4])})
	}
	return out
}

// linux 6.9.1.arch1-1 -> 6.9.3.arch1-1
func parsePacman(s string) []Update {
	out := []Update{}
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) >= 4 && f[2] == "->" && !strings.Contains(l, "[ignored]") {
			out = append(out, Update{Name: f[0], From: f[1], To: f[3]})
		}
	}
	return out
}

// busybox-1.36.1-r5            < 1.36.1-r7
var apkLine = regexp.MustCompile(`^(\S+)-(\d\S*-r\d+)\s+<\s+(\S+)`)

func parseApk(s string) []Update {
	out := []Update{}
	for _, l := range strings.Split(s, "\n") {
		if m := apkLine.FindStringSubmatch(l); m != nil {
			out = append(out, Update{Name: m[1], From: m[2], To: m[3]})
		}
	}
	return out
}

func needsRestart(ctx context.Context, m packageManager) bool {
	for _, p := range []string{"/run/reboot-required", "/var/run/reboot-required"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	switch m {
	case dnf:
		out, err := output(ctx, time.Minute, []int{1}, "dnf", "-q", "needs-restarting", "-r")
		return err == nil && strings.Contains(out, "Reboot is required")
	case pacman:
		// The running kernel's modules are gone once it was replaced
		rel, err := os.ReadFile("/proc/sys/kernel/osrelease")
		entries, _ := os.ReadDir("/usr/lib/modules")
		if err != nil || len(entries) == 0 {
			return false
		}
		_, err = os.Stat("/usr/lib/modules/" + strings.TrimSpace(string(rel)))
		return os.IsNotExist(err)
	}
	return false
}

func installUpdates(ctx context.Context, t *task) Result {
	m := manager()
	quiet := []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l", "APT_LISTCHANGES_FRONTEND=none"}
	// Keep configuration files the administrator has changed
	aptOpts := []string{"apt-get", "-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}
	var argv []string
	var fine []int
	switch m {
	case apt:
		argv = append(aptOpts, "--with-new-pkgs", "upgrade")
		if t.args.Security {
			list, err := pending(ctx, m, "")
			if err != nil {
				return failed("The list of updates could not be read: %s", err)
			}
			argv = append(aptOpts, "--only-upgrade", "install")
			n := len(argv)
			for _, p := range list {
				if p.Security {
					argv = append(argv, p.Name)
				}
			}
			if len(argv) == n {
				return done("There are no security updates to install")
			}
		}
	case dnf:
		argv = []string{"dnf", "-y", "upgrade"}
		if t.args.Security {
			argv = append(argv, "--security")
		}
	case zypper:
		argv = []string{"zypper", "--non-interactive", "update"}
		if t.args.Security {
			argv = []string{"zypper", "--non-interactive", "patch", "--category", "security"}
		}
		fine = []int{102, 103} // done; wants a restart of the host, or of itself
	case pacman, apk:
		if t.args.Security {
			return failed("%s doesn't say which updates are for security; install all of them instead.", m)
		}
		argv = []string{"apk", "upgrade"}
		if m == pacman {
			argv = []string{"pacman", "-Syu", "--noconfirm"}
		}
	default:
		return failed("Nexora doesn't know how this host installs packages.")
	}
	return t.s.detach(ctx, t.job, steps{Steps: []step{{Argv: argv, Env: quiet, Fine: fine}}, Timeout: 3 * time.Hour, Success: "Updates installed"})
}
