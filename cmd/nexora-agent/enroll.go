package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unsafe"

	"github.com/johnvexcoder/nexora-agent/internal/atomicfile"
	"github.com/johnvexcoder/nexora-agent/internal/config"
	"github.com/johnvexcoder/nexora-agent/internal/enroll"
	"github.com/johnvexcoder/nexora-agent/internal/host"
	"github.com/johnvexcoder/nexora-agent/internal/hostfs"
	"github.com/johnvexcoder/nexora-agent/internal/identity"
	"github.com/johnvexcoder/nexora-agent/internal/operator"
	"github.com/johnvexcoder/nexora-agent/internal/pki"
)

const (
	defaultConfigFile = "/etc/nexora-agent/agent.env"
	defaultKeyFile    = "/etc/nexora-agent/agent-api-key"
	packageStateDir   = "/var/lib/nexora-agent"
	serviceUser       = "nexora-agent"
)

const enrollUsage = `Usage: nexora-agent enroll --url https://CORE/api [options]

Enroll this host with a one-time token from Settings → Agents, which it asks
for unless one of the options below says where it is. The agent
generates its own key pair; the Core returns a client certificate, its CA
and an API key (sealed with the token, so the token and key never cross the
network in clear). The settings are written to the agent's config file.

Options:
  --url URL               Core API URL ending in /api (default: DASHBOARD_URL from --config)
  --token-file FILE       file holding the token ("-" reads standard input)
  --token TOKEN           the token itself (visible in shell history and ps; prefer --token-file)
  --config FILE           agent environment file to update (default /etc/nexora-agent/agent.env)
  --host-id ID            node identity to enroll (default: the derived, persisted one)
  --host-name NAME        display name (default: the system hostname)
  --allow-insecure-http   allow a plain-HTTP Core URL on a trusted LAN
  --force                 enroll again, replacing an existing certificate and key

The token may also come from NEXORA_ENROLL_TOKEN. Run as root for a packaged
install, then restart the service.
`

// envFile is a KEY=VALUE file, kept as lines so comments survive updates.
type envFile struct {
	path   string
	lines  []string
	exists bool
}

func readEnvFile(path string) (*envFile, error) {
	f := &envFile{path: path}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	f.exists = true
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		f.lines = append(f.lines, sc.Text())
	}
	return f, sc.Err()
}

func (f *envFile) get(key string) string {
	v := ""
	for _, l := range f.lines {
		if k, val, ok := strings.Cut(strings.TrimSpace(l), "="); ok && k == key {
			v = strings.Trim(strings.TrimSpace(val), `"'`)
		}
	}
	return v
}

// set replaces KEY=… (or a commented "# KEY=…" template line), or appends.
func (f *envFile) set(key, value string) {
	for i, l := range f.lines {
		t := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(l), "#"))
		if strings.HasPrefix(t, key+"=") {
			f.lines[i] = key + "=" + value
			for j := i + 1; j < len(f.lines); j++ { // drop later duplicates
				if strings.HasPrefix(strings.TrimSpace(f.lines[j]), key+"=") {
					f.lines = append(f.lines[:j], f.lines[j+1:]...)
					j--
				}
			}
			return
		}
	}
	f.lines = append(f.lines, key+"="+value)
}

// save rewrites the file in place, keeping its owner and mode, like the
// packaging scripts do. A new file gets 0640.
func (f *envFile) save() error {
	data := []byte(strings.Join(f.lines, "\n") + "\n")
	if !f.exists {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o750); err != nil {
			return err
		}
		return os.WriteFile(f.path, data, 0o640)
	}
	return os.WriteFile(f.path, data, 0)
}

func readToken(tokenFlag, tokenFile string, stdin io.Reader) (string, error) {
	switch {
	case tokenFile == "-":
		b, err := io.ReadAll(io.LimitReader(stdin, 4096))
		return strings.TrimSpace(string(b)), err
	case tokenFile != "":
		b, err := os.ReadFile(tokenFile)
		if err != nil {
			return "", fmt.Errorf("reading the token file: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	case tokenFlag != "":
		return strings.TrimSpace(tokenFlag), nil
	}
	if t := strings.TrimSpace(os.Getenv("NEXORA_ENROLL_TOKEN")); t != "" {
		return t, nil
	}
	if t, err := askHidden("Token from Settings → Agents (it stays hidden): "); err != nil || t != "" {
		return t, err
	}
	return "", errors.New("no token: pass --token-file, or run this in a terminal to be asked for it")
}

// askHidden asks on the terminal, without showing what is typed. It returns
// nothing where there is no terminal.
func askHidden(prompt string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", nil
	}
	defer tty.Close()
	var old syscall.Termios
	if err := termios(tty, syscall.TCGETS, &old); err != nil {
		return "", nil
	}
	quiet := old
	quiet.Lflag &^= syscall.ECHO
	if err := termios(tty, syscall.TCSETS, &quiet); err != nil {
		return "", err
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)
	defer func() {
		_ = termios(tty, syscall.TCSETS, &old)
		fmt.Fprintln(tty)
	}()
	fmt.Fprint(tty, prompt)
	line := make(chan string, 1)
	go func() {
		s, _ := bufio.NewReader(io.LimitReader(tty, 4096)).ReadString('\n')
		line <- strings.TrimSpace(s)
	}()
	select {
	case s := <-line:
		return s, nil
	case <-stop:
		return "", errors.New("interrupted")
	}
}

func termios(f *os.File, req uintptr, t *syscall.Termios) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), req, uintptr(unsafe.Pointer(t))); errno != 0 {
		return errno
	}
	return nil
}

// serviceIDs returns the agent service user's uid/gid when running as root.
func serviceIDs() (uid, gid int, ok bool) {
	if os.Geteuid() != 0 {
		return 0, 0, false
	}
	u, err := user.Lookup(serviceUser)
	if err != nil {
		return 0, 0, false
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	return uid, gid, err1 == nil && err2 == nil
}

func runEnroll(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fl.SetOutput(stderr)
	fl.Usage = func() { fmt.Fprint(stderr, enrollUsage) }
	urlFlag := fl.String("url", "", "")
	tokenFlag := fl.String("token", "", "")
	tokenFile := fl.String("token-file", "", "")
	configPath := fl.String("config", defaultConfigFile, "")
	hostID := fl.String("host-id", "", "")
	hostName := fl.String("host-name", "", "")
	insecure := fl.Bool("allow-insecure-http", false, "")
	force := fl.Bool("force", false, "")
	if err := fl.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fl.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n\n%s", fl.Arg(0), enrollUsage)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "nexora-agent enroll: "+err.Error())
		return 1
	}

	*hostName = strings.TrimSpace(*hostName)
	if strings.ContainsFunc(*hostName, func(r rune) bool { return unicode.IsControl(r) || strings.ContainsRune("\"'\\", r) }) {
		return fail(errors.New("--host-name can't contain quotes, backslashes or control characters"))
	}
	env, err := readEnvFile(*configPath)
	if err != nil {
		return fail(err)
	}
	allowInsecure := *insecure || strings.EqualFold(env.get("ALLOW_INSECURE_HTTP"), "true")
	rawURL := *urlFlag
	if rawURL == "" {
		rawURL = env.get("DASHBOARD_URL")
	}
	dashboardURL, err := config.ValidateDashboardURL(rawURL, allowInsecure, func(m string) { fmt.Fprintln(stderr, "warning: "+m) })
	if err != nil {
		return fail(err)
	}
	token, err := readToken(*tokenFlag, *tokenFile, stdin)
	if err != nil {
		return fail(err)
	}
	if _, _, err := enroll.ParseToken(token); err != nil {
		return fail(err)
	}

	stateDir := firstNonEmpty(os.Getenv("STATE_DIR"), env.get("STATE_DIR"))
	if stateDir == "" {
		stateDir = config.DefaultStateDir
		if st, err := os.Stat(packageStateDir); err == nil && st.IsDir() {
			stateDir = packageStateDir
		}
	}
	keyFile := firstNonEmpty(env.get("API_KEY_FILE"), defaultKeyFile)
	if existing, err := pki.Load(stateDir); err == nil && existing != nil && !*force {
		return fail(fmt.Errorf("this host is already enrolled (agent %s, certificate in %s); pass --force to enroll again", existing.Meta.AgentID, stateDir))
	}
	if root := env.get("HOST_ROOT"); root != "" {
		hostfs.SetRoot(root)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	id, err := identity.Resolve(stateDir, firstNonEmpty(*hostID, env.get("HOST_ID")), host.MachineID(), func(m string) { fmt.Fprintln(stderr, "warning: "+m) })
	if err != nil {
		return fail(err)
	}
	info := host.Detect(ctx, id.NodeID, firstNonEmpty(*hostName, env.get("HOST_NAME")))

	client := &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	fmt.Fprintf(stdout, "Enrolling %s (%s) with %s …\n", info.HostName, info.HostID, dashboardSummary(dashboardURL))
	res, err := enroll.Enroll(ctx, client, dashboardURL, token, enroll.Host{
		HostID: info.HostID, HostName: info.HostName, OS: info.OS, HostType: info.HostType, AgentVersion: version,
	})
	if err != nil {
		return fail(err)
	}

	// Ownership and modes are set on each file before it is renamed into
	// place (never by path afterwards): the state directory belongs to the
	// service user, who could otherwise swap a file for a link and have root
	// hand over its target.
	uid, gid, own := serviceIDs()
	keyMode, keyOwner, stateOwner := os.FileMode(0o600), (*atomicfile.Owner)(nil), (*atomicfile.Owner)(nil)
	if own {
		keyMode, keyOwner, stateOwner = 0o640, &atomicfile.Owner{UID: 0, GID: gid}, &atomicfile.Owner{UID: uid, GID: gid}
	}
	if err := atomicfile.WriteFile(keyFile, []byte(res.APIKey+"\n"), keyMode, keyOwner); err != nil {
		return fail(fmt.Errorf("writing the API key to %s: %w", keyFile, err))
	}
	if err := res.Bundle.SaveAs(stateDir, stateOwner); err != nil {
		return fail(fmt.Errorf("saving the certificate in %s: %w", stateDir, err))
	}
	if own {
		// identity.Resolve above may have written the node id as root.
		if err := identity.PersistAs(stateDir, id, stateOwner); err != nil {
			return fail(fmt.Errorf("saving the node identity in %s: %w", stateDir, err))
		}
		// A directory can't be hardlinked, and Lchown never follows a symlink.
		if st, err := os.Lstat(stateDir); err == nil && st.IsDir() {
			_ = os.Lchown(stateDir, uid, gid)
		}
	}
	if os.Geteuid() == 0 {
		note := operator.Enrollment{AgentID: res.Bundle.Meta.AgentID, CA: string(res.Bundle.CAPEM)}
		if err := note.Save(filepath.Join(filepath.Dir(*configPath), operator.EnrollmentFile)); err != nil {
			return fail(fmt.Errorf("noting the Core beside %s: %w", *configPath, err))
		}
	}
	env.set("DASHBOARD_URL", dashboardURL)
	env.set("API_KEY_FILE", keyFile)
	if *hostName != "" {
		env.set("HOST_NAME", *hostName) // else the first report brings the system's name back
	}
	if *insecure {
		env.set("ALLOW_INSECURE_HTTP", "true")
	}
	if err := env.save(); err != nil {
		return fail(fmt.Errorf("updating %s: %w", *configPath, err))
	}
	if own && !env.exists {
		_ = os.Lchown(*configPath, 0, gid)
	}

	b := res.Bundle
	fmt.Fprintf(stdout, "Enrolled as agent %s.\n", b.Meta.AgentID)
	fmt.Fprintf(stdout, "  certificate: %s (expires %s)\n", filepath.Join(stateDir, pki.CertFile), b.Leaf.NotAfter.UTC().Format(time.DateOnly))
	fmt.Fprintf(stdout, "  pinned CA:   %s\n", b.Meta.CAFingerprint)
	if base := pki.MTLSBaseURL("", dashboardURL, b.Meta); base != "" {
		fmt.Fprintf(stdout, "  mTLS:        %s\n", strings.TrimSuffix(base, "/api"))
	}
	fmt.Fprintf(stdout, "  API key:     %s (fallback when mTLS is unreachable)\n", keyFile)
	fmt.Fprintf(stdout, "  config:      %s\n", *configPath)
	fmt.Fprintln(stdout, "Start or restart the service: systemctl restart nexora-agent   (OpenRC: rc-service nexora-agent restart)")
	return 0
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
