package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/atomicfile"
	"github.com/johnvexcoder/nexora-agent/internal/config"
	"github.com/johnvexcoder/nexora-agent/internal/logx"
	"github.com/johnvexcoder/nexora-agent/internal/operator"
	"github.com/johnvexcoder/nexora-agent/internal/pki"
)

const operatorService = "nexora-agent-operator"

func operatorUsage() string {
	var b strings.Builder
	b.WriteString(`Usage: nexora-agent operator allow WHAT… [--terminal-user NAME]
       nexora-agent operator deny WHAT… | all
       nexora-agent operator status

Decide what the Core may have done on this host. Nothing is allowed until you
say so here, as root; the Core can't change it. A separate root service,
` + operatorService + `, does the work and logs who asked for it. It runs
only while something is allowed.

WHAT is any of:
`)
	for _, k := range operator.Capabilities {
		fmt.Fprintf(&b, "  %-20s%s\n", k.Name, k.Help)
	}
	b.WriteString(`
Names narrow it down, with * as a wildcard and ! to leave something out:
  nexora-agent operator allow containers='*,!vaultwarden' services=nginx,php*
  nexora-agent operator allow updates power
  nexora-agent operator allow terminal --terminal-user alex

Options:
  --terminal-user NAME   the user terminals log in as (default: whoever ran sudo)
  --trust-ca FINGERPRINT the Core's CA, as shown under Settings → Agents. Only
                         needed when this host wasn't enrolled with a token as
                         root; without it you are asked
  --no-service           change the list only; don't enable or start the service
`)
	return b.String()
}

type operatorPaths struct{ config, key, scripts, socket, state string }

func paths() operatorPaths {
	or := func(env, def string) string { return firstNonEmpty(os.Getenv(env), def) }
	return operatorPaths{
		or("OPERATOR_CONFIG", operator.DefaultConfig), or("OPERATOR_KEY", operator.DefaultKey), or("OPERATOR_SCRIPTS", operator.DefaultScripts),
		or("OPERATOR_SOCKET", operator.DefaultSocket), or("OPERATOR_STATE_DIR", operator.DefaultStateDir),
	}
}

func runOperator(args []string, stdin *os.File, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, operatorUsage())
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "nexora-agent operator: "+err.Error())
		return 1
	}
	var err error
	switch args[0] {
	case "allow", "deny":
		err = changeAllowlist(args[0], args[1:], stdin, stdout, stderr)
	case "status":
		err = operatorStatus(stdout)
	case "run":
		err = serveOperator(stderr)
	case "job":
		if len(args) != 2 {
			return 2
		}
		err = operator.RunJob(args[1])
	case "help", "--help", "-h":
		fmt.Fprint(stdout, operatorUsage())
	default:
		fmt.Fprintf(stderr, "unknown operator command %q\n\n%s", args[0], operatorUsage())
		return 2
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		return fail(err)
	}
	return 0
}

func changeAllowlist(verb string, args []string, stdin *os.File, stdout, stderr io.Writer) error {
	fl := flag.NewFlagSet("operator", flag.ContinueOnError)
	fl.SetOutput(stderr)
	fl.Usage = func() { fmt.Fprint(stderr, operatorUsage()) }
	terminalUser := fl.String("terminal-user", "", "")
	trustCA := fl.String("trust-ca", "", "")
	noService := fl.Bool("no-service", false, "")
	configPath := fl.String("config", defaultConfigFile, "")
	var what []string
	for len(args) > 0 { // options may come before, between or after the names
		if err := fl.Parse(args); err != nil {
			return err
		}
		args = fl.Args()
		if len(args) > 0 {
			what, args = append(what, args[0]), args[1:]
		}
	}
	if len(what) == 0 {
		return errors.New("say what to " + verb + "; see nexora-agent operator help")
	}
	if os.Geteuid() != 0 {
		return errors.New("only root may change what is allowed; use sudo")
	}
	p := paths()
	cfg, err := operator.Load(p.config)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		cfg = &operator.Config{}
	case err != nil:
		return err
	}
	if cfg.Allow == nil {
		cfg.Allow = map[string][]string{}
	}

	if verb == "deny" {
		for _, w := range what {
			if w == "all" {
				cfg.Allow = map[string][]string{}
				continue
			}
			name, _, err := operator.ParseAllow(w)
			if err != nil {
				return err
			}
			delete(cfg.Allow, name)
		}
		if cfg.AgentID == "" {
			fmt.Fprintln(stdout, "Nothing was allowed on this host.")
			return nil
		}
	} else {
		for _, w := range what {
			name, patterns, err := operator.ParseAllow(w)
			if err != nil {
				return err
			}
			cfg.Allow[name] = patterns
		}
		if len(cfg.Allow[operator.Terminal]) > 0 {
			cfg.TerminalUser = firstNonEmpty(*terminalUser, cfg.TerminalUser, os.Getenv("SUDO_USER"))
			if cfg.TerminalUser == "" {
				return errors.New("say who terminals log in as: --terminal-user NAME")
			}
			if err := operator.CheckTerminalUser(cfg.TerminalUser); err != nil {
				return err
			}
		}
		if err := trustCore(cfg, *configPath, confirmCA(*trustCA, stdin, stdout)); err != nil {
			return err
		}
	}

	key, err := operator.EnsureKey(p.key)
	if err != nil {
		return err
	}
	var owner *atomicfile.Owner
	if _, gid, ok := serviceIDs(); ok {
		owner = &atomicfile.Owner{UID: 0, GID: gid}
	}
	if err := cfg.Save(p.config, owner); err != nil {
		return err
	}
	if verb == "allow" {
		if err := os.MkdirAll(p.scripts, 0o755); err != nil {
			return err
		}
	}
	printAllowed(stdout, cfg, key.Public().(ed25519.PublicKey))
	if verb == "deny" {
		for _, name := range operator.EndDenied(p.state, cfg) {
			fmt.Fprintf(stdout, "Stopped the script %s, which was still running.\n", name)
		}
	}
	if *noService {
		return nil
	}
	return switchService(len(cfg.Allowed()) > 0, stdout)
}

// confirmCA asks root whether a CA is the Core's, or takes the answer from
// --trust-ca.
func confirmCA(expected string, stdin *os.File, stdout io.Writer) func(string) error {
	const where = "Settings → Agents in Nexora, \"Agent CA (SHA-256)\""
	plain := func(s string) string {
		return strings.ToUpper(strings.NewReplacer(":", "", " ", "").Replace(s))
	}
	return func(found string) error {
		if expected != "" {
			if plain(expected) != plain(found) {
				return fmt.Errorf("this host's certificate comes from another CA than the one you named; nothing was changed. It is %s", found)
			}
			return nil
		}
		if st, err := stdin.Stat(); err != nil || st.Mode()&os.ModeCharDevice == 0 {
			return errors.New("root on this host hasn't confirmed the Core yet. Run it in a terminal, or add --trust-ca with the fingerprint from " + where)
		}
		fmt.Fprintf(stdout, "Requests will be accepted from the Core with this CA:\n\n  %s\n\nCompare it with %s.\nIs it the same? [y/N] ", found, where)
		answer, _ := bufio.NewReader(stdin).ReadString('\n')
		switch strings.ToLower(strings.TrimSpace(answer)) {
		case "y", "yes":
			fmt.Fprintln(stdout)
			return nil
		}
		return errors.New("nothing was changed")
	}
}

// trustCore pins the CA and agent id of this host's enrollment.
func trustCore(cfg *operator.Config, envPath string, confirm func(string) error) error {
	env, err := readEnvFile(envPath)
	if err != nil {
		return err
	}
	stateDir := firstNonEmpty(os.Getenv("STATE_DIR"), env.get("STATE_DIR"))
	if stateDir == "" {
		stateDir = config.DefaultStateDir
		if st, err := os.Stat(packageStateDir); err == nil && st.IsDir() {
			stateDir = packageStateDir
		}
	}
	bundle, err := pki.Load(stateDir)
	if err != nil {
		return fmt.Errorf("the agent's certificate can't be used: %w", err)
	}
	if bundle == nil {
		return fmt.Errorf("this host has no certificate from the Core yet (looked in %s). Enroll it, or start the agent and wait a minute, then try again", stateDir)
	}
	note, err := operator.LoadEnrollment(filepath.Join(filepath.Dir(envPath), operator.EnrollmentFile))
	if err != nil {
		return err
	}
	if err := cfg.Trust(bundle.Meta.AgentID, bundle.CA, note, confirm); err != nil {
		return err
	}
	cfg.DockerSocket = env.get("DOCKER_SOCKET")
	return nil
}

func printAllowed(w io.Writer, cfg *operator.Config, key ed25519.PublicKey) {
	allowed := cfg.Allowed()
	if len(allowed) == 0 {
		fmt.Fprintln(w, "Nothing is allowed on this host.")
		return
	}
	fmt.Fprintln(w, "The Core may, on this host:")
	for _, k := range operator.Capabilities {
		p := cfg.Allow[k.Name]
		if len(p) == 0 {
			continue
		}
		line := fmt.Sprintf("  %-20s%s", k.Name, k.Help)
		if k.Named && !(len(p) == 1 && p[0] == "*") {
			line += " [" + strings.Join(p, ", ") + "]"
		}
		if k.Name == operator.Terminal {
			line += " (" + cfg.TerminalUser + ")"
		}
		fmt.Fprintln(w, line)
	}
	if groups := operator.RootThrough(cfg.TerminalUser); len(cfg.Allow[operator.Terminal]) > 0 && len(groups) > 0 {
		fmt.Fprintf(w, "\nNote: %s can become root here (%s), so whoever may open a terminal in Nexora can too.\nTo give terminals to someone with fewer rights: nexora-agent operator allow terminal --terminal-user NAME\n", cfg.TerminalUser, strings.Join(groups, ", "))
	}
	fmt.Fprintln(w, "\nCompare with Settings → Agents in Nexora:")
	if block, _ := pem.Decode([]byte(cfg.CA)); block != nil {
		if ca, err := x509.ParseCertificate(block.Bytes); err == nil {
			fmt.Fprintln(w, "  the Core's CA    "+pki.Fingerprint(ca))
		}
	}
	fmt.Fprintln(w, "  this host's key  "+operator.KeyFingerprint(key))
}

// switchService makes the service run exactly while something is allowed.
func switchService(on bool, stdout io.Writer) error {
	do := func(argv ...string) error {
		out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s: %s", strings.Join(argv, " "), strings.TrimSpace(string(out)+" "+err.Error()))
		}
		return nil
	}
	var err error
	if _, e := os.Stat("/run/systemd/system"); e == nil {
		if on {
			err = do("systemctl", "enable", "--now", operatorService)
		} else {
			err = do("systemctl", "disable", "--now", operatorService)
		}
	} else if _, e := exec.LookPath("rc-service"); e == nil {
		if on {
			err = errors.Join(do("rc-update", "add", operatorService, "default"), do("rc-service", "--ifstopped", operatorService, "start"))
		} else {
			err = errors.Join(do("rc-service", "--ifstarted", operatorService, "stop"), do("rc-update", "del", operatorService))
		}
	} else {
		if on {
			fmt.Fprintf(stdout, "\nStart it with: nexora-agent operator run\n")
		}
		return nil
	}
	if err != nil {
		return err
	}
	if on {
		fmt.Fprintf(stdout, "\n%s is running.\n", operatorService)
	} else {
		fmt.Fprintf(stdout, "%s was stopped.\n", operatorService)
	}
	return nil
}

func operatorStatus(stdout io.Writer) error {
	p := paths()
	cfg, err := operator.Load(p.config)
	if errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintln(stdout, "Nothing is allowed on this host.")
		return nil
	}
	if errors.Is(err, fs.ErrPermission) {
		return errors.New("only root can see this; use sudo")
	}
	if err != nil {
		return err
	}
	key, err := operator.LoadKey(p.key)
	if errors.Is(err, fs.ErrPermission) {
		return errors.New("only root can see this; use sudo")
	}
	if err != nil {
		return err
	}
	printAllowed(stdout, cfg, key.Public().(ed25519.PublicKey))
	if len(cfg.Allowed()) > 0 {
		if _, err := os.Stat(p.socket); err != nil {
			fmt.Fprintf(stdout, "\n%s is NOT running.\n", operatorService)
		}
	}
	return nil
}

func serveOperator(stderr io.Writer) error {
	p := paths()
	log := logx.New(stderr, new(slog.LevelVar))
	cfg, err := operator.Load(p.config)
	if err != nil {
		return err
	}
	if len(cfg.Allowed()) == 0 {
		return errors.New("nothing is allowed on this host")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	var owner *atomicfile.Owner
	if _, gid, ok := serviceIDs(); ok {
		owner = &atomicfile.Owner{UID: 0, GID: gid}
	} else if os.Geteuid() == 0 {
		return fmt.Errorf("there is no user %s that could reach this service", serviceUser)
	}
	l, err := operator.Listen(p.socket, owner)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info(fmt.Sprintf("Nexora Agent operator %s; allowed: %s", version, strings.Join(cfg.Allowed(), ", ")), "module", "operator")
	s := &operator.Server{ConfigFile: p.config, KeyFile: p.key, ScriptsDir: p.scripts, StateDir: p.state, Version: version, Self: strings.TrimSuffix(self, " (deleted)"), Log: log}
	err = s.Serve(ctx, l)
	time.Sleep(50 * time.Millisecond) // let the last answers out
	return err
}
