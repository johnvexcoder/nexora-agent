package operator

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/sysx"
)

// Args are the arguments of every action; each uses its own few.
type Args struct {
	Name     string `json:"name"`
	Stack    string `json:"stack"`
	VMID     int    `json:"vmid"`
	Security bool   `json:"security"`
	Refresh  bool   `json:"refresh"`
	All      bool   `json:"all"`
	Days     int    `json:"days"`
	Cols     int    `json:"cols"`
	Rows     int    `json:"rows"`
}

// task is a request being looked into.
type task struct {
	s    *Server
	cfg  *Config
	args Args
	by   string
	job  *job
	// after runs once the outcome is noted (restarting the host).
	after func()
}

// action is something the operator knows how to do.
type action struct {
	capability string
	// name is what the allowlist's patterns are held against.
	name func(Args) string
	// valid says what is wrong with the arguments, before anything runs.
	valid func(Args) string
	// alone keeps two jobs of one kind apart: those it gives the same name.
	alone func(Args) string

	// One of these carries it out: look answers at once and changes nothing,
	// run is a job, terminal is a shell.
	look     func(context.Context, *task) Result
	run      func(context.Context, *task) Result
	terminal func(context.Context, *task) (session, error)
}

func (a action) refused(t *task) string {
	if a.valid != nil {
		if why := a.valid(t.args); why != "" {
			return why
		}
	}
	if a.capability == "" {
		return ""
	}
	if len(t.cfg.Allow[a.capability]) == 0 {
		return fmt.Sprintf("This host doesn't allow %q. To allow it, run there: sudo nexora-agent operator allow %s", a.capability, a.capability)
	}
	if a.name != nil {
		if name := a.name(t.args); name != "" && !t.cfg.Covers(a.capability, name) {
			return fmt.Sprintf("This host's list of allowed %s leaves out %q.", a.capability, name)
		}
	}
	return ""
}

var (
	containerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	unitName      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9:_.\\@-]{0,200}$`)
	poolName      = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.:-]{0,127}$`)
)

func byName(a Args) string { return a.Name }

func always(name string) func(Args) string { return func(Args) string { return name } }

func validName(re *regexp.Regexp, what string) func(Args) string {
	return func(a Args) string {
		if !re.MatchString(a.Name) {
			return "That is not the name of a " + what + "."
		}
		return ""
	}
}

func validGuest(a Args) string {
	if a.VMID < 100 || a.VMID > 999_999_999 {
		return "That is not the number of a guest."
	}
	return ""
}

func validStack(a Args) string {
	if !containerName.MatchString(a.Stack) {
		return "That is not the name of a stack."
	}
	return ""
}

var actions = map[string]action{}

func init() { // a map literal would refer to itself through describe
	actions["describe"] = action{look: describe}

	for _, verb := range []string{"start", "stop", "restart"} {
		actions["container."+verb] = action{capability: Containers, name: byName, valid: validName(containerName, "container"),
			run: func(ctx context.Context, t *task) Result { return t.container(ctx, verb) }}
		actions["stack."+verb] = action{capability: Containers, valid: validStack,
			run: func(ctx context.Context, t *task) Result { return t.stack(ctx, verb) }}
	}

	actions["services.list"] = action{capability: Services, look: listServices}
	for _, verb := range []string{"start", "stop", "restart", "reload"} {
		actions["service."+verb] = action{capability: Services, name: func(a Args) string { return strings.TrimSuffix(a.Name, ".service") }, valid: validService,
			run: func(ctx context.Context, t *task) Result { return t.service(ctx, verb) }}
	}

	actions["updates.check"] = action{capability: Updates, alone: always("packages"), run: checkUpdates}
	actions["updates.install"] = action{capability: Updates, alone: always("packages"), run: installUpdates}

	actions["host.restart"] = action{capability: Power, alone: always("power"), run: func(_ context.Context, t *task) Result { return t.power("restart") }}
	actions["host.shutdown"] = action{capability: Power, alone: always("power"), run: func(_ context.Context, t *task) Result { return t.power("shutdown") }}

	for _, verb := range []string{"start", "shutdown", "stop", "restart"} {
		actions["guest."+verb] = action{capability: Guests, name: func(a Args) string { return strconv.Itoa(a.VMID) }, valid: validGuest,
			run: func(ctx context.Context, t *task) Result { return t.guest(ctx, verb) }}
	}

	actions["docker.prune"] = action{capability: Maintenance, alone: always("docker.prune"), run: dockerPrune}
	actions["logs.rotate"] = action{capability: Maintenance, alone: always("logs.rotate"), run: rotateLogs,
		valid: func(a Args) string {
			if a.Days < 0 || a.Days > 3650 {
				return "Logs can be kept for up to 3650 days."
			}
			return ""
		}}
	actions["zfs.scrub"] = action{capability: Maintenance, alone: always("zfs.scrub"), valid: validName(poolName, "ZFS pool"), run: scrub}

	actions["script.run"] = action{capability: Scripts, name: byName, valid: validName(scriptName, "script"), run: runScript,
		alone: func(a Args) string { return "script " + a.Name }}

	actions["terminal"] = action{capability: Terminal, terminal: hostShell}
	actions["container.terminal"] = action{capability: ContainerTerminal, name: byName, valid: validName(containerName, "container"), terminal: containerShell}
}

// Description is what the Core shows about a host that allows actions.
type Description struct {
	Version string `json:"version"`
	// Allow is the allowlist as it is.
	Allow        map[string][]string `json:"allow"`
	TerminalUser string              `json:"terminalUser,omitempty"`
	Init         string              `json:"init"`
	Packages     string              `json:"packages"`
	Docker       bool                `json:"docker"`
	Proxmox      bool                `json:"proxmox"`
	Pools        []Pool              `json:"pools"`
	Scripts      []string            `json:"scripts"`
}

// Pool is a ZFS pool.
type Pool struct {
	Name   string `json:"name"`
	Health string `json:"health"`
}

func describe(ctx context.Context, t *task) Result {
	d := Description{
		Version: t.s.Version, Allow: map[string][]string{}, Init: initSystem(),
		Packages: string(manager()), Proxmox: sysx.Has("qm") || sysx.Has("pct"), Pools: []Pool{}, Scripts: []string{},
	}
	for _, k := range t.cfg.Allowed() {
		d.Allow[k] = t.cfg.Allow[k]
	}
	if len(t.cfg.Allow[Terminal]) > 0 {
		d.TerminalUser = t.cfg.TerminalUser
	}
	_, err := t.docker().list(ctx)
	d.Docker = err == nil
	if len(t.cfg.Allow[Maintenance]) > 0 && sysx.Has("zpool") {
		for _, l := range strings.Split(sysx.Run(ctx, 10*time.Second, "zpool", "list", "-H", "-o", "name,health").Stdout, "\n") {
			if f := strings.Fields(l); len(f) == 2 {
				d.Pools = append(d.Pools, Pool{f[0], f[1]})
			}
		}
	}
	for _, name := range scriptNames(t.s.ScriptsDir) {
		if t.cfg.Covers(Scripts, name) {
			d.Scripts = append(d.Scripts, name)
		}
	}
	return Result{OK: true, Data: d}
}

/* ── Services ───────────────────────────────────────────────────────── */

func initSystem() string {
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		return "systemd"
	}
	if _, err := os.Stat("/run/openrc"); err == nil || sysx.Has("rc-service") {
		return "openrc"
	}
	return ""
}

func validService(a Args) string {
	name := strings.TrimSuffix(a.Name, ".service")
	if !unitName.MatchString(name) || strings.HasSuffix(name, ".") {
		return "That is not the name of a service."
	}
	if name == "nexora-agent-operator" {
		return "The part of the agent that carries out actions can't be stopped from here."
	}
	return ""
}

// downUnits are services that take the host down or leave it without its
// services. Starting one is what "power" is about, so "services" alone, even
// for all of them, doesn't cover them.
var downUnits = regexp.MustCompile(`^(systemd-(reboot|poweroff|halt|kexec|soft-reboot|exit|suspend|hibernate|hybrid-sleep|suspend-then-hibernate)|rescue|emergency|initrd-.*|killprocs|mount-ro)$`)

// serviceRefused says why a service is off limits although the list of
// allowed services covers its name.
func (t *task) serviceRefused(name string) string {
	if name == "debug-shell" {
		return "debug-shell opens a root shell without a password, so it can't be used from here."
	}
	if downUnits.MatchString(name) && len(t.cfg.Allow[Power]) == 0 {
		return fmt.Sprintf("%s takes this host down, which needs %q to be allowed.", name, Power)
	}
	return ""
}

// Service is one system service.
type Service struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// State is running, exited, failed or stopped.
	State string `json:"state"`
}

func listServices(ctx context.Context, t *task) Result {
	var all []Service
	switch initSystem() {
	case "systemd":
		all = parseUnits(sysx.Run(ctx, 15*time.Second, "systemctl", "list-units", "--type=service", "--all", "--plain", "--no-legend", "--no-pager").Stdout)
	case "openrc":
		all = parseRCStatus(sysx.Run(ctx, 15*time.Second, "rc-status", "--servicelist").Stdout)
	default:
		return failed("Neither systemd nor OpenRC runs on this host.")
	}
	out := []Service{}
	for _, s := range all {
		if t.cfg.Covers(Services, s.Name) && t.serviceRefused(s.Name) == "" {
			out = append(out, s)
		}
	}
	return Result{OK: true, Data: out}
}

// parseUnits reads `systemctl list-units --plain --no-legend`:
// UNIT LOAD ACTIVE SUB DESCRIPTION.
func parseUnits(s string) []Service {
	var out []Service
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(strings.TrimLeft(l, "●*x "))
		if len(f) < 4 || f[1] != "loaded" || !strings.HasSuffix(f[0], ".service") {
			continue
		}
		state := "stopped"
		switch {
		case f[2] == "failed":
			state = "failed"
		case f[3] == "exited":
			state = "exited"
		case f[2] == "active" || f[2] == "reloading" || f[2] == "activating":
			state = "running"
		}
		out = append(out, Service{Name: strings.TrimSuffix(f[0], ".service"), State: state, Description: strings.Join(f[4:], " ")})
	}
	return out
}

// parseRCStatus reads `rc-status --servicelist`: " nginx   [  started  ]".
func parseRCStatus(s string) []Service {
	var out []Service
	for _, l := range strings.Split(s, "\n") {
		name, rest, ok := strings.Cut(l, "[")
		name = strings.TrimSpace(name)
		if !ok || name == "" || strings.Contains(name, " ") {
			continue
		}
		state := "stopped"
		switch {
		case strings.Contains(rest, "started"):
			state = "running"
		case strings.Contains(rest, "crashed"):
			state = "failed"
		}
		out = append(out, Service{Name: name, State: state})
	}
	return out
}

func (t *task) service(ctx context.Context, verb string) Result {
	name := strings.TrimSuffix(t.args.Name, ".service")
	if why := t.serviceRefused(name); why != "" {
		return failed("%s", why)
	}
	var exit int
	var err error
	switch initSystem() {
	case "systemd":
		unit := name + ".service"
		names, why := unitNames(ctx, unit)
		if why == "" {
			why = t.aliasRefused(name, names)
		}
		if why != "" {
			return failed("%s", why)
		}
		exit, err = t.job.command(ctx, 3*time.Minute, "systemctl", "--no-ask-password", verb, "--", unit)
		_, _ = t.job.command(ctx, 10*time.Second, "systemctl", "--no-pager", "--lines=10", "status", "--", unit)
	case "openrc":
		exit, err = t.job.command(ctx, 3*time.Minute, "rc-service", "--", name, verb)
	default:
		return failed("Neither systemd nor OpenRC runs on this host.")
	}
	if err != nil {
		return Result{Exit: exit, Message: err.Error()}
	}
	return done("%s %s", name, past(verb))
}

// unitNames asks systemd for every name of a unit.
func unitNames(ctx context.Context, unit string) (names []string, why string) {
	r := sysx.Run(ctx, 15*time.Second, "systemctl", "--no-pager", "show", "--property=Id", "--property=Names", "--", unit)
	names = parseUnitNames(r.Stdout)
	if !r.OK() || len(names) == 0 {
		return nil, "systemd doesn't say what else " + unit + " is called, so it was left alone."
	}
	return names, ""
}

// parseUnitNames reads the Id= and Names= lines of `systemctl show`.
func parseUnitNames(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		k, v, _ := strings.Cut(l, "=")
		if k != "Id" && k != "Names" {
			continue
		}
		for _, n := range strings.Fields(v) {
			if n = strings.TrimSuffix(n, ".service"); !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	return out
}

// aliasRefused holds the other names of a service against the list too: on
// Debian sshd is an alias of ssh, and "!ssh" means both.
func (t *task) aliasRefused(name string, names []string) string {
	for _, n := range names {
		if why := validService(Args{Name: n}); why != "" {
			return why
		}
		if why := t.serviceRefused(n); why != "" {
			return why
		}
		if t.cfg.Excludes(Services, n) {
			return fmt.Sprintf("%q is the same service as %q, which this host's list of allowed services leaves out.", name, n)
		}
	}
	return ""
}

func past(verb string) string {
	switch verb {
	case "stop":
		return "stopped"
	case "shutdown":
		return "shut down"
	}
	return verb + "ed"
}

/* ── The host itself ────────────────────────────────────────────────── */

func (t *task) power(action string) Result {
	down := t.s.Down
	if down == nil {
		down = realDown
	}
	log := t.s.Log
	// Answer first: once it goes down there is nobody left to answer
	t.after = func() {
		time.Sleep(2 * time.Second)
		if err := down(action); err != nil {
			log.Error("The host could not be "+past(action)+": "+err.Error(), "module", "operator")
		}
	}
	if action == "restart" {
		return done("The host is restarting")
	}
	return done("The host is shutting down")
}

func realDown(action string) error {
	verb, plain := "reboot", "reboot"
	if action == "shutdown" {
		verb, plain = "poweroff", "poweroff"
	}
	if initSystem() == "systemd" {
		return exec.Command("systemctl", "--no-ask-password", verb).Run()
	}
	return exec.Command(plain).Run()
}

/* ── Proxmox guests ─────────────────────────────────────────────────── */

func (t *task) guest(ctx context.Context, verb string) Result {
	id := strconv.Itoa(t.args.VMID)
	tool := ""
	for _, c := range []string{"qm", "pct"} {
		if sysx.Has(c) && sysx.Run(ctx, 20*time.Second, c, "status", id).OK() {
			tool = c
			break
		}
	}
	if tool == "" {
		return failed("Guest %s is not on this host.", id)
	}
	argv := []string{tool, verb, id}
	switch verb {
	case "shutdown":
		argv = append(argv, "--timeout", "180")
	case "restart":
		argv = []string{tool, "reboot", id, "--timeout", "180"}
	}
	if exit, err := t.job.command(ctx, 5*time.Minute, argv...); err != nil {
		return Result{Exit: exit, Message: err.Error()}
	}
	return done("Guest %s %s", id, past(verb))
}

/* ── Maintenance ────────────────────────────────────────────────────── */

func rotateLogs(ctx context.Context, t *task) Result {
	var st []step
	if sysx.Has("journalctl") {
		st = append(st, step{Argv: []string{"journalctl", "--rotate"}})
		if t.args.Days > 0 {
			st = append(st, step{Argv: []string{"journalctl", fmt.Sprintf("--vacuum-time=%dd", t.args.Days)}})
		}
	}
	if _, err := os.Stat("/etc/logrotate.conf"); err == nil && sysx.Has("logrotate") {
		st = append(st, step{Argv: []string{"logrotate", "/etc/logrotate.conf"}})
	}
	if len(st) == 0 {
		return failed("This host has neither journald nor logrotate.")
	}
	return t.s.detach(ctx, t.job, steps{Steps: st, Timeout: 30 * time.Minute, Success: "Logs rotated"})
}

func scrub(ctx context.Context, t *task) Result {
	if !sysx.Has("zpool") {
		return failed("There is no ZFS on this host.")
	}
	if exit, err := t.job.command(ctx, time.Minute, "zpool", "scrub", t.args.Name); err != nil {
		return Result{Exit: exit, Message: err.Error()}
	}
	return done("Scrub of %s started; it goes on in the background", t.args.Name)
}

func runScript(ctx context.Context, t *task) Result {
	p := scriptPath(t.s.ScriptsDir, t.args.Name)
	if p == "" {
		return failed("There is no script %q in %s that only root can change and that is executable.", t.args.Name, t.s.ScriptsDir)
	}
	return t.s.detach(ctx, t.job, steps{Steps: []step{{Argv: []string{p}}}, Timeout: 2 * time.Hour, Success: t.args.Name + " finished"})
}
