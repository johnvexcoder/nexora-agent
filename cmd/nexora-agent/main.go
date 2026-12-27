// Command nexora-agent is the Nexora host agent.
//
//	nexora-agent [run]        start the agent (default)
//	nexora-agent enroll       enroll this host with a one-time token
//	nexora-agent operator     decide what the Core may have done on this host
//	nexora-agent diagnose     print a secret-safe connection and capability report
//	nexora-agent healthcheck  exit 0 when the running agent reported recently
//	nexora-agent version      print the version
//
// Configuration comes from the environment (see packaging/agent.env); the
// variables match the TypeScript agent, so an existing agent.env works as is.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/agent"
	"github.com/johnvexcoder/nexora-agent/internal/collectors/docker"
	"github.com/johnvexcoder/nexora-agent/internal/collectors/linux"
	"github.com/johnvexcoder/nexora-agent/internal/collectors/network"
	"github.com/johnvexcoder/nexora-agent/internal/collectors/proxmox"
	"github.com/johnvexcoder/nexora-agent/internal/collectors/sensors"
	"github.com/johnvexcoder/nexora-agent/internal/collectors/smart"
	"github.com/johnvexcoder/nexora-agent/internal/config"
	"github.com/johnvexcoder/nexora-agent/internal/health"
	"github.com/johnvexcoder/nexora-agent/internal/host"
	"github.com/johnvexcoder/nexora-agent/internal/hostfs"
	"github.com/johnvexcoder/nexora-agent/internal/identity"
	"github.com/johnvexcoder/nexora-agent/internal/logs"
	"github.com/johnvexcoder/nexora-agent/internal/logx"
	"github.com/johnvexcoder/nexora-agent/internal/operator"
	"github.com/johnvexcoder/nexora-agent/internal/pki"
	"github.com/johnvexcoder/nexora-agent/internal/plugin"
	"github.com/johnvexcoder/nexora-agent/internal/relay"
	"github.com/johnvexcoder/nexora-agent/internal/stream"
	"github.com/johnvexcoder/nexora-agent/internal/transport"
)

// Set at build time with -ldflags "-X main.version=… -X main.commit=…".
var (
	version = "3.0.0-dev"
	commit  = "unknown"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "enroll" {
		return runEnroll(args[1:], os.Stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "operator" {
		return runOperator(args[1:], os.Stdin, stdout, stderr)
	}
	cmd := "run"
	for _, a := range args {
		switch a {
		case "--diagnose":
			cmd = "diagnose"
		case "--version", "-v":
			cmd = "version"
		case "--help", "-h", "help":
			cmd = "help"
		default:
			if !strings.HasPrefix(a, "-") {
				cmd = a
			} else {
				fmt.Fprintf(stderr, "unknown flag %q\n", a)
				return 2
			}
		}
	}

	switch cmd {
	case "version":
		fmt.Fprintf(stdout, "nexora-agent %s (%s, %s/%s, %s)\n", version, commit, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return 0
	case "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "healthcheck":
		return healthcheck(stderr)
	case "run", "diagnose":
		return start(cmd == "diagnose", stdout, stderr)
	}
	fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usage)
	return 2
}

const usage = `Usage: nexora-agent [command]

Commands:
  run          start the agent (default)
  enroll       enroll this host with a one-time token (nexora-agent enroll --help)
  operator     decide what the Core may have done on this host (nexora-agent operator help)
  diagnose     print a secret-safe connection, version and capability report
  healthcheck  exit 0 if the running agent delivered a report recently
  version      print the version

Configuration is read from the environment: DASHBOARD_URL, API_KEY or
API_KEY_FILE, and optionally HOST_ID, HOST_NAME, STATE_DIR, POLL_INTERVAL,
EVENT_CHECK_INTERVAL, PROTOCOL_VERSION, ALLOW_INSECURE_HTTP, DOCKER_SOCKET,
HOST_ROOT, LOG_LEVEL, MAX_EVENTS_PER_REPORT, MTLS (auto|off), MTLS_URL,
STREAM (auto|off), LOG_SHIPPING (off|on|journal|containers), LOG_EXCLUDE,
LOG_RATE_LIMIT and OPERATOR (auto|off).
`

func healthcheck(stderr io.Writer) int {
	dir := os.Getenv("STATE_DIR")
	if dir == "" {
		dir = config.DefaultStateDir
	}
	s, err := health.Read(dir)
	if err != nil || !health.Healthy(s, time.Now()) {
		fmt.Fprintln(stderr, "unhealthy: "+health.Summary(dir, time.Now()))
		return 1
	}
	return 0
}

func start(diagnose bool, stdout, stderr io.Writer) int {
	// A bootstrap logger until LOG_LEVEL is known.
	level := new(slog.LevelVar)
	log := logx.New(stderr, level)
	warn := func(m string) { log.Warn(m, "module", "config") }

	cfg, err := config.Load(os.Getenv, warn)
	if err != nil {
		log.Error(err.Error(), "module", "config")
		return 1
	}
	level.Set(cfg.SlogLevel())
	hostfs.SetRoot(cfg.HostRoot)

	if !diagnose {
		log.Info(fmt.Sprintf("Nexora Agent %s starting", version), "module", "main")
		log.Info("Dashboard: "+dashboardSummary(cfg.DashboardURL), "module", "main", "protocol", cfg.ProtocolVersion, "poll", cfg.PollInterval.String())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	idWarn := func(m string) { log.Warn(m, "module", "identity") }
	id, err := identity.Resolve(cfg.StateDir, cfg.HostID, host.MachineID(), idWarn)
	if err != nil {
		log.Error(err.Error(), "module", "identity")
		return 1
	}
	log.Info(fmt.Sprintf("Node identity: %s (source=%s)", id.NodeID, id.Source), "module", "identity")

	info := host.Detect(ctx, id.NodeID, cfg.HostName)

	reg := plugin.NewRegistry(log,
		linux.New(),
		docker.New(),
		proxmox.New(),
		sensors.New(),
		smart.New(),
		network.New(),
	)
	reg.Init(ctx, plugin.Context{HostID: info.HostID, HostName: info.HostName, DockerSocket: cfg.DockerSocket, Log: log})

	var bundle *pki.Bundle
	if cfg.MTLS != "off" {
		if bundle, err = pki.Load(cfg.StateDir); err != nil {
			log.Warn("Ignoring the stored client certificate: "+err.Error(), "module", "mtls")
			bundle = nil
		}
	}

	if diagnose {
		printDiagnostics(ctx, stdout, cfg, id, info.HostID, info.HostName, info.IP, reg, bundle)
		return 0
	}

	client := transport.New(cfg.DashboardURL, version, cfg.ProtocolVersion, cfg.CurrentKey, log)
	a := agent.New(cfg, reg, client, id, info, version, log)
	a.Uptime = host.UptimeSeconds
	if cfg.MTLS != "off" {
		a.Certs = pki.NewHolder(bundle)
		switch {
		case bundle == nil:
		case bundle.Expired(time.Now()):
			log.Warn("The client certificate expired on "+bundle.Leaf.NotAfter.UTC().Format(time.DateOnly)+"; renewing over the API key", "module", "mtls")
		default:
			a.ApplyMTLS()
		}
	}
	if cfg.Stream != "off" {
		s := stream.New(client.StreamTargets, log)
		s.OnMTLSFailure = client.MTLSFailed
		if cfg.Operator != "off" {
			p := paths()
			s.Operator = &relay.Relay{Socket: p.socket, Watch: []string{p.config}, Log: log}
		}
		a.Stream = s
	}
	if cfg.LogShipping != "off" {
		a.Logs = logConfig(cfg)
	}
	if err := a.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Error(err.Error(), "module", "main")
		return 1
	}
	return 0
}

func logConfig(cfg *config.Config) *logs.Config {
	return &logs.Config{
		Journal: cfg.ShipJournal(), Containers: cfg.ShipContainers(),
		Exclude: cfg.LogExclude, RateLimit: cfg.LogRateLimit,
		StateDir: cfg.StateDir, DockerSocket: cfg.DockerSocket, HostRoot: cfg.HostRoot,
	}
}

func dashboardSummary(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "invalid"
	}
	return fmt.Sprintf("%s (%s)", u.Host, u.Scheme)
}

// printDiagnostics never prints the API key or the key file contents.
func printDiagnostics(ctx context.Context, w io.Writer, cfg *config.Config, id identity.Identity, hostID, hostName, ip string, reg *plugin.Registry, bundle *pki.Bundle) {
	keySource, keyState := "env", "set"
	if cfg.APIKeyFile != "" {
		keySource = "file"
		if _, err := cfg.CurrentKey(); err != nil {
			keyState = "UNREADABLE"
		}
	} else if cfg.APIKey == "" {
		keyState = "MISSING"
	}
	caps := reg.Capabilities()
	capList := "(none)"
	if len(caps) > 0 {
		capList = strings.Join(caps, ", ")
	}
	hn := hostName
	if ip != "" {
		hn += " (ip " + ip + ")"
	}
	lines := []string{
		fmt.Sprintf("Nexora Agent %s (%s, %s/%s)", version, commit, runtime.GOOS, runtime.GOARCH),
		fmt.Sprintf("protocolVersion: %d", cfg.ProtocolVersion),
		"dashboard: " + dashboardSummary(cfg.DashboardURL),
		fmt.Sprintf("key source: %s (%s)", keySource, keyState),
	}
	lines = append(lines, mtlsDiagnostics(ctx, cfg, bundle)...)
	lines = append(lines,
		"stream: "+cfg.Stream,
		"log shipping: "+logDiagnostics(ctx, cfg),
		"actions: "+operatorDiagnostics(cfg),
		fmt.Sprintf("nodeId: %s (source=%s)", id.NodeID, id.Source),
		"hostId: "+hostID,
		"hostName: "+hn,
		fmt.Sprintf("plugins enabled: %d/%d %v", len(reg.Enabled()), reg.Count(), reg.Enabled()),
		"capabilities: "+capList,
		"stateDir: "+cfg.StateDir,
		"health: "+health.Summary(cfg.StateDir, time.Now()),
	)
	fmt.Fprintln(w, "[diagnose] ----- Nexora Agent Diagnostics -----")
	for _, l := range lines {
		fmt.Fprintln(w, "[diagnose] "+l)
	}
	fmt.Fprintln(w, "[diagnose] ------------------------------------")
}

// logDiagnostics says what is shipped and whether each source can be read.
func logDiagnostics(ctx context.Context, cfg *config.Config) string {
	if cfg.LogShipping == "off" {
		return "off (LOG_SHIPPING=off)"
	}
	out := cfg.LogShipping
	for _, p := range logs.Probe(ctx, *logConfig(cfg)) {
		out += "; " + p
	}
	return out
}

// operatorDiagnostics says whether the Core may have things done here.
func operatorDiagnostics(cfg *config.Config) string {
	p := paths()
	allowed, err := operator.Load(p.config)
	switch {
	case cfg.Operator == "off":
		return "off (OPERATOR=off)"
	case cfg.Stream == "off":
		return "off (they need STREAM=auto)"
	case errors.Is(err, fs.ErrNotExist) || err == nil && len(allowed.Allowed()) == 0:
		return "none allowed (sudo nexora-agent operator allow …)"
	case err != nil:
		return "unknown (" + err.Error() + ")"
	}
	out := strings.Join(allowed.Allowed(), ", ")
	if conn, err := net.DialTimeout("unix", p.socket, 2*time.Second); err != nil {
		out += "; " + operatorService + " is NOT running"
	} else {
		conn.Close()
	}
	return out
}

// mtlsDiagnostics describes the client certificate and probes the listener
// with a real handshake (no request is sent).
func mtlsDiagnostics(ctx context.Context, cfg *config.Config, b *pki.Bundle) []string {
	switch {
	case cfg.MTLS == "off":
		return []string{"mtls: off (MTLS=off)"}
	case b == nil:
		return []string{"mtls: no client certificate yet (API key only; the agent requests one from the Core)"}
	}
	state := "valid"
	if b.Expired(time.Now()) {
		state = "EXPIRED"
	} else if b.NeedsRenewal(time.Now()) {
		state = "renewing soon"
	}
	out := []string{
		fmt.Sprintf("mtls: agent %s, certificate %s until %s", b.Meta.AgentID, state, b.Leaf.NotAfter.UTC().Format(time.DateOnly)),
		"mtls CA: " + b.Meta.CAFingerprint,
	}
	base := pki.MTLSBaseURL(cfg.MTLSURL, cfg.DashboardURL, b.Meta)
	if base == "" {
		return append(out, "mtls endpoint: none advertised by the Core")
	}
	holder := pki.NewHolder(b)
	tc, err := holder.TLSConfig()
	if err != nil {
		return append(out, "mtls endpoint: "+err.Error())
	}
	u, _ := url.Parse(base)
	pctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	// The TLS handshake only proves the certificate chains to the CA; the
	// Core decides per request whether it still belongs to an agent.
	hc := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: tc, Proxy: nil, ForceAttemptHTTP2: false},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, _ := http.NewRequestWithContext(pctx, http.MethodGet, base+"/agent/whoami", nil)
	resp, err := hc.Do(req)
	if err != nil {
		instead := "the agent falls back to the API key"
		if transport.InClear(cfg.DashboardURL) && b.Used(cfg.StateDir) && !b.Expired(time.Now()) {
			instead = "the agent waits for it, since the API key would cross the network in clear (MTLS=off to use it anyway)"
		}
		return append(out, fmt.Sprintf("mtls endpoint: %s UNREACHABLE (%v); %s", u.Host, err, instead))
	}
	defer resp.Body.Close()
	ver := tls.VersionName(resp.TLS.Version)
	var who struct {
		AgentID     string `json:"agentId"`
		RequireMTLS bool   `json:"requireMtls"`
	}
	switch {
	case resp.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&who) == nil:
		line := fmt.Sprintf("mtls endpoint: %s reachable, certificate accepted as agent %s (%s)", u.Host, who.AgentID, ver)
		if who.RequireMTLS {
			line += "; the Core requires mTLS for this agent"
		}
		return append(out, line)
	case resp.StatusCode == http.StatusNotFound:
		return append(out, fmt.Sprintf("mtls endpoint: %s reachable (%s); this Core is too old to confirm the certificate", u.Host, ver))
	case resp.StatusCode == http.StatusUnauthorized:
		return append(out, fmt.Sprintf("mtls endpoint: %s reachable but REFUSED the certificate (the agent was deleted or the certificate replaced); enroll this host again", u.Host))
	default:
		return append(out, fmt.Sprintf("mtls endpoint: %s reachable (%s) but answered HTTP %d", u.Host, ver, resp.StatusCode))
	}
}
