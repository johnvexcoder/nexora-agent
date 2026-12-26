// Command nexora-agent is the Nexora host agent.
//
//	nexora-agent [run]        start the agent (default)
//	nexora-agent diagnose     print a secret-safe connection and capability report
//	nexora-agent healthcheck  exit 0 when the running agent reported recently
//	nexora-agent version      print the version
//
// Configuration comes from the environment (see packaging/agent.env); the
// variables match the TypeScript agent, so an existing agent.env works as is.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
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
	"github.com/johnvexcoder/nexora-agent/internal/logx"
	"github.com/johnvexcoder/nexora-agent/internal/plugin"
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
  diagnose     print a secret-safe connection, version and capability report
  healthcheck  exit 0 if the running agent delivered a report recently
  version      print the version

Configuration is read from the environment: DASHBOARD_URL, API_KEY or
API_KEY_FILE, and optionally HOST_ID, HOST_NAME, STATE_DIR, POLL_INTERVAL,
EVENT_CHECK_INTERVAL, PROTOCOL_VERSION, ALLOW_INSECURE_HTTP, DOCKER_SOCKET,
HOST_ROOT, LOG_LEVEL and MAX_EVENTS_PER_REPORT.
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

	if diagnose {
		printDiagnostics(stdout, cfg, id, info.HostID, info.HostName, info.IP, reg)
		return 0
	}

	client := transport.New(cfg.DashboardURL, version, cfg.ProtocolVersion, cfg.CurrentKey, log)
	a := agent.New(cfg, reg, client, id, info, version, log)
	a.Uptime = host.UptimeSeconds
	if err := a.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Error(err.Error(), "module", "main")
		return 1
	}
	return 0
}

func dashboardSummary(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "invalid"
	}
	return fmt.Sprintf("%s (%s)", u.Host, u.Scheme)
}

// printDiagnostics never prints the API key or the key file contents.
func printDiagnostics(w io.Writer, cfg *config.Config, id identity.Identity, hostID, hostName, ip string, reg *plugin.Registry) {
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
		fmt.Sprintf("nodeId: %s (source=%s)", id.NodeID, id.Source),
		"hostId: " + hostID,
		"hostName: " + hn,
		fmt.Sprintf("plugins enabled: %d/%d %v", len(reg.Enabled()), reg.Count(), reg.Enabled()),
		"capabilities: " + capList,
		"stateDir: " + cfg.StateDir,
		"health: " + health.Summary(cfg.StateDir, time.Now()),
	}
	fmt.Fprintln(w, "[diagnose] ----- Nexora Agent Diagnostics -----")
	for _, l := range lines {
		fmt.Fprintln(w, "[diagnose] "+l)
	}
	fmt.Fprintln(w, "[diagnose] ------------------------------------")
}
