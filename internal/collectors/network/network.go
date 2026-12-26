// Package network collects interface details, per-interface throughput,
// gateway, DNS, public IP, gateway latency and packet loss. Output keys
// match the Node.js agent's network plugin.
package network

import (
	"context"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/hostfs"
	"github.com/johnvexcoder/nexora-agent/internal/plugin"
	"github.com/johnvexcoder/nexora-agent/internal/protocol"
	"github.com/johnvexcoder/nexora-agent/internal/sysx"
)

// Interface is one entry of data.interfaces.
type Interface struct {
	Name     string  `json:"name"`
	IP       string  `json:"ip"`
	MAC      string  `json:"mac"`
	Speed    int     `json:"speed"`
	Duplex   string  `json:"duplex"`
	State    string  `json:"state"`
	MTU      int     `json:"mtu"`
	DownMbps float64 `json:"downMbps"`
	UpMbps   float64 `json:"upMbps"`
}

// Data is the network plugin payload.
type Data struct {
	Interfaces       []Interface `json:"interfaces"`
	Gateway          string      `json:"gateway"`
	DNS              []string    `json:"dns"`
	PublicIP         string      `json:"publicIp"`
	Latency          *float64    `json:"latency"`
	PacketLoss       *float64    `json:"packetLoss"`
	DefaultInterface string      `json:"defaultInterface"`
}

type counters struct {
	rx, tx uint64
	at     time.Time
}

// Plugin is the network collector.
type Plugin struct {
	plugin.Base
	states   *plugin.States
	publicIP bool

	mu       sync.Mutex
	prev     map[string]counters
	ip       string
	ipAt     time.Time
	ipFailAt time.Time
	last     *Data
	dnsOK    *bool
	dnsAt    time.Time

	// Overridable in tests.
	ipServices []string
	httpClient *http.Client
}

// New returns the collector. PUBLIC_IP_CHECK=false disables the public IP
// lookup (three well-known HTTPS echo services).
func New() *Plugin {
	return &Plugin{
		states:     plugin.NewStates(plugin.Network),
		publicIP:   strings.ToLower(os.Getenv("PUBLIC_IP_CHECK")) != "false",
		prev:       map[string]counters{},
		ipServices: []string{"https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"},
		httpClient: &http.Client{Timeout: 5 * time.Second},
	}
}

func (p *Plugin) Meta() plugin.Meta {
	return plugin.Meta{
		ID: plugin.Network, Name: "Network", Description: "Interfaces, gateway, DNS, latency and packet loss", Version: "3.0.0",
		Capabilities: []string{"network_interfaces", "gateway", "dns", "public_ip", "latency", "packet_loss"},
		PollEvery:    5 * time.Second, EventEvery: 10 * time.Second,
	}
}

func (p *Plugin) Detect(context.Context) bool { return hostfs.Exists("/proc/net/dev") }

func (p *Plugin) Probe(context.Context) []string {
	caps := []string{"network_interfaces", "dns"}
	if p.publicIP {
		caps = append(caps, "public_ip")
	}
	if sysx.DefaultRoute().Gateway != "" {
		caps = append(caps, "gateway", "latency", "packet_loss")
	}
	return caps
}

func (p *Plugin) Collect(ctx context.Context) (any, error) {
	route := sysx.DefaultRoute()
	d := &Data{
		Interfaces:       p.interfaces(),
		Gateway:          route.Gateway,
		DNS:              nameservers(),
		PublicIP:         p.publicAddress(ctx),
		DefaultInterface: route.Iface,
	}
	if route.Gateway != "" {
		d.Latency, d.PacketLoss = Ping(ctx, route.Gateway)
	}
	p.mu.Lock()
	p.last = d
	p.mu.Unlock()
	return d, nil
}

func (p *Plugin) CheckEvents(ctx context.Context) ([]protocol.Event, error) {
	p.mu.Lock()
	d := p.last
	p.mu.Unlock()
	if d == nil {
		return nil, nil
	}
	var out []protocol.Event
	if d.Gateway != "" {
		state, sev := "reachable", "info"
		if d.PacketLoss == nil || *d.PacketLoss >= 100 {
			state, sev = "unreachable", "critical"
		}
		out = plugin.Collect(out, p.states.Observe("gateway", state, sev, "Gateway "+d.Gateway+" is "+state))
	}
	if ok, checked := p.dnsHealthy(ctx, d.DNS); checked {
		if ok {
			out = plugin.Collect(out, p.states.Observe("dns", "ok", "info", "DNS resolution working"))
		} else {
			out = plugin.Collect(out, p.states.Observe("dns", "failed", "critical", "DNS resolution failed"))
		}
	}
	return out, nil
}

func (p *Plugin) interfaces() []Interface {
	now := time.Now()
	out := []Interface{}
	seen := map[string]bool{}
	for _, it := range sysx.Interfaces() {
		if it.Name == "lo" || it.Name == "docker0" || strings.HasPrefix(it.Name, "veth") {
			continue
		}
		seen[it.Name] = true
		dir := "/sys/class/net/" + it.Name + "/"
		x := Interface{Name: it.Name, MAC: it.MAC, Duplex: orUnknown(read(dir + "duplex")), State: orUnknown(read(dir + "operstate"))}
		if n := len(it.IPv4); n > 0 {
			x.IP = it.IPv4[n-1]
		}
		if v, ok := sysx.Number(read(dir + "speed")); ok && v > 0 {
			x.Speed = int(v)
		}
		if v, ok := sysx.Number(read(dir + "mtu")); ok {
			x.MTU = int(v)
		}
		rx, _ := strconv.ParseUint(read(dir+"statistics/rx_bytes"), 10, 64)
		tx, _ := strconv.ParseUint(read(dir+"statistics/tx_bytes"), 10, 64)
		p.mu.Lock()
		if prev, ok := p.prev[it.Name]; ok {
			secs := math.Max(now.Sub(prev.at).Seconds(), 0.5)
			if rx >= prev.rx {
				x.DownMbps = sysx.Round(float64(rx-prev.rx)*8/secs/1e6, 1)
			}
			if tx >= prev.tx {
				x.UpMbps = sysx.Round(float64(tx-prev.tx)*8/secs/1e6, 1)
			}
		}
		p.prev[it.Name] = counters{rx, tx, now}
		p.mu.Unlock()
		out = append(out, x)
	}
	p.mu.Lock()
	for name := range p.prev {
		if !seen[name] {
			delete(p.prev, name)
		}
	}
	p.mu.Unlock()
	return out
}

func read(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func nameservers() []string {
	out := []string{}
	for _, line := range strings.Split(hostfs.ReadString("/etc/resolv.conf"), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			out = append(out, f[1])
		}
	}
	return out
}

var ipv4 = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$`)

// publicAddress caches a success for 15 minutes and a failure for 5, and
// keeps serving the last known address while lookups fail.
func (p *Plugin) publicAddress(ctx context.Context) string {
	if !p.publicIP {
		return ""
	}
	p.mu.Lock()
	cached, fresh := p.ip, time.Since(p.ipAt) < 15*time.Minute
	backoff := time.Since(p.ipFailAt) < 5*time.Minute
	p.mu.Unlock()
	if (cached != "" && fresh) || backoff {
		return cached
	}
	for _, u := range p.ipServices {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		resp, err := p.httpClient.Do(req)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
		resp.Body.Close()
		if ip := strings.TrimSpace(string(b)); resp.StatusCode == 200 && ipv4.MatchString(ip) && net.ParseIP(ip) != nil {
			p.mu.Lock()
			p.ip, p.ipAt = ip, time.Now()
			p.mu.Unlock()
			return ip
		}
	}
	p.mu.Lock()
	p.ipFailAt = time.Now()
	p.mu.Unlock()
	return cached
}

var (
	rttRe  = regexp.MustCompile(`(?:rtt|round-trip) min/avg/max(?:/mdev|/stddev)? = [\d.]+/([\d.]+)/`)
	lossRe = regexp.MustCompile(`(\d+(?:\.\d+)?)% packet loss`)
)

// Ping sends 4 echo requests to ip and returns the average RTT (ms) and the
// loss percentage. Both are nil when ping can't run; latency is nil when
// nothing answered.
func Ping(ctx context.Context, ip string) (latency, loss *float64) {
	if net.ParseIP(ip) == nil {
		return nil, nil
	}
	bin, err := exec.LookPath("ping")
	if err != nil {
		return nil, nil
	}
	args := []string{"-c", "4", "-W", "2", ip}
	if real, err := filepath.EvalSymlinks(bin); err != nil || filepath.Base(real) != "busybox" {
		args = append([]string{"-n"}, args...) // iputils: skip reverse DNS
	}
	res := sysx.Run(ctx, 12*time.Second, bin, args...)
	return ParsePing(res.Stdout)
}

// ParsePing extracts avg RTT and loss from iputils or BusyBox ping output.
func ParsePing(out string) (latency, loss *float64) {
	if m := lossRe.FindStringSubmatch(out); m != nil {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			loss = sysx.F(math.Round(v))
		}
	}
	if m := rttRe.FindStringSubmatch(out); m != nil {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			latency = sysx.F(sysx.Round(v, 1))
		}
	}
	return latency, loss
}

// dnsHealthy resolves a well-known name through the first nameserver, at
// most every 30 s. checked is false when there is no fresh result to report.
func (p *Plugin) dnsHealthy(ctx context.Context, servers []string) (ok, checked bool) {
	p.mu.Lock()
	if p.dnsOK != nil && time.Since(p.dnsAt) < 30*time.Second {
		v := *p.dnsOK
		p.mu.Unlock()
		return v, true
	}
	p.mu.Unlock()
	result := false
	if len(servers) > 0 && net.ParseIP(servers[0]) != nil {
		server := net.JoinHostPort(servers[0], "53")
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, server)
		}}
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		addrs, err := r.LookupHost(c, "google.com")
		cancel()
		result = err == nil && len(addrs) > 0
	}
	p.mu.Lock()
	p.dnsOK, p.dnsAt = &result, time.Now()
	p.mu.Unlock()
	return result, true
}
