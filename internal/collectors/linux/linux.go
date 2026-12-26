// Package linux collects CPU, memory, disk, network, process, service,
// package and system-tag data. The JSON shape matches the Node.js agent's
// linux plugin field for field; the README lists the few places
// where values are computed more accurately.
package linux

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/hostfs"
	"github.com/johnvexcoder/nexora-agent/internal/plugin"
	"github.com/johnvexcoder/nexora-agent/internal/protocol"
	"github.com/johnvexcoder/nexora-agent/internal/sysx"
)

// Plugin is the linux collector.
type Plugin struct {
	plugin.Base
	states *plugin.States

	hasSwap bool
	hasPkg  bool

	mu       sync.Mutex
	prevCPU  []cpuTimes // [0] aggregate, [1:] per core
	prevNet  netTotals
	prevAt   time.Time
	last     *Data
	tags     *Tags
	tagsAt   time.Time
	pkgCount int
	pkgAt    time.Time
	pkgBusy  bool
	svc      *Services
	svcAt    time.Time
}

// New returns the collector.
func New() *Plugin { return &Plugin{states: plugin.NewStates(plugin.Linux)} }

func (p *Plugin) Meta() plugin.Meta {
	return plugin.Meta{
		ID: plugin.Linux, Name: "Linux", Description: "CPU, memory, disk, network, processes and services", Version: "3.0.0",
		Capabilities: []string{"cpu", "memory", "swap", "filesystem", "processes", "packages", "services", "system_info"},
		PollEvery:    time.Second, EventEvery: 5 * time.Second,
	}
}

func (p *Plugin) Detect(context.Context) bool { return hostfs.Exists("/proc/stat") }

func (p *Plugin) Probe(context.Context) []string {
	caps := []string{"cpu", "memory", "filesystem", "processes", "services", "system_info"}
	if sysx.KeyValues("/proc/meminfo")["SwapTotal"] > 0 {
		p.hasSwap = true
		caps = append(caps, "swap")
	}
	if pkgManager() != "" {
		p.hasPkg = true
		caps = append(caps, "packages")
	}
	return caps
}

// ── data shapes (field order = JSON key order) ──

type CPU struct {
	UsagePercent float64   `json:"usagePercent"`
	Cores        int       `json:"cores"`
	CoresUsage   []float64 `json:"coresUsage"`
	Model        string    `json:"model"`
	SpeedMhz     int       `json:"speedMhz"`
}

type Memory struct {
	TotalGb     float64 `json:"totalGb"`
	UsedGb      float64 `json:"usedGb"`
	FreeGb      float64 `json:"freeGb"`
	AvailableGb float64 `json:"availableGb"`
	Percent     float64 `json:"percent"`
}

type Load struct {
	Avg1  float64 `json:"avg1"`
	Avg5  float64 `json:"avg5"`
	Avg15 float64 `json:"avg15"`
}

type RootDisk struct {
	Device  string  `json:"device"`
	TotalGb float64 `json:"totalGb"`
	UsedGb  float64 `json:"usedGb"`
	Percent float64 `json:"percent"`
}

type Filesystem struct {
	Mount   string  `json:"mount"`
	Device  string  `json:"device"`
	TotalGb float64 `json:"totalGb"`
	UsedGb  float64 `json:"usedGb"`
	Percent float64 `json:"percent"`
}

type Disk struct {
	Root        RootDisk     `json:"root"`
	Filesystems []Filesystem `json:"filesystems"`
}

type Interface struct {
	Name  string `json:"name"`
	IP    string `json:"ip"`
	MAC   string `json:"mac"`
	Speed int    `json:"speed"`
}

type Network struct {
	DownMbps   float64     `json:"downMbps"`
	UpMbps     float64     `json:"upMbps"`
	RxBytes    uint64      `json:"rxBytes"`
	TxBytes    uint64      `json:"txBytes"`
	Interfaces []Interface `json:"interfaces"`
}

type Processes struct {
	Total int `json:"total"`
	Users int `json:"users"`
}

type Services struct {
	Running      []string `json:"running"`
	RunningCount int      `json:"runningCount"`
	FailedCount  int      `json:"failedCount"`
}

type Tag struct {
	Installed bool `json:"installed"`
	Running   bool `json:"running"`
}

// Tags has exactly the six system tags the Core resolves, in its order.
type Tags struct {
	Dbus           Tag `json:"dbus"`
	Docker         Tag `json:"docker"`
	LmSensors      Tag `json:"lm-sensors"`
	SSH            Tag `json:"ssh"`
	Containerd     Tag `json:"containerd"`
	NetworkManager Tag `json:"networkmanager"`
}

type System struct {
	Hostname string `json:"hostname"`
	Arch     string `json:"arch"`
	Kernel   string `json:"kernel"`
}

type Swap struct {
	TotalGb float64 `json:"totalGb"`
	UsedGb  float64 `json:"usedGb"`
	Percent float64 `json:"percent"`
}

type Packages struct {
	Count int `json:"count"`
}

// Data is the linux plugin payload.
type Data struct {
	CPU       CPU       `json:"cpu"`
	Memory    Memory    `json:"memory"`
	Load      Load      `json:"load"`
	Disk      Disk      `json:"disk"`
	Network   Network   `json:"network"`
	Uptime    int64     `json:"uptime"`
	Processes Processes `json:"processes"`
	Services  Services  `json:"services"`
	Tags      Tags      `json:"tags"`
	System    System    `json:"system"`
	Swap      *Swap     `json:"swap,omitempty"`
	Packages  *Packages `json:"packages,omitempty"`
}

func (p *Plugin) Collect(ctx context.Context) (any, error) {
	cpu, net, now := readCPU(), readNet(), time.Now()

	p.mu.Lock()
	first := p.prevCPU == nil
	p.mu.Unlock()
	if first {
		// No baseline yet: take a short one instead of reporting the
		// average since boot.
		p.mu.Lock()
		p.prevCPU, p.prevNet, p.prevAt = cpu, net, now
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
		cpu, net, now = readCPU(), readNet(), time.Now()
	}

	p.mu.Lock()
	usage, cores := cpuUsage(p.prevCPU, cpu)
	elapsed := math.Max(now.Sub(p.prevAt).Seconds(), 0.5)
	down := rate(p.prevNet.rx, net.rx, elapsed)
	up := rate(p.prevNet.tx, net.tx, elapsed)
	p.prevCPU, p.prevNet, p.prevAt = cpu, net, now
	p.mu.Unlock()

	hn, _ := os.Hostname()
	d := &Data{
		CPU: CPU{
			UsagePercent: usage,
			Cores:        max(len(cpu)-1, 0),
			CoresUsage:   cores,
			Model:        cpuModel(),
			SpeedMhz:     cpuMHz(),
		},
		Memory:    memory(),
		Load:      loadAvg(),
		Disk:      disks(),
		Network:   Network{DownMbps: down, UpMbps: up, RxBytes: net.rx, TxBytes: net.tx, Interfaces: interfaces()},
		Uptime:    uptime(),
		Processes: Processes{Total: len(pids()), Users: loggedInUsers()},
		Services:  p.services(ctx),
		Tags:      p.systemTags(ctx),
		System:    System{Hostname: hn, Arch: sysx.NodeArch(goarch), Kernel: kernel()},
	}
	if p.hasSwap {
		d.Swap = swap()
	}
	if p.hasPkg {
		if n, ok := p.packageCount(); ok {
			d.Packages = &Packages{Count: n}
		}
	}
	p.mu.Lock()
	p.last = d
	p.mu.Unlock()
	return d, nil
}

// CheckEvents evaluates thresholds on the latest sample. Unlike the Node.js
// agent it doesn't collect again, so it never disturbs the CPU window.
func (p *Plugin) CheckEvents(context.Context) ([]protocol.Event, error) {
	p.mu.Lock()
	d := p.last
	p.mu.Unlock()
	if d == nil {
		return nil, nil
	}
	out := plugin.Collect(nil,
		p.states.Threshold("cpu_high", d.CPU.UsagePercent, "%", 80, 95),
		p.states.Threshold("memory_high", d.Memory.Percent, "%", 85, 95),
	)
	if d.Swap != nil {
		out = plugin.Collect(out, p.states.Threshold("swap_high", d.Swap.Percent, "%", 50, 80))
	}
	return out, nil
}

// ── CPU ──

type cpuTimes struct{ idle, total uint64 }

// readCPU returns the aggregate line first, then one entry per core.
func readCPU() []cpuTimes {
	b, err := hostfs.ReadFile("/proc/stat")
	if err != nil {
		return nil
	}
	var out []cpuTimes
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "cpu") {
			if out != nil {
				break
			}
			continue
		}
		f := strings.Fields(line)
		if len(f) < 5 || (f[0] != "cpu" && out == nil) {
			continue
		}
		var v [10]uint64
		for i := 1; i < len(f) && i <= 10; i++ {
			v[i-1], _ = strconv.ParseUint(f[i], 10, 64)
		}
		// user nice system idle iowait irq softirq steal guest guest_nice.
		// iowait is idle time; guest time is already inside user/nice.
		idle := v[3] + v[4]
		total := v[0] + v[1] + v[2] + v[3] + v[4] + v[5] + v[6] + v[7]
		out = append(out, cpuTimes{idle: idle, total: total})
	}
	return out
}

func busy(prev, cur cpuTimes) float64 {
	if cur.total <= prev.total {
		return 0
	}
	dt := float64(cur.total - prev.total)
	di := float64(0)
	if cur.idle > prev.idle {
		di = float64(cur.idle - prev.idle)
	}
	v := (dt - di) / dt * 100
	return sysx.Round(math.Min(math.Max(v, 0), 100), 1)
}

func cpuUsage(prev, cur []cpuTimes) (float64, []float64) {
	if len(cur) == 0 {
		return 0, []float64{}
	}
	agg := 0.0
	if len(prev) > 0 {
		agg = busy(prev[0], cur[0])
	}
	cores := make([]float64, 0, len(cur)-1)
	for i := 1; i < len(cur); i++ {
		if i < len(prev) {
			cores = append(cores, busy(prev[i], cur[i]))
		} else {
			cores = append(cores, 0)
		}
	}
	return agg, cores
}

func cpuModel() string {
	info := hostfs.ReadString("/proc/cpuinfo")
	for _, key := range []string{"model name", "Model", "Hardware", "cpu model", "uarch", "Processor"} {
		for _, line := range strings.Split(info, "\n") {
			k, v, ok := strings.Cut(line, ":")
			if ok && strings.TrimSpace(k) == key && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	return "unknown"
}

func cpuMHz() int {
	if v, ok := sysx.ReadNumber("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq"); ok {
		return int(math.Floor(v / 1000))
	}
	for _, line := range strings.Split(hostfs.ReadString("/proc/cpuinfo"), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(k) == "cpu MHz" {
			if f, ok := sysx.Number(v); ok {
				return int(math.Floor(f))
			}
		}
	}
	return 0
}

// ── memory, load, uptime, swap ──

func gb(bytes float64) float64 { return sysx.Round(bytes/1e9, 2) }

func memory() Memory {
	m := sysx.KeyValues("/proc/meminfo")
	total, free := m["MemTotal"]*1024, m["MemFree"]*1024
	avail, ok := m["MemAvailable"]
	avail *= 1024
	if !ok {
		avail = free + (m["Buffers"]+m["Cached"])*1024
	}
	used := total - avail
	pct := 0.0
	if total > 0 {
		pct = sysx.Round(used/total*100, 1)
	}
	return Memory{TotalGb: gb(total), UsedGb: gb(used), FreeGb: gb(free), AvailableGb: gb(avail), Percent: pct}
}

func swap() *Swap {
	m := sysx.KeyValues("/proc/meminfo")
	total, free := m["SwapTotal"]*1024, m["SwapFree"]*1024
	used := total - free
	pct := 0.0
	if total > 0 {
		pct = sysx.Round(used/total*100, 1)
	}
	return &Swap{TotalGb: gb(total), UsedGb: gb(used), Percent: pct}
}

func loadAvg() Load {
	f := strings.Fields(hostfs.ReadString("/proc/loadavg"))
	get := func(i int) float64 {
		if i < len(f) {
			if v, ok := sysx.Number(f[i]); ok {
				return sysx.Round(v, 2)
			}
		}
		return 0
	}
	return Load{Avg1: get(0), Avg5: get(1), Avg15: get(2)}
}

func uptime() int64 {
	f := strings.Fields(hostfs.ReadString("/proc/uptime"))
	if len(f) > 0 {
		if v, ok := sysx.Number(f[0]); ok {
			return int64(math.Floor(v))
		}
	}
	return 0
}

func kernel() string { return hostfs.ReadString("/proc/sys/kernel/osrelease") }

// ── disks ──

var fsTypes = map[string]bool{
	"ext4": true, "ext3": true, "ext2": true, "xfs": true, "btrfs": true, "zfs": true, "bcachefs": true,
	"f2fs": true, "tmpfs": true, "vfat": true, "exfat": true, "ntfs": true, "ntfs3": true, "fuseblk": true,
}

type mount struct{ dev, path, fstype string }

// mounts reads the host's mount table. PID 1's view is used so a sandboxed
// service (systemd PrivateTmp, ProtectSystem) reports the real mounts.
func mounts() []mount {
	b, err := hostfs.ReadFile("/proc/1/mounts")
	if err != nil {
		if b, err = hostfs.ReadFile("/proc/mounts"); err != nil {
			return nil
		}
	}
	var out []mount
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 {
			out = append(out, mount{dev: sysx.Unescape(f[0]), path: sysx.Unescape(f[1]), fstype: f[2]})
		}
	}
	return out
}

type usage struct{ total, used, avail float64 }

func statfs(path string) (usage, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(hostfs.Path(path), &st); err != nil {
		return usage{}, false
	}
	bs := float64(st.Bsize)
	return usage{
		total: float64(st.Blocks) * bs,
		used:  float64(st.Blocks-st.Bfree) * bs,
		avail: float64(st.Bavail) * bs,
	}, true
}

// percent follows df: used / (used + available to unprivileged users).
func percent(u usage) float64 {
	if u.used+u.avail <= 0 {
		return 0
	}
	return sysx.Round(u.used/(u.used+u.avail)*100, 1)
}

func disks() Disk {
	ms := mounts()
	d := Disk{Filesystems: []Filesystem{}}
	for _, m := range ms {
		if m.path == "/" {
			d.Root.Device = m.dev
			break
		}
	}
	if u, ok := statfs("/"); ok {
		d.Root.TotalGb, d.Root.UsedGb, d.Root.Percent = gb(u.total), gb(u.used), percent(u)
	}
	seen := map[string]bool{}
	for _, m := range ms {
		if !fsTypes[m.fstype] || seen[m.path] {
			continue
		}
		seen[m.path] = true
		u, ok := statfs(m.path)
		if !ok || gb(u.total) <= 0 {
			continue
		}
		d.Filesystems = append(d.Filesystems, Filesystem{Mount: m.path, Device: m.dev, TotalGb: gb(u.total), UsedGb: gb(u.used), Percent: percent(u)})
	}
	return d
}

// ── network ──

type netTotals struct{ rx, tx uint64 }

// readNet sums traffic. Physical NICs are counted when there are any, so a
// Proxmox bridge and its port (or a VPN and the NIC carrying it) aren't
// counted twice; otherwise (containers, some VMs) every non-virtual
// interface is summed.
func readNet() netTotals {
	b, err := hostfs.ReadFile("/proc/net/dev")
	if err != nil {
		return netTotals{}
	}
	var all, phys netTotals
	physical := false
	for _, line := range strings.Split(string(b), "\n") {
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if sysx.Virtual(name) {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(f[0], 10, 64)
		tx, _ := strconv.ParseUint(f[8], 10, 64)
		all.rx += rx
		all.tx += tx
		if _, err := os.Stat("/sys/class/net/" + name + "/device"); err == nil {
			physical = true
			phys.rx += rx
			phys.tx += tx
		}
	}
	if physical {
		return phys
	}
	return all
}

// rate is Mbit/s between two counter readings; a counter reset gives 0.
func rate(prev, cur uint64, seconds float64) float64 {
	if prev == 0 || cur < prev {
		return 0
	}
	return sysx.Round(float64(cur-prev)*8/seconds/1e6, 1)
}

func interfaces() []Interface {
	out := []Interface{}
	for _, it := range sysx.Interfaces() {
		if it.Name == "lo" || it.Name == "docker0" || strings.HasPrefix(it.Name, "veth") {
			continue
		}
		ip := ""
		if n := len(it.IPv4); n > 0 {
			ip = it.IPv4[n-1]
		}
		speed := 0
		if v, ok := sysx.Number(readSys("/sys/class/net/" + it.Name + "/speed")); ok && v > 0 {
			speed = int(v)
		}
		out = append(out, Interface{Name: it.Name, IP: ip, MAC: it.MAC, Speed: speed})
	}
	return out
}

func readSys(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// ── processes, users, services ──

func pids() []string {
	var out []string
	for _, n := range sysx.ReadDirNames("/proc") {
		if n != "" && n[0] >= '0' && n[0] <= '9' {
			if _, err := strconv.Atoi(n); err == nil {
				out = append(out, n)
			}
		}
	}
	return out
}

// loggedInUsers counts USER_PROCESS records in utmp (what `who` prints).
func loggedInUsers() int {
	b, err := hostfs.ReadFile("/run/utmp")
	if err != nil {
		if b, err = hostfs.ReadFile("/var/run/utmp"); err != nil {
			return 0
		}
	}
	const recSize, userProcess = 384, 7
	n := 0
	for off := 0; off+recSize <= len(b); off += recSize {
		if int16(binary.LittleEndian.Uint16(b[off:])) == userProcess && b[off+44] != 0 {
			n++
		}
	}
	return n
}

// services caches the unit lists for 10 s: two systemctl calls every
// second would cost more than the rest of the collector.
func (p *Plugin) services(ctx context.Context) Services {
	p.mu.Lock()
	if p.svc != nil && time.Since(p.svcAt) < 10*time.Second {
		s := *p.svc
		p.mu.Unlock()
		return s
	}
	p.mu.Unlock()
	s := listServices(ctx)
	p.mu.Lock()
	p.svc, p.svcAt = &s, time.Now()
	p.mu.Unlock()
	return s
}

func listServices(ctx context.Context) Services {
	s := Services{Running: []string{}}
	if _, err := os.Stat("/run/systemd/system"); err == nil && sysx.Has("systemctl") {
		list := func(state string) []string {
			res := sysx.Run(ctx, 5*time.Second, "systemctl", "list-units", "--type=service", "--state="+state, "--no-legend", "--no-pager", "--plain")
			if !res.OK() {
				return nil
			}
			var names []string
			for _, line := range strings.Split(res.Stdout, "\n") {
				if f := strings.Fields(line); len(f) > 0 {
					names = append(names, f[0])
				}
			}
			return names
		}
		running := list("running")
		s.RunningCount = len(running)
		s.FailedCount = len(list("failed"))
		if len(running) > 50 {
			running = running[:50]
		}
		if running != nil {
			s.Running = running
		}
		return s
	}
	if sysx.Has("rc-status") { // OpenRC
		res := sysx.Run(ctx, 5*time.Second, "rc-status", "--servicelist")
		for _, line := range strings.Split(res.Stdout, "\n") {
			f := strings.Fields(line)
			if len(f) == 0 {
				continue
			}
			switch {
			case strings.Contains(line, "started"):
				s.RunningCount++
				if len(s.Running) < 50 {
					s.Running = append(s.Running, f[0])
				}
			case strings.Contains(line, "crashed"):
				s.FailedCount++
			}
		}
	}
	return s
}

// ── system tags ──

var tempLine = regexp.MustCompile(`(?m)[+-]?\d+(\.\d+)?\s*°?C\b|^Adapter\b`)

func processNames() map[string]bool {
	out := map[string]bool{}
	for _, pid := range pids() {
		if c := hostfs.ReadString("/proc/" + pid + "/comm"); c != "" {
			out[c] = true
		}
	}
	return out
}

func anyOf(names map[string]bool, keys ...string) bool {
	for _, k := range keys {
		if names[k] {
			return true
		}
	}
	return false
}

func installed(bins ...string) bool {
	for _, b := range bins {
		if sysx.Has(b) {
			return true
		}
	}
	return false
}

func (p *Plugin) systemTags(ctx context.Context) Tags {
	p.mu.Lock()
	if p.tags != nil && time.Since(p.tagsAt) < 30*time.Second {
		t := *p.tags
		p.mu.Unlock()
		return t
	}
	p.mu.Unlock()

	procs := processNames()
	tag := func(bins []string, comms ...string) Tag {
		t := Tag{Installed: installed(bins...)}
		t.Running = t.Installed && anyOf(procs, comms...)
		return t
	}
	t := Tags{
		Dbus:           tag([]string{"dbus-daemon", "dbus-broker"}, "dbus-daemon", "dbus-broker"),
		Docker:         tag([]string{"docker", "dockerd"}, "dockerd"),
		SSH:            tag([]string{"sshd", "ssh"}, "sshd"),
		Containerd:     tag([]string{"containerd"}, "containerd"),
		NetworkManager: tag([]string{"NetworkManager"}, "NetworkManager", "networkmanager"),
	}
	t.LmSensors.Installed = installed("sensors")
	if t.LmSensors.Installed {
		res := sysx.Run(ctx, 5*time.Second, "sensors", "-A")
		t.LmSensors.Running = res.Err == nil && tempLine.MatchString(res.Stdout)
	}
	p.mu.Lock()
	p.tags, p.tagsAt = &t, time.Now()
	p.mu.Unlock()
	return t
}

// ── packages ──

func pkgManager() string {
	switch {
	case hostfs.Exists("/var/lib/dpkg/status"):
		return "dpkg"
	case sysx.Has("rpm") && (hostfs.Exists("/var/lib/rpm") || hostfs.Exists("/usr/lib/sysimage/rpm")):
		return "rpm"
	case hostfs.Exists("/var/lib/pacman/local"):
		return "pacman"
	case hostfs.Exists("/lib/apk/db/installed"):
		return "apk"
	}
	return ""
}

// packageCount returns the cached count and refreshes it in the background
// when older than 5 minutes: `rpm -qa` alone can take seconds, which must
// not hold up a 1-second CPU collector. ok is false until the first count.
func (p *Plugin) packageCount() (n int, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.pkgBusy && (p.pkgAt.IsZero() || time.Since(p.pkgAt) >= 5*time.Minute) {
		p.pkgBusy = true
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			n := countPackages(ctx)
			p.mu.Lock()
			p.pkgCount, p.pkgAt, p.pkgBusy = n, time.Now(), false
			p.mu.Unlock()
		}()
	}
	return p.pkgCount, !p.pkgAt.IsZero()
}

func countPackages(ctx context.Context) int {
	n := 0
	switch pkgManager() {
	case "dpkg":
		status := hostfs.ReadString("/var/lib/dpkg/status")
		n = strings.Count(status, "\nStatus: install ok installed")
		if strings.HasPrefix(status, "Status: install ok installed") {
			n++
		}
	case "rpm":
		// Skipping digest and signature checks makes this ~4x faster.
		res := sysx.Run(ctx, 50*time.Second, "rpm", "-qa", "--nodigest", "--nosignature", "--qf", "x\n")
		if res.OK() {
			n = strings.Count(res.Stdout, "\n")
		}
	case "pacman":
		for _, e := range sysx.ReadDirNames("/var/lib/pacman/local") {
			if e != "ALPM_DB_VERSION" {
				n++
			}
		}
	case "apk":
		for _, line := range strings.Split(hostfs.ReadString("/lib/apk/db/installed"), "\n") {
			if strings.HasPrefix(line, "P:") {
				n++
			}
		}
	}
	return n
}
