// Package proxmox collects Proxmox VE node telemetry the PVE API doesn't
// expose well: node status, temperatures, fans, hardware inventory, UPS,
// ZFS and Ceph health. Output keys match the Node.js agent's proxmox plugin.
package proxmox

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/collectors/sensors"
	"github.com/johnvexcoder/nexora-agent/internal/hostfs"
	"github.com/johnvexcoder/nexora-agent/internal/plugin"
	"github.com/johnvexcoder/nexora-agent/internal/protocol"
	"github.com/johnvexcoder/nexora-agent/internal/sysx"
)

type Node struct {
	Name        string    `json:"name"`
	Status      string    `json:"status"`
	CPUPercent  float64   `json:"cpuPercent"`
	CPUCores    int       `json:"cpuCores"`
	CPUSockets  int       `json:"cpuSockets"`
	CPUModel    string    `json:"cpuModel"`
	MemTotalGb  float64   `json:"memTotalGb"`
	MemUsedGb   float64   `json:"memUsedGb"`
	SwapTotalGb float64   `json:"swapTotalGb"`
	SwapUsedGb  float64   `json:"swapUsedGb"`
	DiskTotalGb float64   `json:"diskTotalGb"`
	DiskUsedGb  float64   `json:"diskUsedGb"`
	Uptime      int64     `json:"uptime"`
	Loadavg     []float64 `json:"loadavg"`
	Kversion    string    `json:"kversion"`
	Pveversion  string    `json:"pveversion"`
}

type Temp struct {
	Label  string  `json:"label"`
	ValueC float64 `json:"valueC"`
}

type Fan struct {
	Label string  `json:"label"`
	RPM   float64 `json:"rpm"`
}

type Hardware struct {
	Manufacturer string `json:"manufacturer"`
	Product      string `json:"product"`
	BiosVersion  string `json:"biosVersion"`
	BiosDate     string `json:"biosDate"`
	SysVendor    string `json:"sysVendor"`
	ProductName  string `json:"productName"`
	Serial       string `json:"serial"`
	ChassisType  string `json:"chassisType"`
	CPUModel     string `json:"cpuModel"`
}

type UPS struct {
	Connected      bool    `json:"connected"`
	Model          string  `json:"model"`
	Status         string  `json:"status"`
	BatteryPercent float64 `json:"batteryPercent"`
	LoadPercent    float64 `json:"loadPercent"`
	RuntimeSec     float64 `json:"runtimeSec"`
}

type Pool struct {
	Name            string  `json:"name"`
	SizeGb          float64 `json:"sizeGb"`
	UsedGb          float64 `json:"usedGb"`
	Health          string  `json:"health"`
	FragPercent     float64 `json:"fragPercent"`
	Errors          int     `json:"errors"`
	CapacityPercent float64 `json:"capacityPercent"`
}

type Ceph struct {
	Active   bool   `json:"active"`
	Health   string `json:"health"`
	OSDCount int    `json:"osdCount"`
	PGStatus string `json:"pgStatus"`
}

type sample struct {
	temps []Temp
	cpu   *float64
	fans  []Fan
	ups   UPS
	zfs   []Pool
	ceph  *Ceph
}

// Plugin is the Proxmox collector.
type Plugin struct {
	plugin.Base
	states          *plugin.States
	hasZfs, hasCeph bool

	mu   sync.Mutex
	last *sample
}

// New returns the collector.
func New() *Plugin { return &Plugin{states: plugin.NewStates(plugin.Proxmox)} }

func (p *Plugin) Meta() plugin.Meta {
	return plugin.Meta{
		ID: plugin.Proxmox, Name: "Proxmox VE", Description: "Node status, temperatures, fans, hardware, UPS, ZFS and Ceph", Version: "3.0.0",
		Capabilities: []string{"node_telemetry", "node_events", "hardware_inventory", "zfs_health", "ceph_health"},
		PollEvery:    10 * time.Second, EventEvery: 15 * time.Second,
	}
}

func (p *Plugin) Detect(context.Context) bool {
	return exists("/etc/pve") || exists("/usr/bin/pveversion") || sysx.Has("pvesh")
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil || hostfs.Exists(path)
}

func run(ctx context.Context, name string, args ...string) sysx.Result {
	return sysx.Run(ctx, 10*time.Second, name, args...)
}

func (p *Plugin) Probe(ctx context.Context) []string {
	caps := []string{"node_telemetry", "node_events", "hardware_inventory"}
	if sysx.Has("zpool") {
		if res := run(ctx, "zpool", "list", "-H", "-o", "name"); res.OK() && res.Stdout != "" {
			p.hasZfs = true
			caps = append(caps, "zfs_health")
		}
	}
	if sysx.Has("ceph") && exists("/etc/ceph/ceph.conf") {
		if res := run(ctx, "ceph", "status", "--format", "json"); res.OK() && res.Stdout != "" {
			p.hasCeph = true
			caps = append(caps, "ceph_health")
		}
	}
	return caps
}

func (p *Plugin) Collect(ctx context.Context) (any, error) {
	s := &sample{fans: fans(), ups: ups(ctx)}
	s.temps, s.cpu = temperatures()
	var out sysx.Object
	// `node` is left out when pvesh can't answer (e.g. not running as
	// root): the Core treats an empty node as uptime 0.
	if n := nodeStatus(ctx); n != nil {
		out.Set("node", n)
	}
	out.Set("temperatures", s.temps)
	out.Set("cpuTempC", s.cpu)
	out.Set("fans", s.fans)
	out.Set("hardware", hardware())
	out.Set("ups", s.ups)
	if p.hasZfs {
		s.zfs = pools(ctx)
		out.Set("zfs", s.zfs)
	}
	if p.hasCeph {
		s.ceph = ceph(ctx)
		out.Set("ceph", s.ceph)
	}
	p.mu.Lock()
	p.last = s
	p.mu.Unlock()
	return out, nil
}

var nodeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$`)

func nodeStatus(ctx context.Context) *Node {
	if !sysx.Has("pvesh") {
		return nil
	}
	hn, _ := os.Hostname()
	name, _, _ := strings.Cut(hn, ".")
	if !nodeName.MatchString(name) {
		return nil
	}
	res := run(ctx, "pvesh", "get", "/nodes/"+name+"/status", "--output-format", "json")
	if !res.OK() {
		return nil
	}
	var st struct {
		CPU     float64 `json:"cpu"`
		CPUInfo struct {
			Cores   int    `json:"cores"`
			Sockets int    `json:"sockets"`
			Model   string `json:"model"`
		} `json:"cpuinfo"`
		Memory     struct{ Total, Used float64 } `json:"memory"`
		Swap       struct{ Total, Used float64 } `json:"swap"`
		RootFS     struct{ Total, Used float64 } `json:"rootfs"`
		Uptime     float64                       `json:"uptime"`
		Loadavg    []any                         `json:"loadavg"`
		Kversion   string                        `json:"kversion"`
		Pveversion string                        `json:"pveversion"`
	}
	if json.Unmarshal([]byte(res.Stdout), &st) != nil {
		return nil
	}
	gb := func(b float64) float64 { return sysx.Round(b/1e9, 2) }
	load := []float64{0, 0, 0}
	for i := 0; i < len(st.Loadavg) && i < 3; i++ {
		switch v := st.Loadavg[i].(type) {
		case float64:
			load[i] = v
		case string:
			load[i], _ = strconv.ParseFloat(v, 64)
		}
	}
	return &Node{
		Name: name, Status: "online",
		CPUPercent: sysx.Round(st.CPU*100, 1), CPUCores: st.CPUInfo.Cores, CPUSockets: st.CPUInfo.Sockets, CPUModel: st.CPUInfo.Model,
		MemTotalGb: gb(st.Memory.Total), MemUsedGb: gb(st.Memory.Used),
		SwapTotalGb: gb(st.Swap.Total), SwapUsedGb: gb(st.Swap.Used),
		DiskTotalGb: gb(st.RootFS.Total), DiskUsedGb: gb(st.RootFS.Used),
		Uptime: int64(st.Uptime), Loadavg: load, Kversion: st.Kversion, Pveversion: st.Pveversion,
	}
}

// temperatures returns thermal zones and hwmon readings as {label, valueC},
// with labels "<chip>/<sensor>" for hwmon, plus the CPU temperature.
func temperatures() ([]Temp, *float64) {
	temps := []Temp{}
	var readings []sensors.Reading
	for _, z := range sysx.ReadDirNames("/sys/class/thermal") {
		if !strings.HasPrefix(z, "thermal_zone") {
			continue
		}
		v, ok := sysx.ReadNumber("/sys/class/thermal/" + z + "/temp")
		if !ok {
			continue
		}
		label := hostfs.ReadString("/sys/class/thermal/" + z + "/type")
		if label == "" {
			label = z
		}
		c := sysx.Round(v/1000, 1)
		temps = append(temps, Temp{label, c})
		readings = append(readings, sensors.Reading{Chip: "sysfs", Sensor: label, Value: c})
	}
	for _, h := range sysx.ReadDirNames("/sys/class/hwmon") {
		dir := "/sys/class/hwmon/" + h + "/"
		chip := hostfs.ReadString(dir + "name")
		if chip == "" {
			chip = h
		}
		for i := 1; i <= 20; i++ {
			id := "temp" + strconv.Itoa(i)
			v, ok := sysx.ReadNumber(dir + id + "_input")
			if !ok {
				continue
			}
			label := hostfs.ReadString(dir + id + "_label")
			if label == "" {
				label = id
			}
			c := sysx.Round(v/1000, 1)
			temps = append(temps, Temp{chip + "/" + label, c})
			readings = append(readings, sensors.Reading{Chip: chip, Sensor: label, Value: c})
		}
	}
	return temps, sensors.CPUTemp(readings)
}

func fans() []Fan {
	out := []Fan{}
	for _, h := range sysx.ReadDirNames("/sys/class/hwmon") {
		dir := "/sys/class/hwmon/" + h + "/"
		chip := hostfs.ReadString(dir + "name")
		if chip == "" {
			chip = h
		}
		for i := 1; i <= 10; i++ {
			id := "fan" + strconv.Itoa(i)
			v, ok := sysx.ReadNumber(dir + id + "_input")
			if !ok {
				continue
			}
			label := hostfs.ReadString(dir + id + "_label")
			if label == "" {
				label = id
			}
			out = append(out, Fan{chip + "/" + label, sysx.Round(v, 0)})
		}
	}
	return out
}

func hardware() Hardware {
	r := func(f string) string { return hostfs.ReadString("/sys/class/dmi/id/" + f) }
	model := ""
	for _, line := range strings.Split(hostfs.ReadString("/proc/cpuinfo"), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(k) == "model name" {
			model = strings.TrimSpace(v)
			break
		}
	}
	return Hardware{
		Manufacturer: r("board_vendor"), Product: r("board_name"), BiosVersion: r("bios_version"), BiosDate: r("bios_date"),
		SysVendor: r("sys_vendor"), ProductName: r("product_name"), Serial: r("product_serial"), ChassisType: r("chassis_type"),
		CPUModel: model,
	}
}

var upsName = regexp.MustCompile(`^[A-Za-z0-9_.:@-]+$`)

// ups reads the first NUT UPS with one `upsc <ups>` call.
func ups(ctx context.Context) UPS {
	if !sysx.Has("upsc") {
		return UPS{}
	}
	list := run(ctx, "upsc", "-l")
	dev := strings.TrimSpace(strings.SplitN(list.Stdout, "\n", 2)[0])
	if !list.OK() || !upsName.MatchString(dev) {
		return UPS{}
	}
	res := run(ctx, "upsc", dev)
	if !res.OK() {
		return UPS{}
	}
	return ParseUPS(res.Stdout)
}

// ParseUPS reads `upsc <ups>` output.
func ParseUPS(out string) UPS {
	vals := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			vals[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	num := func(k string) float64 { v, _ := sysx.Number(vals[k]); return v }
	model := vals["device.model"]
	if model == "" {
		model = vals["ups.model"]
	}
	return UPS{Connected: true, Model: model, Status: vals["ups.status"], BatteryPercent: num("battery.charge"), LoadPercent: num("ups.load"), RuntimeSec: num("battery.runtime")}
}

var (
	poolName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]*$`)
	dataErrors = regexp.MustCompile(`errors:\s+(\d+) data errors`)
)

// pools lists ZFS pools with explicit columns, so the parse doesn't depend
// on the OpenZFS version's default column layout.
func pools(ctx context.Context) []Pool {
	out := []Pool{}
	res := run(ctx, "zpool", "list", "-Hp", "-o", "name,size,alloc,frag,cap,health")
	if !res.OK() {
		return out
	}
	out = ParseZpoolList(res.Stdout)
	for i := range out {
		if st := run(ctx, "zpool", "status", out[i].Name); st.Stdout != "" {
			out[i].Errors = ParseZpoolErrors(st.Stdout)
		}
	}
	return out
}

// ParseZpoolList reads `zpool list -Hp -o name,size,alloc,frag,cap,health`.
func ParseZpoolList(text string) []Pool {
	out := []Pool{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Split(line, "\t")
		if len(f) < 6 || !poolName.MatchString(f[0]) {
			continue
		}
		size, _ := sysx.Number(f[1])
		alloc, _ := sysx.Number(f[2])
		frag, _ := sysx.Number(strings.TrimSuffix(f[3], "%"))
		capacity, _ := sysx.Number(strings.TrimSuffix(f[4], "%"))
		out = append(out, Pool{Name: f[0], SizeGb: sysx.Round(size/1e9, 2), UsedGb: sysx.Round(alloc/1e9, 2), Health: f[5], FragPercent: frag, CapacityPercent: capacity})
	}
	return out
}

// ParseZpoolErrors adds the "N data errors" line of `zpool status` to the
// READ/WRITE/CKSUM counters of every vdev and device row (the pool's own
// row is skipped so its counters aren't counted twice).
func ParseZpoolErrors(status string) int {
	n := 0
	if m := dataErrors.FindStringSubmatch(status); m != nil {
		n, _ = strconv.Atoi(m[1])
	}
	rows := -1 // -1: before the config table
	for _, line := range strings.Split(status, "\n") {
		f := strings.Fields(line)
		switch {
		case rows < 0:
			if len(f) >= 5 && f[0] == "NAME" && f[1] == "STATE" {
				rows = 0
			}
			continue
		case len(f) == 0:
			return n // end of the table
		}
		rows++
		if rows == 1 || len(f) < 5 {
			continue
		}
		for _, c := range f[2:5] {
			if v, err := strconv.Atoi(c); err == nil {
				n += v
			}
		}
	}
	return n
}

func ceph(ctx context.Context) *Ceph {
	return ParseCeph(run(ctx, "ceph", "status", "--format", "json").Stdout)
}

// ParseCeph reads `ceph status --format json`.
func ParseCeph(out string) *Ceph {
	if out == "" {
		return &Ceph{Health: "unknown", PGStatus: "unknown"}
	}
	var st struct {
		Health struct {
			Status string `json:"status"`
		} `json:"health"`
		OSDMap struct {
			NumOSDs int `json:"num_osds"`
			Nested  *struct {
				NumOSDs int `json:"num_osds"`
			} `json:"osdmap"`
		} `json:"osdmap"`
		PGMap struct {
			ByState []struct {
				Name  string `json:"state_name"`
				Count int    `json:"count"`
			} `json:"pgs_by_state"`
		} `json:"pgmap"`
	}
	if json.Unmarshal([]byte(out), &st) != nil {
		return &Ceph{Health: "parse_error", PGStatus: "unknown"}
	}
	c := &Ceph{Active: true, Health: st.Health.Status, OSDCount: st.OSDMap.NumOSDs, PGStatus: "unknown"}
	if c.Health == "" {
		c.Health = "unknown"
	}
	if c.OSDCount == 0 && st.OSDMap.Nested != nil {
		c.OSDCount = st.OSDMap.Nested.NumOSDs
	}
	if len(st.PGMap.ByState) > 0 {
		sort.SliceStable(st.PGMap.ByState, func(i, j int) bool { return st.PGMap.ByState[i].Count > st.PGMap.ByState[j].Count })
		parts := make([]string, len(st.PGMap.ByState))
		for i, s := range st.PGMap.ByState {
			parts[i] = fmt.Sprintf("%d %s", s.Count, s.Name)
		}
		c.PGStatus = strings.Join(parts, ", ")
	}
	return c
}

// CheckEvents evaluates the latest sample. Every resource has an "OK" state
// as well as a problem state, so problems are reported when they start and
// when they clear.
func (p *Plugin) CheckEvents(context.Context) ([]protocol.Event, error) {
	p.mu.Lock()
	s := p.last
	p.mu.Unlock()
	if s == nil {
		return nil, nil
	}
	var out []protocol.Event
	if s.cpu != nil {
		t := *s.cpu
		state, sev := "normal", "info"
		switch {
		case t > 80:
			state, sev = "critical", "critical"
		case t > 70:
			state, sev = "warning", "warning"
		}
		out = plugin.Collect(out, p.states.Observe("node_cpu_temp", state, sev, fmt.Sprintf("Node CPU temperature: %s°C", plugin.Num(t))))
	}
	for _, f := range s.fans {
		if f.RPM == 0 {
			out = plugin.Collect(out, p.states.Observe("fan:"+f.Label, "stopped", "critical", fmt.Sprintf("Fan %s stopped (0 RPM)", f.Label)))
		} else {
			out = plugin.Collect(out, p.states.Observe("fan:"+f.Label, "spinning", "info", fmt.Sprintf("Fan %s spinning (%s RPM)", f.Label, plugin.Num(f.RPM))))
		}
	}
	for _, z := range s.zfs {
		sev := "info"
		if z.Health != "ONLINE" {
			sev = "critical"
		}
		out = plugin.Collect(out, p.states.Observe("zfs:"+z.Name, z.Health, sev, fmt.Sprintf("ZFS pool %s health: %s", z.Name, z.Health)))
		if z.Errors > 0 {
			out = plugin.Collect(out, p.states.Observe("zfs_errors:"+z.Name, "errors", "critical", fmt.Sprintf("ZFS pool %s has %d error(s)", z.Name, z.Errors)))
		} else {
			out = plugin.Collect(out, p.states.Observe("zfs_errors:"+z.Name, "none", "info", fmt.Sprintf("ZFS pool %s has no data errors", z.Name)))
		}
	}
	if s.ceph != nil && s.ceph.Active {
		sev := "critical"
		switch s.ceph.Health {
		case "HEALTH_OK":
			sev = "info"
		case "HEALTH_WARN":
			sev = "warning"
		}
		out = plugin.Collect(out, p.states.Observe("ceph_health", s.ceph.Health, sev, "Ceph health: "+s.ceph.Health))
	}
	if s.ups.Connected {
		if s.ups.BatteryPercent < 30 {
			out = plugin.Collect(out, p.states.Observe("ups_battery", "low", "critical", fmt.Sprintf("UPS battery low: %s%%", plugin.Num(s.ups.BatteryPercent))))
		} else {
			out = plugin.Collect(out, p.states.Observe("ups_battery", "ok", "info", fmt.Sprintf("UPS battery ok: %s%%", plugin.Num(s.ups.BatteryPercent))))
		}
		sev := "warning"
		if strings.HasPrefix(s.ups.Status, "OL") {
			sev = "info"
		}
		out = plugin.Collect(out, p.states.Observe("ups_status", s.ups.Status, sev, "UPS status: "+s.ups.Status))
	}
	return out, nil
}
