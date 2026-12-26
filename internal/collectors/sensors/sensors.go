// Package sensors collects temperatures, fan speeds and voltages from
// lm-sensors (`sensors -j`) when installed, and from sysfs hwmon/thermal
// otherwise. Output keys match the Node.js agent's sensors plugin.
package sensors

import (
	"context"
	"encoding/json"
	"math"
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

// Reading is one sensor value.
type Reading struct {
	Chip   string  `json:"chip"`
	Sensor string  `json:"sensor"`
	Value  float64 `json:"value"`
	Unit   string  `json:"unit"`
}

// Set is every reading of one sample.
type Set struct {
	Temps, Fans, Volts []Reading
}

// Plugin is the sensors collector.
type Plugin struct {
	plugin.Base
	states                   *plugin.States
	hasTemp, hasFan, hasVolt bool

	mu   sync.Mutex
	last *Set
}

// New returns the collector.
func New() *Plugin { return &Plugin{states: plugin.NewStates(plugin.Sensors)} }

func (p *Plugin) Meta() plugin.Meta {
	return plugin.Meta{
		ID: plugin.Sensors, Name: "Sensors", Description: "Temperatures, fans and voltages", Version: "3.0.0",
		Capabilities: []string{"temperature", "fan", "voltage"},
		PollEvery:    5 * time.Second, EventEvery: 10 * time.Second,
	}
}

func (p *Plugin) Detect(ctx context.Context) bool {
	if hostfs.Exists("/sys/class/thermal/thermal_zone0/temp") {
		return true
	}
	for _, h := range sysx.ReadDirNames("/sys/class/hwmon") {
		if hostfs.Exists("/sys/class/hwmon/"+h+"/temp1_input") || hostfs.Exists("/sys/class/hwmon/"+h+"/fan1_input") {
			return true
		}
	}
	s := Read(ctx)
	return len(s.Temps)+len(s.Fans)+len(s.Volts) > 0
}

func (p *Plugin) Probe(ctx context.Context) []string {
	s := Read(ctx)
	var caps []string
	if len(s.Temps) > 0 {
		p.hasTemp = true
		caps = append(caps, "temperature")
	}
	if len(s.Fans) > 0 {
		p.hasFan = true
		caps = append(caps, "fan")
	}
	if len(s.Volts) > 0 {
		p.hasVolt = true
		caps = append(caps, "voltage")
	}
	return caps
}

func (p *Plugin) Collect(ctx context.Context) (any, error) {
	s := Read(ctx)
	p.mu.Lock()
	p.last = &s
	p.mu.Unlock()

	var out sysx.Object
	if p.hasTemp {
		out.Set("temperatures", nonNil(s.Temps))
		out.Set("cpuTempC", CPUTemp(s.Temps))
		out.Set("maxTempC", MaxTemp(s.Temps))
	}
	if p.hasFan {
		out.Set("fans", nonNil(s.Fans))
		out.Set("fanCount", len(s.Fans))
	}
	if p.hasVolt {
		out.Set("voltages", nonNil(s.Volts))
	}
	if out == nil {
		out = sysx.Object{}
	}
	return out, nil
}

func (p *Plugin) CheckEvents(context.Context) ([]protocol.Event, error) {
	p.mu.Lock()
	s := p.last
	p.mu.Unlock()
	if s == nil {
		return nil, nil
	}
	var out []protocol.Event
	if t := CPUTemp(s.Temps); t != nil {
		out = plugin.Collect(out, p.states.Threshold("cpu_temp", *t, "°C", 75, 90))
	}
	if t := MaxTemp(s.Temps); t != nil {
		out = plugin.Collect(out, p.states.Threshold("max_temp", *t, "°C", 80, 95))
	}
	return out, nil
}

func nonNil(r []Reading) []Reading {
	if r == nil {
		return []Reading{}
	}
	return r
}

// Read takes one sample: lm-sensors first, sysfs for whatever it lacks.
func Read(ctx context.Context) Set {
	s := lmSensors(ctx)
	if len(s.Temps) == 0 {
		s.Temps = sysfsTemps()
	}
	if len(s.Fans) == 0 {
		s.Fans = sysfsSeries("fan", 10, 1, 0, "RPM")
	}
	if len(s.Volts) == 0 {
		s.Volts = sysfsSeries("in", 20, 1000, 3, "V")
	}
	return s
}

var (
	tempKey = regexp.MustCompile(`^temp\d+_input$`)
	fanKey  = regexp.MustCompile(`^fan\d+_input$`)
	voltKey = regexp.MustCompile(`^in\d+_input$`)
)

func lmSensors(ctx context.Context) Set {
	if !sysx.Has("sensors") {
		return Set{}
	}
	return ParseJSON(sysx.Run(ctx, 5*time.Second, "sensors", "-j").Stdout)
}

// ParseJSON reads `sensors -j` output, keeping chip and sensor order.
func ParseJSON(out string) Set {
	var s Set
	if out == "" || out == "{}" {
		return s
	}
	chips, err := sysx.DecodeOrdered([]byte(out))
	if err != nil {
		return s
	}
	for _, chip := range chips {
		sensors, err := sysx.DecodeOrdered(chip.Val)
		if err != nil {
			continue
		}
		for _, sensor := range sensors {
			values, err := sysx.DecodeOrdered(sensor.Val)
			if err != nil {
				continue // "Adapter": "ISA adapter"
			}
			label := strings.TrimSpace(sensor.Key)
			for _, kv := range values {
				var v float64
				if json.Unmarshal(kv.Val, &v) != nil {
					continue
				}
				switch {
				case tempKey.MatchString(kv.Key):
					s.Temps = append(s.Temps, Reading{chip.Key, label, sysx.Round(v, 1), "°C"})
				case fanKey.MatchString(kv.Key):
					s.Fans = append(s.Fans, Reading{chip.Key, label, math.Round(v), "RPM"})
				case voltKey.MatchString(kv.Key):
					s.Volts = append(s.Volts, Reading{chip.Key, label, sysx.Round(v, 3), "V"})
				}
			}
		}
	}
	return s
}

func sysfsTemps() []Reading {
	var out []Reading
	for _, z := range sysx.ReadDirNames("/sys/class/thermal") {
		if !strings.HasPrefix(z, "thermal_zone") {
			continue
		}
		v, ok := sysx.ReadNumber("/sys/class/thermal/" + z + "/temp")
		if !ok {
			continue
		}
		name := hostfs.ReadString("/sys/class/thermal/" + z + "/type")
		if name == "" {
			name = z
		}
		out = append(out, Reading{"sysfs", name, sysx.Round(v/1000, 1), "°C"})
	}
	return append(out, sysfsSeries("temp", 20, 1000, 1, "°C")...)
}

// sysfsSeries reads hwmon <prefix><i>_input files, scaled by div.
func sysfsSeries(prefix string, n int, div float64, decimals int, unit string) []Reading {
	var out []Reading
	for _, h := range sysx.ReadDirNames("/sys/class/hwmon") {
		dir := "/sys/class/hwmon/" + h + "/"
		chip := hostfs.ReadString(dir + "name")
		if chip == "" {
			chip = h
		}
		start := 1
		if prefix == "in" {
			start = 0
		}
		for i := start; i <= n; i++ {
			id := prefix + strconv.Itoa(i)
			v, ok := sysx.ReadNumber(dir + id + "_input")
			if !ok {
				continue
			}
			label := hostfs.ReadString(dir + id + "_label")
			if label == "" {
				label = id
			}
			val := sysx.Round(v/div, decimals)
			if decimals == 0 {
				val = math.Round(v / div)
			}
			out = append(out, Reading{chip, label, val, unit})
		}
	}
	return out
}

// CPUTemp picks the CPU package temperature: Intel coretemp "Package",
// AMD k10temp/zenpower Tctl/Tdie, ARM cpu/soc thermal zones, then any
// sensor named like a CPU, then the first reading.
func CPUTemp(temps []Reading) *float64 {
	if len(temps) == 0 {
		return nil
	}
	lower := func(s string) string { return strings.ToLower(s) }
	pick := func(match func(Reading) bool) *float64 {
		for _, t := range temps {
			if match(t) {
				v := t.Value
				return &v
			}
		}
		return nil
	}
	for _, rule := range []func(Reading) bool{
		func(t Reading) bool {
			return strings.HasPrefix(lower(t.Chip), "coretemp") && strings.Contains(lower(t.Sensor), "package")
		},
		func(t Reading) bool { return strings.HasPrefix(lower(t.Chip), "coretemp") },
		func(t Reading) bool {
			c := lower(t.Chip)
			s := lower(t.Sensor)
			return (strings.HasPrefix(c, "k10temp") || strings.HasPrefix(c, "zenpower")) && (strings.Contains(s, "tctl") || strings.Contains(s, "tdie"))
		},
		func(t Reading) bool {
			c := lower(t.Chip)
			return strings.HasPrefix(c, "k10temp") || strings.HasPrefix(c, "zenpower")
		},
		func(t Reading) bool {
			n := lower(t.Chip + " " + t.Sensor)
			return strings.Contains(n, "x86_pkg_temp") || strings.Contains(n, "cpu_thermal") || strings.Contains(n, "cpu-thermal") || strings.Contains(n, "soc_thermal") || strings.Contains(n, "soc-thermal")
		},
		func(t Reading) bool {
			s := lower(t.Sensor)
			return strings.Contains(s, "core") || strings.Contains(s, "cpu")
		},
	} {
		if v := pick(rule); v != nil {
			return v
		}
	}
	v := temps[0].Value
	return &v
}

// MaxTemp is the hottest reading, or nil without readings.
func MaxTemp(temps []Reading) *float64 {
	if len(temps) == 0 {
		return nil
	}
	m := temps[0].Value
	for _, t := range temps[1:] {
		m = math.Max(m, t.Value)
	}
	return &m
}
