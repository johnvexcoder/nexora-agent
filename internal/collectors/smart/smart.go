// Package smart collects drive health with smartctl's JSON output. Output
// keys match the Node.js agent's smart plugin.
package smart

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/hostfs"
	"github.com/johnvexcoder/nexora-agent/internal/plugin"
	"github.com/johnvexcoder/nexora-agent/internal/protocol"
	"github.com/johnvexcoder/nexora-agent/internal/sysx"
)

// Drive is one entry of data.drives.
type Drive struct {
	Device         string   `json:"device"`
	Model          string   `json:"model"`
	Serial         string   `json:"serial"`
	Health         string   `json:"health"`
	TemperatureC   *float64 `json:"temperatureC"`
	PowerOnHours   *float64 `json:"powerOnHours"`
	PercentageUsed *float64 `json:"percentageUsed"`
	AvailableSpare *float64 `json:"availableSpare"`
	CapacityBytes  float64  `json:"capacityBytes"`
	InterfaceType  string   `json:"interfaceType"`
	SmartErrors    float64  `json:"smartErrors"`
	Warnings       []string `json:"warnings"`
}

// Data is the smart plugin payload.
type Data struct {
	Drives       []Drive `json:"drives"`
	DriveCount   int     `json:"driveCount"`
	HealthyCount int     `json:"healthyCount"`
	FailingCount int     `json:"failingCount"`
}

// Plugin is the SMART collector.
type Plugin struct {
	plugin.Base
	states *plugin.States

	mu    sync.Mutex
	known map[string]Drive // last good reading, reused while a disk sleeps
	last  *Data

	run    func(ctx context.Context, args ...string) sysx.Result
	drives func() []string
}

// New returns the collector.
func New() *Plugin {
	return &Plugin{
		states: plugin.NewStates(plugin.Smart),
		known:  map[string]Drive{},
		run: func(ctx context.Context, args ...string) sysx.Result {
			return sysx.Run(ctx, 15*time.Second, "smartctl", args...)
		},
		drives: Drives,
	}
}

func (p *Plugin) Meta() plugin.Meta {
	return plugin.Meta{
		ID: plugin.Smart, Name: "SMART", Description: "Drive health", Version: "3.0.0",
		Capabilities: []string{"disk_health"},
		PollEvery:    5 * time.Minute, EventEvery: time.Minute,
	}
}

func (p *Plugin) Detect(context.Context) bool {
	return sysx.Has("smartctl") && len(p.drives()) > 0
}

func (p *Plugin) Probe(ctx context.Context) []string {
	for _, dev := range p.drives() {
		res := p.run(ctx, "-n", "standby", "-i", "-j", dev)
		var d struct {
			SmartSupport struct {
				Available bool `json:"available"`
			} `json:"smart_support"`
			Smartctl struct {
				ExitStatus int `json:"exit_status"`
			} `json:"smartctl"`
		}
		if json.Unmarshal([]byte(res.Stdout), &d) == nil && d.Smartctl.ExitStatus&0x3 == 0 && d.SmartSupport.Available {
			return []string{"disk_health"}
		}
	}
	return []string{}
}

var safeDevice = regexp.MustCompile(`^/dev/[A-Za-z0-9._-]+$`)

// Drives lists whole physical disks from /sys/block: no partitions, loop,
// RAM, zram, network block, device-mapper, md, optical, floppy or SD cards.
func Drives() []string {
	var out []string
	for _, name := range sysx.ReadDirNames("/sys/block") {
		skip := false
		for _, pre := range []string{"loop", "ram", "zram", "nbd", "dm-", "md", "sr", "fd", "mmcblk", "zd", "rbd", "drbd"} {
			if strings.HasPrefix(name, pre) {
				skip = true
				break
			}
		}
		if skip || !hostfs.Exists("/sys/block/"+name+"/device") {
			continue
		}
		dev := "/dev/" + name
		if safeDevice.MatchString(dev) {
			out = append(out, dev)
		}
	}
	return out
}

func (p *Plugin) Collect(ctx context.Context) (any, error) {
	d := &Data{Drives: []Drive{}}
	for _, dev := range p.drives() {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		drive, ok := p.read(ctx, dev)
		if !ok {
			continue
		}
		d.Drives = append(d.Drives, drive)
		switch drive.Health {
		case "PASSED", "OK":
			d.HealthyCount++
		case "FAILED":
			d.FailingCount++
		}
	}
	d.DriveCount = len(d.Drives)
	p.mu.Lock()
	p.last = d
	p.mu.Unlock()
	return d, nil
}

func (p *Plugin) read(ctx context.Context, dev string) (Drive, bool) {
	if !safeDevice.MatchString(dev) {
		return Drive{}, false
	}
	res := p.run(ctx, "-n", "standby", "-a", "-j", dev)
	drive, status, ok := Parse(dev, []byte(res.Stdout))
	p.mu.Lock()
	defer p.mu.Unlock()
	if !ok {
		// A sleeping disk (or a transient error) keeps its last reading.
		prev, had := p.known[dev]
		return prev, had && (status&0x2 != 0 || res.Err != nil || res.ExitCode == 2)
	}
	p.known[dev] = drive
	return drive, true
}

type attr struct {
	ID    int `json:"id"`
	Value int `json:"value"`
	Raw   struct {
		Value  float64 `json:"value"`
		String string  `json:"string"`
	} `json:"raw"`
}

type report struct {
	Smartctl struct {
		ExitStatus int `json:"exit_status"`
	} `json:"smartctl"`
	Device struct {
		Type     string `json:"type"`
		Protocol string `json:"protocol"`
	} `json:"device"`
	ModelName     string `json:"model_name"`
	ModelFamily   string `json:"model_family"`
	ScsiModelName string `json:"scsi_model_name"`
	SerialNumber  string `json:"serial_number"`
	UserCapacity  struct {
		Bytes float64 `json:"bytes"`
	} `json:"user_capacity"`
	SmartStatus *struct {
		Passed *bool `json:"passed"`
	} `json:"smart_status"`
	Temperature *struct {
		Current *float64 `json:"current"`
	} `json:"temperature"`
	PowerOnTime *struct {
		Hours *float64 `json:"hours"`
	} `json:"power_on_time"`
	NVMe *struct {
		CriticalWarning *int     `json:"critical_warning"`
		Temperature     *float64 `json:"temperature"`
		AvailableSpare  *float64 `json:"available_spare"`
		PercentageUsed  *float64 `json:"percentage_used"`
		PowerOnHours    *float64 `json:"power_on_hours"`
		MediaErrors     *float64 `json:"media_errors"`
	} `json:"nvme_smart_health_information_log"`
	ATAAttributes *struct {
		Table []attr `json:"table"`
	} `json:"ata_smart_attributes"`
	ATAErrorLog *struct {
		Summary struct {
			Count float64 `json:"count"`
		} `json:"summary"`
	} `json:"ata_smart_error_log"`
}

// Parse turns `smartctl -a -j` output into a Drive. smartctl's exit status
// is a bitmask that is non-zero for failing disks too, so the JSON is used
// whatever the status; only "couldn't talk to the device" (bits 0-1)
// without identity data counts as no reading.
func Parse(dev string, out []byte) (Drive, int, bool) {
	var r report
	if len(out) == 0 || json.Unmarshal(out, &r) != nil {
		return Drive{}, 0, false
	}
	status := r.Smartctl.ExitStatus
	model := first(r.ModelName, r.ModelFamily, r.ScsiModelName)
	if r.SmartStatus == nil && model == "" {
		return Drive{}, status, false
	}
	if model == "" {
		model = "unknown"
	}
	d := Drive{
		Device: dev, Model: model, Serial: r.SerialNumber, Health: "UNKNOWN",
		CapacityBytes: r.UserCapacity.Bytes, InterfaceType: first(r.Device.Protocol, r.Device.Type),
		Warnings: []string{},
	}
	if r.SmartStatus != nil && r.SmartStatus.Passed != nil {
		if *r.SmartStatus.Passed {
			d.Health = "PASSED"
		} else {
			d.Health = "FAILED"
			d.Warnings = append(d.Warnings, "SMART overall health check failed")
		}
	}
	if r.Temperature != nil && r.Temperature.Current != nil {
		d.TemperatureC = sysx.RoundPtr(r.Temperature.Current, 1)
	}
	if r.PowerOnTime != nil && r.PowerOnTime.Hours != nil {
		d.PowerOnHours = sysx.F(*r.PowerOnTime.Hours)
	}
	if n := r.NVMe; n != nil {
		if d.TemperatureC == nil && n.Temperature != nil {
			d.TemperatureC = sysx.RoundPtr(n.Temperature, 1)
		}
		if d.PowerOnHours == nil && n.PowerOnHours != nil {
			d.PowerOnHours = sysx.F(*n.PowerOnHours)
		}
		if n.PercentageUsed != nil {
			d.PercentageUsed = sysx.F(*n.PercentageUsed)
		}
		if n.AvailableSpare != nil {
			d.AvailableSpare = sysx.F(*n.AvailableSpare)
		}
		if n.MediaErrors != nil {
			d.SmartErrors = *n.MediaErrors
			if *n.MediaErrors > 0 {
				d.Warnings = append(d.Warnings, fmt.Sprintf("Media errors: %s", plugin.Num(*n.MediaErrors)))
			}
		}
		if n.CriticalWarning != nil && *n.CriticalWarning != 0 {
			d.Warnings = append(d.Warnings, fmt.Sprintf("NVMe critical warning flags: 0x%02x", *n.CriticalWarning))
		}
	}
	if r.ATAErrorLog != nil {
		d.SmartErrors = r.ATAErrorLog.Summary.Count
	}
	if r.ATAAttributes != nil {
		for _, a := range r.ATAAttributes.Table {
			switch a.ID {
			case 194, 190:
				if d.TemperatureC == nil {
					// The low byte holds the current temperature; higher
					// bytes often pack min/max.
					d.TemperatureC = sysx.F(float64(int64(a.Raw.Value) & 0xff))
				}
			case 9:
				if d.PowerOnHours == nil {
					d.PowerOnHours = sysx.F(float64(int64(a.Raw.Value) & 0xffffffff))
				}
			case 177, 231, 233:
				// Normalised wear indicators where 100 = new.
				if d.PercentageUsed == nil && a.Value > 0 && a.Value <= 100 {
					d.PercentageUsed = sysx.F(float64(100 - a.Value))
				}
			case 5:
				if a.Raw.Value > 0 {
					d.Warnings = append(d.Warnings, fmt.Sprintf("Reallocated sectors: %s", plugin.Num(a.Raw.Value)))
				}
			case 197:
				if a.Raw.Value > 0 {
					d.Warnings = append(d.Warnings, fmt.Sprintf("Pending sectors: %s", plugin.Num(a.Raw.Value)))
				}
			case 198:
				if a.Raw.Value > 0 {
					d.Warnings = append(d.Warnings, fmt.Sprintf("Offline uncorrectable sectors: %s", plugin.Num(a.Raw.Value)))
				}
			}
		}
	}
	return d, status, true
}

func (p *Plugin) CheckEvents(context.Context) ([]protocol.Event, error) {
	p.mu.Lock()
	d := p.last
	p.mu.Unlock()
	if d == nil {
		return nil, nil
	}
	var out []protocol.Event
	for _, dr := range d.Drives {
		sev := "critical"
		if dr.Health == "PASSED" || dr.Health == "OK" {
			sev = "info"
		}
		out = plugin.Collect(out, p.states.Observe(dr.Device, dr.Health, sev, fmt.Sprintf("Drive %s health: %s", dr.Device, dr.Health)))
		if dr.TemperatureC != nil {
			t := *dr.TemperatureC
			state, s := "normal", "info"
			switch {
			case t > 55:
				state, s = "high", "critical"
			case t > 45:
				state, s = "warm", "warning"
			}
			out = plugin.Collect(out, p.states.Observe(dr.Device+":temp", state, s, fmt.Sprintf("Drive %s temperature: %s°C", dr.Device, plugin.Num(t))))
		}
		if dr.AvailableSpare != nil {
			state, s := "ok", "info"
			if *dr.AvailableSpare < 10 {
				state, s = "low", "critical"
			}
			out = plugin.Collect(out, p.states.Observe(dr.Device+":spare", state, s, fmt.Sprintf("Drive %s available spare: %s%%", dr.Device, plugin.Num(*dr.AvailableSpare))))
		}
	}
	return out, nil
}

func first(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
