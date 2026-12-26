package smart

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/johnvexcoder/nexora-agent/internal/sysx"
)

const nvmeJSON = `{
  "smartctl": {"exit_status": 0},
  "device": {"name": "/dev/nvme0", "type": "nvme", "protocol": "NVMe"},
  "model_name": "Samsung SSD 980 PRO 1TB", "serial_number": "S5GXNF0R",
  "user_capacity": {"bytes": 1000204886016},
  "smart_status": {"passed": true},
  "nvme_smart_health_information_log": {"critical_warning": 0, "temperature": 41, "available_spare": 100,
    "percentage_used": 3, "power_on_hours": 5120, "media_errors": 0},
  "temperature": {"current": 41},
  "power_on_time": {"hours": 5120}
}`

// Exit status 8 ("SMART status: failing") still carries a full report.
const ataFailingJSON = `{
  "smartctl": {"exit_status": 8},
  "device": {"name": "/dev/sda", "type": "sat", "protocol": "ATA"},
  "model_family": "Seagate Barracuda", "serial_number": "ZA123",
  "user_capacity": {"bytes": 2000398934016},
  "smart_status": {"passed": false},
  "ata_smart_attributes": {"table": [
    {"id": 5, "value": 90, "raw": {"value": 24}},
    {"id": 9, "value": 50, "raw": {"value": 43210}},
    {"id": 194, "value": 30, "raw": {"value": 158915641386}},
    {"id": 197, "value": 100, "raw": {"value": 8}}
  ]},
  "ata_smart_error_log": {"summary": {"count": 3}}
}`

func TestParseNVMe(t *testing.T) {
	d, status, ok := Parse("/dev/nvme0n1", []byte(nvmeJSON))
	if !ok || status != 0 {
		t.Fatal("parse")
	}
	if d.Health != "PASSED" || d.Model != "Samsung SSD 980 PRO 1TB" || d.InterfaceType != "NVMe" {
		t.Fatalf("%+v", d)
	}
	if *d.TemperatureC != 41 || *d.PowerOnHours != 5120 || *d.PercentageUsed != 3 || *d.AvailableSpare != 100 || d.SmartErrors != 0 {
		t.Fatalf("%+v", d)
	}
	if len(d.Warnings) != 0 {
		t.Fatalf("warnings %v", d.Warnings)
	}
}

func TestParseFailingATA(t *testing.T) {
	d, status, ok := Parse("/dev/sda", []byte(ataFailingJSON))
	if !ok || status != 8 {
		t.Fatalf("ok=%v status=%d", ok, status)
	}
	if d.Health != "FAILED" || d.Model != "Seagate Barracuda" || d.SmartErrors != 3 {
		t.Fatalf("%+v", d)
	}
	// Attribute 194's raw value packs min/max into the high bytes.
	if *d.TemperatureC != 42 || *d.PowerOnHours != 43210 || d.PercentageUsed != nil {
		t.Fatalf("temp %v hours %v used %v", *d.TemperatureC, *d.PowerOnHours, d.PercentageUsed)
	}
	w := strings.Join(d.Warnings, "|")
	if !strings.Contains(w, "overall health check failed") || !strings.Contains(w, "Reallocated sectors: 24") || !strings.Contains(w, "Pending sectors: 8") {
		t.Fatalf("warnings %v", d.Warnings)
	}
}

func TestParseRejectsNoReading(t *testing.T) {
	// Device open failed: smartctl prints JSON without identity data.
	if _, _, ok := Parse("/dev/sdb", []byte(`{"smartctl":{"exit_status":2}}`)); ok {
		t.Fatal("open failure must not be a drive")
	}
	if _, _, ok := Parse("/dev/sdb", nil); ok {
		t.Fatal("empty output")
	}
}

func TestCollectKeepsSleepingDriveAndEmitsEvents(t *testing.T) {
	p := New()
	outputs := map[string]string{"/dev/nvme0n1": nvmeJSON, "/dev/sda": ataFailingJSON}
	p.drives = func() []string { return []string{"/dev/nvme0n1", "/dev/sda", "/dev/sdz;reboot"} }
	p.run = func(_ context.Context, args ...string) sysx.Result {
		dev := args[len(args)-1]
		if out, ok := outputs[dev]; ok {
			return sysx.Result{Stdout: out}
		}
		return sysx.Result{Stdout: `{"smartctl":{"exit_status":2}}`, ExitCode: 2}
	}
	ctx := context.Background()
	v, err := p.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	d := v.(*Data)
	if d.DriveCount != 2 || d.HealthyCount != 1 || d.FailingCount != 1 {
		t.Fatalf("%+v", d)
	}
	b, _ := json.Marshal(d)
	if !strings.HasPrefix(string(b), `{"drives":[{"device":"/dev/nvme0n1","model":`) {
		t.Fatalf("key order: %s", b[:80])
	}
	_, _ = p.CheckEvents(ctx) // first sight records state

	// The NVMe drive spins down (standby → exit 2, no data): its last reading stays.
	outputs["/dev/nvme0n1"] = `{"smartctl":{"exit_status":2}}`
	v, _ = p.Collect(ctx)
	if v.(*Data).DriveCount != 2 {
		t.Fatalf("sleeping drive dropped: %+v", v)
	}
	// Spare falls below 10%: a low-spare event fires.
	low := strings.Replace(nvmeJSON, `"available_spare": 100`, `"available_spare": 5`, 1)
	outputs["/dev/nvme0n1"] = low
	_, _ = p.Collect(ctx)
	ev, _ := p.CheckEvents(ctx)
	if len(ev) != 1 || ev[0].Resource != "/dev/nvme0n1:spare" || ev[0].CurrentState != "low" || ev[0].Severity != "critical" {
		t.Fatalf("%+v", ev)
	}
}
