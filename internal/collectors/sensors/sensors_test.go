package sensors

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/johnvexcoder/nexora-agent/internal/hostfs"
)

const sensorsJSON = `{
  "nvme-pci-0400": {"Adapter": "PCI adapter", "Composite": {"temp1_input": 38.85, "temp1_max": 81.85}},
  "coretemp-isa-0000": {
    "Adapter": "ISA adapter",
    "Package id 0 ": {"temp1_input": 52.0, "temp1_max": 100.0, "temp1_crit_alarm": 0.0},
    "Core 0": {"temp2_input": 49.0}
  },
  "thinkpad-isa-0000": {"Adapter": "ISA adapter", "fan1": {"fan1_input": 2412.6}, "CPU": {"temp1_input": 51.0}},
  "BAT0-acpi-0": {"Adapter": "ACPI interface", "in0": {"in0_input": 12.3456}, "curr1": {"curr1_input": 0.5}}
}`

func TestParseJSONKeepsOrderAndFiltersKeys(t *testing.T) {
	s := ParseJSON(sensorsJSON)
	if len(s.Temps) != 4 || len(s.Fans) != 1 || len(s.Volts) != 1 {
		t.Fatalf("temps %d fans %d volts %d", len(s.Temps), len(s.Fans), len(s.Volts))
	}
	if s.Temps[0].Chip != "nvme-pci-0400" || s.Temps[1].Sensor != "Package id 0" {
		t.Fatalf("order/trim: %+v", s.Temps)
	}
	if s.Temps[0].Value != 38.9 || s.Fans[0].Value != 2413 || s.Volts[0].Value != 12.346 {
		t.Fatalf("rounding: %+v %+v %+v", s.Temps[0], s.Fans[0], s.Volts[0])
	}
	// curr1_input is a current, not a voltage, and *_max is not a reading.
	if got := ParseJSON(`not json`); len(got.Temps) != 0 {
		t.Fatal("bad JSON must give no readings")
	}
}

func TestCPUTempPrefersPackage(t *testing.T) {
	s := ParseJSON(sensorsJSON)
	if v := CPUTemp(s.Temps); v == nil || *v != 52 {
		t.Fatalf("cpu %v", v)
	}
	if v := MaxTemp(s.Temps); v == nil || *v != 52 {
		t.Fatalf("max %v", v)
	}
	amd := []Reading{{"nvme", "Composite", 40, "°C"}, {"k10temp-pci-00c3", "Tccd1", 60, "°C"}, {"k10temp-pci-00c3", "Tctl", 65, "°C"}}
	if v := CPUTemp(amd); *v != 65 {
		t.Fatalf("amd %v", *v)
	}
	pi := []Reading{{"sysfs", "cpu-thermal", 47.2, "°C"}}
	if v := CPUTemp(pi); *v != 47.2 {
		t.Fatalf("pi %v", *v)
	}
	if CPUTemp(nil) != nil || MaxTemp(nil) != nil {
		t.Fatal("no readings must give nil")
	}
}

func TestSysfsFallback(t *testing.T) {
	root := t.TempDir()
	w := func(p, v string) {
		full := filepath.Join(root, p)
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(v), 0o644)
	}
	w("sys/class/thermal/thermal_zone0/temp", "45500\n")
	w("sys/class/thermal/thermal_zone0/type", "x86_pkg_temp\n")
	w("sys/class/thermal/thermal_zone1/temp", "garbage\n") // unreadable zone is skipped
	w("sys/class/hwmon/hwmon2/name", "it8728\n")
	w("sys/class/hwmon/hwmon2/fan1_input", "1200\n")
	w("sys/class/hwmon/hwmon2/fan2_input", "0\n")
	w("sys/class/hwmon/hwmon2/fan2_label", "Chassis\n")
	w("sys/class/hwmon/hwmon2/in0_input", "1104\n")
	old := hostfs.Root()
	hostfs.SetRoot(root)
	defer hostfs.SetRoot(old)

	temps := sysfsTemps()
	if len(temps) != 1 || temps[0].Sensor != "x86_pkg_temp" || temps[0].Value != 45.5 {
		t.Fatalf("%+v", temps)
	}
	fans := sysfsSeries("fan", 10, 1, 0, "RPM")
	if len(fans) != 2 || fans[1].Sensor != "Chassis" || fans[1].Value != 0 {
		t.Fatalf("%+v", fans)
	}
	volts := sysfsSeries("in", 20, 1000, 3, "V")
	if len(volts) != 1 || volts[0].Value != 1.104 {
		t.Fatalf("%+v", volts)
	}
}
