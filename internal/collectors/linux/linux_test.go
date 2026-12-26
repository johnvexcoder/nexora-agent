package linux

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/johnvexcoder/nexora-agent/internal/hostfs"
)

// fakeRoot builds a HOST_ROOT with the given files and points hostfs at it.
func fakeRoot(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for p, body := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := hostfs.Root()
	hostfs.SetRoot(root)
	t.Cleanup(func() { hostfs.SetRoot(old) })
	return root
}

const stat1 = `cpu  100 0 100 700 100 0 0 0 50 0
cpu0 50 0 50 350 50 0 0 0 25 0
cpu1 50 0 50 350 50 0 0 0 25 0
intr 12345
`

// 200 more jiffies per core: core0 is 50% busy, core1 fully idle.
const stat2 = `cpu  200 0 100 1000 100 0 0 0 80 0
cpu0 150 0 50 450 50 0 0 0 40 0
cpu1 50 0 50 550 50 0 0 0 40 0
intr 12399
`

func TestCPUUsage(t *testing.T) {
	fakeRoot(t, map[string]string{"proc/stat": stat1})
	a := readCPU()
	fakeRoot(t, map[string]string{"proc/stat": stat2})
	b := readCPU()
	if len(a) != 3 || len(b) != 3 {
		t.Fatalf("lines %d %d", len(a), len(b))
	}
	agg, cores := cpuUsage(a, b)
	// Guest time (column 9) is inside user already and must not be counted twice.
	if agg != 25 || len(cores) != 2 || cores[0] != 50 || cores[1] != 0 {
		t.Fatalf("agg %v cores %v", agg, cores)
	}
	// A counter that went backwards (CPU hot-unplug) reads as 0, never negative.
	if agg, _ := cpuUsage(b, a); agg != 0 {
		t.Fatalf("reset %v", agg)
	}
}

func TestMemorySwapLoadUptime(t *testing.T) {
	fakeRoot(t, map[string]string{
		"proc/meminfo":              "MemTotal:       16000000 kB\nMemFree:         2000000 kB\nMemAvailable:    8000000 kB\nBuffers: 1 kB\nCached: 2 kB\nSwapTotal:       4000000 kB\nSwapFree:        3000000 kB\n",
		"proc/loadavg":              "0.52 1.105 2.00 2/1234 5678\n",
		"proc/uptime":               "12345.67 99999.00\n",
		"proc/sys/kernel/osrelease": "6.8.0-test\n",
	})
	m := memory()
	if m.TotalGb != 16.38 || m.UsedGb != 8.19 || m.FreeGb != 2.05 || m.AvailableGb != 8.19 || m.Percent != 50 {
		t.Fatalf("memory %+v", m)
	}
	if s := swap(); s.TotalGb != 4.1 || s.UsedGb != 1.02 || s.Percent != 25 {
		t.Fatalf("swap %+v", s)
	}
	if l := loadAvg(); l.Avg1 != 0.52 || l.Avg5 != 1.11 || l.Avg15 != 2 {
		t.Fatalf("load %+v", l)
	}
	if uptime() != 12345 || kernel() != "6.8.0-test" {
		t.Fatalf("uptime %d kernel %q", uptime(), kernel())
	}
}

func TestMemoryWithoutMemAvailable(t *testing.T) {
	// Kernels before 3.14 have no MemAvailable.
	fakeRoot(t, map[string]string{"proc/meminfo": "MemTotal: 1000000 kB\nMemFree: 200000 kB\nBuffers: 100000 kB\nCached: 200000 kB\n"})
	if m := memory(); m.AvailableGb != 0.51 || m.Percent != 50 {
		t.Fatalf("%+v", m)
	}
}

func utmpRecord(typ int16, user string) []byte {
	rec := make([]byte, 384)
	binary.LittleEndian.PutUint16(rec, uint16(typ))
	copy(rec[44:], user)
	return rec
}

func TestLoggedInUsers(t *testing.T) {
	var b []byte
	b = append(b, utmpRecord(2, "reboot")...) // BOOT_TIME
	b = append(b, utmpRecord(7, "alice")...)  // USER_PROCESS
	b = append(b, utmpRecord(7, "bob")...)
	b = append(b, utmpRecord(8, "carol")...) // DEAD_PROCESS
	b = append(b, utmpRecord(7, "")...)      // no user name
	b = append(b, 1, 2, 3)                   // truncated tail
	fakeRoot(t, map[string]string{"run/utmp": string(b)})
	if n := loggedInUsers(); n != 2 {
		t.Fatalf("users %d", n)
	}
}

func TestMountsAndProcesses(t *testing.T) {
	fakeRoot(t, map[string]string{
		"proc/1/mounts":  "/dev/sda1 / ext4 rw 0 0\n/dev/sdb1 /mnt/media\\040disk xfs rw 0 0\nproc /proc proc rw 0 0\n",
		"proc/1/comm":    "systemd\n",
		"proc/42/comm":   "sshd\n",
		"proc/self/comm": "x\n",
	})
	ms := mounts()
	if len(ms) != 3 || ms[1].path != "/mnt/media disk" || ms[1].fstype != "xfs" {
		t.Fatalf("%+v", ms)
	}
	if n := len(pids()); n != 2 {
		t.Fatalf("pids %d", n)
	}
	if names := processNames(); !names["sshd"] || !names["systemd"] {
		t.Fatalf("%v", names)
	}
}

func TestRate(t *testing.T) {
	if r := rate(1_000_000, 2_250_000, 1); r != 10 {
		t.Fatalf("rate %v", r)
	}
	if rate(0, 5, 1) != 0 || rate(10, 5, 1) != 0 {
		t.Fatal("first sample and counter reset must be 0")
	}
}

func TestDataKeyOrderMatchesNodeAgent(t *testing.T) {
	d := Data{Services: Services{Running: []string{}}, Disk: Disk{Filesystems: []Filesystem{}}, Network: Network{Interfaces: []Interface{}}, CPU: CPU{CoresUsage: []float64{}}}
	b, _ := json.Marshal(d)
	want := []string{`"cpu"`, `"memory"`, `"load"`, `"disk"`, `"network"`, `"uptime"`, `"processes"`, `"services"`, `"tags"`, `"system"`}
	last := -1
	for _, k := range want {
		i := strings.Index(string(b), k)
		if i <= last {
			t.Fatalf("key %s out of order in %s", k, b)
		}
		last = i
	}
	if strings.Contains(string(b), `"swap"`) || strings.Contains(string(b), `"packages"`) {
		t.Fatalf("swap/packages must be omitted when unavailable: %s", b)
	}
	for _, tag := range []string{`"dbus"`, `"docker"`, `"lm-sensors"`, `"ssh"`, `"containerd"`, `"networkmanager"`} {
		if !strings.Contains(string(b), tag) {
			t.Fatalf("tag %s missing", tag)
		}
	}
}

func TestCollectOnThisHost(t *testing.T) {
	if _, err := os.Stat("/proc/stat"); err != nil {
		t.Skip("no /proc")
	}
	p := New()
	ctx := context.Background()
	if !p.Detect(ctx) {
		t.Fatal("detect")
	}
	p.Probe(ctx)
	v, err := p.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	d := v.(*Data)
	if d.CPU.Cores < 1 || len(d.CPU.CoresUsage) != d.CPU.Cores || d.Memory.TotalGb <= 0 || d.System.Arch == "" {
		t.Fatalf("%+v", d)
	}
	if _, err := p.CheckEvents(ctx); err != nil {
		t.Fatal(err)
	}
}
