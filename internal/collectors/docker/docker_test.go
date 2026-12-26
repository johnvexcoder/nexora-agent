package docker

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/johnvexcoder/nexora-agent/internal/plugin"
)

// fakeEngine serves a minimal Docker Engine API on a Unix socket.
type fakeEngine struct {
	mu         sync.Mutex
	containers []map[string]any
	cpuTotal   uint64
	sysTotal   uint64
}

func (f *fakeEngine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := r.URL.Path
	send := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	switch {
	case path == "/_ping":
		_, _ = w.Write([]byte("OK"))
	case path == "/containers/json":
		send(f.containers)
	case strings.HasSuffix(path, "/stats"):
		if r.URL.Query().Get("stream") != "false" {
			http.Error(w, "streaming not expected", 400)
			return
		}
		send(map[string]any{
			"cpu_stats":    map[string]any{"cpu_usage": map[string]any{"total_usage": f.cpuTotal}, "system_cpu_usage": f.sysTotal, "online_cpus": 4},
			"memory_stats": map[string]any{"usage": 300_000_000, "limit": 1_000_000_000, "stats": map[string]any{"inactive_file": 100_000_000}},
			"pids_stats":   map[string]any{"current": 7},
			"networks":     map[string]any{"eth0": map[string]any{"rx_bytes": 5_000_000, "tx_bytes": 1_250_000}},
		})
	case strings.HasSuffix(path, "/json") && strings.HasPrefix(path, "/containers/"):
		send(map[string]any{"RestartCount": 2, "State": map[string]any{"StartedAt": "2026-12-20T10:00:00.123456789Z", "Health": map[string]any{"Status": "healthy"}}})
	case path == "/images/json":
		send([]map[string]any{{"Id": "sha256:abcdef0123456789", "RepoTags": []string{"nginx:1.27"}, "Size": 187_000_000, "Created": 1700000000}, {"Id": "sha256:0000", "RepoTags": nil, "Size": 1}})
	case path == "/networks":
		send([]map[string]any{{"Name": "bridge", "Driver": "bridge", "IPAM": map[string]any{"Config": []map[string]any{{"Subnet": "172.17.0.0/16", "Gateway": "172.17.0.1"}}}}})
	case path == "/volumes":
		send(map[string]any{"Volumes": []map[string]any{{"Name": "data", "Driver": "local", "Mountpoint": "/var/lib/docker/volumes/data/_data"}}})
	default:
		http.NotFound(w, r)
	}
}

func container(id, name, state, status, project, service string) map[string]any {
	return map[string]any{
		"Id": id, "Names": []string{"/" + name}, "Image": "nginx:1.27", "State": state, "Status": status, "Created": 1700000000,
		"Ports":  []map[string]any{{"PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"}, {"PrivatePort": 443, "Type": "tcp"}},
		"Labels": map[string]string{"com.docker.compose.project": project, "com.docker.compose.service": service},
	}
}

func start(t *testing.T) (*Plugin, *fakeEngine) {
	t.Helper()
	dir, err := os.MkdirTemp("", "dk") // short path: unix socket paths are limited to ~108 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeEngine{cpuTotal: 1_000_000, sysTotal: 100_000_000}
	srv := &http.Server{Handler: f}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	p := New()
	p.Init(plugin.Context{DockerSocket: sock})
	return p, f
}

func TestCollect(t *testing.T) {
	p, f := start(t)
	f.containers = []map[string]any{
		container("aaaaaaaaaaaaaaaa", "web", "running", "Up 2 hours (healthy)", "site", "web"),
		container("bbbbbbbbbbbbbbbb", "worker", "exited", "Exited (1) 3 minutes ago", "site", "worker"),
		container("cccccccccccccccc", "solo", "running", "Up 5 seconds (unhealthy)", "", ""),
	}
	ctx := context.Background()
	if !p.Detect(ctx) {
		t.Fatal("detect")
	}
	v, err := p.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	d := v.(*Data)
	if d.ContainerCount != 3 || d.RunningCount != 2 || d.StoppedCount != 1 || d.ImageCount != 2 || d.NetworkCount != 1 || d.VolumeCount != 1 {
		t.Fatalf("%+v", d)
	}
	web := d.Containers[0]
	if web.ID != "aaaaaaaaaaaa" || web.Name != "web" || !web.Running || web.Health != "healthy" || web.RestartCount != 2 || !web.StatsAvailable {
		t.Fatalf("%+v", web)
	}
	if len(web.Ports) != 1 || web.Ports[0] != "80-8080/tcp" || web.StartedAt != "2026-12-20T10:00:00.123Z" {
		t.Fatalf("ports %v started %q", web.Ports, web.StartedAt)
	}
	// docker stats memory: usage minus inactive page cache.
	if web.MemUsageMb != 200 || web.MemLimitMb != 1000 || web.MemPercent != 20 || web.NetRxMb != 5 || web.NetTxMb != 1.25 || web.Pids != 7 {
		t.Fatalf("%+v", web)
	}
	if web.CPUPercent != 0 {
		t.Fatalf("first sample has no CPU baseline: %v", web.CPUPercent)
	}
	if d.Containers[1].StatsAvailable || d.Containers[1].Health != "unknown" {
		t.Fatalf("stopped: %+v", d.Containers[1])
	}
	if d.Images[1].Tag != "<none>:<none>" || d.Images[0].ID != "abcdef012345" {
		t.Fatalf("%+v", d.Images)
	}
	if len(d.ComposeProjects) != 1 || d.ComposeProjects[0].Name != "site" || len(d.ComposeProjects[0].Services) != 2 || d.ComposeProjects[0].RunningCount != 1 {
		t.Fatalf("%+v", d.ComposeProjects)
	}

	// Second sample: container used 2% of host CPU time across 4 CPUs → 8%.
	f.mu.Lock()
	f.cpuTotal += 2_000_000
	f.sysTotal += 100_000_000
	f.mu.Unlock()
	v, _ = p.Collect(ctx)
	if got := v.(*Data).Containers[0].CPUPercent; got != 8 {
		t.Fatalf("cpu %v", got)
	}
}

func TestEvents(t *testing.T) {
	p, f := start(t)
	ctx := context.Background()
	f.containers = []map[string]any{container("a1", "web", "running", "Up 1 minute (healthy)", "", ""), container("b1", "db", "running", "Up 1 minute", "", "")}
	if ev, err := p.CheckEvents(ctx); err != nil || len(ev) != 0 {
		t.Fatalf("first sight %v %v", ev, err)
	}
	f.mu.Lock()
	f.containers = []map[string]any{container("a1", "web", "running", "Up 2 minutes (unhealthy)", "", "")}
	f.mu.Unlock()
	ev, err := p.CheckEvents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range ev {
		got[e.Resource] = e.CurrentState + "/" + e.Severity
	}
	if got["web:health"] != "unhealthy/critical" || got["db"] != "removed/warning" || len(got) != 2 {
		t.Fatalf("%v", got)
	}
	// Daemon down: an error, not a "removed" event for every container.
	p.socket = "/nonexistent.sock"
	p.Init(plugin.Context{DockerSocket: "/nonexistent.sock"})
	if ev, err := p.CheckEvents(ctx); err == nil || len(ev) != 0 {
		t.Fatalf("daemon down: %v %v", ev, err)
	}
}
