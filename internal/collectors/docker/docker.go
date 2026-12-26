// Package docker collects containers, images, networks, volumes and compose
// projects from the Docker Engine API (or Podman's Docker-compatible API)
// over its Unix socket, using only the standard library. Output keys match
// the Node.js agent's docker plugin.
package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/plugin"
	"github.com/johnvexcoder/nexora-agent/internal/protocol"
	"github.com/johnvexcoder/nexora-agent/internal/sysx"
)

// Container is one entry of data.containers.
type Container struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Image          string   `json:"image"`
	State          string   `json:"state"`
	Running        bool     `json:"running"`
	Health         string   `json:"health"`
	RestartCount   int      `json:"restartCount"`
	Ports          []string `json:"ports"`
	CPUPercent     float64  `json:"cpuPercent"`
	MemUsageMb     float64  `json:"memUsageMb"`
	MemLimitMb     float64  `json:"memLimitMb"`
	MemPercent     float64  `json:"memPercent"`
	NetRxMb        float64  `json:"netRxMb"`
	NetTxMb        float64  `json:"netTxMb"`
	Pids           int      `json:"pids"`
	StartedAt      string   `json:"startedAt"`
	ComposeProject string   `json:"composeProject"`
	ComposeService string   `json:"composeService"`
	StatsAvailable bool     `json:"statsAvailable"`
}

type Image struct {
	ID      string  `json:"id"`
	Tag     string  `json:"tag"`
	SizeMb  float64 `json:"sizeMb"`
	Created string  `json:"created"`
}

type Network struct {
	Name    string `json:"name"`
	Driver  string `json:"driver"`
	Subnet  string `json:"subnet"`
	Gateway string `json:"gateway"`
}

type Volume struct {
	Name       string `json:"name"`
	Driver     string `json:"driver"`
	Mountpoint string `json:"mountpoint"`
	SizeMb     int    `json:"sizeMb"`
}

type Project struct {
	Name         string   `json:"name"`
	Services     []string `json:"services"`
	RunningCount int      `json:"runningCount"`
}

// Data is the docker plugin payload.
type Data struct {
	Containers      []Container `json:"containers"`
	ContainerCount  int         `json:"containerCount"`
	RunningCount    int         `json:"runningCount"`
	StoppedCount    int         `json:"stoppedCount"`
	UnhealthyCount  int         `json:"unhealthyCount"`
	Images          []Image     `json:"images"`
	ImageCount      int         `json:"imageCount"`
	Networks        []Network   `json:"networks"`
	NetworkCount    int         `json:"networkCount"`
	Volumes         []Volume    `json:"volumes"`
	VolumeCount     int         `json:"volumeCount"`
	ComposeProjects []Project   `json:"composeProjects"`
}

type cpuSample struct{ total, system uint64 }

// Plugin is the docker collector.
type Plugin struct {
	plugin.Base
	states *plugin.States
	client *http.Client
	socket string

	mu        sync.Mutex
	cpu       map[string]cpuSample
	inventory *inventory
	invAt     time.Time
	known     map[string]bool
}

type inventory struct {
	images   []Image
	networks []Network
	volumes  []Volume
}

// New returns the collector.
func New() *Plugin {
	return &Plugin{states: plugin.NewStates(plugin.Docker), cpu: map[string]cpuSample{}}
}

func (p *Plugin) Meta() plugin.Meta {
	return plugin.Meta{
		ID: plugin.Docker, Name: "Docker", Description: "Containers, images, networks, volumes and compose projects", Version: "3.0.0",
		Capabilities: []string{"containers", "images", "compose_projects"},
		PollEvery:    5 * time.Second, EventEvery: 2 * time.Second,
	}
}

func (p *Plugin) Init(c plugin.Context) {
	p.Base.Init(c)
	p.socket = c.DockerSocket
	if p.socket == "" {
		p.socket = "/var/run/docker.sock"
	}
	p.client = &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", p.socket)
			},
			MaxIdleConns:    4,
			IdleConnTimeout: 30 * time.Second,
		},
	}
}

func (p *Plugin) Detect(ctx context.Context) bool {
	if _, err := os.Stat(p.socket); err != nil {
		return false
	}
	var pong string
	err := p.get(ctx, "/_ping", &pong)
	return err == nil
}

func (p *Plugin) get(ctx context.Context, path string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("docker %s: HTTP %d", path, resp.StatusCode)
	}
	if s, ok := into.(*string); ok {
		*s = string(body)
		return nil
	}
	return json.Unmarshal(body, into)
}

type apiContainer struct {
	ID      string   `json:"Id"`
	Names   []string `json:"Names"`
	Image   string   `json:"Image"`
	State   string   `json:"State"`
	Status  string   `json:"Status"`
	Created int64    `json:"Created"`
	Ports   []struct {
		PrivatePort int    `json:"PrivatePort"`
		PublicPort  int    `json:"PublicPort"`
		Type        string `json:"Type"`
	} `json:"Ports"`
	Labels map[string]string `json:"Labels"`
}

func (p *Plugin) list(ctx context.Context) ([]apiContainer, error) {
	var cs []apiContainer
	err := p.get(ctx, "/containers/json?all=1", &cs)
	return cs, err
}

// healthFromStatus reads health from the list's Status text, e.g.
// "Up 2 hours (healthy)" or "Up 3 seconds (health: starting)".
func healthFromStatus(c apiContainer) string {
	if c.State != "running" {
		return "unknown"
	}
	s := c.Status
	switch {
	case strings.Contains(s, "(unhealthy)"):
		return "unhealthy"
	case strings.Contains(s, "(healthy)"):
		return "healthy"
	case strings.Contains(s, "health: starting"):
		return "starting"
	}
	return "none"
}

func iso(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func (p *Plugin) Collect(ctx context.Context) (any, error) {
	cs, err := p.list(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Container, len(cs))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	live := map[string]bool{}
	for i, c := range cs {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		ports := []string{}
		for _, pt := range c.Ports {
			if pt.PublicPort != 0 {
				ports = append(ports, fmt.Sprintf("%d-%d/%s", pt.PrivatePort, pt.PublicPort, pt.Type))
			}
		}
		x := Container{
			ID: short(c.ID), Name: name, Image: c.Image, State: c.State, Running: c.State == "running",
			Health: healthFromStatus(c), Ports: ports,
			ComposeProject: c.Labels["com.docker.compose.project"], ComposeService: c.Labels["com.docker.compose.service"],
		}
		if c.Created > 0 {
			x.StartedAt = iso(time.Unix(c.Created, 0))
		}
		out[i] = x
		if !x.Running {
			continue
		}
		live[c.ID] = true
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			c, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			p.enrich(c, id, &out[i])
		}(i, c.ID)
	}
	wg.Wait()

	p.mu.Lock()
	for id := range p.cpu {
		if !live[id] {
			delete(p.cpu, id)
		}
	}
	p.mu.Unlock()

	inv := p.inventoryFor(ctx)
	d := &Data{
		Containers: out, ContainerCount: len(out),
		Images: inv.images, ImageCount: len(inv.images),
		Networks: inv.networks, NetworkCount: len(inv.networks),
		Volumes: inv.volumes, VolumeCount: len(inv.volumes),
		ComposeProjects: projects(out),
	}
	for _, c := range out {
		if c.Running {
			d.RunningCount++
		} else {
			d.StoppedCount++
		}
		if c.Health == "unhealthy" {
			d.UnhealthyCount++
		}
	}
	return d, nil
}

type apiInspect struct {
	RestartCount int `json:"RestartCount"`
	State        struct {
		StartedAt string `json:"StartedAt"`
		Health    *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
}

type apiStats struct {
	CPUStats struct {
		CPUUsage struct {
			TotalUsage uint64 `json:"total_usage"`
		} `json:"cpu_usage"`
		SystemCPUUsage uint64 `json:"system_cpu_usage"`
		OnlineCPUs     int    `json:"online_cpus"`
	} `json:"cpu_stats"`
	MemoryStats struct {
		Usage uint64            `json:"usage"`
		Limit uint64            `json:"limit"`
		Stats map[string]uint64 `json:"stats"`
	} `json:"memory_stats"`
	PidsStats struct {
		Current int `json:"current"`
	} `json:"pids_stats"`
	Networks map[string]struct {
		RxBytes uint64 `json:"rx_bytes"`
		TxBytes uint64 `json:"tx_bytes"`
	} `json:"networks"`
}

func (p *Plugin) enrich(ctx context.Context, id string, x *Container) {
	var in apiInspect
	if err := p.get(ctx, "/containers/"+url.PathEscape(id)+"/json", &in); err == nil {
		x.RestartCount = in.RestartCount
		if in.State.Health != nil && in.State.Health.Status != "" {
			x.Health = in.State.Health.Status
		}
		if t, err := time.Parse(time.RFC3339Nano, in.State.StartedAt); err == nil && t.Year() > 1 {
			x.StartedAt = iso(t)
		}
	}
	var st apiStats
	if err := p.get(ctx, "/containers/"+url.PathEscape(id)+"/stats?stream=false&one-shot=true", &st); err != nil {
		return
	}
	cur := cpuSample{st.CPUStats.CPUUsage.TotalUsage, st.CPUStats.SystemCPUUsage}
	p.mu.Lock()
	prev, ok := p.cpu[id]
	p.cpu[id] = cur
	p.mu.Unlock()
	if ok && cur.system > prev.system && cur.total >= prev.total {
		cpus := st.CPUStats.OnlineCPUs
		if cpus < 1 {
			cpus = 1
		}
		x.CPUPercent = sysx.Round(float64(cur.total-prev.total)/float64(cur.system-prev.system)*float64(cpus)*100, 2)
	}
	// Same memory figure as `docker stats`: usage minus inactive page cache.
	used := st.MemoryStats.Usage
	for _, k := range []string{"inactive_file", "total_inactive_file"} {
		if v, ok := st.MemoryStats.Stats[k]; ok && v <= used {
			used -= v
			break
		}
	}
	x.MemUsageMb = sysx.Round(float64(used)/1e6, 0)
	x.MemLimitMb = sysx.Round(float64(st.MemoryStats.Limit)/1e6, 0)
	if st.MemoryStats.Limit > 0 {
		x.MemPercent = sysx.Round(float64(used)/float64(st.MemoryStats.Limit)*100, 2)
	}
	var rx, tx uint64
	for _, n := range st.Networks {
		rx += n.RxBytes
		tx += n.TxBytes
	}
	x.NetRxMb = sysx.Round(float64(rx)/1e6, 2)
	x.NetTxMb = sysx.Round(float64(tx)/1e6, 2)
	x.Pids = st.PidsStats.Current
	x.StatsAvailable = true
}

// inventoryFor refreshes images, networks and volumes at most every minute.
func (p *Plugin) inventoryFor(ctx context.Context) inventory {
	p.mu.Lock()
	if p.inventory != nil && time.Since(p.invAt) < time.Minute {
		inv := *p.inventory
		p.mu.Unlock()
		return inv
	}
	p.mu.Unlock()

	inv := inventory{images: []Image{}, networks: []Network{}, volumes: []Volume{}}
	var imgs []struct {
		ID       string   `json:"Id"`
		RepoTags []string `json:"RepoTags"`
		Size     int64    `json:"Size"`
		Created  int64    `json:"Created"`
	}
	if p.get(ctx, "/images/json", &imgs) == nil {
		for _, im := range imgs {
			tag := "<none>:<none>"
			if len(im.RepoTags) > 0 {
				tag = im.RepoTags[0]
			}
			created := ""
			if im.Created > 0 {
				created = iso(time.Unix(im.Created, 0))
			}
			inv.images = append(inv.images, Image{ID: short(strings.TrimPrefix(im.ID, "sha256:")), Tag: tag, SizeMb: sysx.Round(float64(im.Size)/1e6, 0), Created: created})
		}
	}
	var nets []struct {
		Name   string `json:"Name"`
		Driver string `json:"Driver"`
		IPAM   struct {
			Config []struct {
				Subnet  string `json:"Subnet"`
				Gateway string `json:"Gateway"`
			} `json:"Config"`
		} `json:"IPAM"`
	}
	if p.get(ctx, "/networks", &nets) == nil {
		for _, n := range nets {
			x := Network{Name: n.Name, Driver: n.Driver}
			if len(n.IPAM.Config) > 0 {
				x.Subnet, x.Gateway = n.IPAM.Config[0].Subnet, n.IPAM.Config[0].Gateway
			}
			inv.networks = append(inv.networks, x)
		}
	}
	var vols struct {
		Volumes []struct {
			Name       string `json:"Name"`
			Driver     string `json:"Driver"`
			Mountpoint string `json:"Mountpoint"`
		} `json:"Volumes"`
	}
	if p.get(ctx, "/volumes", &vols) == nil {
		for _, v := range vols.Volumes {
			inv.volumes = append(inv.volumes, Volume{Name: v.Name, Driver: v.Driver, Mountpoint: v.Mountpoint})
		}
	}
	p.mu.Lock()
	p.inventory, p.invAt = &inv, time.Now()
	p.mu.Unlock()
	return inv
}

func projects(cs []Container) []Project {
	out := []Project{}
	idx := map[string]int{}
	for _, c := range cs {
		if c.ComposeProject == "" {
			continue
		}
		i, ok := idx[c.ComposeProject]
		if !ok {
			i = len(out)
			idx[c.ComposeProject] = i
			out = append(out, Project{Name: c.ComposeProject, Services: []string{}})
		}
		svc := c.ComposeService
		if svc == "" {
			svc = c.Name
		}
		out[i].Services = append(out[i].Services, svc)
		if c.Running {
			out[i].RunningCount++
		}
	}
	return out
}

// CheckEvents watches container state and health from the container list
// alone (no inspect), so it is cheap enough to run every 2 seconds.
func (p *Plugin) CheckEvents(ctx context.Context) ([]protocol.Event, error) {
	cs, err := p.list(ctx)
	if err != nil {
		return nil, err // no "removed" storm when the daemon is unreachable
	}
	var out []protocol.Event
	now := map[string]bool{}
	for _, c := range cs {
		if len(c.Names) == 0 {
			continue
		}
		name := strings.TrimPrefix(c.Names[0], "/")
		now[name] = true
		state, sev := c.State, "warning"
		if c.State == "running" {
			sev = "info"
		}
		out = plugin.Collect(out, p.states.Observe(name, state, sev, fmt.Sprintf("Container %s is %s", name, state)))
		if h := healthFromStatus(c); h == "healthy" || h == "unhealthy" || h == "starting" {
			hsev := "info"
			if h == "unhealthy" {
				hsev = "critical"
			}
			out = plugin.Collect(out, p.states.Observe(name+":health", h, hsev, fmt.Sprintf("Container %s health: %s", name, h)))
		}
	}
	p.mu.Lock()
	prev := p.known
	p.known = now
	p.mu.Unlock()
	for name := range prev {
		if !now[name] {
			out = plugin.Collect(out, p.states.Observe(name, "removed", "warning", fmt.Sprintf("Container %s was removed", name)))
			p.states.Forget(name)
			p.states.Forget(name + ":health")
		}
	}
	return out, nil
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
