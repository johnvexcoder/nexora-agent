package operator

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"
)

// docker talks to the Docker Engine API, or Podman's version of it.
type docker struct{ socket string }

func (t *task) docker() docker {
	if t.cfg.DockerSocket != "" {
		return docker{t.cfg.DockerSocket}
	}
	return docker{"/var/run/docker.sock"}
}

func (d docker) dial(ctx context.Context) (net.Conn, error) {
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", d.socket)
}

func (d docker) request(ctx context.Context, method, path string, body any) (*http.Request, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://docker"+path, r)
	if err == nil && body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, err
}

func (d docker) call(ctx context.Context, method, path string, body, into any) error {
	req, err := d.request(ctx, method, path, body)
	if err != nil {
		return err
	}
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return d.dial(ctx) }}}
	res, err := client.Do(req)
	if err != nil {
		return errors.New("Docker can't be reached at " + d.socket)
	}
	defer res.Body.Close()
	return answer(res, into)
}

// errUnknown marks an answer of 404: no such container, or no such function.
var errUnknown = quiet{}

type quiet struct{}

func (quiet) Error() string { return "" }

func answer(res *http.Response, into any) error {
	b, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	if err != nil {
		return err
	}
	if res.StatusCode >= 400 {
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(b, &e)
		if e.Message == "" {
			e.Message = res.Status
		}
		if res.StatusCode == http.StatusNotFound {
			return fmt.Errorf("Docker: %s%w", e.Message, errUnknown)
		}
		return errors.New("Docker: " + e.Message)
	}
	if into == nil || len(bytes.TrimSpace(b)) == 0 {
		return nil
	}
	return json.Unmarshal(b, into)
}

type container struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	State  string            `json:"State"`
	Labels map[string]string `json:"Labels"`
}

// name is the container's own name. Names also has those that other
// containers link to it by, such as /web/db, in any order.
func (c container) name() string {
	for _, n := range c.Names {
		if n = strings.TrimPrefix(n, "/"); !strings.Contains(n, "/") {
			return n
		}
	}
	return ""
}

func (d docker) list(ctx context.Context) ([]container, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var out []container
	return out, d.call(ctx, http.MethodGet, "/containers/json?all=1", nil, &out)
}

func (d docker) find(ctx context.Context, name string) (*container, error) {
	all, err := d.list(ctx)
	if err != nil {
		return nil, err
	}
	for i := range all {
		if slices.Contains(all[i].Names, "/"+name) || slices.Contains(all[i].Names, name) {
			return &all[i], nil
		}
	}
	return nil, fmt.Errorf("There is no container %q on this host.", name)
}

func (d docker) do(ctx context.Context, verb, id string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	return d.call(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/"+verb, nil, nil)
}

func (t *task) container(ctx context.Context, verb string) Result {
	d := t.docker()
	c, err := d.find(ctx, t.args.Name)
	if err != nil {
		return failed("%s", err)
	}
	t.job.printf("%s %s (was %s)\n", verb, t.args.Name, c.State)
	if err := d.do(ctx, verb, c.ID); err != nil {
		return failed("%s", err)
	}
	return done("%s %s", t.args.Name, past(verb))
}

func (t *task) stack(ctx context.Context, verb string) Result {
	d := t.docker()
	all, err := d.list(ctx)
	if err != nil {
		return failed("%s", err)
	}
	var members []container
	for _, c := range all {
		if c.Labels["com.docker.compose.project"] == t.args.Stack && c.Labels["com.docker.compose.oneoff"] != "True" {
			members = append(members, c)
		}
	}
	if len(members) == 0 {
		return failed("There is no stack %q on this host.", t.args.Stack)
	}
	for _, c := range members {
		if c.name() == "" || !t.cfg.Covers(Containers, c.name()) {
			return failed("This host's list of allowed containers leaves out %q, which is part of the stack.", c.name())
		}
	}
	members = inOrder(members)
	if verb != "start" {
		// What depends on others goes first on the way down
		for _, c := range slices.Backward(members) {
			if c.State != "running" {
				continue
			}
			t.job.printf("stop %s\n", c.name())
			if err := d.do(ctx, "stop", c.ID); err != nil {
				return failed("%s: %s", c.name(), err)
			}
		}
	}
	if verb != "stop" {
		for _, c := range members {
			t.job.printf("start %s\n", c.name())
			if err := d.do(ctx, "start", c.ID); err != nil {
				return failed("%s: %s", c.name(), err)
			}
		}
	}
	return done("%s %s (%d containers)", t.args.Stack, past(verb), len(members))
}

// inOrder sorts a stack so that what others depend on comes first. Compose
// notes it in a label: "db:service_healthy:false,redis:service_started:true".
func inOrder(members []container) []container {
	slices.SortFunc(members, func(a, b container) int { return strings.Compare(a.name(), b.name()) })
	services := map[string]bool{}
	for _, c := range members {
		services[c.Labels["com.docker.compose.service"]] = true
	}
	var out []container
	placed := map[string]bool{}
	for len(members) > 0 {
		before := len(members)
		var wait []container
		for _, c := range members {
			ready := true
			for _, dep := range strings.Split(c.Labels["com.docker.compose.depends_on"], ",") {
				name, _, _ := strings.Cut(dep, ":")
				if services[name] && !placed[name] {
					ready = false
				}
			}
			if ready {
				out = append(out, c)
			} else {
				wait = append(wait, c)
			}
		}
		for _, c := range out {
			placed[c.Labels["com.docker.compose.service"]] = true
		}
		members = wait
		if len(members) == before {
			return append(out, members...) // a circle; any order will do
		}
	}
	return out
}

func dockerPrune(ctx context.Context, t *task) Result {
	d := t.docker()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	dangling := "true"
	if t.args.All {
		dangling = "false"
	}
	var images struct {
		ImagesDeleted  []map[string]string
		SpaceReclaimed int64
	}
	t.job.printf("removing unused images (all: %v)\n", t.args.All)
	if err := d.call(ctx, http.MethodPost, "/images/prune?filters="+url.QueryEscape(`{"dangling":["`+dangling+`"]}`), nil, &images); err != nil {
		return failed("%s", err)
	}
	n := 0
	for _, i := range images.ImagesDeleted {
		if i["Deleted"] != "" {
			n++
			t.job.printf("  %s\n", i["Deleted"])
		}
	}
	freed := images.SpaceReclaimed
	var cache struct{ SpaceReclaimed int64 }
	t.job.printf("emptying the build cache\n")
	switch err := d.call(ctx, http.MethodPost, "/build/prune", nil, &cache); {
	case errors.Is(err, errUnknown):
		t.job.printf("  there is none here\n") // Podman
	case err != nil:
		t.job.printf("  %s\n", err)
	}
	freed += cache.SpaceReclaimed
	return done("%d image layers removed, %.1f GB freed", n, float64(freed)/1e9)
}

/* ── A shell in a container ─────────────────────────────────────────── */

type execSession struct {
	net.Conn
	r             io.Reader
	d             docker
	id, container string
	resize        func(cols, rows int) error
}

func (e *execSession) Read(b []byte) (int, error)  { return e.r.Read(b) }
func (e *execSession) Resize(cols, rows int) error { return e.resize(cols, rows) }

// End hangs up. Docker leaves a shell running when its connection is gone, so
// its process gets the signal a closed terminal would have sent it.
func (e *execSession) End() (exit int, message string) {
	e.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, sig := range []syscall.Signal{0, syscall.SIGHUP, syscall.SIGKILL} {
		var st struct {
			Running       bool
			Pid, ExitCode int
		}
		if e.d.call(ctx, http.MethodGet, "/exec/"+e.id+"/json", nil, &st) != nil {
			return 0, "Closed"
		}
		if !st.Running {
			return st.ExitCode, "Closed"
		}
		if sig != 0 && !e.signal(st.Pid, sig) {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(500 * time.Millisecond):
		}
	}
	return 0, "Closed"
}

// signal reaches a process only if it is seen to belong to the container:
// the number may be one of another machine or namespace.
func (e *execSession) signal(pid int, sig syscall.Signal) bool {
	if pid <= 1 {
		return false
	}
	group, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	return err == nil && e.container != "" && strings.Contains(string(group), e.container) && syscall.Kill(pid, sig) == nil
}

func containerShell(ctx context.Context, t *task) (session, error) {
	d := t.docker()
	c, err := d.find(ctx, t.args.Name)
	if err != nil {
		return nil, err
	}
	if c.State != "running" {
		return nil, fmt.Errorf("%s is not running.", t.args.Name)
	}
	var made struct {
		ID string `json:"Id"`
	}
	err = d.call(ctx, http.MethodPost, "/containers/"+url.PathEscape(c.ID)+"/exec", map[string]any{
		"AttachStdin": true, "AttachStdout": true, "AttachStderr": true, "Tty": true, "Env": []string{"TERM=xterm-256color"},
		"Cmd": []string{"/bin/sh", "-c", "if command -v bash >/dev/null 2>&1; then exec bash; fi; exec sh"},
	}, &made)
	if err != nil {
		return nil, err
	}
	conn, err := d.dial(ctx)
	if err != nil {
		return nil, err
	}
	req, err := d.request(ctx, http.MethodPost, "/exec/"+made.ID+"/start", map[string]any{"Detach": false, "Tty": true})
	if err != nil {
		conn.Close()
		return nil, err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "tcp")
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if res.StatusCode != http.StatusSwitchingProtocols && res.StatusCode != http.StatusOK {
		err := answer(res, nil)
		conn.Close()
		return nil, err
	}
	e := &execSession{Conn: conn, r: br, d: d, id: made.ID, container: c.ID}
	e.resize = func(cols, rows int) error {
		rc, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return d.call(rc, http.MethodPost, fmt.Sprintf("/exec/%s/resize?h=%d&w=%d", made.ID, rows, cols), nil, nil)
	}
	return e, nil
}
