package operator

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/pki"
	"github.com/johnvexcoder/nexora-agent/internal/pki/pkitest"
)

// The test binary doubles as `nexora-agent operator job DIR`.
func TestMain(m *testing.M) {
	if len(os.Args) == 4 && os.Args[1] == "operator" && os.Args[2] == "job" {
		if err := RunJob(os.Args[3]); err != nil {
			os.Stderr.WriteString(err.Error())
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func certify(t *testing.T, ca *pkitest.CA, cn string, usage x509.ExtKeyUsage, from, to time.Time) Command {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: from, NotAfter: to,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	return Command{Key: key, Cert: der}
}

func command(t *testing.T, ca *pkitest.CA) Command {
	return certify(t, ca, CommandName, x509.ExtKeyUsageCodeSigning, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
}

type rig struct {
	*Server
	t      *testing.T
	ca     *pkitest.CA
	cmd    Command
	socket string
	log    *syncBuffer
	stop   func()
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newRig(t *testing.T, allow map[string][]string) *rig {
	t.Helper()
	dir := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, ca: pkitest.NewCA(t), log: &syncBuffer{}, socket: filepath.Join(dir, "op.sock")}
	r.cmd = command(t, r.ca)
	r.Server = &Server{
		ConfigFile: filepath.Join(dir, "operator.json"), KeyFile: filepath.Join(dir, "key.pem"), ScriptsDir: filepath.Join(dir, "scripts"),
		StateDir: filepath.Join(dir, "state"), Version: "test", Self: self, Log: slog.New(slog.NewTextHandler(r.log, nil)),
		Shell: func(string) ([]string, error) { return []string{"/bin/sh", "-i"}, nil },
		Down:  func(string) error { return nil },
	}
	r.allow(allow)
	if _, err := EnsureKey(r.KeyFile); err != nil {
		t.Fatal(err)
	}
	r.start()
	t.Cleanup(func() { r.stop() })
	return r
}

func (r *rig) allow(allow map[string][]string) {
	r.t.Helper()
	c := Config{AgentID: "agent-1", CA: string(r.ca.PEM), Allow: allow, TerminalUser: "someone", DockerSocket: filepath.Join(filepath.Dir(r.socket), "docker.sock")}
	if err := c.Save(r.ConfigFile, nil); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) start() {
	l, err := Listen(r.socket, nil)
	if err != nil {
		r.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	over := make(chan struct{})
	go func() { _ = r.Serve(ctx, l); close(over) }()
	r.stop = func() { cancel(); <-over }
}

func (r *rig) dial(req Request) *Channel {
	r.t.Helper()
	conn, err := net.Dial("unix", r.socket)
	if err != nil {
		r.t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	body, _ := json.Marshal(req)
	ch, _, err := Dial(conn, r.cmd, "agent-1", body)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { ch.Close() })
	return ch
}

func ask(id, action string, args any) Request {
	b, _ := json.Marshal(args)
	return Request{ID: id, Action: action, Args: b, By: "alex", Credit: 1 << 20}
}

// finish reads until the result.
func finish(t *testing.T, ch *Channel) (string, Result) {
	t.Helper()
	var out strings.Builder
	for {
		kind, p, err := ch.Receive()
		if err != nil {
			t.Fatalf("no result: %v (output %q)", err, out.String())
		}
		switch kind {
		case FrameOutput:
			out.Write(p)
		case FrameResult:
			var r Result
			if err := json.Unmarshal(p, &r); err != nil {
				t.Fatal(err)
			}
			return out.String(), r
		}
	}
}

func (r *rig) script(name, body string, mode os.FileMode) {
	r.t.Helper()
	if err := os.MkdirAll(r.ScriptsDir, 0o755); err != nil {
		r.t.Fatal(err)
	}
	p := filepath.Join(r.ScriptsDir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o600); err != nil {
		r.t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		r.t.Fatal(err)
	}
}

func TestOnlyTheCoreIsObeyed(t *testing.T) {
	r := newRig(t, map[string][]string{Scripts: {"*"}})
	r.script("hello", "echo hi", 0o755)
	other := pkitest.NewCA(t)
	hour := time.Hour
	now := time.Now()
	for name, c := range map[string]struct {
		cmd   Command
		agent string
		want  string
	}{
		"another Core":           {command(t, other), "agent-1", "not from the Core this host trusts"},
		"an agent's certificate": {certify(t, r.ca, CommandName, x509.ExtKeyUsageClientAuth, now.Add(-hour), now.Add(hour)), "agent-1", "not from the Core this host trusts"},
		"another name":           {certify(t, r.ca, "agent-2", x509.ExtKeyUsageCodeSigning, now.Add(-hour), now.Add(hour)), "agent-1", "not meant for commands"},
		"expired":                {certify(t, r.ca, CommandName, x509.ExtKeyUsageCodeSigning, now.Add(-2*hour), now.Add(-hour)), "agent-1", "check the time"},
		"meant for another host": {r.cmd, "agent-2", "signature is wrong"},
		"somebody else's key":    {Command{Key: command(t, r.ca).Key, Cert: r.cmd.Cert}, "agent-1", "signature is wrong"},
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := net.Dial("unix", r.socket)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			body, _ := json.Marshal(ask("job-00000001", "script.run", Args{Name: "hello"}))
			if _, _, err := Dial(conn, c.cmd, c.agent, body); err != nil {
				t.Fatal(err)
			}
			b, err := readFrame(conn)
			if err != nil {
				t.Fatal(err)
			}
			var no refusal
			if json.Unmarshal(b, &no) != nil || !strings.Contains(no.Refused, c.want) {
				t.Fatalf("answer %q, want %q", b, c.want)
			}
		})
	}
	if _, err := os.Stat(r.jobDir("job-00000001")); err == nil {
		t.Fatal("a refused request left a job behind")
	}
}

// A request taken from the wire is no use on another connection.
func TestARecordedRequestIsWorthless(t *testing.T) {
	r := newRig(t, map[string][]string{Scripts: {"*"}})
	r.script("count", "echo x >> "+filepath.Join(r.StateDir, "count"), 0o755)

	a, err := net.Dial("unix", r.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	var sent bytes.Buffer
	body, _ := json.Marshal(ask("job-00000001", "script.run", Args{Name: "count"}))
	ch, _, err := Dial(struct {
		io.Reader
		io.Writer
		io.Closer
	}{a, io.MultiWriter(a, &sent), a}, r.cmd, "agent-1", body)
	if err != nil {
		t.Fatal(err)
	}
	if _, res := finish(t, ch); !res.OK {
		t.Fatalf("%+v", res)
	}
	_ = os.RemoveAll(r.jobDir("job-00000001")) // even if the host forgot about it

	b, err := net.Dial("unix", r.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	_ = b.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := readFrame(b); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write(sent.Bytes()); err != nil {
		t.Fatal(err)
	}
	if answer, err := readFrame(b); err != nil || !strings.Contains(string(answer), "signature is wrong") {
		t.Fatalf("%q %v", answer, err)
	}
	if n, _ := os.ReadFile(filepath.Join(r.StateDir, "count")); string(n) != "x\n" {
		t.Fatalf("ran again: %q", n)
	}
}

func TestTheAllowlistDecides(t *testing.T) {
	r := newRig(t, map[string][]string{Scripts: {"back*", "!backdoor"}})
	for _, n := range []string{"backup", "backdoor", "other"} {
		r.script(n, "echo ran "+n, 0o755)
	}
	r.script("backup-writable", "echo no", 0o777)
	run := func(id, action string, args Args) Result {
		_, res := finish(t, r.dial(ask(id, action, args)))
		return res
	}
	for _, c := range []struct {
		action string
		args   Args
		want   string
	}{
		{"script.run", Args{Name: "other"}, `leaves out "other"`},
		{"script.run", Args{Name: "backdoor"}, `leaves out "backdoor"`},
		{"script.run", Args{Name: "backup-writable"}, "only root can change"},
		{"script.run", Args{Name: "../backup"}, "not the name of a script"},
		{"container.restart", Args{Name: "web"}, "sudo nexora-agent operator allow containers"},
		{"host.restart", Args{}, "sudo nexora-agent operator allow power"},
		{"terminal", Args{}, "sudo nexora-agent operator allow terminal"},
		{"service.stop", Args{Name: "nexora-agent-operator"}, "can't be stopped from here"},
		{"service.stop", Args{Name: "--all"}, "not the name of a service"},
		{"shell.run", Args{}, "doesn't know how to do that"},
	} {
		if res := run("job-refused-1", c.action, c.args); res.OK || !strings.Contains(res.Message, c.want) {
			t.Errorf("%s %+v: %+v, want %q", c.action, c.args, res, c.want)
		}
	}
	if res := run("job-00000001", "script.run", Args{Name: "backup"}); !res.OK {
		t.Fatalf("%+v", res)
	}
	// A change on the host counts from the next request on
	r.allow(map[string][]string{})
	if res := run("job-00000002", "script.run", Args{Name: "backup"}); res.OK {
		t.Fatal("ran after it was no longer allowed")
	}
	if l := r.log.String(); !strings.Contains(l, "by=alex") || !strings.Contains(l, `leaves out \"other\"`) {
		t.Fatalf("log: %s", l)
	}
}

func TestAConfigurationOthersCanWriteIsRefused(t *testing.T) {
	r := newRig(t, map[string][]string{Scripts: {"*"}})
	if err := os.Chmod(r.ConfigFile, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(r.ConfigFile); err == nil || !strings.Contains(err.Error(), "writable by others") {
		t.Fatal(err)
	}
}

func TestAJobOutlivesItsConnectionAndTheOperator(t *testing.T) {
	r := newRig(t, map[string][]string{Scripts: {"*"}})
	r.script("slow", "echo one; while [ ! -e "+r.StateDir+"/go ]; do sleep 0.05; done; echo two; exit 3", 0o755)
	ch := r.dial(ask("job-00000001", "script.run", Args{Name: "slow"}))
	var seen string
	for !strings.Contains(seen, "one\n") {
		kind, p, err := ch.Receive()
		if err != nil || kind != FrameOutput {
			t.Fatalf("%c %q %v", kind, p, err)
		}
		seen += string(p)
	}
	ch.Close()
	r.stop()
	r.start() // as after an update of the agent itself

	// Asking again must not run it again
	ch = r.dial(ask("job-00000001", "script.run", Args{Name: "slow"}))
	if err := os.WriteFile(filepath.Join(r.StateDir, "go"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, res := finish(t, ch)
	if res.OK || res.Unknown || res.Exit != 3 || strings.Count(out, "one\n") != 1 || !strings.Contains(out, "two\n") {
		t.Fatalf("%q %+v", out, res)
	}
	// Picking up where one left off
	req := ask("job-00000001", "script.run", nil)
	req.Attach, req.Offset = true, int64(len(seen))
	if rest, res := finish(t, r.dial(req)); rest != out[len(seen):] || res.Exit != 3 {
		t.Fatalf("rest %q %+v", rest, res)
	}
	req.ID = "job-99999999"
	if _, res := finish(t, r.dial(req)); !res.Unknown {
		t.Fatalf("%+v", res)
	}
}

func TestOutputWaitsUntilItIsWanted(t *testing.T) {
	r := newRig(t, map[string][]string{Scripts: {"*"}})
	r.script("much", "head -c 200000 /dev/zero | tr '\\0' x", 0o755)
	req := ask("job-00000001", "script.run", Args{Name: "much"})
	req.Credit = 1000
	ch := r.dial(req)
	n := 0
	read := func() {
		kind, p, err := ch.Receive()
		if err != nil || kind != FrameOutput {
			t.Fatalf("%c %v", kind, err)
		}
		n += len(p)
	}
	read()
	time.Sleep(300 * time.Millisecond)
	if n > 1000+chunk {
		t.Fatalf("%d bytes without being asked", n)
	}
	if err := ch.Send(FrameCredit, binary.BigEndian.AppendUint32(nil, 1<<20)); err != nil {
		t.Fatal(err)
	}
	if out, res := finish(t, ch); n+len(out) < 200000 || !res.OK {
		t.Fatalf("%d bytes, %+v", n+len(out), res)
	}
}

func TestTerminal(t *testing.T) {
	r := newRig(t, map[string][]string{Terminal: {"*"}})
	ch := r.dial(ask("term-0000001", "terminal", Args{Cols: 90, Rows: 30}))
	kind, p, err := ch.Receive()
	if err != nil || kind != FrameNote || !strings.Contains(string(p), "someone") {
		t.Fatalf("%c %q %v", kind, p, err)
	}
	_ = ch.Send(FrameInput, []byte("stty size; test -t 0 && echo is-a-tty\n"))
	var out string
	until := func(s string) {
		t.Helper()
		for !strings.Contains(out, s) {
			kind, p, err := ch.Receive()
			if err != nil || kind != FrameOutput {
				t.Fatalf("%c %q %v after %q", kind, p, err, out)
			}
			out += string(p)
		}
	}
	until("30 90")
	until("\nis-a-tty")
	_ = ch.SendJSON(FrameResize, size{Cols: 120, Rows: 40})
	_ = ch.Send(FrameInput, []byte("stty size\n"))
	until("40 120")
	_ = ch.Send(FrameInput, []byte("exit 7\n"))
	if _, res := finish(t, ch); res.Exit != 7 {
		t.Fatalf("%+v", res)
	}

	// Hanging up ends what runs in it
	ch = r.dial(ask("term-0000002", "terminal", Args{}))
	mark := filepath.Join(r.StateDir, "pid")
	_ = ch.Send(FrameInput, []byte("echo $$ > "+mark+"; sleep 1000\n"))
	var pid string
	for i := 0; pid == "" && i < 100; i++ {
		time.Sleep(50 * time.Millisecond)
		b, _ := os.ReadFile(mark)
		pid = strings.TrimSpace(string(b))
	}
	ch.Close()
	for i := 0; ; i++ {
		if _, err := os.Stat("/proc/" + pid); pid != "" && err != nil {
			break
		}
		if i > 100 {
			t.Fatalf("the shell (%s) goes on", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

/* ── Docker ─────────────────────────────────────────────────────────── */

type fakeDocker struct {
	mu    sync.Mutex
	calls []string
}

func (r *rig) docker(containers []container) *fakeDocker {
	f := &fakeDocker{}
	l, err := net.Listen("unix", filepath.Join(filepath.Dir(r.socket), "docker.sock"))
	if err != nil {
		r.t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(containers) })
	mux.HandleFunc("POST /containers/{id}/exec", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"Id":"e1"}`)) })
	mux.HandleFunc("POST /containers/{id}/{verb}", func(w http.ResponseWriter, q *http.Request) {
		f.mu.Lock()
		f.calls = append(f.calls, q.PathValue("verb")+" "+q.PathValue("id"))
		f.mu.Unlock()
		if q.PathValue("id") == "broken" {
			http.Error(w, `{"message":"port is already allocated"}`, 500)
			return
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /exec/e1/resize", func(w http.ResponseWriter, q *http.Request) {})
	mux.HandleFunc("GET /exec/e1/json", func(w http.ResponseWriter, q *http.Request) { _, _ = w.Write([]byte(`{"ExitCode":0}`)) })
	mux.HandleFunc("POST /exec/e1/start", func(w http.ResponseWriter, q *http.Request) {
		_, _ = io.Copy(io.Discard, q.Body)
		conn, rw, _ := w.(http.Hijacker).Hijack()
		defer conn.Close()
		_, _ = conn.Write([]byte("HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n/ # "))
		line, _ := rw.ReadString('\n')
		_, _ = conn.Write([]byte("you said " + line))
	})
	srv := &httptest.Server{Listener: l, Config: &http.Server{Handler: mux}}
	srv.Start()
	r.t.Cleanup(srv.Close)
	return f
}

func member(id, service, dependsOn string) container {
	return container{ID: id, Names: []string{"/shop-" + service}, State: "running", Labels: map[string]string{
		"com.docker.compose.project": "shop", "com.docker.compose.service": service, "com.docker.compose.depends_on": dependsOn,
	}}
}

func TestContainersAndStacks(t *testing.T) {
	r := newRig(t, map[string][]string{Containers: {"*", "!vault"}, ContainerTerminal: {"web"}})
	f := r.docker([]container{
		{ID: "w1", Names: []string{"/web"}, State: "running"}, {ID: "v1", Names: []string{"/vault"}, State: "running"}, {ID: "broken", Names: []string{"/broken"}, State: "exited"},
		member("app", "app", "db:service_healthy:false,cache:service_started:true"), member("db", "db", ""), member("cache", "cache", "db:service_started:true"),
	})
	run := func(id, action string, args Args) Result {
		_, res := finish(t, r.dial(ask(id, action, args)))
		return res
	}
	if res := run("job-00000001", "container.restart", Args{Name: "web"}); !res.OK || res.Message != "web restarted" {
		t.Fatalf("%+v", res)
	}
	if res := run("job-00000002", "container.stop", Args{Name: "vault"}); res.OK {
		t.Fatal("vault is left out")
	}
	if res := run("job-00000003", "container.start", Args{Name: "nope"}); !strings.Contains(res.Message, "no container") {
		t.Fatalf("%+v", res)
	}
	if res := run("job-00000004", "container.start", Args{Name: "broken"}); !strings.Contains(res.Message, "port is already allocated") {
		t.Fatalf("%+v", res)
	}
	if res := run("job-00000005", "stack.restart", Args{Stack: "shop"}); !res.OK || !strings.Contains(res.Message, "3 containers") {
		t.Fatalf("%+v", res)
	}
	want := []string{"restart w1", "start broken", "stop app", "stop cache", "stop db", "start db", "start cache", "start app"}
	if !slices.Equal(f.calls, want) {
		t.Fatalf("calls %v\nwant %v", f.calls, want)
	}

	ch := r.dial(ask("term-0000001", "container.terminal", Args{Name: "web", Cols: 80, Rows: 24}))
	_ = ch.Send(FrameInput, []byte("hello\n"))
	if out, _ := finish(t, ch); out != "/ # you said hello\n" {
		t.Fatalf("%q", out)
	}
	// Linked containers have more than one name, in any order
	db := member("db", "db", "")
	db.Names = []string{"/shop-app/db", "/shop-db"}
	if db.name() != "shop-db" {
		t.Fatalf("%q", db.name())
	}

	if _, res := finish(t, r.dial(ask("term-0000002", "container.terminal", Args{Name: "shop-db"}))); res.OK {
		t.Fatal("only web may be entered")
	}
}

/* ── Reading what the tools say ─────────────────────────────────────── */

func TestPatterns(t *testing.T) {
	for _, c := range []struct {
		list []string
		name string
		want bool
	}{
		{nil, "a", false}, {[]string{"*"}, "a", true}, {[]string{"*"}, "a/b", true}, {[]string{"php*"}, "php8.3-fpm", true}, {[]string{"php*"}, "nginx", false},
		{[]string{"!ssh"}, "nginx", true}, {[]string{"!ssh"}, "ssh", false}, {[]string{"*", "!ssh*"}, "sshd", false},
	} {
		if got := matches(c.list, c.name); got != c.want {
			t.Errorf("%v %q: %v", c.list, c.name, got)
		}
	}
	for _, bad := range []string{"everything", "power=now", "services=", "services=[a"} {
		if _, _, err := ParseAllow(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	if name, p, err := ParseAllow("services=nginx, php*,!ssh"); err != nil || name != Services || !slices.Equal(p, []string{"nginx", "php*", "!ssh"}) {
		t.Fatalf("%s %v %v", name, p, err)
	}
}

func TestAServiceIsHeldAgainstAllItsNames(t *testing.T) {
	names := parseUnitNames("Id=ssh.service\nNames=ssh.service sshd.service\n")
	if !slices.Equal(names, []string{"ssh", "sshd"}) {
		t.Fatalf("%v", names)
	}
	for _, c := range []struct {
		list []string
		name string
		want bool
	}{
		{[]string{"*"}, "sshd", true}, {[]string{"*", "!ssh"}, "sshd", false}, {[]string{"*", "!sshd"}, "ssh", false},
		{[]string{"sshd"}, "sshd", true}, {[]string{"!nginx"}, "sshd", true},
	} {
		tk := &task{cfg: &Config{Allow: map[string][]string{Services: c.list}}}
		if why := tk.aliasRefused(c.name, names); (why == "") != c.want {
			t.Errorf("%v %s: %q", c.list, c.name, why)
		}
	}
	tk := &task{cfg: &Config{Allow: map[string][]string{Services: {"*"}}}}
	if tk.aliasRefused("helper", []string{"helper", "nexora-agent-operator"}) == "" {
		t.Error("the operator can be stopped by another name")
	}
}

func TestServicesDoNotIncludePowerOrARootShell(t *testing.T) {
	all := &task{cfg: &Config{Allow: map[string][]string{Services: {"*"}}}}
	power := &task{cfg: &Config{Allow: map[string][]string{Services: {"*"}, Power: {"*"}}}}
	for _, name := range []string{"systemd-reboot", "systemd-poweroff", "systemd-halt", "systemd-suspend", "rescue", "emergency", "killprocs"} {
		if all.serviceRefused(name) == "" || all.aliasRefused("helper", []string{"helper", name}) == "" {
			t.Errorf("%s goes through as a service", name)
		}
		if why := power.serviceRefused(name); why != "" {
			t.Errorf("%s with power: %s", name, why)
		}
	}
	if power.serviceRefused("debug-shell") == "" {
		t.Error("debug-shell can be started")
	}
	for _, name := range []string{"nginx", "systemd-resolved", "systemd-timesyncd", "rescue-bot", "ssh"} {
		if why := all.serviceRefused(name); why != "" {
			t.Errorf("%s: %s", name, why)
		}
	}
}

// waitFor polls until ok or fails the test.
func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; !ok(); i++ {
		if i > 200 {
			t.Fatal("still waiting: " + what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// shell opens a terminal and returns the number of the process in it.
func (r *rig) shell(id string) (*Channel, string) {
	r.t.Helper()
	ch := r.dial(ask(id, "terminal", Args{}))
	mark := filepath.Join(r.StateDir, id)
	_ = ch.Send(FrameInput, []byte("echo $$ > "+mark+"; sleep 1000\n"))
	var pid string
	waitFor(r.t, "the shell to start", func() bool {
		b, _ := os.ReadFile(mark)
		pid = strings.TrimSpace(string(b))
		return pid != ""
	})
	return ch, pid
}

func gone(pid string) func() bool {
	return func() bool { _, err := os.Stat("/proc/" + pid); return err != nil }
}

func TestDenyingEndsWhatIsOpen(t *testing.T) {
	r := newRig(t, map[string][]string{Terminal: {"*"}, Scripts: {"*"}})
	ch, pid := r.shell("term-0000001")
	r.script("long", "echo on; sleep 1000", 0o755)
	job := r.dial(ask("job-00000001", "script.run", Args{Name: "long"}))
	if kind, _, err := job.Receive(); err != nil || kind != FrameOutput {
		t.Fatalf("%c %v", kind, err)
	}

	denied := map[string][]string{Containers: {"*"}}
	r.allow(denied)
	if _, res := finish(t, ch); !strings.Contains(res.Message, "doesn't allow") {
		t.Fatalf("%+v", res)
	}
	waitFor(t, "the shell to end", gone(pid))

	if ended := EndDenied(r.StateDir, &Config{Allow: map[string][]string{Scripts: {"long"}}}); len(ended) != 0 {
		t.Fatalf("stopped what is still allowed: %v", ended)
	}
	if ended := EndDenied(r.StateDir, &Config{Allow: denied}); !slices.Equal(ended, []string{"long"}) {
		t.Fatalf("%v", ended)
	}
	if _, res := finish(t, job); res.OK || !strings.Contains(res.Message, "doesn't allow it any more") {
		t.Fatalf("%+v", res)
	}
	// Nor is its output handed out any longer
	req := ask("job-00000001", "script.run", nil)
	req.Attach = true
	if out, res := finish(t, r.dial(req)); out != "" || !res.Unknown || !strings.Contains(res.Message, "doesn't allow") {
		t.Fatalf("%q %+v", out, res)
	}
}

func TestStoppingTheOperatorEndsTerminals(t *testing.T) {
	r := newRig(t, map[string][]string{Terminal: {"*"}})
	_, pid := r.shell("term-0000001")
	r.stop()
	if !gone(pid)() {
		t.Fatalf("the shell (%s) goes on", pid)
	}
	r.start()
}

func TestHowMuchRunsAtOnce(t *testing.T) {
	r := newRig(t, map[string][]string{Scripts: {"*"}})
	wait := "echo on; while [ ! -e " + r.StateDir + "/go ]; do sleep 0.05; done"
	start := func(n int, name string) *Channel {
		r.script(name, wait, 0o755)
		return r.dial(ask(fmt.Sprintf("job-%08d", n), "script.run", Args{Name: name}))
	}
	first := start(0, "script-0")
	if kind, _, err := first.Receive(); err != nil || kind != FrameOutput {
		t.Fatalf("%c %v", kind, err)
	}
	if _, res := finish(t, r.dial(ask("job-00000100", "script.run", Args{Name: "script-0"}))); !strings.Contains(res.Message, "still running") {
		t.Fatalf("the same script twice: %+v", res)
	}
	for n := 1; n < maxJobs; n++ {
		if kind, _, err := start(n, fmt.Sprintf("script-%d", n)).Receive(); err != nil || kind != FrameOutput {
			t.Fatalf("job %d: %c %v", n, kind, err)
		}
	}
	if _, res := finish(t, start(200, "one-more")); !strings.Contains(res.Message, "Too many jobs") {
		t.Fatalf("%+v", res)
	}
	if err := os.WriteFile(filepath.Join(r.StateDir, "go"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, res := finish(t, first); !res.OK {
		t.Fatalf("%+v", res)
	}
}

func TestRootDecidesWhichCoreIsObeyed(t *testing.T) {
	ours, theirs := pkitest.NewCA(t), pkitest.NewCA(t)
	text := func(ca *pkitest.CA) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw}))
	}
	asked := ""
	no := func(fp string) error { asked = fp; return errors.New("no") }
	yes := func(fp string) error { asked = fp; return nil }

	// Nobody has vouched for it: ask, and change nothing on a no
	c := &Config{}
	if c.Trust("a1", ours.Cert, nil, no) == nil || c.CA != "" || c.AgentID != "" || asked != pki.Fingerprint(ours.Cert) {
		t.Fatalf("%+v, asked %q", c, asked)
	}
	if err := c.Trust("a1", ours.Cert, nil, yes); err != nil || c.CA != text(ours) || c.AgentID != "a1" {
		t.Fatalf("%v %+v", err, c)
	}
	// The same again needs no answer; another CA or agent does
	if err := c.Trust("a1", ours.Cert, nil, no); err != nil {
		t.Fatal(err)
	}
	if c.Trust("a1", theirs.Cert, nil, no) == nil || c.Trust("a2", ours.Cert, nil, no) == nil || c.CA != text(ours) || c.AgentID != "a1" {
		t.Fatalf("%+v", c)
	}
	// Root's note of the enrollment is enough, and only for what it says
	file := filepath.Join(t.TempDir(), EnrollmentFile)
	if note, err := LoadEnrollment(file); note != nil || err != nil {
		t.Fatalf("%v %v", note, err)
	}
	if err := (Enrollment{AgentID: "a3", CA: text(theirs)}).Save(file); err != nil {
		t.Fatal(err)
	}
	note, err := LoadEnrollment(file)
	if err != nil {
		t.Fatal(err)
	}
	if c.Trust("a4", theirs.Cert, note, no) == nil {
		t.Fatal("another agent id was taken")
	}
	if err := c.Trust("a3", theirs.Cert, note, no); err != nil || c.CA != text(theirs) || c.AgentID != "a3" {
		t.Fatalf("%v %+v", err, c)
	}
	if err := os.Chmod(file, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEnrollment(file); err == nil {
		t.Fatal("a note others can write was taken")
	}
}

func TestParsers(t *testing.T) {
	same := func(what string, got, want any) {
		t.Helper()
		a, _ := json.Marshal(got)
		b, _ := json.Marshal(want)
		if string(a) != string(b) {
			t.Errorf("%s:\n got %s\nwant %s", what, a, b)
		}
	}
	same("apt", parseApt(`Reading package lists...
Inst libssl3 [3.0.11-1~deb12u1] (3.0.13-1~deb12u1 Debian-Security:12/stable-security [amd64])
Inst curl [7.88.1-10+deb12u4] (7.88.1-10+deb12u5 Debian:12.5/stable [amd64]) []
Inst linux-image-6.1.0-21-amd64 (6.1.90-1 Debian-Security:12/stable-security [amd64])
Conf libssl3 (3.0.13-1~deb12u1 Debian-Security:12/stable-security [amd64])`), []Update{
		{Name: "libssl3", From: "3.0.11-1~deb12u1", To: "3.0.13-1~deb12u1", Security: true}, {Name: "curl", From: "7.88.1-10+deb12u4", To: "7.88.1-10+deb12u5"},
		{Name: "linux-image-6.1.0-21-amd64", To: "6.1.90-1", Security: true},
	})
	list := parseDnf("\nopenssl-libs.x86_64      1:3.2.2-3.fc40      updates\nvim-enhanced.x86_64   2:9.1.393-1.fc40    updates\npython3.12.x86_64 3.12.4-1.fc40 updates\nObsoleting Packages\nfoo.x86_64 1 updates\n")
	markDnf(list, "FEDORA-2024-1 Moderate/Sec.  openssl-libs-1:3.2.2-3.fc40.x86_64\nFEDORA-2024-2 security Critical openssl-libs-1:3.2.2-3.fc40.x86_64 2024-06-01 10:00:00\nFEDORA-2024-3 Low/Sec. vim-enhanced-2:9.0.1-1.fc40.x86_64")
	same("dnf", list, []Update{{Name: "openssl-libs", To: "1:3.2.2-3.fc40", Security: true, Severity: "critical"}, {Name: "vim-enhanced", To: "2:9.1.393-1.fc40"}, {Name: "python3.12", To: "3.12.4-1.fc40"}})
	same("zypper", parseZypper("S | Repository | Name | Current Version | Available Version | Arch\n--+--\nv | repo-oss | openssl-3 | 3.1.4-1.1 | 3.1.4-2.1 | x86_64\n"), []Update{{Name: "openssl-3", From: "3.1.4-1.1", To: "3.1.4-2.1"}})
	same("pacman", parsePacman("linux 6.9.1.arch1-1 -> 6.9.3.arch1-1\nfoo 1-1 -> 2-1 [ignored]\n"), []Update{{Name: "linux", From: "6.9.1.arch1-1", To: "6.9.3.arch1-1"}})
	same("apk", parseApk("Installed:                                Available:\nbusybox-1.36.1-r5                       < 1.36.1-r7 \nlibcrypto3-3.1.4-r5 < 3.1.5-r0\n"), []Update{{Name: "busybox", From: "1.36.1-r5", To: "1.36.1-r7"}, {Name: "libcrypto3", From: "3.1.4-r5", To: "3.1.5-r0"}})
	same("systemd", parseUnits(`nginx.service loaded active running A high performance web server
● smartd.service loaded failed failed Self Monitoring
systemd-tmpfiles-setup.service loaded active exited Create Volatile Files
cups.service loaded inactive dead CUPS Scheduler
gone.service not-found inactive dead gone.service`), []Service{
		{Name: "nginx", State: "running", Description: "A high performance web server"}, {Name: "smartd", State: "failed", Description: "Self Monitoring"},
		{Name: "systemd-tmpfiles-setup", State: "exited", Description: "Create Volatile Files"}, {Name: "cups", State: "stopped", Description: "CUPS Scheduler"},
	})
	same("openrc", parseRCStatus(" nginx                     [  started  ]\n crond   [  crashed  ]\n sshd  [  stopped  ]\n"), []Service{{Name: "nginx", State: "running"}, {Name: "crond", State: "failed"}, {Name: "sshd", State: "stopped"}})
}

// A process number from the Docker API may belong to another machine or
// namespace: nothing is signalled unless it is in the container's group.
func TestExecSignalsOnlyTheContainersProcesses(t *testing.T) {
	for _, c := range []struct {
		container string
		pid       int
	}{{"", os.Getpid()}, {"0123456789abcdef", os.Getpid()}, {"0123456789abcdef", 1}, {"0123456789abcdef", 0}, {"0123456789abcdef", -1}} {
		if (&execSession{container: c.container}).signal(c.pid, 0) {
			t.Errorf("pid %d was taken for one of container %q", c.pid, c.container)
		}
	}
}
