package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) Getenv { return func(k string) string { return m[k] } }

func base(t *testing.T) map[string]string {
	return map[string]string{
		"DASHBOARD_URL": "https://core.lan/api",
		"API_KEY":       "hl_abcDEF123_-",
		"STATE_DIR":     t.TempDir(),
	}
}

func TestLoadDefaults(t *testing.T) {
	c, err := Load(env(base(t)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.PollInterval != 2*time.Second || c.EventCheckInterval != time.Second {
		t.Fatalf("intervals: %v %v", c.PollInterval, c.EventCheckInterval)
	}
	if c.ProtocolVersion != 0 || c.MaxEventsPerReport != 50 || c.DockerSocket != DefaultDockerSocket || c.HostRoot != "/" {
		t.Fatalf("defaults: %+v", c)
	}
	if c.DashboardURL != "https://core.lan/api" {
		t.Fatal(c.DashboardURL)
	}
}

func TestDashboardURLRules(t *testing.T) {
	cases := map[string]string{
		"":                             "required",
		"ftp://core/api":               "http",
		"https://core.lan/":            "end in /api",
		"https://core.lan/api/v2":      "end in /api",
		"https://u:p@core.lan/api":     "credentials",
		"https://core.lan/api?x=1":     "credentials",
		"https://core.lan/api#frag":    "credentials",
		"http://192.168.1.10:3000/api": "HTTP",
		"not a url":                    "valid",
	}
	for url, want := range cases {
		m := base(t)
		m["DASHBOARD_URL"] = url
		_, err := Load(env(m), nil)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want error containing %q", url, err, want)
		}
	}
	for _, ok := range []string{"https://core.lan/api/", "http://localhost:4000/api", "http://127.0.0.1/api", "http://[::1]:4000/api"} {
		m := base(t)
		m["DASHBOARD_URL"] = ok
		if _, err := Load(env(m), nil); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
}

func TestInsecureHTTPNeedsOptIn(t *testing.T) {
	m := base(t)
	m["DASHBOARD_URL"] = "http://192.168.1.10:3000/api"
	m["ALLOW_INSECURE_HTTP"] = "TRUE"
	var warned []string
	if _, err := Load(env(m), func(s string) { warned = append(warned, s) }); err != nil {
		t.Fatal(err)
	}
	if len(warned) == 0 {
		t.Fatal("expected an insecure-transport warning")
	}
	m["ALLOW_INSECURE_HTTP"] = "yes"
	if _, err := Load(env(m), nil); err == nil {
		t.Fatal("non-boolean accepted")
	}
}

func TestAPIKeyValidation(t *testing.T) {
	for _, bad := range []string{"", "hl_has space", "hl_quote\"", "hl_ünïcode", strings.Repeat("a", 513)} {
		m := base(t)
		m["API_KEY"] = bad
		if _, err := Load(env(m), nil); err == nil {
			t.Errorf("key %q accepted", bad)
		} else if bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("error echoes the key: %v", err)
		}
	}
	m := base(t)
	m["API_KEY"] = "noprefix"
	var warned bool
	if _, err := Load(env(m), func(string) { warned = true }); err != nil || !warned {
		t.Fatalf("missing hl_ prefix should warn, not fail: %v %v", err, warned)
	}
}

func TestAPIKeyFileIsReReadAndTrimmed(t *testing.T) {
	m := base(t)
	f := filepath.Join(t.TempDir(), "key")
	os.WriteFile(f, []byte("  hl_first\n"), 0o600)
	m["API_KEY_FILE"] = f
	m["API_KEY"] = "ignored"
	c, err := Load(env(m), nil)
	if err != nil {
		t.Fatal(err)
	}
	if k, _ := c.CurrentKey(); k != "hl_first" {
		t.Fatal(k)
	}
	os.WriteFile(f, []byte("hl_rotated\n"), 0o600)
	if k, _ := c.CurrentKey(); k != "hl_rotated" {
		t.Fatalf("rotation not picked up: %q", k)
	}
	os.WriteFile(f, []byte("bad key\n"), 0o600)
	if _, err := c.CurrentKey(); err == nil {
		t.Fatal("invalid rotated key must fail closed")
	}
	os.WriteFile(f, []byte("\n"), 0o600)
	if _, err := Load(env(m), nil); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty file: %v", err)
	}
}

func TestIntervalsAndProtocol(t *testing.T) {
	m := base(t)
	m["POLL_INTERVAL"] = "10000"
	m["PROTOCOL_VERSION"] = "1"
	c, err := Load(env(m), nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.PollInterval != 10*time.Second || c.ProtocolVersion != 1 {
		t.Fatalf("%v %d", c.PollInterval, c.ProtocolVersion)
	}
	for k, v := range map[string]string{"POLL_INTERVAL": "0", "EVENT_CHECK_INTERVAL": "-5", "MAX_EVENTS_PER_REPORT": "1.5", "PROTOCOL_VERSION": "7", "LOG_LEVEL": "trace"} {
		m := base(t)
		m[k] = v
		if _, err := Load(env(m), nil); err == nil {
			t.Errorf("%s=%s accepted", k, v)
		}
	}
}

func TestStateDirChecks(t *testing.T) {
	m := base(t)
	f := filepath.Join(t.TempDir(), "file")
	os.WriteFile(f, nil, 0o600)
	m["STATE_DIR"] = f
	if _, err := Load(env(m), nil); err == nil {
		t.Fatal("a file as STATE_DIR must fail")
	}
	d := t.TempDir()
	os.Chmod(d, 0o755)
	m["STATE_DIR"] = d
	var warned bool
	if _, err := Load(env(m), func(string) { warned = true }); err != nil || !warned {
		t.Fatalf("world-readable STATE_DIR should warn: %v %v", err, warned)
	}
	m["STATE_DIR"] = filepath.Join(t.TempDir(), "missing")
	if _, err := Load(env(m), nil); err != nil {
		t.Fatalf("missing STATE_DIR is created later: %v", err)
	}
}

func TestLogShipping(t *testing.T) {
	c, err := Load(env(base(t)), nil)
	if err != nil || c.ShipJournal() || c.ShipContainers() || c.LogRateLimit != 200 {
		t.Fatalf("logs must stay on the host unless asked for: %+v %v", c, err)
	}
	for mode, want := range map[string][2]bool{"on": {true, true}, "journal": {true, false}, "containers": {false, true}, "off": {false, false}} {
		m := base(t)
		m["LOG_SHIPPING"] = mode
		c, err := Load(env(m), nil)
		if err != nil || c.ShipJournal() != want[0] || c.ShipContainers() != want[1] {
			t.Errorf("%s: %+v %v", mode, c, err)
		}
	}
	m := base(t)
	m["LOG_EXCLUDE"] = " sshd.service, vault*,,audit"
	if c, err := Load(env(m), nil); err != nil || strings.Join(c.LogExclude, "|") != "sshd|vault*|audit" {
		t.Errorf("exclude: %v %v", c, err)
	}
	for k, v := range map[string]string{"LOG_SHIPPING": "true", "LOG_EXCLUDE": "a,[", "LOG_RATE_LIMIT": "0"} {
		m := base(t)
		m[k] = v
		if _, err := Load(env(m), nil); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("%s=%s: %v", k, v, err)
		}
	}
}
