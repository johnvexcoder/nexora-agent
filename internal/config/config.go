// Package config loads agent settings from the environment.
//
// Variable names, defaults and validation match the TypeScript agent so an
// existing agent.env works unchanged.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/protocol"
)

// Config is the resolved agent configuration.
type Config struct {
	DashboardURL       string
	APIKey             string
	APIKeyFile         string
	AllowInsecureHTTP  bool
	PollInterval       time.Duration
	EventCheckInterval time.Duration
	HostID             string
	HostName           string
	DockerSocket       string
	LogLevel           string
	MaxEventsPerReport int
	HostRoot           string
	StateDir           string
	ProtocolVersion    int
	// MTLS is "auto" (use the client certificate in STATE_DIR, and obtain
	// one from the Core if the agent has none) or "off".
	MTLS string
	// MTLSURL overrides where the Core's mTLS listener is dialled
	// (https://host:port); empty means what the Core advertised.
	MTLSURL string
	// Stream is "auto" (keep the stream channel open) or "off" (HTTP only).
	Stream string
	// Operator is "auto" (carry actions between the Core and the operator on
	// this host, if one runs) or "off".
	Operator string
	// LogShipping is "off", "journal", "containers" or "on" (both).
	LogShipping string
	// LogExclude lists unit and container name patterns to leave out.
	LogExclude []string
	// LogRateLimit is the most lines a second shipped from one source.
	LogRateLimit int
}

// ShipJournal and ShipContainers read LogShipping.
func (c *Config) ShipJournal() bool    { return c.LogShipping == "on" || c.LogShipping == "journal" }
func (c *Config) ShipContainers() bool { return c.LogShipping == "on" || c.LogShipping == "containers" }

// Defaults match src/core/config.ts.
const (
	DefaultPollInterval       = 2 * time.Second
	DefaultEventCheckInterval = time.Second
	DefaultDockerSocket       = "/var/run/docker.sock"
	DefaultLogLevel           = "info"
	DefaultMaxEventsPerReport = 50
	DefaultHostRoot           = "/"
	DefaultStateDir           = "/var/lib/homelab-agent"
	DefaultLogRateLimit       = 200
)

// APIKeyPrefix is the Core discriminator every issued key starts with.
const APIKeyPrefix = "hl_"

var apiKeyPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,512}$`)

// ValidAPIKey reports whether key has the allowed charset and length.
func ValidAPIKey(key string) bool { return apiKeyPattern.MatchString(key) }

// Getenv is the environment lookup; tests replace it.
type Getenv func(string) string

// Load reads and validates the configuration. warn receives non-fatal notes.
func Load(getenv Getenv, warn func(string)) (*Config, error) {
	if warn == nil {
		warn = func(string) {}
	}
	c := &Config{}
	var err error

	if c.AllowInsecureHTTP, err = boolVar(getenv, "ALLOW_INSECURE_HTTP", false); err != nil {
		return nil, err
	}
	if c.DashboardURL, err = ValidateDashboardURL(getenv("DASHBOARD_URL"), c.AllowInsecureHTTP, warn); err != nil {
		return nil, err
	}

	c.APIKeyFile = getenv("API_KEY_FILE")
	if c.APIKeyFile != "" {
		if c.APIKey, err = ReadKeyFile(c.APIKeyFile, warn); err != nil {
			return nil, err
		}
	} else {
		if c.APIKey, err = validateKey(getenv("API_KEY"), warn); err != nil {
			return nil, err
		}
	}

	c.LogLevel = getenv("LOG_LEVEL")
	if c.LogLevel == "" {
		c.LogLevel = DefaultLogLevel
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return nil, errors.New("LOG_LEVEL must be debug, info, warn, or error")
	}

	poll, err := intVar(getenv, "POLL_INTERVAL", int(DefaultPollInterval/time.Millisecond))
	if err != nil {
		return nil, err
	}
	c.PollInterval = time.Duration(poll) * time.Millisecond
	ev, err := intVar(getenv, "EVENT_CHECK_INTERVAL", int(DefaultEventCheckInterval/time.Millisecond))
	if err != nil {
		return nil, err
	}
	c.EventCheckInterval = time.Duration(ev) * time.Millisecond
	if c.MaxEventsPerReport, err = intVar(getenv, "MAX_EVENTS_PER_REPORT", DefaultMaxEventsPerReport); err != nil {
		return nil, err
	}

	c.HostID = getenv("HOST_ID")
	c.HostName = getenv("HOST_NAME")
	c.DockerSocket = orDefault(getenv("DOCKER_SOCKET"), DefaultDockerSocket)
	c.HostRoot = orDefault(getenv("HOST_ROOT"), DefaultHostRoot)
	c.StateDir = orDefault(getenv("STATE_DIR"), DefaultStateDir)
	if err := checkStateDir(c.StateDir, warn); err != nil {
		return nil, err
	}

	if c.MTLS, err = choice(getenv, "MTLS", "auto", "auto", "off"); err != nil {
		return nil, err
	}
	if c.Stream, err = choice(getenv, "STREAM", "auto", "auto", "off"); err != nil {
		return nil, err
	}
	if c.Operator, err = choice(getenv, "OPERATOR", "auto", "auto", "off"); err != nil {
		return nil, err
	}
	if c.LogShipping, err = choice(getenv, "LOG_SHIPPING", "off", "off", "on", "journal", "containers"); err != nil {
		return nil, err
	}
	for _, p := range strings.Split(getenv("LOG_EXCLUDE"), ",") {
		if p = strings.TrimSuffix(strings.TrimSpace(p), ".service"); p == "" {
			continue
		}
		if _, err := path.Match(p, ""); err != nil {
			return nil, fmt.Errorf("LOG_EXCLUDE has an invalid pattern %q", p)
		}
		c.LogExclude = append(c.LogExclude, p)
	}
	if c.LogRateLimit, err = intVar(getenv, "LOG_RATE_LIMIT", DefaultLogRateLimit); err != nil {
		return nil, err
	}
	if raw := strings.TrimSpace(getenv("MTLS_URL")); raw != "" {
		mu, err := url.Parse(raw)
		if err != nil || mu.Scheme != "https" || mu.Host == "" || (mu.Path != "" && mu.Path != "/") || mu.RawQuery != "" || mu.Fragment != "" || mu.User != nil {
			return nil, errors.New("MTLS_URL must be an https://host:port origin without a path")
		}
		c.MTLSURL = strings.TrimRight(raw, "/")
	}

	c.ProtocolVersion = protocol.Default
	if pv := getenv("PROTOCOL_VERSION"); pv != "" {
		v, err := strconv.Atoi(pv)
		if err != nil {
			return nil, errors.New("PROTOCOL_VERSION must be an integer")
		}
		if !protocol.IsSupported(v) {
			return nil, fmt.Errorf("PROTOCOL_VERSION %d is not supported by this agent (supported: %v)", v, protocol.Supported)
		}
		c.ProtocolVersion = v
	}
	return c, nil
}

// ValidateDashboardURL checks a Core API URL and returns it without a
// trailing slash. Plain HTTP is refused for non-loopback hosts unless
// allowInsecure is set.
func ValidateDashboardURL(raw string, allowInsecure bool, warn func(string)) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("DASHBOARD_URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", errors.New("DASHBOARD_URL must be a valid http:// or https:// URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("DASHBOARD_URL must use http:// or https://")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Contains(raw, "?") || strings.Contains(raw, "#") {
		return "", errors.New("DASHBOARD_URL must not contain credentials, query parameters, or fragments")
	}
	if strings.TrimRight(u.Path, "/") != "/api" {
		return "", errors.New("DASHBOARD_URL must end in /api")
	}
	host := u.Hostname()
	loopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if u.Scheme == "http" && !loopback {
		if !allowInsecure {
			return "", errors.New("refusing to send the agent key over HTTP: use HTTPS or explicitly set ALLOW_INSECURE_HTTP=true for a trusted LAN")
		}
		if warn != nil {
			warn("ALLOW_INSECURE_HTTP=true: agent credentials are not encrypted in transit")
		}
	}
	return strings.TrimRight(raw, "/"), nil
}

// CurrentKey returns the API key, re-reading API_KEY_FILE so a rotated key is
// picked up without a restart. A rotated file holding an invalid key fails
// closed rather than sending a malformed header.
func (c *Config) CurrentKey() (string, error) {
	if c.APIKeyFile == "" {
		return c.APIKey, nil
	}
	return ReadKeyFile(c.APIKeyFile, nil)
}

// ReadKeyFile reads and validates a key file. Errors never include the key.
func ReadKeyFile(path string, warn func(string)) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("unable to read API_KEY_FILE %s: %w", path, err)
	}
	key := strings.TrimSpace(string(b))
	if key == "" {
		return "", fmt.Errorf("unable to read API_KEY_FILE %s: key file is empty", path)
	}
	k, err := validateKey(key, warn)
	if err != nil {
		return "", fmt.Errorf("unable to read API_KEY_FILE %s: %w", path, err)
	}
	return k, nil
}

func validateKey(key string, warn func(string)) (string, error) {
	if key == "" {
		return "", errors.New("API_KEY is required")
	}
	if !ValidAPIKey(key) {
		return "", errors.New("invalid API key: must be 1-512 chars of [A-Za-z0-9_-] with no spaces or control characters (use the hl_ key issued by the Core)")
	}
	if !strings.HasPrefix(key, APIKeyPrefix) && warn != nil {
		warn(`API key does not start with the Core prefix "hl_"; the Core will reject requests. Re-issue the key from the Core admin panel.`)
	}
	return key, nil
}

// checkStateDir is non-destructive: a missing directory is created later with
// 0700; a group/world-accessible one only warns; a file in its place fails.
func checkStateDir(dir string, warn func(string)) error {
	st, err := os.Stat(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if errors.Is(err, fs.ErrPermission) {
			warn(fmt.Sprintf("STATE_DIR %q is not readable by this process; the agent may be unable to persist state", dir))
			return nil
		}
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("STATE_DIR %q exists but is not a directory", dir)
	}
	if st.Mode().Perm()&0o077 != 0 {
		warn(fmt.Sprintf("STATE_DIR %q is group/world accessible (mode %o); consider chmod 700, it holds private agent state", dir, st.Mode().Perm()))
	}
	return nil
}

func intVar(getenv Getenv, key string, fallback int) (int, error) {
	raw := getenv(key)
	if raw == "" {
		return fallback, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 || n > 2_147_483_647 {
		return 0, fmt.Errorf("%s must be a positive integer below 2147483648", key)
	}
	return int(n), nil
}

func boolVar(getenv Getenv, key string, fallback bool) (bool, error) {
	raw := strings.ToLower(getenv(key))
	switch raw {
	case "":
		return fallback, nil
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("%s must be true or false", key)
}

func choice(getenv Getenv, key, fallback string, allowed ...string) (string, error) {
	raw := strings.ToLower(strings.TrimSpace(getenv(key)))
	if raw == "" {
		return fallback, nil
	}
	for _, a := range allowed {
		if raw == a {
			return raw, nil
		}
	}
	return "", fmt.Errorf("%s must be one of %s", key, strings.Join(allowed, ", "))
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// SlogLevel maps LOG_LEVEL to a slog level.
func (c *Config) SlogLevel() slog.Level {
	switch c.LogLevel {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	}
	return slog.LevelInfo
}
