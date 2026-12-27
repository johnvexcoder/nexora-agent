// Package transport sends agent payloads to the Core over HTTP(S).
//
// It owns protocol negotiation: when the Core rejects a newer envelope with a
// schema-type status, the client downgrades once for the life of the process
// and retries. Auth failures (401/403) and server errors (5xx) never
// downgrade, so a bad key or a Core outage can't silently change the wire
// format.
//
// It also owns endpoint choice. An enrolled agent first tries the Core's
// mTLS listener with its client certificate; if that is unreachable or
// refuses the certificate, the request goes to DASHBOARD_URL with the API
// key, and mTLS is retried after a cooldown (1 min doubling to 15 min).
//
// Once mTLS has worked, a listener that can't be reached is no reason to send
// the key over plain HTTP any more: someone on the network could block the
// port just to see it. Then the agent waits for the listener instead.
package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/protocol"
)

// MaxResponseBytes bounds how much of a Core response is read.
const MaxResponseBytes = 1 << 20

// MaxLogBody bounds Core response snippets echoed into logs.
const MaxLogBody = 300

// envelopeReject lists statuses that mean "the Core didn't understand this
// envelope" rather than "the request was unauthorised or the Core failed".
var envelopeReject = map[int]bool{400: true, 404: true, 406: true, 415: true, 422: true, 501: true}

// KeyFunc returns the API key to send, re-reading a key file if configured.
type KeyFunc func() (string, error)

// Via names the endpoint a request went to.
const (
	ViaMTLS = "mtls"
	ViaKey  = "key"
)

const (
	mtlsCooldownMin = time.Minute
	mtlsCooldownMax = 15 * time.Minute
)

// mtlsEndpoint is the Core's agent mTLS listener.
type mtlsEndpoint struct {
	baseURL   string
	http      *http.Client
	tls       *tls.Config
	downUntil time.Time
	cooldown  time.Duration
	// refused is set while the listener, proven to be the Core's, turns the
	// certificate down.
	refused bool
}

// Client posts JSON to the Core.
type Client struct {
	BaseURL      string
	AgentVersion string
	Key          KeyFunc
	HTTP         *http.Client
	Log          *slog.Logger
	// Proven reports whether mTLS has worked with the certificate in use and
	// that certificate is still valid. nil means no.
	Proven func() bool
	// OnMTLS is called after a request went through over mTLS.
	OnMTLS func()

	mu       sync.Mutex
	version  int
	override bool
	mtls     *mtlsEndpoint
	lastVia  string
	now      func() time.Time
}

// New returns a client speaking the configured protocol version.
func New(baseURL, agentVersion string, version int, key KeyFunc, log *slog.Logger) *Client {
	if log == nil {
		log = slog.Default()
	}
	return &Client{
		BaseURL:      strings.TrimRight(baseURL, "/"),
		AgentVersion: agentVersion,
		Key:          key,
		HTTP: &http.Client{
			Timeout: 30 * time.Second,
			// Never follow redirects: a redirect could carry the agent key
			// to a host the operator never configured.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				ForceAttemptHTTP2:     true,
				MaxIdleConns:          2,
				IdleConnTimeout:       90 * time.Second,
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 30 * time.Second,
			},
		},
		Log:     log,
		version: version,
		now:     time.Now,
	}
}

// EnableMTLS makes the mTLS listener at baseURL (…/api) the preferred
// endpoint. cfg must present the client certificate (pki.Holder.TLSConfig).
// Calling it again replaces the endpoint.
func (c *Client) EnableMTLS(baseURL string, cfg *tls.Config) error {
	if !strings.HasPrefix(baseURL, "https://") {
		return errors.New("the mTLS endpoint must be an https:// URL")
	}
	dialer := &net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}
	ep := &mtlsEndpoint{
		baseURL: strings.TrimRight(baseURL, "/"),
		tls:     cfg,
		http: &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{
				// No proxy: an HTTP proxy can't carry the client certificate.
				DialContext:           dialer.DialContext,
				TLSClientConfig:       cfg,
				ForceAttemptHTTP2:     true,
				MaxIdleConns:          2,
				IdleConnTimeout:       90 * time.Second,
				TLSHandshakeTimeout:   6 * time.Second,
				ResponseHeaderTimeout: 30 * time.Second,
			},
		},
	}
	c.mu.Lock()
	old := c.mtls
	c.mtls = ep
	c.mu.Unlock()
	if old != nil {
		old.http.CloseIdleConnections()
	}
	return nil
}

// MTLSEnabled reports whether an mTLS endpoint is configured.
func (c *Client) MTLSEnabled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mtls != nil
}

// ResetConnections drops pooled connections so the next request makes a new
// TLS handshake (after a certificate renewal) and retries mTLS right away.
func (c *Client) ResetConnections() {
	c.mu.Lock()
	ep := c.mtls
	if ep != nil {
		ep.downUntil = time.Time{}
	}
	c.mu.Unlock()
	if ep != nil {
		ep.http.CloseIdleConnections()
	}
	c.HTTP.CloseIdleConnections()
}

// LastVia is the endpoint the last completed request used ("" before any).
func (c *Client) LastVia() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastVia
}

// activeMTLS returns the mTLS endpoint unless it is cooling down. There is no
// cooling down while the key is held back: nothing else is left to try.
func (c *Client) activeMTLS() *mtlsEndpoint {
	held := c.keyHeld()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.mtls == nil || (!held && c.now().Before(c.mtls.downUntil)) {
		return nil
	}
	return c.mtls
}

// keyHeld reports whether the API key must not be sent: it would cross the
// network in clear although this host has a certificate that works. A Core
// that itself turns the certificate down is another matter, since nobody else
// can answer on the listener.
func (c *Client) keyHeld() bool {
	c.mu.Lock()
	open := c.mtls == nil || c.mtls.refused
	c.mu.Unlock()
	return !open && InClear(c.BaseURL) && c.Proven != nil && c.Proven()
}

// InClear reports whether requests to base can be read on the network: plain
// HTTP to anything but this host.
func InClear(base string) bool {
	u, err := url.Parse(base)
	if err != nil {
		return true
	}
	if u.Scheme == "https" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback())
}

// MTLSFailed records an mTLS failure (from a request or a stream dial) and
// starts or extends the cooldown.
func (c *Client) MTLSFailed(reason string) {
	held := c.keyHeld()
	c.mu.Lock()
	ep := c.mtls
	if ep == nil {
		c.mu.Unlock()
		return
	}
	first := ep.cooldown == 0
	if first {
		ep.cooldown = mtlsCooldownMin
	} else {
		ep.cooldown = min(ep.cooldown*2, mtlsCooldownMax)
	}
	ep.downUntil = c.now().Add(ep.cooldown)
	cooldown := ep.cooldown
	c.mu.Unlock()
	if held {
		if first {
			c.Log.Warn(fmt.Sprintf("mTLS listener %s unavailable (%s). This host has used it before, so its API key isn't sent over plain HTTP instead; waiting for the listener. If it is gone for good, use HTTPS or set MTLS=off.", hostOf(ep.baseURL), reason), "module", "api")
		}
		return
	}
	if first {
		c.Log.Warn(fmt.Sprintf("mTLS listener %s unavailable (%s); using DASHBOARD_URL with the API key, retrying mTLS in %s. Publish the Core's agent TLS port (AGENT_TLS_BIND_ADDRESS) to use mTLS.", hostOf(ep.baseURL), reason, cooldown), "module", "api")
	} else {
		c.Log.Debug(fmt.Sprintf("mTLS still unavailable (%s); next try in %s", reason, cooldown), "module", "api")
	}
}

func (c *Client) mtlsOK() {
	c.mu.Lock()
	recovered := c.mtls != nil && c.mtls.cooldown != 0
	if c.mtls != nil {
		c.mtls.cooldown = 0
		c.mtls.downUntil = time.Time{}
		c.mtls.refused = false
	}
	c.lastVia = ViaMTLS
	c.mu.Unlock()
	if c.OnMTLS != nil {
		c.OnMTLS()
	}
	if recovered {
		c.Log.Info("mTLS listener reachable again; reporting over mTLS", "module", "api")
	}
}

func hostOf(base string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(base, "https://"), "http://")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	return s
}

// mtlsRejected reports whether a result means "try the API key instead":
// a network or TLS failure, or a refused certificate.
func mtlsRejected(r Result) bool {
	return r.Err != nil || r.Status == http.StatusUnauthorized || r.Status == http.StatusForbidden ||
		r.Status == http.StatusMisdirectedRequest || r.Status == 495 || r.Status == 496
}

// Target is one place the stream channel can dial, in preference order.
type Target struct {
	Via    string
	URL    string // ws:// or wss:// …/api/agent/stream
	TLS    *tls.Config
	Header http.Header
}

// StreamTargets lists where to open the stream: the mTLS listener (unless
// it is cooling down), then DASHBOARD_URL with the API key.
func (c *Client) StreamTargets() []Target {
	var out []Target
	hdr := func() http.Header {
		h := http.Header{}
		h.Set("User-Agent", "nexora-agent/"+c.AgentVersion)
		h.Set("X-Agent-Version", c.AgentVersion)
		h.Set("X-Protocol-Version", "1")
		return h
	}
	if ep := c.activeMTLS(); ep != nil {
		out = append(out, Target{Via: ViaMTLS, URL: wsURL(ep.baseURL), TLS: ep.tls, Header: hdr()})
	}
	if c.keyHeld() {
		return out
	}
	if key, err := c.Key(); err == nil && key != "" {
		h := hdr()
		h.Set("X-Agent-Key", key)
		out = append(out, Target{Via: ViaKey, URL: wsURL(c.BaseURL), Header: h})
	}
	return out
}

func wsURL(base string) string {
	if strings.HasPrefix(base, "https://") {
		return "wss://" + strings.TrimPrefix(base, "https://") + "/agent/stream"
	}
	return "ws://" + strings.TrimPrefix(base, "http://") + "/agent/stream"
}

// Version is the protocol version currently spoken on the wire.
func (c *Client) Version() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.version
}

// Result is the outcome of one send.
type Result struct {
	OK      bool
	Status  int
	Body    []byte
	Err     error
	Version int
}

// Send posts payload to path, wrapping it for the active protocol version and
// downgrading once if the Core rejects the envelope.
func (c *Client) Send(ctx context.Context, host protocol.HostInfo, path string, payload any, timestamp int64) Result {
	version := c.Version()
	for attempt := 0; attempt < 2; attempt++ {
		res := c.post(ctx, version, path, protocol.Wrap(version, c.AgentVersion, host, payload, timestamp))
		if res.Err != nil || res.OK || !envelopeReject[res.Status] || version <= protocol.V0 {
			return res
		}
		version = c.downgrade(version)
	}
	return Result{Version: version, Err: errors.New("protocol negotiation failed")}
}

func (c *Client) downgrade(current int) int {
	fallback := protocol.V0
	for _, v := range protocol.Supported {
		if v < current && v > fallback {
			fallback = v
		}
	}
	c.mu.Lock()
	c.version = fallback
	c.override = true
	c.mu.Unlock()
	c.Log.Warn(fmt.Sprintf("Core rejected protocol v%d; downgrading to v%d. Upgrade the Core to restore v%d.", current, fallback, current), "module", "api")
	return fallback
}

func (c *Client) post(ctx context.Context, version int, path string, body any) Result {
	buf, err := json.Marshal(body)
	if err != nil {
		return Result{Version: version, Err: fmt.Errorf("encode %s: %w", path, err)}
	}
	return c.postBytes(ctx, version, path, buf)
}

// PostRaw posts body as is (no envelope, no downgrade), for endpoints whose
// schema doesn't change with the protocol version, like /agent/cert/renew.
func (c *Client) PostRaw(ctx context.Context, path string, body any) Result {
	buf, err := json.Marshal(body)
	if err != nil {
		return Result{Err: fmt.Errorf("encode %s: %w", path, err)}
	}
	return c.postBytes(ctx, protocol.V0, path, buf)
}

func (c *Client) postBytes(ctx context.Context, version int, path string, buf []byte) Result {
	if ep := c.activeMTLS(); ep != nil {
		res := c.do(ctx, ep.http, ep.baseURL, "", version, path, buf)
		if !mtlsRejected(res) {
			c.mtlsOK()
			return res
		}
		if ctx.Err() != nil {
			return res
		}
		if res.Err == nil {
			c.mu.Lock()
			ep.refused = true
			c.mu.Unlock()
		}
		c.MTLSFailed(res.Describe())
		if c.keyHeld() {
			return res
		}
	}
	key, err := c.Key()
	if err != nil {
		return Result{Version: version, Err: err}
	}
	res := c.do(ctx, c.HTTP, c.BaseURL, key, version, path, buf)
	if res.Err == nil {
		c.mu.Lock()
		c.lastVia = ViaKey
		c.mu.Unlock()
	}
	return res
}

func (c *Client) do(ctx context.Context, hc *http.Client, base, key string, version int, path string, buf []byte) Result {
	res := Result{Version: version}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(buf))
	if err != nil {
		res.Err = err
		return res
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "nexora-agent/"+c.AgentVersion)
	if key != "" {
		req.Header.Set("X-Agent-Key", key)
	}
	req.Header.Set("X-Agent-Version", c.AgentVersion)
	if version > protocol.V0 {
		req.Header.Set("X-Protocol-Version", strconv.Itoa(version))
	}
	resp, err := hc.Do(req)
	if err != nil {
		res.Err = err
		return res
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		res.Err = err
		return res
	}
	if len(data) > MaxResponseBytes {
		res.Err = errors.New("response exceeded 1 MiB")
		return res
	}
	res.Status = resp.StatusCode
	res.OK = resp.StatusCode >= 200 && resp.StatusCode < 300
	res.Body = data
	return res
}

// Describe renders a failed result for a log line without leaking secrets.
func (r Result) Describe() string {
	if r.Err != nil {
		return r.Err.Error()
	}
	return fmt.Sprintf("%d: %s", r.Status, SanitizeLogBody(string(r.Body), MaxLogBody))
}

// SanitizeLogBody makes a Core response safe to log: tabs become spaces,
// other control characters (CR/LF/ANSI escapes) are dropped, and the result
// is capped at max runes. A broken Core can't forge log lines or spill a
// request it echoed back.
func SanitizeLogBody(body string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range body {
		if n >= max {
			break
		}
		switch {
		case r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			continue
		default:
			b.WriteRune(r)
		}
		n++
	}
	return b.String()
}

// WantsRotation reports whether a Core answer asks for a new certificate.
func WantsRotation(body []byte) bool {
	var v struct {
		Rotate bool `json:"rotateCertificate"`
	}
	return json.Unmarshal(body, &v) == nil && v.Rotate
}

// EchoedHostID extracts a non-empty string hostId from a Core response body.
func EchoedHostID(body []byte) string {
	var v struct {
		HostID any `json:"hostId"`
	}
	if json.Unmarshal(body, &v) != nil {
		return ""
	}
	s, _ := v.HostID.(string)
	return s
}
