// Package transport sends agent payloads to the Core over HTTP(S).
//
// It owns protocol negotiation: when the Core rejects a newer envelope with a
// schema-type status, the client downgrades once for the life of the process
// and retries. Auth failures (401/403) and server errors (5xx) never
// downgrade, so a bad key or a Core outage can't silently change the wire
// format.
package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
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

// Client posts JSON to the Core.
type Client struct {
	BaseURL      string
	AgentVersion string
	Key          KeyFunc
	HTTP         *http.Client
	Log          *slog.Logger

	mu       sync.Mutex
	version  int
	override bool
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
	}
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
	res := Result{Version: version}
	key, err := c.Key()
	if err != nil {
		res.Err = err
		return res
	}
	buf, err := json.Marshal(body)
	if err != nil {
		res.Err = fmt.Errorf("encode %s: %w", path, err)
		return res
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(buf))
	if err != nil {
		res.Err = err
		return res
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "nexora-agent/"+c.AgentVersion)
	req.Header.Set("X-Agent-Key", key)
	req.Header.Set("X-Agent-Version", c.AgentVersion)
	if version > protocol.V0 {
		req.Header.Set("X-Protocol-Version", strconv.Itoa(version))
	}
	resp, err := c.HTTP.Do(req)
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
