// Package stream keeps the agent's persistent channel to the Core open.
//
// The channel is a WebSocket on /api/agent/stream (subprotocol
// nexora.agent.v1), dialled on the mTLS listener when the agent has a
// certificate, else through DASHBOARD_URL with the API key. Reports and
// events sent here are acknowledged by id; when the stream is down the agent
// uses HTTP, so the stream is an optimisation, never a dependency.
//
// Messages are JSON objects with a "type": see the Core's agentStream.ts.
package stream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/transport"
	"github.com/johnvexcoder/nexora-agent/internal/ws"
)

// Subprotocol is the stream protocol name and version.
const Subprotocol = "nexora.agent.v1"

const (
	minBackoff      = time.Second
	maxBackoff      = time.Minute
	authBackoff     = 5 * time.Minute
	defaultIdle     = 60 * time.Second
	ackTimeout      = 15 * time.Second
	closeRevoked    = 4001
	maxPendingAcks  = 64
	commandCapacity = 8
)

// upgradeEvery is how often a stream on the API key checks whether mTLS is
// worth trying again (the transport's cooldown decides; a probe dials only
// once it has passed).
const upgradeEvery = 30 * time.Second

// Command is an instruction from the Core.
type Command struct {
	Type string
}

// Ack is the Core's answer to a report or events message.
type Ack struct {
	Status int
	Body   json.RawMessage
}

// OK reports a 2xx acknowledgement.
func (a Ack) OK() bool { return a.Status >= 200 && a.Status < 300 }

// Targets returns where to dial, in order (transport.Client.StreamTargets).
type Targets func() []transport.Target

// Operator passes sealed messages on to the operator, the root process that
// carries out approved actions (see internal/operator).
type Operator interface {
	// Attach is called for every new connection. send puts a message on it;
	// detached ends when it is gone.
	Attach(detached context.Context, send func(fields map[string]any) error)
	// Handle takes a message whose type starts with "op.".
	Handle(typ, channel string, data []byte)
}

// Client is the stream connection manager.
type Client struct {
	targets Targets
	// Operator is optional; without it the Core is told that this host
	// carries out no actions.
	Operator Operator
	// OnMTLSFailure is told when the mTLS target can't be dialled.
	OnMTLSFailure func(reason string)
	log           *slog.Logger

	mu   sync.Mutex
	conn *ws.Conn
	via  string
	// reconnecting marks a close asked for by Reconnect, not a failure.
	reconnecting bool
	// upgrade is an mTLS connection that replaces the current key one.
	upgrade      *ws.Conn
	upgradeEvery time.Duration
	pending      map[string]chan Ack
	seq          uint64
	cmds         chan Command
	kick         chan struct{}
}

// New builds a client; call Run to connect.
func New(targets Targets, log *slog.Logger) *Client {
	return &Client{
		targets: targets,
		log:     log,
		pending: map[string]chan Ack{},
		cmds:    make(chan Command, commandCapacity),
		kick:    make(chan struct{}, 1),

		upgradeEvery: upgradeEvery,
	}
}

// Commands delivers Core instructions (collect, rotate).
func (c *Client) Commands() <-chan Command { return c.cmds }

// Connected reports whether the stream is up, and over which endpoint.
func (c *Client) Connected() (bool, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn != nil, c.via
}

// Reconnect drops the current connection (after a certificate renewal) and
// dials again at once.
func (c *Client) Reconnect() {
	c.mu.Lock()
	conn := c.conn
	c.reconnecting = conn != nil
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close(1000, "reconnecting")
	}
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

// Run keeps the stream connected until ctx ends.
func (c *Client) Run(ctx context.Context) {
	failures := 0
	var next *ws.Conn
	for ctx.Err() == nil {
		conn, via, err := next, transport.ViaMTLS, error(nil)
		next = nil
		if conn == nil {
			conn, via, err = c.dial(ctx)
		}
		if err != nil {
			failures++
			delay := backoff(failures)
			var he *ws.HandshakeError
			if errors.As(err, &he) && (he.Status == http.StatusUnauthorized || he.Status == http.StatusForbidden) {
				delay = authBackoff
			}
			if failures == 1 {
				c.log.Warn(fmt.Sprintf("Stream channel unavailable (%s); reporting over HTTP, retrying in %s", err, delay.Round(time.Second)), "module", "stream")
			} else {
				c.log.Debug(fmt.Sprintf("stream dial failed (%s); retry in %s", err, delay.Round(time.Second)), "module", "stream")
			}
			if !c.sleep(ctx, delay) {
				return
			}
			continue
		}
		failures = 0
		err = c.serve(ctx, conn, via)
		if ctx.Err() != nil {
			return
		}
		c.mu.Lock()
		asked := c.reconnecting
		c.reconnecting = false
		next, c.upgrade = c.upgrade, nil
		c.mu.Unlock()
		var ce *ws.CloseError
		switch {
		case next != nil:
			c.log.Info("mTLS is reachable again; moving the stream channel to it", "module", "stream")
		case asked:
			c.log.Info("Reconnecting the stream channel with the new credentials", "module", "stream")
			if !c.sleep(ctx, 0) {
				return
			}
		case errors.As(err, &ce) && ce.Code == closeRevoked:
			c.log.Warn("The Core closed the stream: credentials revoked", "module", "stream")
			if !c.sleep(ctx, authBackoff) {
				return
			}
		case err != nil:
			c.log.Info(fmt.Sprintf("Stream channel closed (%s); reconnecting", err), "module", "stream")
			if !c.sleep(ctx, minBackoff+time.Duration(rand.Float64()*float64(time.Second))) {
				return
			}
		}
	}
}

func (c *Client) sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-c.kick:
		return true
	case <-t.C:
		return true
	}
}

func backoff(failures int) time.Duration {
	d := minBackoff << min(failures-1, 6)
	if d > maxBackoff {
		d = maxBackoff
	}
	return d + time.Duration(rand.Float64()*float64(d)/5)
}

func (c *Client) dial(ctx context.Context) (*ws.Conn, string, error) {
	targets := c.targets()
	if len(targets) == 0 {
		return nil, "", errors.New("no endpoint configured")
	}
	var lastErr error
	for _, t := range targets {
		conn, err := ws.Dial(ctx, t.URL, ws.Options{Header: t.Header, TLS: t.TLS, Subprotocol: Subprotocol, Timeout: 10 * time.Second})
		if err == nil {
			return conn, t.Via, nil
		}
		lastErr = err
		if t.Via == transport.ViaMTLS && c.OnMTLSFailure != nil {
			c.OnMTLSFailure(err.Error())
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, "", lastErr
}

type message struct {
	Type        string          `json:"type"`
	ID          string          `json:"id,omitempty"`
	Status      int             `json:"status,omitempty"`
	Body        json.RawMessage `json:"body,omitempty"`
	HeartbeatMs int64           `json:"heartbeatMs,omitempty"`
	TS          int64           `json:"ts,omitempty"`
	Auth        string          `json:"auth,omitempty"`
	HostID      string          `json:"hostId,omitempty"`
	Channel     string          `json:"ch,omitempty"`
	Data        []byte          `json:"data,omitempty"`
}

func (c *Client) serve(ctx context.Context, conn *ws.Conn, via string) error {
	idle := defaultIdle
	stop := context.AfterFunc(ctx, func() { _ = conn.Close(1001, "agent stopping") })
	defer stop()
	defer c.detach(conn)
	attached, detached := context.WithCancel(ctx)
	defer detached()
	if via == transport.ViaKey {
		done := make(chan struct{})
		defer func() {
			c.mu.Lock()
			close(done)
			c.mu.Unlock()
		}()
		go c.probeMTLS(ctx, conn, done)
	}

	welcomed := false
	for {
		_ = conn.SetReadDeadline(time.Now().Add(idle))
		op, data, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		if op != ws.OpText {
			continue
		}
		var m message
		if json.Unmarshal(data, &m) != nil {
			continue
		}
		switch m.Type {
		case "welcome":
			if m.HeartbeatMs > 0 {
				idle = 3 * time.Duration(m.HeartbeatMs) * time.Millisecond
			}
			if !welcomed {
				welcomed = true
				c.attach(conn, via)
				c.log.Info(fmt.Sprintf("Stream channel connected (%s)", map[string]string{transport.ViaMTLS: "mTLS", transport.ViaKey: "API key"}[via]), "module", "stream")
				if c.Operator != nil {
					c.Operator.Attach(attached, func(fields map[string]any) error {
						b, err := json.Marshal(fields)
						if err != nil {
							return err
						}
						return conn.WriteMessage(ws.OpText, b)
					})
				}
			}
		case "ping":
			b, _ := json.Marshal(map[string]any{"type": "pong", "ts": m.TS})
			if err := conn.WriteMessage(ws.OpText, b); err != nil {
				return err
			}
		case "ack":
			c.mu.Lock()
			ch := c.pending[m.ID]
			delete(c.pending, m.ID)
			c.mu.Unlock()
			if ch != nil {
				ch <- Ack{Status: m.Status, Body: m.Body}
			}
		case "collect", "rotate":
			select {
			case c.cmds <- Command{Type: m.Type}:
			default:
			}
		case "op.open", "op.data", "op.close":
			if c.Operator != nil && welcomed {
				c.Operator.Handle(m.Type, m.Channel, m.Data)
			}
		}
	}
}

// probeMTLS runs while the stream is on the API key. Once the transport's
// mTLS cooldown has passed it dials mTLS; on success the new connection
// replaces the key one (the Core keeps one stream per agent), otherwise the
// failure extends the cooldown.
func (c *Client) probeMTLS(ctx context.Context, conn *ws.Conn, done <-chan struct{}) {
	t := time.NewTicker(c.upgradeEvery)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-ctx.Done():
			return
		case <-t.C:
		}
		targets := c.targets()
		if len(targets) == 0 || targets[0].Via != transport.ViaMTLS {
			continue // still cooling down, or mTLS not configured
		}
		mt := targets[0]
		nc, err := ws.Dial(ctx, mt.URL, ws.Options{Header: mt.Header, TLS: mt.TLS, Subprotocol: Subprotocol, Timeout: 10 * time.Second})
		if err != nil {
			if c.OnMTLSFailure != nil {
				c.OnMTLSFailure(err.Error())
			}
			continue
		}
		c.mu.Lock()
		select {
		case <-done: // the key connection ended on its own meanwhile
			c.mu.Unlock()
			_ = nc.Close(1000, "")
			return
		default:
		}
		c.upgrade = nc
		c.mu.Unlock()
		_ = conn.Close(1000, "moving to mTLS")
		return
	}
}

func (c *Client) attach(conn *ws.Conn, via string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.conn, c.via = conn, via
}

func (c *Client) detach(conn *ws.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == conn {
		c.conn, c.via = nil, ""
	}
	for id, ch := range c.pending {
		close(ch)
		delete(c.pending, id)
	}
	_ = conn.Close(1000, "")
}

// ErrNotConnected is returned by Send when the stream is down.
var ErrNotConnected = errors.New("stream not connected")

// Send sends a report, events or logs payload and waits for its acknowledgement.
func (c *Client) Send(ctx context.Context, typ string, payload any) (Ack, error) {
	c.mu.Lock()
	conn := c.conn
	if conn == nil {
		c.mu.Unlock()
		return Ack{}, ErrNotConnected
	}
	if len(c.pending) >= maxPendingAcks {
		c.mu.Unlock()
		return Ack{}, errors.New("too many unacknowledged messages")
	}
	c.seq++
	id := strconv.FormatUint(c.seq, 36)
	ch := make(chan Ack, 1)
	c.pending[id] = ch
	c.mu.Unlock()

	forget := func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}
	b, err := json.Marshal(map[string]any{"type": typ, "id": id, "payload": payload})
	if err != nil {
		forget()
		return Ack{}, err
	}
	if err := conn.WriteMessage(ws.OpText, b); err != nil {
		forget()
		return Ack{}, err
	}
	t := time.NewTimer(ackTimeout)
	defer t.Stop()
	select {
	case ack, ok := <-ch:
		if !ok {
			return Ack{}, errors.New("stream closed before the acknowledgement")
		}
		return ack, nil
	case <-t.C:
		forget()
		return Ack{}, errors.New("no acknowledgement within 15s")
	case <-ctx.Done():
		forget()
		return Ack{}, ctx.Err()
	}
}
