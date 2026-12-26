// Package ws is a small RFC 6455 WebSocket client: just what the agent's
// stream channel needs, on the standard library only.
//
// It speaks text and binary messages with fragmentation, answers pings,
// masks every client frame, refuses masked or reserved-bit server frames,
// and bounds message size. No extensions (permessage-deflate) are offered.
// Proxies are not supported: an agent behind an HTTP proxy keeps using the
// HTTP fallback.
package ws

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Opcodes.
const (
	OpContinuation = 0x0
	OpText         = 0x1
	OpBinary       = 0x2
	OpClose        = 0x8
	OpPing         = 0x9
	OpPong         = 0xA
)

const acceptGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// DefaultMaxMessage bounds an assembled incoming message.
const DefaultMaxMessage = 4 << 20

// HandshakeError is a refused upgrade: the HTTP status and a bounded body.
type HandshakeError struct {
	Status int
	Body   string
}

func (e *HandshakeError) Error() string {
	return fmt.Sprintf("websocket upgrade refused: HTTP %d %s", e.Status, e.Body)
}

// CloseError is a close frame from the server.
type CloseError struct {
	Code   int
	Reason string
}

func (e *CloseError) Error() string { return fmt.Sprintf("websocket closed: %d %s", e.Code, e.Reason) }

// Conn is a client connection. ReadMessage must be called from one goroutine;
// WriteMessage and Close are safe to call concurrently with it.
type Conn struct {
	conn       net.Conn
	br         *bufio.Reader
	wmu        sync.Mutex
	MaxMessage int
	// Subprotocol is the one the server selected.
	Subprotocol string
	closeOnce   sync.Once
}

// Options configures Dial.
type Options struct {
	Header      http.Header
	TLS         *tls.Config
	Subprotocol string
	Timeout     time.Duration
}

// Dial connects to a ws:// or wss:// URL and performs the opening handshake.
func Dial(ctx context.Context, rawURL string, opts Options) (*Conn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	host := u.Host
	if u.Port() == "" {
		if u.Scheme == "wss" {
			host = net.JoinHostPort(u.Hostname(), "443")
		} else {
			host = net.JoinHostPort(u.Hostname(), "80")
		}
	}
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, err
	}
	conn := raw
	switch u.Scheme {
	case "wss":
		cfg := &tls.Config{}
		if opts.TLS != nil {
			cfg = opts.TLS.Clone()
		}
		if cfg.ServerName == "" {
			cfg.ServerName = u.Hostname()
		}
		cfg.NextProtos = []string{"http/1.1"}
		tc := tls.Client(raw, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		conn = tc
	case "ws":
	default:
		raw.Close()
		return nil, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	c, err := handshake(conn, u, opts)
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return c, nil
}

func handshake(conn net.Conn, u *url.URL, opts Options) (*Conn, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(nonce)
	httpURL := *u
	httpURL.Scheme = map[string]string{"ws": "http", "wss": "https"}[u.Scheme]
	req, err := http.NewRequest(http.MethodGet, httpURL.String(), nil)
	if err != nil {
		return nil, err
	}
	for k, v := range opts.Header {
		req.Header[k] = v
	}
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Key", key)
	req.Header.Set("Sec-WebSocket-Version", "13")
	if opts.Subprotocol != "" {
		req.Header.Set("Sec-WebSocket-Protocol", opts.Subprotocol)
	}
	if err := req.Write(conn); err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(conn, 32<<10)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		return nil, &HandshakeError{Status: resp.StatusCode, Body: strings.TrimSpace(string(body))}
	}
	sum := sha1.Sum([]byte(key + acceptGUID))
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") ||
		!headerHasToken(resp.Header, "Connection", "upgrade") ||
		resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		return nil, errors.New("websocket upgrade: invalid handshake response")
	}
	proto := resp.Header.Get("Sec-WebSocket-Protocol")
	if opts.Subprotocol != "" && proto != opts.Subprotocol {
		return nil, fmt.Errorf("websocket upgrade: server chose subprotocol %q", proto)
	}
	if resp.Header.Get("Sec-WebSocket-Extensions") != "" {
		return nil, errors.New("websocket upgrade: server enabled an extension that was not offered")
	}
	return &Conn{conn: conn, br: br, MaxMessage: DefaultMaxMessage, Subprotocol: proto}, nil
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// SetReadDeadline bounds the next ReadMessage.
func (c *Conn) SetReadDeadline(t time.Time) error { return c.conn.SetReadDeadline(t) }

// WriteMessage sends one unfragmented, masked message.
func (c *Conn) WriteMessage(op int, data []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.writeFrame(op, data)
}

func (c *Conn) writeFrame(op int, data []byte) error {
	n := len(data)
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|byte(op))
	switch {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n <= 0xFFFF:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 0x80|127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	hdr = append(hdr, mask[:]...)
	buf := make([]byte, len(hdr)+n)
	copy(buf, hdr)
	for i := 0; i < n; i++ {
		buf[len(hdr)+i] = data[i] ^ mask[i&3]
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err := c.conn.Write(buf)
	return err
}

// ReadMessage returns the next data message, answering pings on the way.
func (c *Conn) ReadMessage() (int, []byte, error) {
	var (
		msgOp int
		msg   []byte
		inMsg bool
	)
	for {
		fin, op, payload, err := c.readFrame()
		if err != nil {
			return 0, nil, err
		}
		switch op {
		case OpPing:
			if err := c.WriteMessage(OpPong, payload); err != nil {
				return 0, nil, err
			}
			continue
		case OpPong:
			continue
		case OpClose:
			code, reason := 1005, ""
			if len(payload) >= 2 {
				code = int(binary.BigEndian.Uint16(payload))
				reason = string(payload[2:])
			}
			c.closeOnce.Do(func() { // echo the code, as RFC 6455 §5.5.1 asks
				c.wmu.Lock()
				_ = c.writeFrame(OpClose, payload[:min(len(payload), 2)])
				c.wmu.Unlock()
				c.conn.Close()
			})
			return 0, nil, &CloseError{Code: code, Reason: reason}
		case OpText, OpBinary:
			if inMsg {
				return 0, nil, c.fail("new message inside a fragmented one")
			}
			msgOp, msg, inMsg = op, nil, true
		case OpContinuation:
			if !inMsg {
				return 0, nil, c.fail("continuation without a message")
			}
		default:
			return 0, nil, c.fail(fmt.Sprintf("unknown opcode %d", op))
		}
		if len(msg)+len(payload) > c.MaxMessage {
			return 0, nil, c.fail("message too large")
		}
		msg = append(msg, payload...)
		if fin {
			return msgOp, msg, nil
		}
	}
}

func (c *Conn) readFrame() (fin bool, op int, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(c.br, h[:]); err != nil {
		return
	}
	fin = h[0]&0x80 != 0
	if h[0]&0x70 != 0 {
		return false, 0, nil, c.fail("reserved bits set")
	}
	op = int(h[0] & 0x0F)
	if h[1]&0x80 != 0 {
		return false, 0, nil, c.fail("masked server frame")
	}
	n := uint64(h[1] & 0x7F)
	switch n {
	case 126:
		var b [2]byte
		if _, err = io.ReadFull(c.br, b[:]); err != nil {
			return
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err = io.ReadFull(c.br, b[:]); err != nil {
			return
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if op >= OpClose && (n > 125 || !fin) {
		return false, 0, nil, c.fail("invalid control frame")
	}
	if n > uint64(c.MaxMessage) {
		return false, 0, nil, c.fail("frame too large")
	}
	payload = make([]byte, n)
	_, err = io.ReadFull(c.br, payload)
	return
}

func (c *Conn) fail(reason string) error {
	_ = c.Close(1002, reason)
	return errors.New("websocket protocol error: " + reason)
}

// Close sends a close frame (once) and closes the connection.
func (c *Conn) Close(code int, reason string) error {
	var err error
	c.closeOnce.Do(func() {
		payload := binary.BigEndian.AppendUint16(nil, uint16(code))
		payload = append(payload, reason[:min(len(reason), 120)]...)
		c.wmu.Lock()
		_ = c.writeFrame(OpClose, payload)
		c.wmu.Unlock()
		err = c.conn.Close()
	})
	return err
}

// ConnectionState exposes the TLS state of a wss connection.
func (c *Conn) ConnectionState() (tls.ConnectionState, bool) {
	if tc, ok := c.conn.(*tls.Conn); ok {
		return tc.ConnectionState(), true
	}
	return tls.ConnectionState{}, false
}
