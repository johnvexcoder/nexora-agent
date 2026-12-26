// Package wstest is a minimal WebSocket server for tests of the ws client and
// the stream channel. It enforces the client-side rules (masked frames) and
// lets tests write arbitrary server frames.
package wstest

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
)

// Conn is the server side of one connection.
type Conn struct {
	net.Conn
	br *bufio.Reader
	mu sync.Mutex
	// Request is the upgrade request.
	Request *http.Request
}

// Handler upgrades requests and runs fn. If reject returns a status, the
// upgrade is refused with it and the body.
func Handler(subprotocol string, reject func(*http.Request) (int, string), fn func(*Conn)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reject != nil {
			if status, body := reject(r); status != 0 {
				w.WriteHeader(status)
				_, _ = io.WriteString(w, body)
				return
			}
		}
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || r.Header.Get("Sec-WebSocket-Version") != "13" {
			http.Error(w, "not a websocket upgrade", http.StatusBadRequest)
			return
		}
		key := r.Header.Get("Sec-WebSocket-Key")
		sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijacker", http.StatusInternalServerError)
			return
		}
		nc, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n"
		if subprotocol != "" && strings.Contains(r.Header.Get("Sec-WebSocket-Protocol"), subprotocol) {
			resp += "Sec-WebSocket-Protocol: " + subprotocol + "\r\n"
		}
		_, _ = nc.Write([]byte(resp + "\r\n"))
		c := &Conn{Conn: nc, br: rw.Reader, Request: r}
		defer nc.Close()
		fn(c)
	})
}

// ErrUnmasked means the client sent an unmasked frame (a protocol error).
var ErrUnmasked = errors.New("client frame not masked")

// Read returns one client frame, unmasked.
func (c *Conn) Read() (op int, data []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(c.br, h[:]); err != nil {
		return
	}
	op = int(h[0] & 0x0f)
	if h[1]&0x80 == 0 {
		return op, nil, ErrUnmasked
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		_, err = io.ReadFull(c.br, b[:])
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		_, err = io.ReadFull(c.br, b[:])
		n = binary.BigEndian.Uint64(b[:])
	}
	if err != nil {
		return
	}
	var mask [4]byte
	if _, err = io.ReadFull(c.br, mask[:]); err != nil {
		return
	}
	data = make([]byte, n)
	if _, err = io.ReadFull(c.br, data); err != nil {
		return
	}
	for i := range data {
		data[i] ^= mask[i&3]
	}
	return op, data, nil
}

// Frame builds a server frame.
func Frame(fin bool, op int, payload []byte) []byte {
	b0 := byte(op)
	if fin {
		b0 |= 0x80
	}
	out := []byte{b0}
	switch n := len(payload); {
	case n < 126:
		out = append(out, byte(n))
	case n <= 0xffff:
		out = append(out, 126, byte(n>>8), byte(n))
	default:
		out = append(out, 127)
		out = binary.BigEndian.AppendUint64(out, uint64(n))
	}
	return append(out, payload...)
}

// Write sends one unfragmented server frame.
func (c *Conn) Write(op int, payload []byte) error {
	return c.WriteRaw(Frame(true, op, payload))
}

// WriteRaw sends bytes as is.
func (c *Conn) WriteRaw(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.Conn.Write(b)
	return err
}

// CloseWith sends a close frame with code and reason.
func (c *Conn) CloseWith(code int, reason string) error {
	return c.Write(0x8, append(binary.BigEndian.AppendUint16(nil, uint16(code)), reason...))
}
