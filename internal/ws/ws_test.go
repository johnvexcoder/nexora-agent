package ws_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/ws"
	"github.com/johnvexcoder/nexora-agent/internal/ws/wstest"
)

func serve(t *testing.T, reject func(*http.Request) (int, string), fn func(*wstest.Conn)) string {
	t.Helper()
	srv := httptest.NewServer(wstest.Handler("nexora.agent.v1", reject, fn))
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/agent/stream"
}

func dial(t *testing.T, url string) *ws.Conn {
	t.Helper()
	c, err := ws.Dial(context.Background(), url, ws.Options{Subprotocol: "nexora.agent.v1", Header: http.Header{"X-Agent-Key": {"hl_k"}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(1000, "") })
	return c
}

func TestEchoFragmentationPingAndMasking(t *testing.T) {
	gotKey := make(chan string, 1)
	pong := make(chan []byte, 1)
	url := serve(t, nil, func(c *wstest.Conn) {
		gotKey <- c.Request.Header.Get("X-Agent-Key")
		op, data, err := c.Read() // masked by the client, or Read fails
		if err != nil || op != ws.OpText {
			t.Errorf("read: %v op %d", err, op)
			return
		}
		// A ping in the middle of a fragmented reply must be answered.
		_ = c.WriteRaw(wstest.Frame(false, ws.OpText, data[:3]))
		_ = c.WriteRaw(wstest.Frame(true, ws.OpPing, []byte("hb")))
		_ = c.WriteRaw(wstest.Frame(true, ws.OpContinuation, data[3:]))
		if op, p, err := c.Read(); err == nil && op == ws.OpPong {
			pong <- p
		}
		big := bytes.Repeat([]byte("x"), 70000) // 64-bit length form
		_ = c.Write(ws.OpBinary, big)
		_ = c.CloseWith(4001, "credentials revoked")
		_, _, _ = c.Read()
	})
	c := dial(t, url)
	if c.Subprotocol != "nexora.agent.v1" {
		t.Fatalf("subprotocol %q", c.Subprotocol)
	}
	if err := c.WriteMessage(ws.OpText, []byte(`{"type":"hello"}`)); err != nil {
		t.Fatal(err)
	}
	op, data, err := c.ReadMessage()
	if err != nil || op != ws.OpText || string(data) != `{"type":"hello"}` {
		t.Fatalf("echo: %d %q %v", op, data, err)
	}
	if k := <-gotKey; k != "hl_k" {
		t.Fatalf("header not sent: %q", k)
	}
	select {
	case p := <-pong:
		if string(p) != "hb" {
			t.Fatalf("pong payload %q", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ping not answered")
	}
	if op, data, err := c.ReadMessage(); err != nil || op != ws.OpBinary || len(data) != 70000 {
		t.Fatalf("large frame: %d %d %v", op, len(data), err)
	}
	_, _, err = c.ReadMessage()
	var ce *ws.CloseError
	if !errors.As(err, &ce) || ce.Code != 4001 || ce.Reason != "credentials revoked" {
		t.Fatalf("close: %v", err)
	}
}

func TestRefusedUpgradeCarriesStatus(t *testing.T) {
	url := serve(t, func(*http.Request) (int, string) { return 403, `{"error":"mtls_required"}` }, nil)
	_, err := ws.Dial(context.Background(), url, ws.Options{Subprotocol: "nexora.agent.v1"})
	var he *ws.HandshakeError
	if !errors.As(err, &he) || he.Status != 403 || !strings.Contains(he.Body, "mtls_required") {
		t.Fatalf("want a 403 handshake error, got %v", err)
	}
}

func TestProtocolViolations(t *testing.T) {
	cases := map[string][]byte{
		"masked server frame": {0x81, 0x80 | 1, 1, 2, 3, 4, 'x'},
		"reserved bits":       {0xC1, 1, 'x'},
		"long control frame":  wstest.Frame(true, ws.OpPing, bytes.Repeat([]byte("p"), 126)),
		"stray continuation":  wstest.Frame(true, ws.OpContinuation, []byte("x")),
		"unknown opcode":      wstest.Frame(true, 0x3, nil),
	}
	for name, frame := range cases {
		t.Run(name, func(t *testing.T) {
			url := serve(t, nil, func(c *wstest.Conn) {
				_ = c.WriteRaw(frame)
				_, _, _ = c.Read()
			})
			c := dial(t, url)
			if _, _, err := c.ReadMessage(); err == nil || !strings.Contains(err.Error(), "protocol error") {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
}

func TestMessageSizeLimit(t *testing.T) {
	url := serve(t, nil, func(c *wstest.Conn) {
		_ = c.Write(ws.OpText, bytes.Repeat([]byte("a"), 2048))
		_, _, _ = c.Read()
	})
	c := dial(t, url)
	c.MaxMessage = 1024
	if _, _, err := c.ReadMessage(); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized message accepted: %v", err)
	}
}

func TestSubprotocolMustBeSelected(t *testing.T) {
	srv := httptest.NewServer(wstest.Handler("", nil, func(c *wstest.Conn) { _, _, _ = c.Read() }))
	defer srv.Close()
	_, err := ws.Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"), ws.Options{Subprotocol: "nexora.agent.v1"})
	if err == nil || !strings.Contains(err.Error(), "subprotocol") {
		t.Fatalf("missing subprotocol accepted: %v", err)
	}
}
