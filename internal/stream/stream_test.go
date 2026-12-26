package stream_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/stream"
	"github.com/johnvexcoder/nexora-agent/internal/transport"
	"github.com/johnvexcoder/nexora-agent/internal/ws"
	"github.com/johnvexcoder/nexora-agent/internal/ws/wstest"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func send(c *wstest.Conn, v any) {
	b, _ := json.Marshal(v)
	_ = c.Write(ws.OpText, b)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for " + what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A fake Core: welcome, then ack every report, answer pings, and push commands.
func TestStreamLifecycle(t *testing.T) {
	pongs := make(chan int64, 1)
	srv := httptest.NewServer(wstest.Handler(stream.Subprotocol, nil, func(c *wstest.Conn) {
		send(c, map[string]any{"type": "welcome", "agentId": "a1", "heartbeatMs": 20000, "auth": "key"})
		send(c, map[string]any{"type": "ping", "ts": 42})
		for {
			op, data, err := c.Read()
			if err != nil || op == ws.OpClose {
				return
			}
			var m map[string]any
			_ = json.Unmarshal(data, &m)
			switch m["type"] {
			case "pong":
				pongs <- int64(m["ts"].(float64))
				send(c, map[string]any{"type": "collect"})
				send(c, map[string]any{"type": "rotate"})
			case "report":
				send(c, map[string]any{"type": "ack", "id": m["id"], "status": 200, "body": map[string]any{"ok": true, "rotateCertificate": true}})
			case "events":
				send(c, map[string]any{"type": "ack", "id": m["id"], "status": 400, "body": map[string]any{"error": "invalid_payload"}})
			}
		}
	}))
	defer srv.Close()

	var mtlsFailures atomic.Int32
	targets := func() []transport.Target {
		return []transport.Target{
			// A dead mTLS listener first: the client must fall through to the key target.
			{Via: transport.ViaMTLS, URL: "wss://127.0.0.1:1/api/agent/stream"},
			{Via: transport.ViaKey, URL: "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/agent/stream"},
		}
	}
	c := stream.New(targets, quiet())
	c.OnMTLSFailure = func(string) { mtlsFailures.Add(1) }

	if _, err := c.Send(context.Background(), "report", map[string]any{}); err != stream.ErrNotConnected {
		t.Fatalf("send before connect: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()

	waitFor(t, "connection", func() bool { up, _ := c.Connected(); return up })
	if _, via := c.Connected(); via != transport.ViaKey || mtlsFailures.Load() != 1 {
		t.Fatalf("via %q, mTLS failures %d", via, mtlsFailures.Load())
	}
	select {
	case ts := <-pongs:
		if ts != 42 {
			t.Fatalf("pong ts %d", ts)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no pong")
	}
	var cmds []string
	for len(cmds) < 2 {
		select {
		case cmd := <-c.Commands():
			cmds = append(cmds, cmd.Type)
		case <-time.After(5 * time.Second):
			t.Fatalf("commands: %v", cmds)
		}
	}
	if cmds[0] != "collect" || cmds[1] != "rotate" {
		t.Fatalf("commands %v", cmds)
	}

	ack, err := c.Send(context.Background(), "report", map[string]any{"hostInfo": map[string]any{}})
	if err != nil || !ack.OK() || !transport.WantsRotation(ack.Body) {
		t.Fatalf("report ack: %+v %v", ack, err)
	}
	ack, err = c.Send(context.Background(), "events", map[string]any{})
	if err != nil || ack.OK() || ack.Status != 400 {
		t.Fatalf("events ack: %+v %v", ack, err)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
	if up, _ := c.Connected(); up {
		t.Fatal("still connected after stop")
	}
}

func TestRevokedCloseDisconnects(t *testing.T) {
	srv := httptest.NewServer(wstest.Handler(stream.Subprotocol, nil, func(c *wstest.Conn) {
		send(c, map[string]any{"type": "welcome", "heartbeatMs": 20000})
		time.Sleep(100 * time.Millisecond)
		_ = c.CloseWith(4001, "credentials revoked")
		_, _, _ = c.Read()
	}))
	defer srv.Close()
	var dials atomic.Int32
	c := stream.New(func() []transport.Target {
		dials.Add(1)
		return []transport.Target{{Via: transport.ViaKey, URL: "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/agent/stream"}}
	}, quiet())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)
	waitFor(t, "connection", func() bool { up, _ := c.Connected(); return up })
	waitFor(t, "revocation", func() bool { up, _ := c.Connected(); return !up })
	time.Sleep(300 * time.Millisecond)
	if n := dials.Load(); n != 1 {
		t.Fatalf("redialled %d times right after a revocation (should back off)", n)
	}
}

// A stream that fell back to the API key moves to mTLS once the mTLS
// endpoint accepts again, without waiting for the key connection to drop.
func TestKeyStreamMovesToMTLSWhenItRecovers(t *testing.T) {
	welcome := func(c *wstest.Conn) {
		send(c, map[string]any{"type": "welcome", "heartbeatMs": 20000})
		for {
			if _, _, err := c.Read(); err != nil {
				return
			}
		}
	}
	var mtlsUp atomic.Bool
	mtlsSrv := httptest.NewServer(wstest.Handler(stream.Subprotocol, func(*http.Request) (int, string) {
		if !mtlsUp.Load() {
			return http.StatusServiceUnavailable, "down"
		}
		return 0, ""
	}, welcome))
	defer mtlsSrv.Close()
	keySrv := httptest.NewServer(wstest.Handler(stream.Subprotocol, nil, welcome))
	defer keySrv.Close()

	var failures atomic.Int32
	c := stream.New(func() []transport.Target {
		return []transport.Target{
			{Via: transport.ViaMTLS, URL: "ws" + strings.TrimPrefix(mtlsSrv.URL, "http")},
			{Via: transport.ViaKey, URL: "ws" + strings.TrimPrefix(keySrv.URL, "http")},
		}
	}, quiet())
	c.SetUpgradeEvery(50 * time.Millisecond)
	c.OnMTLSFailure = func(string) { failures.Add(1) }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)

	waitFor(t, "key connection", func() bool { up, via := c.Connected(); return up && via == transport.ViaKey })
	waitFor(t, "a failed upgrade probe", func() bool { return failures.Load() >= 2 })
	if _, via := c.Connected(); via != transport.ViaKey {
		t.Fatal("a failed probe dropped the key connection")
	}
	mtlsUp.Store(true)
	waitFor(t, "mTLS connection", func() bool { up, via := c.Connected(); return up && via == transport.ViaMTLS })
}
