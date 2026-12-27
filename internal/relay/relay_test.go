package relay

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// An operator that answers every frame with the same bytes.
func echo(t *testing.T, socket string) net.Listener {
	t.Helper()
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					var h [4]byte
					if _, err := io.ReadFull(c, h[:]); err != nil {
						return
					}
					b := make([]byte, binary.BigEndian.Uint32(h[:]))
					if _, err := io.ReadFull(c, b); err != nil || string(b) == "bye" {
						return
					}
					_, _ = c.Write(append(h[:], b...))
				}
			}()
		}
	}()
	return l
}

func TestRelay(t *testing.T) {
	dir := t.TempDir()
	socket, config := filepath.Join(dir, "op.sock"), filepath.Join(dir, "operator.json")
	got := make(chan map[string]any, 100)
	next := func(what string) map[string]any {
		t.Helper()
		select {
		case m := <-got:
			return m
		case <-time.After(5 * time.Second):
			t.Fatal("waited in vain for " + what)
			return nil
		}
	}
	ready := func(want bool) {
		t.Helper()
		if m := next("op.ready"); m["type"] != "op.ready" || m["ready"] != want {
			t.Fatalf("%v, want ready=%v", m, want)
		}
	}
	r := &Relay{Socket: socket, Watch: []string{config}, Every: 10 * time.Millisecond, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.Attach(ctx, func(m map[string]any) error { got <- m; return nil })
	ready(false)
	r.Handle("op.open", "a", nil)
	if m := next("op.close"); m["type"] != "op.close" || m["reason"] != "no actions are allowed on this host" {
		t.Fatal(m)
	}

	l := echo(t, socket)
	ready(true)
	if err := os.WriteFile(config, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	ready(true) // something else is allowed now

	r.Handle("op.data", "unknown", []byte("x")) // goes nowhere
	r.Handle("op.open", "a", nil)
	r.Handle("op.open", "b", nil)
	r.Handle("op.data", "b", []byte("one"))
	if m := next("the answer"); m["ch"] != "b" || string(m["data"].([]byte)) != "one" {
		t.Fatal(m)
	}
	r.Handle("op.data", "a", []byte("bye"))
	if m := next("the end of a"); m["type"] != "op.close" || m["ch"] != "a" {
		t.Fatal(m)
	}
	r.Handle("op.close", "b", nil)
	if m := next("the end of b"); m["type"] != "op.close" || m["ch"] != "b" {
		t.Fatal(m)
	}
	l.Close()
	ready(false)
}
