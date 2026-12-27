// Package relay carries sealed messages between the Core's stream and the
// operator's socket on this host. It understands nothing of what it carries:
// the Core signs and seals its requests for the operator, and the operator
// decides (see internal/operator).
//
//	Core → agent   op.open {ch}, op.data {ch, data}, op.close {ch}
//	agent → Core   op.ready {ready}, op.data {ch, data}, op.close {ch, reason}
package relay

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"
)

const (
	maxFrame    = 1 << 20
	maxChannels = 32
	// watchEvery is how often the agent looks whether the operator is there.
	watchEvery = 5 * time.Second
	// queue is how many messages may wait for a slow operator.
	queue = 256
)

// Relay implements stream.Operator.
type Relay struct {
	Socket string
	// Watch lists files whose change means the operator allows something
	// else than before.
	Watch []string
	Log   *slog.Logger
	Every time.Duration

	mu    sync.Mutex
	send  func(map[string]any) error
	ctx   context.Context
	chans map[string]*channel
}

type channel struct {
	in     chan []byte
	cancel context.CancelFunc
}

// Attach starts over on a new connection to the Core: channels don't outlive
// the connection they were opened on.
func (r *Relay) Attach(ctx context.Context, send func(map[string]any) error) {
	r.mu.Lock()
	for _, c := range r.chans {
		c.cancel()
	}
	r.ctx, r.send, r.chans = ctx, send, map[string]*channel{}
	r.mu.Unlock()
	go r.watch(ctx, send)
}

// signature changes whenever the operator starts, stops or is told to allow
// something else.
func (r *Relay) signature() string {
	st, err := os.Stat(r.Socket)
	if err != nil {
		return ""
	}
	sig := fmt.Sprint(st.ModTime().UnixNano())
	for _, p := range r.Watch {
		if st, err := os.Stat(p); err == nil {
			sig += fmt.Sprint(" ", st.ModTime().UnixNano())
		}
	}
	return sig
}

func (r *Relay) watch(ctx context.Context, send func(map[string]any) error) {
	every := r.Every
	if every == 0 {
		every = watchEvery
	}
	last := "?"
	for {
		if sig := r.signature(); sig != last {
			last = sig
			if send(map[string]any{"type": "op.ready", "ready": sig != ""}) != nil {
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// Handle takes one message from the Core. It never blocks the stream.
func (r *Relay) Handle(typ, id string, data []byte) {
	if id == "" || len(id) > 64 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.chans[id]
	switch typ {
	case "op.open":
		if c != nil {
			return
		}
		if len(r.chans) >= maxChannels {
			go r.closed(r.send, id, "too many actions at once")
			return
		}
		ctx, cancel := context.WithCancel(r.ctx)
		c = &channel{in: make(chan []byte, queue), cancel: cancel}
		r.chans[id] = c
		go r.run(ctx, r.send, id, c)
	case "op.data":
		if c == nil || len(data) > maxFrame {
			return
		}
		select {
		case c.in <- data:
		default: // it doesn't keep up; a gap would be noticed as tampering
			c.cancel()
		}
	case "op.close":
		if c != nil {
			c.cancel()
		}
	}
}

func (r *Relay) closed(send func(map[string]any) error, id, reason string) {
	_ = send(map[string]any{"type": "op.close", "ch": id, "reason": reason})
}

func (r *Relay) run(ctx context.Context, send func(map[string]any) error, id string, c *channel) {
	reason := ""
	defer func() {
		c.cancel()
		r.mu.Lock()
		if r.chans[id] == c {
			delete(r.chans, id)
		}
		r.mu.Unlock()
		r.closed(send, id, reason)
	}()
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", r.Socket)
	if err != nil {
		reason = "no actions are allowed on this host"
		if !errors.Is(err, os.ErrNotExist) {
			reason = "the operator on this host can't be reached"
			r.Log.Warn("The operator can't be reached: "+err.Error(), "module", "operator")
		}
		return
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer conn.Close()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case b := <-c.in:
				out := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(b)), uint32(len(b)))
				if _, err := conn.Write(append(out, b...)); err != nil {
					conn.Close()
					return
				}
			}
		}
	}()
	var h [4]byte
	for {
		if _, err := io.ReadFull(conn, h[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(h[:])
		if n > maxFrame {
			reason = "the operator sent too much at once"
			return
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		if send(map[string]any{"type": "op.data", "ch": id, "data": b}) != nil {
			return
		}
	}
}
