package agent

import (
	"context"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/logs"
)

// logsPath is the HTTP twin of the stream's "logs" message.
const logsPath = "/agent/logs"

// deliverLogs sends one batch over the stream, else over HTTP. It waits for
// registration: the Core refuses lines from a host it doesn't know yet.
func (a *Agent) deliverLogs(ctx context.Context, b *logs.Batch) logs.Result {
	for !a.isRegistered() {
		select {
		case <-ctx.Done():
			return logs.Result{Err: ctx.Err()}
		case <-time.After(tick):
		}
	}
	b.HostID = a.hostInfo().HostID
	if a.Stream != nil {
		if up, _ := a.Stream.Connected(); up {
			ack, err := a.Stream.Send(ctx, "logs", b)
			if err == nil {
				return logs.Result{Status: ack.Status}
			}
			if ctx.Err() != nil {
				return logs.Result{Err: ctx.Err()}
			}
		}
	}
	// PostRaw: an older Core answers 404 here, which must not downgrade the
	// protocol the reports use
	res := a.client.PostRaw(ctx, logsPath, b)
	return logs.Result{Status: res.Status, Err: res.Err}
}

func (a *Agent) isRegistered() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.registered
}
