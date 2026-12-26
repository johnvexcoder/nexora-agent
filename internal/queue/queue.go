// Package queue is the durable pending-event queue.
//
// Events survive restarts and Core outages in STATE_DIR/pending-events.json,
// the same file and format the TypeScript agent uses. The queue is bounded:
// past Max events the oldest are dropped.
package queue

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/johnvexcoder/nexora-agent/internal/atomicfile"
	"github.com/johnvexcoder/nexora-agent/internal/protocol"
)

// FileName is the queue file inside STATE_DIR.
const FileName = "pending-events.json"

// Max is the most events retained.
const Max = 500

// Load reads queued events, skipping malformed entries. A missing file is an
// empty queue.
func Load(stateDir string) ([]protocol.Event, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, FileName))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var raw []json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	out := make([]protocol.Event, 0, len(raw))
	for _, r := range raw {
		var e protocol.Event
		if json.Unmarshal(r, &e) == nil && e.ID != "" {
			out = append(out, e)
		}
	}
	return Trim(out), nil
}

// Save persists events atomically.
func Save(stateDir string, events []protocol.Event) error {
	if events == nil {
		events = []protocol.Event{}
	}
	b, err := json.Marshal(events)
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(stateDir, FileName), b)
}

// Trim keeps the newest Max events.
func Trim(events []protocol.Event) []protocol.Event {
	if len(events) <= Max {
		return events
	}
	return append([]protocol.Event(nil), events[len(events)-Max:]...)
}
