// Package health records and checks agent liveness in STATE_DIR/health.json.
//
// The format matches the TypeScript agent so container health checks and
// `nexora-agent diagnose` work against either implementation.
package health

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/atomicfile"
)

// FileName is the health file inside STATE_DIR.
const FileName = "health.json"

// State is the persisted health record. Times are epoch milliseconds.
type State struct {
	CheckedAt     int64 `json:"checkedAt"`
	LastSuccessAt int64 `json:"lastSuccessAt"`
	PollInterval  int64 `json:"pollInterval"`
}

// Write persists s.
func Write(stateDir string, s State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(stateDir, FileName), b)
}

// Read loads the health record.
func Read(stateDir string) (State, error) {
	var s State
	b, err := os.ReadFile(filepath.Join(stateDir, FileName))
	if err != nil {
		return s, err
	}
	err = json.Unmarshal(b, &s)
	return s, err
}

// Healthy reports whether the agent checked in recently and delivered a
// report recently: checked within 2 minutes, and a success within
// max(10 minutes, 3 poll intervals).
func Healthy(s State, now time.Time) bool {
	n := now.UnixMilli()
	window := int64(600_000)
	if 3*s.PollInterval > window {
		window = 3 * s.PollInterval
	}
	return n-s.CheckedAt < 120_000 && s.LastSuccessAt > 0 && n-s.LastSuccessAt < window
}

// Summary renders s for diagnostics.
func Summary(stateDir string, now time.Time) string {
	s, err := Read(stateDir)
	if err != nil {
		return "unavailable"
	}
	ago := func(t int64) string {
		if t <= 0 {
			return "never"
		}
		return fmt.Sprintf("%ds ago", (now.UnixMilli()-t+500)/1000)
	}
	out := fmt.Sprintf("lastSuccess %s, lastCheck %s", ago(s.LastSuccessAt), ago(s.CheckedAt))
	if !Healthy(s, now) {
		out += " [STALE]"
	}
	return out
}
