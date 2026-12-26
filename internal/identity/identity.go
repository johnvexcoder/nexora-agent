// Package identity resolves and persists the agent's node identity.
//
// Resolution order: HOST_ID (pinned, never overridden) → STATE_DIR/node-id.json
// → derived "agent-<machine-id[:12]>". The file format is shared with the
// TypeScript agent, so switching implementations keeps the same node.
package identity

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/atomicfile"
)

// Source says where an identity came from.
type Source string

const (
	Configured Source = "configured"
	Derived    Source = "derived"
	Rotated    Source = "rotated"
	Core       Source = "core"
)

// MaxLength is the longest node id accepted.
const MaxLength = 128

// FileName is the identity file inside STATE_DIR.
const FileName = "node-id.json"

// Identity is the resolved node identity.
type Identity struct {
	NodeID      string `json:"nodeId"`
	Source      Source `json:"source"`
	Pinned      bool   `json:"-"`
	PersistedAt int64  `json:"persistedAt"`
}

// Valid reports whether id is safe to use in JSON, headers, logs and URLs.
func Valid(id string) bool {
	if id == "" || len(id) > MaxLength {
		return false
	}
	if id[0] == ' ' || id[len(id)-1] == ' ' || id[0] == '\t' || id[len(id)-1] == '\t' {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c < 0x20 || c == 0x7f || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// Derive builds the default identity from a machine id.
func Derive(machineID string) string {
	if len(machineID) > 12 {
		machineID = machineID[:12]
	}
	return "agent-" + machineID
}

// Rotate returns a fresh random identity, used after a 409 conflict.
func Rotate() string { return "agent-" + UUID() }

// UUID returns a random RFC 4122 version 4 UUID.
func UUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ShouldAdoptCore reports whether a hostId echoed by the Core should replace
// the local identity. Only unpinned derived/rotated identities are replaced.
func ShouldAdoptCore(id Identity, echoed string) bool {
	if id.Pinned {
		return false
	}
	if id.Source != Derived && id.Source != Rotated {
		return false
	}
	return Valid(echoed) && echoed != id.NodeID
}

// Persist writes the identity atomically with mode 0600.
func Persist(stateDir string, id Identity) error { return PersistAs(stateDir, id, nil) }

// PersistAs is Persist with the file owned by owner.
func PersistAs(stateDir string, id Identity, owner *atomicfile.Owner) error {
	b, err := json.Marshal(id)
	if err != nil {
		return err
	}
	return atomicfile.WriteFile(filepath.Join(stateDir, FileName), b, 0o600, owner)
}

// Load reads a persisted identity. It returns (nil, nil) when none exists.
func Load(stateDir string) (*Identity, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, FileName))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var raw struct {
		NodeID      string   `json:"nodeId"`
		Source      string   `json:"source"`
		PersistedAt *float64 `json:"persistedAt"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, nil
	}
	if !Valid(raw.NodeID) {
		return nil, nil
	}
	src := Source(raw.Source)
	switch src {
	case Configured, Derived, Rotated, Core:
	default:
		src = Derived
	}
	at := time.Now().UnixMilli()
	if raw.PersistedAt != nil {
		at = int64(*raw.PersistedAt)
	}
	return &Identity{NodeID: raw.NodeID, Source: src, PersistedAt: at}, nil
}

// Resolve picks the node identity. warn receives non-fatal persistence notes.
func Resolve(stateDir, explicit, machineID string, warn func(string)) (Identity, error) {
	now := time.Now().UnixMilli()
	if explicit != "" {
		if !Valid(explicit) {
			return Identity{}, fmt.Errorf("HOST_ID %q is not a valid node identity (printable ASCII, 1-%d chars, no quotes or backslashes)", explicit, MaxLength)
		}
		id := Identity{NodeID: explicit, Source: Configured, Pinned: true, PersistedAt: now}
		if err := Persist(stateDir, id); err != nil {
			warn("unable to persist node identity: " + err.Error())
		}
		return id, nil
	}
	stored, err := Load(stateDir)
	if err != nil {
		warn("unable to read persisted node identity: " + err.Error())
	}
	if stored != nil {
		return *stored, nil
	}
	id := Identity{NodeID: Derive(machineID), Source: Derived, PersistedAt: now}
	if err := Persist(stateDir, id); err != nil {
		warn("unable to persist node identity: " + err.Error())
	}
	return id, nil
}
