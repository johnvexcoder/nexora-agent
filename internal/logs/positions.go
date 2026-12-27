package logs

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/atomicfile"
)

// positionsFile sits in STATE_DIR.
const positionsFile = "log-positions.json"

// positions is how far the Core has acknowledged each source.
type positions struct {
	path string

	mu    sync.Mutex
	dirty bool
	state positionState
}

type positionState struct {
	Journal struct {
		Cursor string    `json:"cursor,omitempty"`
		Time   time.Time `json:"time"`
	} `json:"journal"`
	// Containers maps a container id to the time of its last acknowledged line.
	Containers map[string]time.Time `json:"containers"`
}

func loadPositions(dir string) (*positions, error) {
	p := &positions{path: filepath.Join(dir, positionsFile)}
	p.state.Containers = map[string]time.Time{}
	b, err := os.ReadFile(p.path)
	if errors.Is(err, fs.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	var s positionState
	if err := json.Unmarshal(b, &s); err != nil {
		return p, err
	}
	if s.Containers == nil {
		s.Containers = map[string]time.Time{}
	}
	p.state = s
	return p, nil
}

func (p *positions) advance(entries []Entry) {
	if len(entries) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dirty = true
	for _, e := range entries {
		if e.pos.cursor != "" {
			p.state.Journal.Cursor, p.state.Journal.Time = e.pos.cursor, e.Time
		}
		if id := e.pos.containerID; id != "" && e.Time.After(p.state.Containers[id]) {
			p.state.Containers[id] = e.Time
		}
	}
}

func (p *positions) journal() (cursor string, at time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.state.Journal.Cursor, p.state.Journal.Time
}

func (p *positions) dropCursor() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.state.Journal.Cursor = ""
}

func (p *positions) container(id string) (time.Time, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	t, ok := p.state.Containers[id]
	return t, ok
}

// keepContainers forgets containers that were removed.
func (p *positions) keepContainers(exists func(id string) bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id := range p.state.Containers {
		if !exists(id) {
			delete(p.state.Containers, id)
			p.dirty = true
		}
	}
}

func (p *positions) save() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.dirty {
		return nil
	}
	b, err := json.Marshal(p.state)
	if err != nil {
		return err
	}
	if err := atomicfile.Write(p.path, b); err != nil {
		return err
	}
	p.dirty = false
	return nil
}
