package queue

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/health"
	"github.com/johnvexcoder/nexora-agent/internal/protocol"
)

func TestRoundTripAndTrim(t *testing.T) {
	dir := t.TempDir()
	if q, err := Load(dir); err != nil || len(q) != 0 {
		t.Fatalf("missing file: %v %v", q, err)
	}
	var evts []protocol.Event
	for i := 0; i < Max+20; i++ {
		evts = append(evts, protocol.Event{ID: fmt.Sprint(i), Severity: "info", Plugin: "linux"})
	}
	if err := Save(dir, evts); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir)
	if err != nil || len(got) != Max || got[0].ID != "20" {
		t.Fatalf("len=%d first=%v err=%v", len(got), got[0].ID, err)
	}
	st, _ := os.Stat(filepath.Join(dir, FileName))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
}

func TestLoadSkipsMalformedEntries(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, FileName), []byte(`[{"id":"a","severity":"info"},{"noid":1},"x",null,{"id":"b"}]`), 0o600)
	got, err := Load(dir)
	if err != nil || len(got) != 2 || got[1].ID != "b" {
		t.Fatalf("%v %v", got, err)
	}
}

func TestSaveEmptyWritesArray(t *testing.T) {
	dir := t.TempDir()
	Save(dir, nil)
	b, _ := os.ReadFile(filepath.Join(dir, FileName))
	if string(b) != "[]" {
		t.Fatal(string(b))
	}
}

func TestHealth(t *testing.T) {
	dir := t.TempDir()
	now := time.UnixMilli(10_000_000)
	if health.Summary(dir, now) != "unavailable" {
		t.Fatal("expected unavailable")
	}
	s := health.State{CheckedAt: now.UnixMilli() - 1000, LastSuccessAt: now.UnixMilli() - 5000, PollInterval: 10_000}
	health.Write(dir, s)
	got, err := health.Read(dir)
	if err != nil || got != s || !health.Healthy(got, now) {
		t.Fatalf("%+v %v", got, err)
	}
	if health.Healthy(health.State{CheckedAt: now.UnixMilli() - 130_000, LastSuccessAt: now.UnixMilli()}, now) {
		t.Fatal("stale check passed")
	}
	if health.Healthy(health.State{CheckedAt: now.UnixMilli(), LastSuccessAt: 0}, now) {
		t.Fatal("never succeeded passed")
	}
	// Long poll intervals widen the success window to 3 intervals.
	if !health.Healthy(health.State{CheckedAt: now.UnixMilli(), LastSuccessAt: now.UnixMilli() - 700_000, PollInterval: 300_000}, now) {
		t.Fatal("3x poll window not honoured")
	}
}
