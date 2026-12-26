package identity

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func noWarn(t *testing.T) func(string) { return func(s string) { t.Log("warn:", s) } }

func TestValid(t *testing.T) {
	for _, ok := range []string{"agent-abc", "pve0", "a", strings.Repeat("x", 128)} {
		if !Valid(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", " lead", "trail ", "quo\"te", "back\\slash", "nl\n", "del\x7f", strings.Repeat("x", 129)} {
		if Valid(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestResolveOrder(t *testing.T) {
	dir := t.TempDir()
	id, err := Resolve(dir, "", "0123456789abcdef", noWarn(t))
	if err != nil || id.NodeID != "agent-0123456789ab" || id.Source != Derived || id.Pinned {
		t.Fatalf("derived: %+v %v", id, err)
	}
	// Persisted identity wins over derivation.
	id2, _ := Resolve(dir, "", "ffffffffffffffff", noWarn(t))
	if id2.NodeID != "agent-0123456789ab" {
		t.Fatalf("persisted not reused: %+v", id2)
	}
	// HOST_ID pins.
	id3, _ := Resolve(dir, "pinned-node", "x", noWarn(t))
	if id3.NodeID != "pinned-node" || !id3.Pinned || id3.Source != Configured {
		t.Fatalf("pinned: %+v", id3)
	}
	if _, err := Resolve(dir, "bad\"id", "x", noWarn(t)); err == nil {
		t.Fatal("invalid HOST_ID accepted")
	}
}

func TestFileIsCompatibleWithNodeAgent(t *testing.T) {
	dir := t.TempDir()
	// Written by the TypeScript agent.
	os.WriteFile(filepath.Join(dir, FileName), []byte(`{"nodeId":"agent-legacy","source":"core","persistedAt":1700000000000}`), 0o600)
	id, err := Load(dir)
	if err != nil || id == nil || id.NodeID != "agent-legacy" || id.Source != Core || id.PersistedAt != 1700000000000 {
		t.Fatalf("%+v %v", id, err)
	}
	if err := Persist(dir, Identity{NodeID: "n", Source: Rotated, PersistedAt: 5}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, FileName))
	if string(b) != `{"nodeId":"n","source":"rotated","persistedAt":5}` {
		t.Fatal(string(b))
	}
	st, _ := os.Stat(filepath.Join(dir, FileName))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
}

func TestLoadRejectsGarbage(t *testing.T) {
	for _, body := range []string{`not json`, `{"nodeId":""}`, `{"nodeId":"has\"quote"}`, `[]`} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, FileName), []byte(body), 0o600)
		if id, _ := Load(dir); id != nil {
			t.Errorf("%s: %+v", body, id)
		}
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, FileName), []byte(`{"nodeId":"ok","source":"weird"}`), 0o600)
	if id, _ := Load(dir); id == nil || id.Source != Derived {
		t.Fatalf("%+v", id)
	}
}

func TestShouldAdoptCore(t *testing.T) {
	d := Identity{NodeID: "agent-a", Source: Derived}
	if !ShouldAdoptCore(d, "core-1") {
		t.Fatal("derived should adopt")
	}
	if ShouldAdoptCore(d, "agent-a") || ShouldAdoptCore(d, "bad\"") {
		t.Fatal("same or invalid adopted")
	}
	if ShouldAdoptCore(Identity{NodeID: "x", Source: Configured, Pinned: true}, "core-1") {
		t.Fatal("pinned adopted")
	}
	if ShouldAdoptCore(Identity{NodeID: "x", Source: Core}, "core-2") {
		t.Fatal("core identity re-adopted")
	}
}

func TestRotateAndUUID(t *testing.T) {
	re := regexp.MustCompile(`^agent-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	a, b := Rotate(), Rotate()
	if !re.MatchString(a) || a == b {
		t.Fatal(a, b)
	}
}
