package atomicfile

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestWriteFileModeAndOwner(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "key")
	// Chown to ourselves is always permitted, so this exercises the path.
	if err := WriteFile(p, []byte("k\n"), 0o640, &Owner{UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	sys := st.Sys().(*syscall.Stat_t)
	if int(sys.Uid) != os.Getuid() || int(sys.Gid) != os.Getgid() {
		t.Fatalf("owner %d:%d", sys.Uid, sys.Gid)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*.tmp")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

// A link planted at the destination is replaced, never written through.
func TestWriteReplacesLinksInsteadOfFollowingThem(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	target := filepath.Join(outside, "victim")
	if err := os.WriteFile(target, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(dir, "cert.pem")
	if err := os.Symlink(target, sym); err != nil {
		t.Fatal(err)
	}
	hard := filepath.Join(dir, "key.pem")
	if err := os.Link(target, hard); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{sym, hard} {
		if err := WriteFile(p, []byte("new"), 0o600, &Owner{UID: os.Getuid(), GID: os.Getgid()}); err != nil {
			t.Fatal(err)
		}
		st, err := os.Lstat(p)
		if err != nil || !st.Mode().IsRegular() {
			t.Fatalf("%s is not a regular file after the write", p)
		}
	}
	got, _ := os.ReadFile(target)
	st, _ := os.Stat(target)
	if string(got) != "original" || st.Mode().Perm() != 0o644 {
		t.Fatalf("the link target was modified: %q %o", got, st.Mode().Perm())
	}
}
