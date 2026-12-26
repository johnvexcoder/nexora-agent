// Package atomicfile writes private state files safely.
package atomicfile

import (
	"os"
	"path/filepath"
)

// Owner is applied to a file before it is renamed into place.
type Owner struct{ UID, GID int }

// Write replaces path with data atomically: it creates the parent directory
// with 0700, writes a 0600 temporary file, fsyncs it and renames it over the
// target. A crash leaves either the old file or the new one, never a torn one.
func Write(path string, data []byte) error {
	return WriteFile(path, data, 0o600, nil)
}

// WriteFile is Write with an explicit mode and, optionally, an owner. Mode
// and owner are set on the open temporary file (which this call created
// exclusively) before the rename, so they never act through a path another
// user could have replaced with a symlink or hardlink, even in a directory
// that user can write.
func WriteFile(path string, data []byte, perm os.FileMode, owner *Owner) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op after a successful rename
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if owner != nil {
		if err := tmp.Chown(owner.UID, owner.GID); err != nil {
			tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
