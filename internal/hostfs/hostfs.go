// Package hostfs resolves host paths under HOST_ROOT.
//
// In a container the host's / is usually bind-mounted at /host; every /proc,
// /sys and /etc read goes through Path so the agent reports the host, not
// the container.
package hostfs

import (
	"os"
	"path/filepath"
	"strings"
)

var root = "/"

// SetRoot sets HOST_ROOT. An empty value or "/" means the real root.
func SetRoot(r string) {
	r = strings.TrimRight(r, "/")
	if r == "" {
		r = "/"
	}
	root = r
}

// Root returns the configured host root.
func Root() string { return root }

// Path maps an absolute host path into the host root.
func Path(p string) string {
	if root == "/" {
		return p
	}
	return filepath.Join(root, p)
}

// ReadFile reads a host file.
func ReadFile(p string) ([]byte, error) { return os.ReadFile(Path(p)) }

// ReadString reads a host file and trims surrounding whitespace. Errors
// become "".
func ReadString(p string) string {
	b, err := os.ReadFile(Path(p))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// Exists reports whether a host path exists.
func Exists(p string) bool {
	_, err := os.Stat(Path(p))
	return err == nil
}
