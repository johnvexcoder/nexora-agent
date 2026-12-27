// Package operator runs approved actions on this host for the Core.
//
// It is a second, root process beside the agent, off until the host's
// administrator allows something with `nexora-agent operator allow`. The
// unprivileged agent only carries sealed bytes between the Core and this
// process: it can neither read nor forge a request.
//
// Three things have to hold before anything runs:
//
//   - the request is signed by the Core's command key, vouched for by the
//     agent CA pinned in the root-owned configuration;
//   - it was made for this agent and for this one connection, so a recorded
//     request is worthless;
//   - the allowlist in that configuration covers it. The Core can't change
//     the allowlist, and there is no request that runs a command of its choice.
package operator

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/johnvexcoder/nexora-agent/internal/atomicfile"
	"github.com/johnvexcoder/nexora-agent/internal/pki"
)

// Paths of an installed operator.
const (
	DefaultConfig   = "/etc/nexora-agent/operator.json"
	DefaultKey      = "/etc/nexora-agent/operator-key.pem"
	DefaultScripts  = "/etc/nexora-agent/scripts"
	DefaultSocket   = "/run/nexora-agent/operator.sock"
	DefaultStateDir = "/var/lib/nexora-agent-operator"
)

// Capabilities an administrator can allow, in the order they are listed.
const (
	Containers        = "containers"
	Services          = "services"
	Updates           = "updates"
	Power             = "power"
	Guests            = "guests"
	Maintenance       = "maintenance"
	Scripts           = "scripts"
	Terminal          = "terminal"
	ContainerTerminal = "container-terminal"
)

// Capability describes one entry of the allowlist.
type Capability struct {
	Name string
	// Named capabilities take a list of names or patterns.
	Named bool
	Help  string
}

// Capabilities is every capability, for the CLI.
var Capabilities = []Capability{
	{Containers, true, "start, stop and restart containers and compose stacks"},
	{Services, true, "start, stop, restart and reload system services"},
	{Updates, false, "look for package updates and install them"},
	{Power, false, "restart or shut down this host"},
	{Guests, true, "start, shut down, stop and restart VMs and LXC guests (Proxmox)"},
	{Maintenance, false, "prune Docker, trim and rotate logs, scrub ZFS pools"},
	{Scripts, true, "run the scripts in " + DefaultScripts},
	{Terminal, false, "open a shell as --terminal-user"},
	{ContainerTerminal, true, "open a shell inside a container"},
}

func capability(name string) *Capability {
	for i := range Capabilities {
		if Capabilities[i].Name == name {
			return &Capabilities[i]
		}
	}
	return nil
}

// Config is the root-owned allowlist and the identity it trusts.
type Config struct {
	AgentID string `json:"agentId"`
	// CA is the agent CA (PEM) whose command certificates are obeyed.
	CA string `json:"ca"`
	// Allow maps a capability to the names it covers ("*" for all).
	Allow        map[string][]string `json:"allow"`
	TerminalUser string              `json:"terminalUser,omitempty"`
	DockerSocket string              `json:"dockerSocket,omitempty"`
}

// Load reads and checks the configuration. Anyone but root being able to
// change it would defeat its purpose, so such a file is refused.
func Load(file string) (*Config, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := rootOwned(f); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	var c Config
	if err := json.NewDecoder(f).Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if c.AgentID == "" {
		return nil, fmt.Errorf("%s: agentId is missing", file)
	}
	if _, err := c.ca(); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	for name := range c.Allow {
		if capability(name) == nil {
			delete(c.Allow, name) // from a newer version; never guess
		}
	}
	return &c, nil
}

// rootOwned refuses a file that someone other than root (or, for tests and
// unprivileged trials, the user running this process) could have written.
func rootOwned(f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	return trusted(st)
}

func trusted(st fs.FileInfo) error {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || (sys.Uid != 0 && int(sys.Uid) != os.Geteuid()) {
		return errors.New("must be owned by root")
	}
	if st.Mode().Perm()&0o022 != 0 {
		return errors.New("must not be writable by others (chmod go-w)")
	}
	return nil
}

// Save writes the configuration. group may read it (the agent looks at its
// age to notice changes); nobody but root may write it.
func (c *Config) Save(file string, owner *atomicfile.Owner) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.WriteFile(file, append(b, '\n'), 0o640, owner)
}

func (c *Config) ca() (*x509.Certificate, error) { return parseCA(c.CA) }

func parseCA(text string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("the pinned CA is not a PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	if !cert.IsCA {
		return nil, errors.New("the pinned certificate is not a CA")
	}
	return cert, nil
}

// EnrollmentFile lies beside the agent's settings, where only root can write.
const EnrollmentFile = "enrollment.json"

// Enrollment is root's own note of the Core this host was enrolled with. The
// certificate the agent uses belongs to the agent's user, so it can't vouch
// for itself when root decides whom to obey.
type Enrollment struct {
	AgentID string `json:"agentId"`
	CA      string `json:"ca"`
}

// Save writes the note; root has to be the one who does.
func (e Enrollment) Save(file string) error {
	b, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.WriteFile(file, append(b, '\n'), 0o600, nil)
}

// LoadEnrollment reads the note. A host that got its certificate with an API
// key has none, which gives nil.
func LoadEnrollment(file string) (*Enrollment, error) {
	f, err := os.Open(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := rootOwned(f); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	var e Enrollment
	if err := json.NewDecoder(f).Decode(&e); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return &e, nil
}

// Trust pins the Core that is to be obeyed. agentID and ca come from files the
// agent's user can write. Unless root has seen the same before, at enrollment
// or the last time something was allowed, confirm has to agree to the
// fingerprint of the CA; nothing changes if it doesn't.
func (c *Config) Trust(agentID string, ca *x509.Certificate, note *Enrollment, confirm func(fingerprint string) error) error {
	seen := func(id, text string) bool {
		known, err := parseCA(text)
		return err == nil && id == agentID && known.Equal(ca)
	}
	if !seen(c.AgentID, c.CA) && (note == nil || !seen(note.AgentID, note.CA)) {
		if err := confirm(pki.Fingerprint(ca)); err != nil {
			return err
		}
	}
	c.AgentID = agentID
	c.CA = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	return nil
}

// Allowed lists the allowed capabilities, in their usual order.
func (c *Config) Allowed() []string {
	out := []string{}
	for _, k := range Capabilities {
		if len(c.Allow[k.Name]) > 0 {
			out = append(out, k.Name)
		}
	}
	return out
}

// Covers reports whether capability is allowed for name. Patterns may use *;
// one starting with ! leaves names out, whatever else matches.
func (c *Config) Covers(capability, name string) bool {
	return matches(c.Allow[capability], name)
}

// Excludes reports whether a pattern with ! leaves name out.
func (c *Config) Excludes(capability, name string) bool {
	return excludes(c.Allow[capability], name)
}

func excludes(patterns []string, name string) bool {
	for _, p := range patterns {
		if p, no := strings.CutPrefix(p, "!"); no {
			if ok, _ := path.Match(p, name); ok || p == "*" {
				return true
			}
		}
	}
	return false
}

func matches(patterns []string, name string) bool {
	if excludes(patterns, name) {
		return false
	}
	yes, only := false, false
	for _, p := range patterns {
		if strings.HasPrefix(p, "!") {
			continue
		}
		only = true
		if ok, _ := path.Match(p, name); ok || p == "*" {
			yes = true
		}
	}
	return yes || (len(patterns) > 0 && !only)
}

// ParseAllow reads "services" or "services=nginx,php*,!ssh".
func ParseAllow(arg string) (name string, patterns []string, err error) {
	name, list, given := strings.Cut(arg, "=")
	k := capability(name)
	if k == nil {
		return "", nil, fmt.Errorf("unknown capability %q", name)
	}
	if !given {
		return name, []string{"*"}, nil
	}
	if !k.Named {
		return "", nil, fmt.Errorf("%s takes no list of names", name)
	}
	for _, p := range strings.Split(list, ",") {
		p = strings.TrimSpace(p)
		if p == "" || p == "!" {
			continue
		}
		if _, err := path.Match(strings.TrimPrefix(p, "!"), ""); err != nil {
			return "", nil, fmt.Errorf("%s: %q is not a valid pattern", name, p)
		}
		if !slices.Contains(patterns, p) {
			patterns = append(patterns, p)
		}
	}
	if len(patterns) == 0 {
		return "", nil, fmt.Errorf("%s= needs at least one name", name)
	}
	return name, patterns, nil
}

// LoadKey reads the operator's identity key.
func LoadKey(file string) (ed25519.PrivateKey, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := rootOwned(f); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	b := make([]byte, 4096)
	n, err := f.Read(b)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b[:n])
	if block == nil {
		return nil, fmt.Errorf("%s is not PEM", file)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s is not an Ed25519 key", file)
	}
	return key, nil
}

// EnsureKey loads the identity key, creating it the first time.
func EnsureKey(file string) (ed25519.PrivateKey, error) {
	key, err := LoadKey(file)
	if !errors.Is(err, fs.ErrNotExist) {
		return key, err
	}
	_, key, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return key, atomicfile.Write(file, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// KeyFingerprint is how an operator key is shown to people.
func KeyFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	parts := make([]string, 0, 8)
	for i := 0; i < 16; i += 2 {
		parts = append(parts, fmt.Sprintf("%02X%02X", sum[i], sum[i+1]))
	}
	return strings.Join(parts, "-")
}

// scriptNames lists the scripts that may run: executable files directly in
// dir that only root can change, in a directory only root can change.
func scriptNames(dir string) []string {
	out := []string{}
	st, err := os.Stat(dir)
	if err != nil || trusted(st) != nil {
		return out
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if scriptPath(dir, e.Name()) != "" {
			out = append(out, e.Name())
		}
	}
	return out
}

func scriptPath(dir, name string) string {
	if !scriptName.MatchString(name) {
		return ""
	}
	if st, err := os.Stat(dir); err != nil || trusted(st) != nil {
		return ""
	}
	p := filepath.Join(dir, name)
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o100 == 0 || trusted(st) != nil {
		return ""
	}
	return p
}
