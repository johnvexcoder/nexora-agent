// Package pki holds the agent's mTLS identity: an ECDSA P-384 key, the
// client certificate the Core's agent CA issued for it, and that CA.
//
// Files live in STATE_DIR, written atomically with mode 0600:
//
//	agent-key.pem   PKCS#8 private key (never leaves the host)
//	agent-cert.pem  client certificate (CN = the Core's agent id)
//	ca-cert.pem     the agent CA, pinned at enrollment
//	mtls.json       agent id, where to dial, the CA fingerprint
//	mtls-used       the CA mTLS has worked with (see Bundle.Used)
//
// The CA is the only trust root for the mTLS connection, and the server
// certificate is verified for the fixed name in mtls.json ("nexora-core"),
// so the listener works behind any IP or hostname without the system trust
// store ever being consulted.
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/atomicfile"
)

const (
	KeyFile  = "agent-key.pem"
	CertFile = "agent-cert.pem"
	CAFile   = "ca-cert.pem"
	MetaFile = "mtls.json"
	// RenewBefore is how long before expiry the agent renews its certificate.
	RenewBefore = 30 * 24 * time.Hour
)

// Meta describes where and how to reach the Core's mTLS listener.
type Meta struct {
	AgentID       string `json:"agentId"`
	HostID        string `json:"hostId,omitempty"`
	MTLSPort      int    `json:"mtlsPort"`
	MTLSURL       string `json:"mtlsUrl,omitempty"`
	ServerName    string `json:"serverName"`
	CAFingerprint string `json:"caFingerprint"`
	EnrolledAt    int64  `json:"enrolledAt,omitempty"`
}

// Bundle is a loaded identity.
type Bundle struct {
	Key     *ecdsa.PrivateKey
	CertPEM []byte
	CAPEM   []byte
	Leaf    *x509.Certificate
	CA      *x509.Certificate
	Meta    Meta
}

// GenerateKey creates a P-384 key and returns it with its base64
// SubjectPublicKeyInfo, the form the Core expects.
func GenerateKey() (*ecdsa.PrivateKey, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, "", err
	}
	return key, base64.StdEncoding.EncodeToString(spki), nil
}

// Fingerprint is a certificate's SHA-256 in the Core's format (AA:BB:…).
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func parseCert(p []byte, what string) (*x509.Certificate, error) {
	block, _ := pem.Decode(p)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s is not a PEM certificate", what)
	}
	return x509.ParseCertificate(block.Bytes)
}

// CheckOrigin accepts only an https://host[:port] origin: the mTLS
// endpoint must be TLS (with the pinned CA), whoever advertised it.
func CheckOrigin(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return errors.New("must be an https://host:port origin without a path")
	}
	return nil
}

// New assembles and checks a bundle: the certificate must be a client
// certificate issued by the CA for exactly this key.
func New(key *ecdsa.PrivateKey, certPEM, caPEM []byte, meta Meta) (*Bundle, error) {
	leaf, err := parseCert(certPEM, "the client certificate")
	if err != nil {
		return nil, err
	}
	ca, err := parseCert(caPEM, "the CA certificate")
	if err != nil {
		return nil, err
	}
	if !ca.IsCA {
		return nil, errors.New("the CA certificate is not a CA")
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("the client certificate was not issued for this agent's key")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	// Expiry is checked by the caller (an expired bundle is still worth
	// loading: it tells the agent to fall back and re-enroll).
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: leaf.NotBefore.Add(time.Second),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, fmt.Errorf("the client certificate does not chain to the pinned CA: %w", err)
	}
	if meta.CAFingerprint != "" && meta.CAFingerprint != Fingerprint(ca) {
		return nil, errors.New("the CA certificate does not match the pinned fingerprint")
	}
	meta.CAFingerprint = Fingerprint(ca)
	if meta.MTLSURL != "" {
		if err := CheckOrigin(meta.MTLSURL); err != nil {
			return nil, fmt.Errorf("the advertised mTLS URL: %w", err)
		}
	}
	if meta.ServerName == "" {
		meta.ServerName = "nexora-core"
	}
	return &Bundle{Key: key, CertPEM: certPEM, CAPEM: caPEM, Leaf: leaf, CA: ca, Meta: meta}, nil
}

// Load reads the bundle from dir. It returns (nil, nil) when the agent has
// no certificate yet.
func Load(dir string) (*Bundle, error) {
	keyPEM, err := os.ReadFile(filepath.Join(dir, KeyFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, CertFile))
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, CAFile))
	if err != nil {
		return nil, err
	}
	metaJSON, err := os.ReadFile(filepath.Join(dir, MetaFile))
	if err != nil {
		return nil, err
	}
	var meta Meta
	if err := json.Unmarshal(metaJSON, &meta); err != nil {
		return nil, fmt.Errorf("%s: %w", MetaFile, err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, fmt.Errorf("%s is not PEM", KeyFile)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", KeyFile, err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s is not an ECDSA key", KeyFile)
	}
	return New(key, certPEM, caPEM, meta)
}

// Save writes the bundle to dir. The key is written last-but-one and the
// certificate last, so a crash mid-way leaves a mismatched pair that Load
// rejects rather than a silently wrong one.
func (b *Bundle) Save(dir string) error { return b.SaveAs(dir, nil) }

// SaveAs is Save with the files owned by owner (enroll runs as root and
// hands the files to the service user).
func (b *Bundle) SaveAs(dir string, owner *atomicfile.Owner) error {
	der, err := x509.MarshalPKCS8PrivateKey(b.Key)
	if err != nil {
		return err
	}
	meta, err := json.MarshalIndent(b.Meta, "", "  ")
	if err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		data []byte
	}{
		{CAFile, b.CAPEM},
		{MetaFile, append(meta, '\n')},
		{KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})},
		{CertFile, b.CertPEM},
	} {
		if err := atomicfile.WriteFile(filepath.Join(dir, f.name), f.data, 0o600, owner); err != nil {
			return err
		}
	}
	return nil
}

// Files lists the bundle's paths in dir.
func Files(dir string) []string {
	return []string{filepath.Join(dir, KeyFile), filepath.Join(dir, CertFile), filepath.Join(dir, CAFile), filepath.Join(dir, MetaFile)}
}

// NeedsRenewal reports whether the certificate expires within RenewBefore.
func (b *Bundle) NeedsRenewal(now time.Time) bool {
	return now.Add(RenewBefore).After(b.Leaf.NotAfter)
}

// UsedFile notes in the state directory that mTLS has worked, and with which CA.
const UsedFile = "mtls-used"

// Used reports whether mTLS has worked before with the CA of b.
func (b *Bundle) Used(dir string) bool {
	note, err := os.ReadFile(filepath.Join(dir, UsedFile))
	return err == nil && strings.TrimSpace(string(note)) == Fingerprint(b.CA)
}

// NoteUsed remembers that mTLS has worked with the CA of b.
func (b *Bundle) NoteUsed(dir string) error {
	return atomicfile.Write(filepath.Join(dir, UsedFile), []byte(Fingerprint(b.CA)+"\n"))
}

// Expired reports whether the certificate is no longer valid.
func (b *Bundle) Expired(now time.Time) bool {
	return now.After(b.Leaf.NotAfter)
}

// Holder is the live bundle, swapped atomically on renewal so existing TLS
// configurations present the new certificate on their next handshake.
type Holder struct {
	mu sync.RWMutex
	b  *Bundle
	tc *tls.Certificate
}

// NewHolder wraps a bundle (which may be nil).
func NewHolder(b *Bundle) *Holder {
	h := &Holder{}
	h.Set(b)
	return h
}

// Set replaces the live bundle.
func (h *Holder) Set(b *Bundle) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.b = b
	h.tc = nil
	if b != nil {
		h.tc = &tls.Certificate{Certificate: [][]byte{b.Leaf.Raw}, PrivateKey: b.Key, Leaf: b.Leaf}
	}
}

// Get returns the live bundle, or nil.
func (h *Holder) Get() *Bundle {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.b
}

// TLSConfig dials the Core's mTLS listener: TLS 1.3 only, the pinned CA as
// the sole root, the fixed server name, and the live client certificate.
func (h *Holder) TLSConfig() (*tls.Config, error) {
	b := h.Get()
	if b == nil {
		return nil, errors.New("no client certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(b.CA)
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    roots,
		ServerName: b.Meta.ServerName,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			h.mu.RLock()
			defer h.mu.RUnlock()
			if h.tc == nil {
				return &tls.Certificate{}, nil
			}
			return h.tc, nil
		},
	}, nil
}

// MTLSBaseURL is the API base for the mTLS listener: the explicit override,
// the Core's advertised URL, or DASHBOARD_URL's host with the advertised
// port. It returns "" when the Core has no listener.
func MTLSBaseURL(override, dashboardURL string, m Meta) string {
	if override != "" {
		return strings.TrimRight(override, "/") + "/api"
	}
	if m.MTLSURL != "" {
		return strings.TrimRight(m.MTLSURL, "/") + "/api"
	}
	if m.MTLSPort <= 0 {
		return ""
	}
	u, err := url.Parse(dashboardURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	host := u.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("https://%s:%d/api", host, m.MTLSPort)
}
