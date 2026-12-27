package pki_test

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/pki"
	"github.com/johnvexcoder/nexora-agent/internal/pki/pkitest"
)

func bundle(t *testing.T, ca *pkitest.CA, d time.Duration) *pki.Bundle {
	t.Helper()
	key, _, err := pki.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := pki.New(key, ca.IssueClient(t, &key.PublicKey, "agent-1", d), ca.PEM, pki.Meta{AgentID: "agent-1", MTLSPort: 4443})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGenerateKeyIsP384SPKI(t *testing.T) {
	_, spki, err := pki.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(spki) != 160 { // 120-byte P-384 SPKI in base64
		t.Fatalf("spki length %d", len(spki))
	}
}

func TestNewRejectsMismatches(t *testing.T) {
	ca, other := pkitest.NewCA(t), pkitest.NewCA(t)
	key, _, _ := pki.GenerateKey()
	wrongKey, _, _ := pki.GenerateKey()
	cert := ca.IssueClient(t, &key.PublicKey, "agent-1", time.Hour)

	if _, err := pki.New(wrongKey, cert, ca.PEM, pki.Meta{}); err == nil || !strings.Contains(err.Error(), "this agent's key") {
		t.Fatalf("certificate for another key accepted: %v", err)
	}
	if _, err := pki.New(key, cert, other.PEM, pki.Meta{}); err == nil || !strings.Contains(err.Error(), "chain") {
		t.Fatalf("certificate from another CA accepted: %v", err)
	}
	if _, err := pki.New(key, cert, ca.PEM, pki.Meta{CAFingerprint: pki.Fingerprint(other.Cert)}); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("CA that differs from the pin accepted: %v", err)
	}
	if _, err := pki.New(key, ca.PEM, ca.PEM, pki.Meta{}); err == nil {
		t.Fatal("a CA certificate accepted as a client certificate")
	}
	b, err := pki.New(key, cert, ca.PEM, pki.Meta{})
	if err != nil {
		t.Fatal(err)
	}
	if b.Meta.ServerName != "nexora-core" || b.Meta.CAFingerprint != pki.Fingerprint(ca.Cert) {
		t.Fatalf("defaults not filled: %+v", b.Meta)
	}
}

func TestNewRejectsNonTLSAdvertisedURL(t *testing.T) {
	ca := pkitest.NewCA(t)
	key, _, _ := pki.GenerateKey()
	cert := ca.IssueClient(t, &key.PublicKey, "agent-1", time.Hour)
	for _, bad := range []string{"http://core.lan:4443", "https://core.lan:4443/api", "https://user@core.lan", "ws://core.lan", "https://core.lan?x=1", "core.lan:4443"} {
		if _, err := pki.New(key, cert, ca.PEM, pki.Meta{MTLSURL: bad}); err == nil {
			t.Errorf("advertised mTLS URL %q accepted", bad)
		}
	}
	for _, good := range []string{"https://core.lan:4443", "https://[fd00::1]:4443/"} {
		if _, err := pki.New(key, cert, ca.PEM, pki.Meta{MTLSURL: good}); err != nil {
			t.Errorf("advertised mTLS URL %q refused: %v", good, err)
		}
	}
}

func TestFingerprintFormatMatchesNode(t *testing.T) {
	ca := pkitest.NewCA(t)
	fp := pki.Fingerprint(ca.Cert)
	if len(fp) != 95 || strings.ToUpper(fp) != fp || strings.Count(fp, ":") != 31 {
		t.Fatalf("fingerprint %q is not AA:BB:… uppercase", fp)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if b, err := pki.Load(dir); b != nil || err != nil {
		t.Fatalf("empty dir: %v %v", b, err)
	}
	ca := pkitest.NewCA(t)
	b := bundle(t, ca, 90*24*time.Hour)
	if err := b.Save(dir); err != nil {
		t.Fatal(err)
	}
	for _, f := range pki.Files(dir) {
		st, err := os.Stat(f)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %o", f, st.Mode().Perm())
		}
	}
	got, err := pki.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.Meta.AgentID != "agent-1" || !got.Key.Equal(b.Key) || got.Meta.CAFingerprint != b.Meta.CAFingerprint {
		t.Fatalf("round trip lost data: %+v", got.Meta)
	}
	// That mTLS has worked is remembered for this CA only.
	if got.Used(dir) {
		t.Fatal("used before it was")
	}
	if err := got.NoteUsed(dir); err != nil || !got.Used(dir) || bundle(t, pkitest.NewCA(t), time.Hour).Used(dir) {
		t.Fatalf("not remembered, or for any CA: %v", err)
	}
	// A swapped CA file no longer matches the pin.
	if err := os.WriteFile(filepath.Join(dir, pki.CAFile), pkitest.NewCA(t).PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := pki.Load(dir); err == nil {
		t.Fatal("a replaced CA file was accepted")
	}
}

func TestRenewalWindow(t *testing.T) {
	ca := pkitest.NewCA(t)
	now := time.Now()
	if bundle(t, ca, 90*24*time.Hour).NeedsRenewal(now) {
		t.Fatal("a fresh 90-day certificate needs renewal")
	}
	short := bundle(t, ca, 10*24*time.Hour)
	if !short.NeedsRenewal(now) || short.Expired(now) {
		t.Fatal("a 10-day certificate should renew but not be expired")
	}
	if !short.Expired(now.Add(11 * 24 * time.Hour)) {
		t.Fatal("expiry not detected")
	}
}

func TestMTLSBaseURL(t *testing.T) {
	cases := []struct {
		override, dash string
		meta           pki.Meta
		want           string
	}{
		{"", "https://core.lan/api", pki.Meta{MTLSPort: 4443}, "https://core.lan:4443/api"},
		{"", "http://10.0.0.2:3000/api", pki.Meta{MTLSPort: 8443}, "https://10.0.0.2:8443/api"},
		{"", "https://[fd00::1]/api", pki.Meta{MTLSPort: 4443}, "https://[fd00::1]:4443/api"},
		{"", "https://core.lan/api", pki.Meta{MTLSPort: 4443, MTLSURL: "https://agents.lan:9443"}, "https://agents.lan:9443/api"},
		{"https://x:1/", "https://core.lan/api", pki.Meta{MTLSPort: 4443}, "https://x:1/api"},
		{"", "https://core.lan/api", pki.Meta{}, ""},
	}
	for _, c := range cases {
		if got := pki.MTLSBaseURL(c.override, c.dash, c.meta); got != c.want {
			t.Errorf("MTLSBaseURL(%q, %q, %+v) = %q, want %q", c.override, c.dash, c.meta, got, c.want)
		}
	}
}

// The holder's TLS config pins the CA, verifies "nexora-core" whatever
// address is dialled, and presents a renewed certificate on new handshakes.
func TestHolderTLSAndHotSwap(t *testing.T) {
	ca := pkitest.NewCA(t)
	seen := make(chan string, 4)
	srvCfg := ca.ServerTLS(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			tc := c.(*tls.Conn)
			if tc.Handshake() == nil {
				seen <- tc.ConnectionState().PeerCertificates[0].SerialNumber.String()
			}
			c.Close()
		}
	}()

	first := bundle(t, ca, time.Hour)
	h := pki.NewHolder(first)
	cfg, err := h.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	dial := func() {
		t.Helper()
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if c.ConnectionState().Version != tls.VersionTLS13 {
			t.Fatal("not TLS 1.3")
		}
		c.Close()
	}
	dial()
	if s := <-seen; s != first.Leaf.SerialNumber.String() {
		t.Fatalf("server saw %s", s)
	}
	second := bundle(t, ca, time.Hour)
	h.Set(second)
	dial()
	if s := <-seen; s != second.Leaf.SerialNumber.String() {
		t.Fatal("renewed certificate not presented")
	}

	// A server certificate from another CA is refused.
	rogue := pkitest.NewCA(t).ServerTLS(t)
	rogue.ClientAuth = tls.NoClientCert
	ln2, err := tls.Listen("tcp", "127.0.0.1:0", rogue)
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	go func() {
		if c, err := ln2.Accept(); err == nil {
			_ = c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	_, err = tls.Dial("tcp", ln2.Addr().String(), cfg)
	var uerr x509.UnknownAuthorityError
	if !errors.As(err, &uerr) {
		t.Fatalf("a server outside the pinned CA: want unknown authority, got %v", err)
	}
}
