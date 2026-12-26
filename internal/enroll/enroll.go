// Package enroll implements token enrollment against the Core.
//
// A token looks like nxe_<id>.<secret>. The secret never leaves the host:
// the request carries an HMAC made with a key derived from it, and the Core
// answers with a certificate for the agent's fresh key pair, the CA to pin,
// the agent API key sealed with AES-256-GCM under a second derived key, and
// an HMAC proof over all of it. A plain-HTTP observer therefore learns
// neither the token nor the key, and cannot substitute its own CA.
//
//	authKey = HMAC-SHA256(secret, "nexora-enroll-v1 auth")
//	sealKey = HMAC-SHA256(secret, "nexora-enroll-v1 seal")
package enroll

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/pki"
	"github.com/johnvexcoder/nexora-agent/internal/transport"
)

const scheme = "nexora-enroll-v1"

var tokenPattern = regexp.MustCompile(`^nxe_([0-9a-f]{16})\.([A-Za-z0-9_-]{43})$`)

// ParseToken splits an enrollment token into its id and secret.
func ParseToken(token string) (id, secret string, err error) {
	m := tokenPattern.FindStringSubmatch(strings.TrimSpace(token))
	if m == nil {
		return "", "", errors.New("not an enrollment token (expected nxe_<16 hex>.<43 chars>, as shown in Settings → Agents)")
	}
	return m[1], m[2], nil
}

func mac(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

// DeriveKeys returns the request-signing and sealing keys for a secret.
func DeriveKeys(secret string) (authKey, sealKey []byte) {
	return mac([]byte(secret), scheme+" auth"), mac([]byte(secret), scheme+" seal")
}

// Request is the enrollment request body.
type Request struct {
	TokenID      string `json:"tokenId"`
	Timestamp    int64  `json:"timestamp"`
	Nonce        string `json:"nonce"`
	HostID       string `json:"hostId"`
	HostName     string `json:"hostName"`
	PublicKey    string `json:"publicKey"`
	Signature    string `json:"signature"`
	AgentVersion string `json:"agentVersion,omitempty"`
	OS           string `json:"os,omitempty"`
	HostType     string `json:"hostType,omitempty"`
}

// Canonical is the exact string the request signature covers.
func (r Request) Canonical() string {
	return strings.Join([]string{scheme, r.TokenID, strconv.FormatInt(r.Timestamp, 10), r.Nonce, r.HostID, r.HostName, r.PublicKey}, "\n")
}

// Response is the Core's answer to a successful enrollment.
type Response struct {
	AgentID       string `json:"agentId"`
	HostID        string `json:"hostId"`
	CACertificate string `json:"caCertificate"`
	Certificate   string `json:"certificate"`
	CertExpiresAt int64  `json:"certExpiresAt"`
	SealedAPIKey  string `json:"sealedApiKey"`
	MTLSPort      int    `json:"mtlsPort"`
	MTLSURL       string `json:"mtlsUrl"`
	ServerName    string `json:"serverName"`
	CAFingerprint string `json:"caFingerprint"`
	Proof         string `json:"proof"`
}

func hexSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// Canonical is the exact string the response proof covers.
func (r Response) Canonical(nonce string) string {
	return strings.Join([]string{
		scheme + " response", nonce, r.AgentID, r.HostID,
		hexSHA256(r.CACertificate), hexSHA256(r.Certificate),
		r.SealedAPIKey, strconv.Itoa(r.MTLSPort), r.MTLSURL, r.ServerName,
	}, "\n")
}

// Unseal opens iv(12) ‖ ciphertext ‖ tag(16) with the nonce as AAD.
func Unseal(sealKey []byte, sealed, nonce string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(raw) < 12+16 {
		return "", errors.New("sealed key is malformed")
	}
	block, err := aes.NewCipher(sealKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	plain, err := gcm.Open(nil, raw[:12], raw[12:], []byte(nonce))
	if err != nil {
		return "", errors.New("sealed key does not open with this token")
	}
	return string(plain), nil
}

// Host is what the agent tells the Core about itself.
type Host struct {
	HostID, HostName, OS, HostType, AgentVersion string
}

// Result is a verified enrollment.
type Result struct {
	Bundle *pki.Bundle
	APIKey string
}

// Error is a refusal from the Core, with a hint for the operator.
type Error struct {
	Status int
	Code   string
}

func (e *Error) Error() string {
	hint := map[string]string{
		"enrollment_token_invalid": "the token is wrong or was deleted; copy it again from Settings → Agents",
		"enrollment_token_expired": "the token expired, was revoked or has no uses left; create a new one",
		"host_already_enrolled":    "a host with this id is already enrolled; delete it in Settings → Agents, or set HOST_ID",
		"enrollment_clock_skew":    "this host's clock is more than 5 minutes off; fix the time (NTP) and retry",
		"enrollment_replayed":      "the request was seen before; retry",
		"too_many_requests":        "too many attempts from this address; wait a minute",
	}[e.Code]
	if hint == "" {
		hint = "unexpected answer from the Core"
	}
	if e.Code == "" {
		return fmt.Sprintf("enrollment failed (HTTP %d): %s", e.Status, hint)
	}
	return fmt.Sprintf("enrollment failed (HTTP %d, %s): %s", e.Status, e.Code, hint)
}

// Enroll runs the exchange against dashboardURL (…/api).
func Enroll(ctx context.Context, client *http.Client, dashboardURL, token string, host Host) (*Result, error) {
	id, secret, err := ParseToken(token)
	if err != nil {
		return nil, err
	}
	authKey, sealKey := DeriveKeys(secret)
	key, spki, err := pki.GenerateKey()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	req := Request{
		TokenID:      id,
		Timestamp:    time.Now().UnixMilli(),
		Nonce:        base64.RawURLEncoding.EncodeToString(nonce),
		HostID:       host.HostID,
		HostName:     host.HostName,
		PublicKey:    spki,
		AgentVersion: host.AgentVersion,
		OS:           host.OS,
		HostType:     host.HostType,
	}
	req.Signature = base64.RawURLEncoding.EncodeToString(mac(authKey, req.Canonical()))

	body, _ := json.Marshal(req)
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(dashboardURL, "/")+"/agent/enroll", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	hreq.Header.Set("User-Agent", "nexora-agent/"+host.AgentVersion)
	resp, err := client.Do(hreq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, transport.MaxResponseBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, errors.New("the Core has no enrollment endpoint (HTTP 404); update the Core, or install with an API key")
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		return nil, &Error{Status: resp.StatusCode, Code: e.Error}
	}
	var out Response
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("unreadable enrollment response: %w", err)
	}
	return verify(out, req.Nonce, authKey, sealKey, key, host.HostID)
}

func verify(out Response, nonce string, authKey, sealKey []byte, key *ecdsa.PrivateKey, hostID string) (*Result, error) {
	proof, err := base64.RawURLEncoding.DecodeString(out.Proof)
	if err != nil || !hmac.Equal(proof, mac(authKey, out.Canonical(nonce))) {
		return nil, errors.New("the enrollment response failed its proof check: it did not come from the Core that issued this token (possible interception); nothing was saved")
	}
	if out.HostID != hostID {
		return nil, fmt.Errorf("the Core enrolled host id %q, not %q", out.HostID, hostID)
	}
	apiKey, err := Unseal(sealKey, out.SealedAPIKey, nonce)
	if err != nil {
		return nil, err
	}
	bundle, err := pki.New(key, []byte(out.Certificate), []byte(out.CACertificate), pki.Meta{
		AgentID:       out.AgentID,
		HostID:        out.HostID,
		MTLSPort:      out.MTLSPort,
		MTLSURL:       out.MTLSURL,
		ServerName:    out.ServerName,
		CAFingerprint: out.CAFingerprint,
		EnrolledAt:    time.Now().UnixMilli(),
	})
	if err != nil {
		return nil, err
	}
	return &Result{Bundle: bundle, APIKey: apiKey}, nil
}
