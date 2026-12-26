package enroll_test

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/enroll"
	"github.com/johnvexcoder/nexora-agent/internal/pki"
	"github.com/johnvexcoder/nexora-agent/internal/pki/pkitest"
)

func hm(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(s))
	return h.Sum(nil)
}

// Vectors produced by the Core (backend/src/services/agentEnrollment.ts).
func TestVectorsMatchCore(t *testing.T) {
	const secret = "AAAAAAAAAAAAAAAAAAAAb-_b-_b-_b-_b-_b-_b-_012"
	authKey, sealKey := enroll.DeriveKeys(secret)
	req := enroll.Request{
		TokenID: "0123456789abcdef", Timestamp: 1767225600000, Nonce: "bm9uY2Utbm9uY2Utbm9uY2U",
		HostID: "host-1", HostName: "Host One", PublicKey: "TUZZd0VBWUhLb1pJemowQ0FRWUZLNEVFQUNJRFlnQUU=",
	}
	if got := base64.RawURLEncoding.EncodeToString(hm(authKey, req.Canonical())); got != "iG9W8IG9q1-sMtWubSxUAp0oBkRnYa0vHuNalmd7YFY" {
		t.Fatalf("request signature %s differs from the Core's", got)
	}
	const sealed = "KPvO2ZAyfYVTHPjp0nTDFNarltqCqrBF5yD3PZHMGQWmT2GX6WFdPXo"
	key, err := enroll.Unseal(sealKey, sealed, req.Nonce)
	if err != nil || key != "hl_vector_key" {
		t.Fatalf("unseal: %q %v", key, err)
	}
	if _, err := enroll.Unseal(sealKey, sealed, "other-nonce"); err == nil {
		t.Fatal("the nonce is not bound as AAD")
	}
	resp := enroll.Response{
		AgentID: "agent-uuid", HostID: "host-1", CACertificate: "CA PEM\n", Certificate: "CERT PEM\n",
		SealedAPIKey: sealed, MTLSPort: 4443, ServerName: "nexora-core",
	}
	if got := base64.RawURLEncoding.EncodeToString(hm(authKey, resp.Canonical(req.Nonce))); got != "PpUYRRYusz-w5bIUUq7sjWSMb2ecMku_kyMCuWP9SIc" {
		t.Fatalf("response proof %s differs from the Core's", got)
	}
}

func TestParseToken(t *testing.T) {
	good := "nxe_0123456789abcdef." + strings.Repeat("A", 43)
	if id, secret, err := enroll.ParseToken("  " + good + "\n"); err != nil || id != "0123456789abcdef" || len(secret) != 43 {
		t.Fatalf("ParseToken(good) = %q %q %v", id, secret, err)
	}
	for _, bad := range []string{"", "hl_abc", "nxe_0123.abc", "nxe_0123456789ABCDEF." + strings.Repeat("A", 43), good + "x"} {
		if _, _, err := enroll.ParseToken(bad); err == nil {
			t.Errorf("ParseToken(%q) accepted", bad)
		}
	}
}

// fakeCore answers /agent/enroll like the Core does. tamper, if set, edits
// the response after the proof is computed.
func fakeCore(t *testing.T, ca *pkitest.CA, secret string, tamper func(map[string]any)) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/enroll" {
			http.NotFound(w, r)
			return
		}
		var req enroll.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		authKey, sealKey := enroll.DeriveKeys(secret)
		sig, _ := base64.RawURLEncoding.DecodeString(req.Signature)
		if !hmac.Equal(sig, hm(authKey, req.Canonical())) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"enrollment_token_invalid"}`))
			return
		}
		der, _ := base64.StdEncoding.DecodeString(req.PublicKey)
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			t.Error(err)
			return
		}
		block, _ := aes.NewCipher(sealKey)
		gcm, _ := cipher.NewGCM(block)
		iv := make([]byte, 12)
		_, _ = rand.Read(iv)
		resp := enroll.Response{
			AgentID:       "agent-42",
			HostID:        req.HostID,
			CACertificate: string(ca.PEM),
			Certificate:   string(ca.IssueClient(t, pub.(*ecdsa.PublicKey), "agent-42", 90*24*time.Hour)),
			SealedAPIKey:  base64.RawURLEncoding.EncodeToString(append(iv, gcm.Seal(nil, iv, []byte("hl_issued"), []byte(req.Nonce))...)),
			MTLSPort:      4443,
			ServerName:    "nexora-core",
			CAFingerprint: pki.Fingerprint(ca.Cert),
		}
		resp.Proof = base64.RawURLEncoding.EncodeToString(hm(authKey, resp.Canonical(req.Nonce)))
		var out map[string]any
		b, _ := json.Marshal(resp)
		_ = json.Unmarshal(b, &out)
		out["ok"] = true
		if tamper != nil {
			tamper(out)
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
}

const secret = "s3cr3t-s3cr3t-s3cr3t-s3cr3t-s3cr3t-s3cr3t-x"

var token = "nxe_00112233aabbccdd." + secret

func TestEnrollAgainstFakeCore(t *testing.T) {
	ca := pkitest.NewCA(t)
	srv := fakeCore(t, ca, secret, nil)
	defer srv.Close()
	res, err := enroll.Enroll(context.Background(), srv.Client(), srv.URL+"/api", token, enroll.Host{HostID: "h1", HostName: "h1", AgentVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if res.APIKey != "hl_issued" || res.Bundle.Meta.AgentID != "agent-42" || res.Bundle.Meta.MTLSPort != 4443 {
		t.Fatalf("unexpected result: %+v %+v", res.APIKey, res.Bundle.Meta)
	}
	if res.Bundle.Leaf.Subject.CommonName != "agent-42" || res.Bundle.Meta.CAFingerprint != pki.Fingerprint(ca.Cert) {
		t.Fatal("bundle does not carry the issued certificate and pinned CA")
	}
}

func TestEnrollRefusesATamperedResponse(t *testing.T) {
	ca, rogue := pkitest.NewCA(t), pkitest.NewCA(t)
	for name, tamper := range map[string]func(map[string]any){
		"swapped CA":     func(m map[string]any) { m["caCertificate"] = string(rogue.PEM) },
		"redirected":     func(m map[string]any) { m["mtlsUrl"] = "https://evil.example:4443" },
		"other agent id": func(m map[string]any) { m["agentId"] = "agent-1" },
	} {
		t.Run(name, func(t *testing.T) {
			srv := fakeCore(t, ca, secret, tamper)
			defer srv.Close()
			res, err := enroll.Enroll(context.Background(), srv.Client(), srv.URL+"/api", token, enroll.Host{HostID: "h1", HostName: "h1"})
			if err == nil || res != nil || !strings.Contains(err.Error(), "proof") {
				t.Fatalf("tampered response accepted: %v", err)
			}
		})
	}
}

func TestEnrollWrongTokenAndErrors(t *testing.T) {
	ca := pkitest.NewCA(t)
	srv := fakeCore(t, ca, "a-different-secret-a-different-secret-xxxxx", nil)
	defer srv.Close()
	_, err := enroll.Enroll(context.Background(), srv.Client(), srv.URL+"/api", token, enroll.Host{HostID: "h1", HostName: "h1"})
	var ee *enroll.Error
	if !errors.As(err, &ee) || ee.Status != 401 || !strings.Contains(err.Error(), "copy it again") {
		t.Fatalf("want a 401 with a hint, got %v", err)
	}

	gone := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusGone)
		_, _ = w.Write([]byte(`{"error":"enrollment_token_expired"}`))
	}))
	defer gone.Close()
	_, err = enroll.Enroll(context.Background(), gone.Client(), gone.URL+"/api", token, enroll.Host{HostID: "h1", HostName: "h1"})
	if !errors.As(err, &ee) || ee.Code != "enrollment_token_expired" || !strings.Contains(err.Error(), "create a new one") {
		t.Fatalf("want an expiry hint, got %v", err)
	}

	old := httptest.NewServer(http.NotFoundHandler())
	defer old.Close()
	_, err = enroll.Enroll(context.Background(), old.Client(), old.URL+"/api", token, enroll.Host{HostID: "h1", HostName: "h1"})
	if err == nil || !strings.Contains(err.Error(), "update the Core") {
		t.Fatalf("want an old-Core hint, got %v", err)
	}
}
