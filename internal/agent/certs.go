package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/pki"
	"github.com/johnvexcoder/nexora-agent/internal/stream"
)

const (
	// certCheckEvery is how often the certificate's expiry is checked.
	certCheckEvery = time.Hour
	// bootstrapRetry spaces out first-certificate requests to a Core that
	// doesn't issue certificates (an older release).
	bootstrapRetry = 24 * time.Hour
)

// ApplyMTLS points the transport at the Core's mTLS listener using the live
// certificate. It does nothing without a certificate or an advertised port.
func (a *Agent) ApplyMTLS() {
	if a.Certs == nil {
		return
	}
	b := a.Certs.Get()
	if b == nil {
		return
	}
	base := pki.MTLSBaseURL(a.cfg.MTLSURL, a.cfg.DashboardURL, b.Meta)
	if base == "" {
		a.log.Info("The Core has no agent mTLS listener; using the API key", "module", "mtls")
		return
	}
	cfg, err := a.Certs.TLSConfig()
	if err != nil {
		return
	}
	a.watchMTLS()
	if err := a.client.EnableMTLS(base, cfg); err != nil {
		a.log.Warn("Not using mTLS: "+err.Error(), "module", "mtls")
	}
}

// watchMTLS remembers across restarts that mTLS has worked, which is what
// keeps the API key off plain HTTP from then on.
func (a *Agent) watchMTLS() {
	if b := a.Certs.Get(); b != nil && b.Used(a.cfg.StateDir) {
		a.mtlsUsed.Store(true)
	}
	a.client.Proven = func() bool {
		b := a.Certs.Get()
		return a.mtlsUsed.Load() && b != nil && !b.Expired(a.now())
	}
	a.client.OnMTLS = func() {
		if a.mtlsUsed.Swap(true) {
			return
		}
		if b := a.Certs.Get(); b != nil {
			if err := b.NoteUsed(a.cfg.StateDir); err != nil {
				a.log.Warn("Could not note that mTLS works: "+err.Error(), "module", "mtls")
			}
		}
	}
}

func (a *Agent) requestRenewal(reason string) {
	if a.Certs == nil {
		return
	}
	select {
	case a.renewReq <- reason:
	default:
	}
}

// commandLoop acts on instructions the Core sends over the stream.
func (a *Agent) commandLoop(ctx context.Context, s *stream.Client) {
	for {
		select {
		case <-ctx.Done():
			return
		case cmd := <-s.Commands():
			switch cmd.Type {
			case "collect":
				a.mu.Lock()
				a.nextReportAt = time.Time{}
				a.mu.Unlock()
			case "rotate":
				a.requestRenewal("certificate rotation requested from the Core")
			}
		}
	}
}

// certLoop renews the client certificate before it expires or when asked,
// and obtains a first one for an agent that only has an API key.
func (a *Agent) certLoop(ctx context.Context) {
	a.checkCertificate(ctx, "")
	t := time.NewTicker(certCheckEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.checkCertificate(ctx, "")
		case reason := <-a.renewReq:
			a.checkCertificate(ctx, reason)
		}
	}
}

func (a *Agent) checkCertificate(ctx context.Context, reason string) {
	b := a.Certs.Get()
	now := a.now()
	bootstrap := b == nil
	switch {
	case reason != "":
	case bootstrap:
		if now.Before(a.bootstrapAfter) {
			return
		}
		reason = "requesting a client certificate for mTLS"
	case b.NeedsRenewal(now):
		reason = "certificate expires " + b.Leaf.NotAfter.UTC().Format(time.DateOnly)
	default:
		return
	}
	if !a.renewRefusedNoted {
		a.log.Info("Certificate renewal: "+reason, "module", "mtls")
	}
	res, err := a.renew(ctx)
	if err == nil {
		a.renewRefusedNoted = false
		return
	}
	if ctx.Err() != nil {
		return
	}
	if res == http.StatusForbidden && !bootstrap {
		// The Core renews a valid certificate only over mTLS, and the
		// listener can't be reached. Reporting continues over the API key;
		// once the certificate expires the key may replace it.
		if !a.renewRefusedNoted {
			a.renewRefusedNoted = true
			a.log.Warn("The Core renews this certificate only over mTLS, which is unreachable from here; open the Core's agent TLS port (4443). Retrying hourly", "module", "mtls")
		}
		return
	}
	if bootstrap && (res == http.StatusNotFound || res == http.StatusMethodNotAllowed) {
		a.bootstrapAfter = now.Add(bootstrapRetry)
		a.log.Info("This Core does not issue agent certificates; staying on the API key", "module", "mtls")
		return
	}
	a.log.Warn("Certificate renewal failed: "+err.Error()+" (retrying within the hour)", "module", "mtls")
}

// renewResponse is the Core's /agent/cert/renew answer.
type renewResponse struct {
	AgentID       string `json:"agentId"`
	Certificate   string `json:"certificate"`
	CACertificate string `json:"caCertificate"`
	CAFingerprint string `json:"caFingerprint"`
	MTLSPort      int    `json:"mtlsPort"`
	MTLSURL       string `json:"mtlsUrl"`
	ServerName    string `json:"serverName"`
}

// renew asks the Core to certify a fresh key. On success the new bundle is
// saved, swapped in, and the transport and stream reconnect with it. It
// returns the HTTP status for the caller's retry decision.
func (a *Agent) renew(ctx context.Context) (int, error) {
	key, spki, err := pki.GenerateKey()
	if err != nil {
		return 0, err
	}
	res := a.client.PostRaw(ctx, "/agent/cert/renew", map[string]string{"publicKey": spki})
	if !res.OK {
		return res.Status, fmt.Errorf("the Core answered %s", res.Describe())
	}
	var out renewResponse
	if err := json.Unmarshal(res.Body, &out); err != nil {
		return res.Status, fmt.Errorf("unreadable renewal response: %w", err)
	}
	meta := pki.Meta{
		AgentID:       out.AgentID,
		HostID:        a.hostInfo().HostID,
		MTLSPort:      out.MTLSPort,
		MTLSURL:       out.MTLSURL,
		ServerName:    out.ServerName,
		CAFingerprint: out.CAFingerprint,
		EnrolledAt:    a.now().UnixMilli(),
	}
	if old := a.Certs.Get(); old != nil {
		// The CA pinned at enrollment never changes on renewal.
		meta.CAFingerprint = old.Meta.CAFingerprint
		meta.EnrolledAt = old.Meta.EnrolledAt
	}
	nb, err := pki.New(key, []byte(out.Certificate), []byte(out.CACertificate), meta)
	if err != nil {
		return res.Status, err
	}
	if err := nb.Save(a.cfg.StateDir); err != nil {
		return res.Status, fmt.Errorf("saving the certificate: %w", err)
	}
	a.Certs.Set(nb)
	a.ApplyMTLS()
	a.client.ResetConnections()
	if a.Stream != nil {
		a.Stream.Reconnect()
	}
	a.log.Info(fmt.Sprintf("Client certificate installed (expires %s, CA %s…)", nb.Leaf.NotAfter.UTC().Format(time.DateOnly), nb.Meta.CAFingerprint[:23]), "module", "mtls")
	return res.Status, nil
}
