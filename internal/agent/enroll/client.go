// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Agent side of enrollment (task T-086 part 2).

// ErrPin means the Server could not prove it belongs to this installation.
var ErrPin = errors.New("enroll: server certificate does not chain to the pinned installation CA")

// ErrResponse means the Server's answer is not acceptable.
var ErrResponse = errors.New("enroll: invalid enrollment response")

const maxResponseBytes = 64 << 10

// PinnedTLSConfig trusts only certificates that chain to the per-installation
// CA whose public key hash equals pin, with ExtKeyUsageServerAuth and a valid
// time window. The pinned per-installation CA is the installation identity, so
// host name / IP changes (for example LAN IP fallback) do not break verification
// while SNI (serverName) is still sent for TCP/SNI routing (B-052 R2.3).
// Public CAs are never trusted.
func PinnedTLSConfig(pin [32]byte, serverName string, now func() time.Time) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: serverName,
		// Normal verification is replaced, not skipped: VerifyConnection below
		// checks the full chain against the pinned CA.
		InsecureSkipVerify: true, // #nosec G402 -- verified in VerifyConnection against the pinned CA
		VerifyConnection: func(cs tls.ConnectionState) error {
			return verifyPinned(cs.PeerCertificates, pin, now())
		},
	}
}

func verifyPinned(chain []*x509.Certificate, pin [32]byte, now time.Time) error {
	if len(chain) == 0 || len(chain) > 4 {
		return ErrPin
	}
	roots := x509.NewCertPool()
	found := false
	for _, c := range chain[1:] {
		h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
		if subtle.ConstantTimeCompare(h[:], pin[:]) == 1 && c.IsCA {
			roots.AddCert(c)
			found = true
		}
	}
	if !found {
		return ErrPin
	}

	// B-052 R2.3: the pinned per-installation CA is the installation identity.
	// Verify the chain to the pinned CA, ExtKeyUsageServerAuth, and validity
	// window without matching DNSName/IP so IP fallback and IP changes keep working.
	verifyOpts := x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if _, err := chain[0].Verify(verifyOpts); err != nil {
		return fmt.Errorf("%w: %v", ErrPin, err)
	}
	return nil
}

// Identity is what the agent stores after enrollment (the private key stays
// in Windows CNG or the protected key file).
type Identity struct {
	DeviceID string
	TenantID string
	Status   string
	CertDER  []byte
	CAPEM    []byte
	Server   Server
	RenewAt  time.Time
}

type enrollRequest struct {
	Token    string `json:"token"`
	CSRPEM   []byte `json:"csr_pem"`
	Hostname string `json:"hostname"`
}

type enrollResult struct {
	DeviceID  string `json:"device_id"`
	TenantID  string `json:"tenant_id"`
	CertPEM   []byte `json:"cert_pem"`
	CAPEM     []byte `json:"ca_pem"`
	Status    string `json:"status"`
	NotAfter  string `json:"not_after"`
	RenewFrom string `json:"renew_from"`
}

// Client enrolls an agent using its bundle and its private key.
type Client struct {
	Bundle   *Bundle
	Key      crypto.Signer // ECDSA P-256 from internal/agent/identity
	Hostname string
	Now      func() time.Time
	// HTTPClient builds an HTTP client for 1 Server; tests replace it.
	HTTPClient func(srv Server, tlsConf *tls.Config) *http.Client
}

// Enroll walks the Server list (via the Selector) until 1 accepts.
func (c *Client) Enroll(ctx context.Context, sel *Selector) (*Identity, error) {
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "ruru-agent"}}, c.Key)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(enrollRequest{Token: c.Bundle.Token, CSRPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}), Hostname: c.Hostname})
	if err != nil {
		return nil, err
	}
	var lastErr error
	for attempt := 0; attempt < 2*len(c.Bundle.Servers); attempt++ {
		srv, ok, _ := sel.Next()
		if !ok {
			break
		}
		id, err := c.try(ctx, srv, body)
		if err == nil {
			sel.Success(srv)
			return id, nil
		}
		sel.Failure(srv)
		lastErr = err
		if errors.Is(err, ErrResponse) {
			break // a reachable, genuine Server refused us; trying others will not help
		}
	}
	if lastErr == nil {
		lastErr = errors.New("enroll: no server available")
	}
	return nil, lastErr
}

func (c *Client) try(ctx context.Context, srv Server, body []byte) (*Identity, error) {
	conf := PinnedTLSConfig(c.Bundle.CAPin, srv.Host, c.Now)
	hc := c.HTTPClient(srv, conf)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+srv.String()+"/agent/v1/enroll", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(raw) > maxResponseBytes {
		return nil, ErrResponse
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: status %d", ErrResponse, resp.StatusCode)
	}
	var res enrollResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, ErrResponse
	}
	return c.check(res, srv)
}

// check makes sure the Server issued a certificate for OUR key, from the
// pinned CA, for the tenant in our bundle.
func (c *Client) check(res enrollResult, srv Server) (*Identity, error) {
	blk, _ := pem.Decode(res.CertPEM)
	caBlk, _ := pem.Decode(res.CAPEM)
	if blk == nil || caBlk == nil {
		return nil, ErrResponse
	}
	cert, err1 := x509.ParseCertificate(blk.Bytes)
	ca, err2 := x509.ParseCertificate(caBlk.Bytes)
	if err1 != nil || err2 != nil {
		return nil, ErrResponse
	}
	if h := sha256.Sum256(ca.RawSubjectPublicKeyInfo); subtle.ConstantTimeCompare(h[:], c.Bundle.CAPin[:]) != 1 || !ca.IsCA {
		return nil, fmt.Errorf("%w: CA does not match pin", ErrResponse)
	}
	if err := cert.CheckSignatureFrom(ca); err != nil {
		return nil, fmt.Errorf("%w: not signed by CA", ErrResponse)
	}
	ourPub, err := x509.MarshalPKIXPublicKey(c.Key.Public())
	if err != nil || !bytes.Equal(ourPub, cert.RawSubjectPublicKeyInfo) {
		return nil, fmt.Errorf("%w: certificate is not for our key", ErrResponse)
	}
	if res.TenantID != c.Bundle.TenantID || len(cert.URIs) != 2 ||
		cert.URIs[0].String() != "urn:ruru:tenant:"+c.Bundle.TenantID ||
		cert.URIs[1].String() != "urn:ruru:device:"+res.DeviceID || cert.Subject.CommonName != res.DeviceID {
		return nil, fmt.Errorf("%w: identity mismatch", ErrResponse)
	}
	renew, err := time.Parse(time.RFC3339, res.RenewFrom)
	if err != nil {
		return nil, ErrResponse
	}
	if res.Status != "active" && res.Status != "pending" {
		return nil, ErrResponse
	}
	return &Identity{DeviceID: res.DeviceID, TenantID: res.TenantID, Status: res.Status,
		CertDER: cert.Raw, CAPEM: res.CAPEM, Server: srv, RenewAt: renew}, nil
}
