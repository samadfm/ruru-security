// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// Limits on the enrollment request.
const (
	MaxCSRBytes   = 4 << 10
	minTokenBytes = 32
	maxTokenBytes = 128
)

// Errors. The handler maps every one of them to the same generic reply so an
// attacker learns nothing about which check failed.
var (
	ErrToken             = errors.New("enroll: token invalid, expired, revoked or used up")
	ErrCSR               = errors.New("enroll: certificate request invalid")
	ErrPendingCapReached = errors.New("enroll: pending device cap reached for client")
	ErrInternal          = errors.New("enroll: internal error")
)

// TokenGrant is what a valid token allows.
type TokenGrant struct {
	TenantID        string
	GroupID         string // optional
	SiteID          string // optional; empty attaches to Default Site
	RequireApproval bool
}

// Store is the database side, implemented with internal/serverdb.
type Store interface {
	// ConsumeToken atomically checks the token hash (not expired, not
	// revoked, uses below max) and increments uses in 1 transaction.
	ConsumeToken(ctx context.Context, tokenHash [32]byte, now time.Time) (TokenGrant, error)
	// CreateDevice inserts the device (status pending or active) and its
	// certificate record in the token's tenant.
	CreateDevice(ctx context.Context, d NewDevice) error
}

// DeviceStatusStore is an optional extension of Store for persistence layers
// that may place a newly enrolled device into pending approval due to Client
// policy (such as exceeding a configured device limit) and return the stored status.
type DeviceStatusStore interface {
	CreateDeviceWithStatus(ctx context.Context, d NewDevice) (string, error)
}

// NewDevice is the record written for a freshly enrolled agent.
type NewDevice struct {
	TenantID  string
	GroupID   string
	SiteID    string // optional; empty attaches to Default Site
	DeviceID  string
	Status    string // "pending" or "active"
	Serial    string
	NotBefore time.Time
	NotAfter  time.Time
	Hostname  string // display only, sanitised by the caller
}

// Request is the agent's enrollment request (sent over TLS to the pinned CA).
type Request struct {
	Token    string `json:"token"`
	CSRPEM   []byte `json:"csr_pem"`
	Hostname string `json:"hostname"`
}

// Result is returned to the agent.
type Result struct {
	DeviceID  string `json:"device_id"`
	TenantID  string `json:"tenant_id"`
	CertPEM   []byte `json:"cert_pem"`
	CAPEM     []byte `json:"ca_pem"`
	Status    string `json:"status"`
	NotAfter  string `json:"not_after"`
	RenewFrom string `json:"renew_from"`
}

// Enroller issues device certificates.
type Enroller struct {
	CA    *CA
	Store Store
	Now   func() time.Time
}

// HashToken is how tokens are stored and looked up; the plain token is never stored.
func HashToken(token string) [32]byte { return sha256.Sum256([]byte("ruru-enroll-token-v1\n" + token)) }

// Enroll validates the request, consumes the token and issues a certificate.
func (e *Enroller) Enroll(ctx context.Context, req Request) (*Result, error) {
	now := e.Now()
	if len(req.Token) < minTokenBytes || len(req.Token) > maxTokenBytes || !tokenChars(req.Token) {
		return nil, ErrToken
	}
	pub, err := parseCSR(req.CSRPEM)
	if err != nil {
		return nil, err
	}
	// Check the CSR before spending a token use.
	grant, err := e.Store.ConsumeToken(ctx, HashToken(req.Token), now)
	if err != nil {
		return nil, ErrToken
	}
	deviceID, err := newUUID()
	if err != nil {
		return nil, ErrInternal
	}
	cert, err := e.CA.issueDevice(pub, grant.TenantID, deviceID, now)
	if err != nil {
		return nil, ErrInternal
	}
	status := "active"
	if grant.RequireApproval {
		status = "pending"
	}
	newDev := NewDevice{
		TenantID: grant.TenantID, GroupID: grant.GroupID, SiteID: grant.SiteID, DeviceID: deviceID, Status: status,
		Serial: cert.SerialNumber.Text(16), NotBefore: cert.NotBefore, NotAfter: cert.NotAfter,
		Hostname: req.Hostname,
	}
	var createErr error
	if ss, ok := e.Store.(DeviceStatusStore); ok {
		status, createErr = ss.CreateDeviceWithStatus(ctx, newDev)
	} else {
		createErr = e.Store.CreateDevice(ctx, newDev)
	}
	if createErr != nil {
		if errors.Is(createErr, ErrPendingCapReached) {
			return nil, ErrPendingCapReached
		}
		return nil, ErrInternal
	}
	half := cert.NotBefore.Add(cert.NotAfter.Sub(cert.NotBefore) / 2)
	return &Result{
		DeviceID: deviceID, TenantID: grant.TenantID, Status: status,
		CertPEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}),
		CAPEM:     e.CA.CertPEM(),
		NotAfter:  cert.NotAfter.UTC().Format(time.RFC3339),
		RenewFrom: half.UTC().Format(time.RFC3339),
	}, nil
}

// parseCSR accepts only a single PEM CSR with a valid self signature and an
// ECDSA P-256 key. Every name in the CSR is ignored.
func parseCSR(raw []byte) (*ecdsa.PublicKey, error) {
	if len(raw) == 0 || len(raw) > MaxCSRBytes {
		return nil, ErrCSR
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(block.Headers) != 0 || len(trimSpace(rest)) != 0 {
		return nil, ErrCSR
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return nil, ErrCSR
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, ErrCSR
	}
	return pub, nil
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\n' || b[0] == '\r' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}

func tokenChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[:8], h[8:12], h[12:16], h[16:20], h[20:]), nil
}
