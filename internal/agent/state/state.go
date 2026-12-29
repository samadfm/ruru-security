// SPDX-License-Identifier: AGPL-3.0-only

// Package state stores the agent's enrolled identity on disk (task T-086
// part 3). The private key is NOT here: it stays in Windows CNG (TPM) or the
// protected key file of internal/agent/identity. This file holds only public
// material and settings: device and tenant ids, the device certificate, the
// installation CA certificate and pin, the Server address list and the
// address change version. The installer locks the folder to SYSTEM and
// Administrators; Save still writes atomically with owner only permissions.
package state

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/agent/enroll"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// MaxServers caps the ordered Server address list stored by the agent (B-052).
const MaxServers = 8

// FileName is the identity file inside the agent data folder.
const FileName = "agent-identity.json"

const maxFileBytes = 64 << 10

// ErrNotEnrolled means no identity file exists yet.
var ErrNotEnrolled = errors.New("state: agent not enrolled")

// Identity is the persisted agent identity.
type Identity struct {
	Version            int                           `json:"version"`
	DeviceID           string                        `json:"device_id"`
	TenantID           string                        `json:"tenant_id"`
	Status             string                        `json:"status"`
	CertDER            []byte                        `json:"cert_der"`
	CAPEM              []byte                        `json:"ca_pem"`
	CAPin              [32]byte                      `json:"ca_pin"`
	Servers            []string                      `json:"servers"`                       // https://host:port, in order
	EnrollmentServers  []string                      `json:"enrollment_servers,omitempty"`  // original enrollment addresses kept as last fallback
	LastGood           string                        `json:"last_good"`                     // host:port that worked last
	AddressChange      uint64                        `json:"address_change"`                // last applied change version
	InstallationID     string                        `json:"installation_id,omitempty"`     // pinned at enrollment for B-017
	RootAuthenticators []signedcmd.RootAuthenticator `json:"root_authenticators,omitempty"` // pinned at enrollment; never added by server later
	AllowedOrigins     []string                      `json:"allowed_origins,omitempty"`     // pinned at enrollment for B-017 WebAuthn
	RenewAt            time.Time                     `json:"renew_at"`
	EnrolledAt         time.Time                     `json:"enrolled_at"`
}

// Validate checks internal consistency: the certificate parses, chains to the
// stored CA, the CA matches the pin, and the ids match the certificate.
func (id *Identity) Validate(now time.Time) error {
	if id.Version != 1 || id.DeviceID == "" || id.TenantID == "" || len(id.Servers) == 0 {
		return errors.New("state: incomplete identity")
	}
	cert, err := x509.ParseCertificate(id.CertDER)
	if err != nil {
		return fmt.Errorf("state: certificate: %w", err)
	}
	blk, rest := pem.Decode(id.CAPEM)
	if blk == nil || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("state: CA certificate")
	}
	ca, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return fmt.Errorf("state: CA certificate: %w", err)
	}
	if sha256.Sum256(ca.RawSubjectPublicKeyInfo) != id.CAPin {
		return errors.New("state: CA does not match pin")
	}
	if err := cert.CheckSignatureFrom(ca); err != nil {
		return errors.New("state: certificate not signed by CA")
	}
	if cert.Subject.CommonName != id.DeviceID || len(cert.URIs) != 2 ||
		cert.URIs[0].String() != "urn:ruru:tenant:"+id.TenantID || cert.URIs[1].String() != "urn:ruru:device:"+id.DeviceID {
		return errors.New("state: ids do not match certificate")
	}
	if !now.Before(cert.NotAfter) {
		return errors.New("state: certificate expired")
	}
	return nil
}

// ApplyServerAddresses validates an ordered list of https://host:port addresses
// received from Server policy (B-052 item 3), caps the stored list at MaxServers
// (8), and always retains the original enrollment addresses as the final fallback
// so a bad edit can never strand an enrolled agent.
func (id *Identity) ApplyServerAddresses(incoming []string) (bool, []string) {
	if id == nil || len(incoming) == 0 {
		return false, nil
	}
	if len(id.EnrollmentServers) == 0 && len(id.Servers) > 0 {
		id.EnrollmentServers = append([]string(nil), id.Servers...)
	}

	var validIncoming []string
	seen := make(map[string]bool, MaxServers)
	for _, raw := range incoming {
		srv, err := enroll.ParseServer(raw)
		if err != nil {
			continue
		}
		canon := "https://" + srv.String()
		key := strings.ToLower(canon)
		if seen[key] {
			continue
		}
		seen[key] = true
		validIncoming = append(validIncoming, canon)
	}
	if len(validIncoming) == 0 {
		return false, nil
	}

	var fallbacks []string
	for _, raw := range id.EnrollmentServers {
		srv, err := enroll.ParseServer(raw)
		if err != nil {
			continue
		}
		canon := "https://" + srv.String()
		key := strings.ToLower(canon)
		if seen[key] {
			continue
		}
		seen[key] = true
		fallbacks = append(fallbacks, canon)
	}

	// Reserve room for at least 1 original enrollment fallback when one exists and
	// is not already present in validIncoming, keeping the combined list <= MaxServers.
	merged := make([]string, 0, MaxServers)
	if len(fallbacks) > 0 && len(validIncoming) >= MaxServers {
		limit := MaxServers - len(fallbacks)
		if limit < 1 {
			limit = 1
		}
		merged = append(merged, validIncoming[:limit]...)
		for _, fb := range fallbacks {
			if len(merged) >= MaxServers {
				break
			}
			merged = append(merged, fb)
		}
	} else {
		for _, u := range validIncoming {
			if len(merged) >= MaxServers {
				break
			}
			merged = append(merged, u)
		}
		for _, fb := range fallbacks {
			if len(merged) >= MaxServers {
				break
			}
			merged = append(merged, fb)
		}
	}

	if slicesEqualCI(id.Servers, merged) {
		return false, id.Servers
	}
	id.Servers = merged
	return true, merged
}

func slicesEqualCI(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !strings.EqualFold(a[i], b[i]) {
			return false
		}
	}
	return true
}

// Load reads and validates the identity from dir.
func Load(dir string, now time.Time) (*Identity, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(FileName)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxFileBytes {
		return nil, errors.New("state: identity file too large")
	}
	var id Identity
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&id); err != nil {
		return nil, fmt.Errorf("state: decode: %w", err)
	}
	if err := id.Validate(now); err != nil {
		return nil, err
	}
	return &id, nil
}

// Save validates and writes the identity atomically (temp file, sync, rename).
func Save(dir string, id *Identity, now time.Time) error {
	if err := id.Validate(now); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	tmp := FileName + ".tmp"
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return root.Rename(tmp, FileName)
}
