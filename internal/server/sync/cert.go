// SPDX-License-Identifier: AGPL-3.0-only
package sync

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	tenantURIPrefix = "urn:ruru:tenant:"
	deviceURIPrefix = "urn:ruru:device:"
)

var reUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Sentinel errors for certificate identity extraction.
var (
	ErrCertMissing         = errors.New("sync: verified client certificate is required")
	ErrCertIdentityInvalid = errors.New("sync: client certificate tenant or device identity is invalid")
)

// DeviceIdentity is the verified tenant and device identity extracted strictly
// from a mutually authenticated agent X.509 certificate.
type DeviceIdentity struct {
	TenantID   string
	DeviceID   string
	CertSerial string
	NotAfter   time.Time
}

// IsValidUUID reports whether s is a canonical lowercase hyphenated UUID.
func IsValidUUID(s string) bool {
	return reUUID.MatchString(strings.ToLower(strings.TrimSpace(s)))
}

// ExtractCertIdentity extracts and validates TenantID and DeviceID from an
// agent client certificate.
//
// Rules (T-056):
//   - Certificate must be a non-CA leaf carrying ExtKeyUsageClientAuth.
//   - SAN URIs must contain exactly 1 "urn:ruru:tenant:<uuid>" entry (refuses
//     0 or multiple tenant URIs so a certificate can never span tenants).
//   - DeviceID comes from Subject.CommonName (or SAN URI "urn:ruru:device:<uuid>";
//     when both are present they must match exactly) and must be a valid UUID.
func ExtractCertIdentity(cert *x509.Certificate) (DeviceIdentity, error) {
	if cert == nil {
		return DeviceIdentity{}, ErrCertMissing
	}
	if cert.IsCA {
		return DeviceIdentity{}, fmt.Errorf("%w: CA certificate cannot authenticate as an agent", ErrCertIdentityInvalid)
	}
	if !hasClientAuthEKU(cert) {
		return DeviceIdentity{}, fmt.Errorf("%w: missing ExtKeyUsageClientAuth", ErrCertIdentityInvalid)
	}

	var tenantIDs []string
	var deviceURIs []string
	for _, u := range cert.URIs {
		raw := strings.TrimSpace(u.String())
		lower := strings.ToLower(raw)
		switch {
		case strings.HasPrefix(lower, tenantURIPrefix):
			tenantIDs = append(tenantIDs, strings.TrimPrefix(lower, tenantURIPrefix))
		case strings.HasPrefix(lower, deviceURIPrefix):
			deviceURIs = append(deviceURIs, strings.TrimPrefix(lower, deviceURIPrefix))
		}
	}

	if len(tenantIDs) != 1 || !reUUID.MatchString(tenantIDs[0]) {
		return DeviceIdentity{}, fmt.Errorf("%w: certificate must carry exactly 1 valid tenant SAN URI", ErrCertIdentityInvalid)
	}
	if len(deviceURIs) > 1 {
		return DeviceIdentity{}, fmt.Errorf("%w: certificate carries multiple device SAN URIs", ErrCertIdentityInvalid)
	}

	cn := strings.ToLower(strings.TrimSpace(cert.Subject.CommonName))
	var deviceID string
	switch {
	case len(deviceURIs) == 1 && cn != "":
		if deviceURIs[0] != cn {
			return DeviceIdentity{}, fmt.Errorf("%w: Subject CN does not match device SAN URI", ErrCertIdentityInvalid)
		}
		deviceID = cn
	case len(deviceURIs) == 1:
		deviceID = deviceURIs[0]
	default:
		deviceID = cn
	}

	if !reUUID.MatchString(deviceID) {
		return DeviceIdentity{}, fmt.Errorf("%w: invalid device UUID %q", ErrCertIdentityInvalid, deviceID)
	}

	var serial string
	if cert.SerialNumber != nil {
		serial = cert.SerialNumber.Text(16)
	}

	return DeviceIdentity{
		TenantID:   tenantIDs[0],
		DeviceID:   deviceID,
		CertSerial: serial,
		NotAfter:   cert.NotAfter.UTC(),
	}, nil
}

// ValidatePeerIdentity extracts DeviceIdentity from a completed, verified mTLS
// ConnectionState. Unverified peer certificates are always rejected.
func ValidatePeerIdentity(state *tls.ConnectionState) (DeviceIdentity, error) {
	if state == nil || !state.HandshakeComplete || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return DeviceIdentity{}, ErrCertMissing
	}
	return ExtractCertIdentity(state.PeerCertificates[0])
}

func hasClientAuthEKU(cert *x509.Certificate) bool {
	for _, eku := range cert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageClientAuth {
			return true
		}
	}
	return false
}
