// SPDX-License-Identifier: AGPL-3.0-only

// Package enroll holds what an agent learns from its installer and how it
// picks a Server address (ADR-030, task T-058).
//
// The installer carries an enrollment bundle: an ordered list of Server
// addresses (for example LAN first, public name second), the SHA-256 pin of
// the installation CA public key, the Client id and a single use token. There
// is no network discovery. The address list can later change only through a
// signed policy or an address change file approved by the Client root
// credential (see AddressChange).
package enroll

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/signedcmd"
)

// Limits on the bundle, which is read from a file an attacker could edit
// before installation.
const (
	MaxBundleBytes  = 8 << 10
	MaxServers      = 8
	DefaultPort     = 8443
	maxHostLen      = 253
	tokenMinLen     = 32
	tokenMaxLen     = 128
	BundleFormatV1  = 1
	BundleFormatV2  = 2
	defaultScheme   = "https"
	maxLabelLen     = 63
	caPinHexLen     = 64
	tenantIDHexForm = 36
)

// allowedAgentTargets restricts bundle format 2 binary hashes to known targets.
var allowedAgentHashTargets = map[string]struct{}{
	"windows/amd64": {},
	"windows/tray":  {},
	"linux/amd64":   {},
	"linux/arm64":   {},
}

// Errors.
var (
	ErrBundle  = errors.New("enroll: invalid enrollment bundle")
	ErrAddress = errors.New("enroll: invalid server address")
)

// Server is 1 normalised Server address.
type Server struct {
	Host string // DNS name (lowercase) or IP literal
	Port uint16
}

// String renders host:port, bracketing IPv6.
func (s Server) String() string {
	return net.JoinHostPort(s.Host, strconv.Itoa(int(s.Port)))
}

// Bundle is the parsed enrollment bundle.
type Bundle struct {
	Format             int
	TenantID           string
	Servers            []Server
	CAPin              [32]byte // SHA-256 of the installation CA SubjectPublicKeyInfo
	CACertPEM          string   // Optional PEM-encoded installation CA certificate (format 2; SPKI must match CAPin)
	Token              string
	ExpiresAt          time.Time
	AgentSHA256        map[string]string             // Optional per-target binary SHA-256 hashes (format 2)
	DownloadQuery      map[string]string             // Optional per-target HMAC-signed download query strings (format 2)
	InstallationID     string                        // Optional installation UUID for B-017 signed commands (format 2)
	RootAuthenticators []signedcmd.RootAuthenticator // Optional pinned owner passkeys for B-017 (format 2)
	AllowedOrigins     []string                      // Optional pinned Console origins for B-017 WebAuthn (format 2)
}

type bundleJSON struct {
	Format             int                           `json:"format"`
	TenantID           string                        `json:"tenant_id"`
	Servers            []string                      `json:"servers"`
	CAPin              string                        `json:"ca_pin_sha256"`
	CACertPEM          string                        `json:"ca_cert_pem,omitempty"`
	Token              string                        `json:"token"`
	ExpiresAt          time.Time                     `json:"expires_at"`
	AgentSHA256        map[string]string             `json:"agent_sha256,omitempty"`
	DownloadQuery      map[string]string             `json:"download_query,omitempty"`
	InstallationID     string                        `json:"installation_id,omitempty"`
	RootAuthenticators []signedcmd.RootAuthenticator `json:"root_authenticators,omitempty"`
	AllowedOrigins     []string                      `json:"allowed_origins,omitempty"`
}

// ParseBundle strictly decodes and validates an enrollment bundle (format 1 or 2).
func ParseBundle(raw []byte, now time.Time) (*Bundle, error) {
	if len(raw) == 0 || len(raw) > MaxBundleBytes {
		return nil, ErrBundle
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var j bundleJSON
	if err := dec.Decode(&j); err != nil || dec.More() {
		return nil, ErrBundle
	}
	if j.Format != BundleFormatV1 && j.Format != BundleFormatV2 {
		return nil, fmt.Errorf("%w: unsupported format", ErrBundle)
	}
	if j.Format == BundleFormatV1 && (len(j.AgentSHA256) > 0 || j.CACertPEM != "" || len(j.DownloadQuery) > 0 || j.InstallationID != "" || len(j.RootAuthenticators) > 0 || len(j.AllowedOrigins) > 0) {
		return nil, fmt.Errorf("%w: format 2 fields not allowed in format 1", ErrBundle)
	}
	var hashes map[string]string
	if len(j.AgentSHA256) > 0 {
		if len(j.AgentSHA256) > len(allowedAgentHashTargets) {
			return nil, fmt.Errorf("%w: too many agent hashes", ErrBundle)
		}
		hashes = make(map[string]string, len(j.AgentSHA256))
		for target, sum := range j.AgentSHA256 {
			if _, ok := allowedAgentHashTargets[target]; !ok {
				return nil, fmt.Errorf("%w: unsupported agent hash target", ErrBundle)
			}
			if len(sum) != caPinHexLen || sum != strings.ToLower(sum) {
				return nil, fmt.Errorf("%w: agent sha256", ErrBundle)
			}
			if _, err := hex.DecodeString(sum); err != nil {
				return nil, fmt.Errorf("%w: agent sha256", ErrBundle)
			}
			hashes[target] = sum
		}
	}
	var dlQueries map[string]string
	if len(j.DownloadQuery) > 0 {
		if len(j.DownloadQuery) > len(allowedAgentHashTargets) {
			return nil, fmt.Errorf("%w: too many download queries", ErrBundle)
		}
		dlQueries = make(map[string]string, len(j.DownloadQuery))
		for target, q := range j.DownloadQuery {
			if _, ok := allowedAgentHashTargets[target]; !ok {
				return nil, fmt.Errorf("%w: unsupported download query target", ErrBundle)
			}
			if len(q) == 0 || len(q) > 200 || !isDownloadQueryChars(q) {
				return nil, fmt.Errorf("%w: invalid download query", ErrBundle)
			}
			dlQueries[target] = q
		}
	}
	if !isTenantID(j.TenantID) {
		return nil, fmt.Errorf("%w: tenant id", ErrBundle)
	}
	servers, err := ParseServers(j.Servers)
	if err != nil {
		return nil, err
	}
	pin, err := hex.DecodeString(j.CAPin)
	if err != nil || len(j.CAPin) != caPinHexLen || j.CAPin != strings.ToLower(j.CAPin) {
		return nil, fmt.Errorf("%w: ca pin", ErrBundle)
	}
	if j.CACertPEM != "" {
		if err := verifyCACertMatchesPin(j.CACertPEM, pin); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrBundle, err)
		}
	}
	if len(j.Token) < tokenMinLen || len(j.Token) > tokenMaxLen || !isTokenChars(j.Token) {
		return nil, fmt.Errorf("%w: token", ErrBundle)
	}
	if j.ExpiresAt.IsZero() || !now.Before(j.ExpiresAt) {
		return nil, fmt.Errorf("%w: expired", ErrBundle)
	}
	if j.InstallationID != "" && !isTenantID(j.InstallationID) {
		return nil, fmt.Errorf("%w: installation_id", ErrBundle)
	}
	if len(j.RootAuthenticators) > 16 {
		return nil, fmt.Errorf("%w: too many root_authenticators", ErrBundle)
	}
	for _, r := range j.RootAuthenticators {
		if strings.TrimSpace(r.KeyID) == "" || strings.TrimSpace(r.PublicKeySPKI) == "" {
			return nil, fmt.Errorf("%w: invalid root_authenticator", ErrBundle)
		}
		if _, _, err := signedcmd.ParseSPKIPublicKey(r.PublicKeySPKI); err != nil {
			return nil, fmt.Errorf("%w: root_authenticator key: %v", ErrBundle, err)
		}
	}
	if len(j.AllowedOrigins) > 16 {
		return nil, fmt.Errorf("%w: too many allowed_origins", ErrBundle)
	}
	b := &Bundle{
		Format:             j.Format,
		TenantID:           j.TenantID,
		Servers:            servers,
		CACertPEM:          j.CACertPEM,
		Token:              j.Token,
		ExpiresAt:          j.ExpiresAt,
		AgentSHA256:        hashes,
		DownloadQuery:      dlQueries,
		InstallationID:     j.InstallationID,
		RootAuthenticators: j.RootAuthenticators,
		AllowedOrigins:     j.AllowedOrigins,
	}
	copy(b.CAPin[:], pin)
	return b, nil
}

func verifyCACertMatchesPin(certPEM string, expectedPin []byte) error {
	if len(certPEM) > 4096 {
		return errors.New("ca_cert_pem too large")
	}
	block, rest := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("invalid ca_cert_pem")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return errors.New("invalid ca_cert_pem x509")
	}
	gotPin := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	if subtle.ConstantTimeCompare(gotPin[:], expectedPin) != 1 {
		return errors.New("ca_cert_pem spki does not match ca_pin_sha256")
	}
	return nil
}

func isDownloadQueryChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '=' || c == '&' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// ParseServers validates and normalises an ordered address list, removing
// duplicates while keeping first occurrence order.
func ParseServers(list []string) ([]Server, error) {
	if len(list) == 0 || len(list) > MaxServers {
		return nil, fmt.Errorf("%w: need 1 to %d addresses", ErrAddress, MaxServers)
	}
	out := make([]Server, 0, len(list))
	seen := make(map[Server]struct{}, len(list))
	for _, s := range list {
		srv, err := ParseServer(s)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[srv]; dup {
			continue
		}
		seen[srv] = struct{}{}
		out = append(out, srv)
	}
	return out, nil
}

// ParseServer accepts only https://host[:port] with nothing else: no user
// info, path, query or fragment. Host is a DNS name or an IP literal that is
// not unspecified or multicast.
func ParseServer(s string) (Server, error) {
	if len(s) > 300 || strings.TrimSpace(s) != s {
		return Server{}, ErrAddress
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != defaultScheme || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return Server{}, ErrAddress
	}
	host := u.Hostname()
	port := DefaultPort
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
			return Server{}, ErrAddress
		}
		port = n
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return Server{}, ErrAddress
		}
		return Server{Host: ip.String(), Port: uint16(port)}, nil
	}
	h := strings.ToLower(host)
	if !isDNSName(h) {
		return Server{}, ErrAddress
	}
	return Server{Host: h, Port: uint16(port)}, nil
}

func isDNSName(h string) bool {
	if h == "" || len(h) > maxHostLen || strings.HasSuffix(h, ".") {
		return false
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" || len(l) > maxLabelLen || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	// A name made only of digits and dots would be read as an IP by some
	// resolvers; refuse it.
	last := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
		}
	}
	return !allDigits
}

func isTenantID(s string) bool {
	if len(s) != tenantIDHexForm {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return s != "00000000-0000-0000-0000-000000000000"
}

func isTokenChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
