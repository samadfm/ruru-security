// SPDX-License-Identifier: AGPL-3.0-only
package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Backend identifies where the agent private key lives.
type Backend string

// Supported identity key backends.
const (
	BackendWindowsCNGTPM      Backend = "windows_cng_tpm"
	BackendWindowsCNGSoftware Backend = "windows_cng_software"
	BackendLinuxFile          Backend = "linux_file_0600"
	BackendDarwinFile         Backend = "darwin_file_0600"
)

// DefaultKeyName is the persistent CNG key container name used by ruru-agent.
const DefaultKeyName = "RuruAgentDeviceKey"

var (
	reKeyName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	reUUID    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// Sentinel errors for agent identity keys.
var (
	ErrInvalidKeyName   = errors.New("identity: invalid key name")
	ErrKeyNotExportable = errors.New("identity: private key is non-exportable")
	ErrUnsafeKeyPerms   = errors.New("identity: private key file permissions are too permissive")
)

// Options configures agent key opening or creation.
type Options struct {
	// KeyName is the persistent Windows CNG container name (default DefaultKeyName).
	KeyName string
	// MachineKey stores the key in the Local Machine CNG store (required when
	// running as SYSTEM service). Tests running as a standard user may set false.
	MachineKey bool
	// PreferTPM tries the TPM 2.0 KSP first before falling back to Software KSP.
	// Defaults to true when NewDefaultOptions is used.
	PreferTPM bool
	// ForceSoftwareKSP skips the TPM KSP (useful for testing VM fallback paths).
	ForceSoftwareKSP bool
	// KeyDir is used only on non-Windows platforms for the 0600 key file.
	KeyDir string
}

// NewDefaultOptions returns production defaults for the Ruru agent service.
func NewDefaultOptions(keyDir string) Options {
	return Options{
		KeyName:    DefaultKeyName,
		MachineKey: true,
		PreferTPM:  true,
		KeyDir:     keyDir,
	}
}

// Key is a persistent, crypto.Signer-compatible agent identity key.
type Key interface {
	crypto.Signer
	Backend() Backend
	KeyName() string
	Exportable() bool
	Delete() error
	Close() error
}

// ValidateKeyName ensures keyName contains only safe identifier characters.
func ValidateKeyName(keyName string) error {
	if !reKeyName.MatchString(keyName) {
		return fmt.Errorf("%w: %q", ErrInvalidKeyName, keyName)
	}
	return nil
}

// CreateEnrollmentCSR signs a PKCS#10 Certificate Signing Request using key
// directly (never exporting the private key), embedding deviceID as CN and
// urn:ruru:tenant:<tenantID> as a SAN URI (T-056 / T-079).
func CreateEnrollmentCSR(key Key, tenantID, deviceID string) ([]byte, error) {
	if key == nil {
		return nil, errors.New("identity: key is nil")
	}
	tid := strings.ToLower(strings.TrimSpace(tenantID))
	did := strings.ToLower(strings.TrimSpace(deviceID))
	if !reUUID.MatchString(tid) || !reUUID.MatchString(did) {
		return nil, errors.New("identity: tenantID and deviceID must be canonical UUIDs")
	}
	if _, ok := key.Public().(*ecdsa.PublicKey); !ok {
		return nil, errors.New("identity: agent key must be ECDSA P-256")
	}
	tenantURI, err := url.Parse("urn:ruru:tenant:" + tid)
	if err != nil {
		return nil, err
	}
	deviceURI, err := url.Parse("urn:ruru:device:" + did)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: did},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		URIs:               []*url.URL{tenantURI, deviceURI},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, fmt.Errorf("identity: sign enrollment CSR: %w", err)
	}
	return der, nil
}
