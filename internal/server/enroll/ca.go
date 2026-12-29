// SPDX-License-Identifier: AGPL-3.0-only

// Package enroll turns an agent's enrollment token and certificate request
// into a device certificate (task T-086, PROTOCOL.md section 3, ADR-030).
//
// The installation has its own certificate authority. Agents pin the SHA-256
// of the CA public key (from the installer bundle), so they trust only this
// installation, never public CAs. The Server's gateway certificate carries
// every configured name and IP (including localhost for an agent on the
// Server itself). Device certificates are issued only from a valid token, the
// Client comes from the token (never from the request), and the device id is
// chosen by the Server.
package enroll

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"time"
)

// Validity periods.
const (
	CAValidity     = 10 * 365 * 24 * time.Hour
	ServerValidity = 397 * 24 * time.Hour
	DeviceValidity = 365 * 24 * time.Hour
	backdate       = 5 * time.Minute
)

// CA is the installation certificate authority.
type CA struct {
	Cert   *x509.Certificate
	signer crypto.Signer
}

// NewCA creates a fresh installation CA (ECDSA P-256).
func NewCA(installation string, now time.Time) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Ruru Installation CA", Organization: []string{installation}},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(CAValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, signer: key}, nil
}

// LoadCA wraps an existing CA certificate and its signer (the signer may live
// in the signing helper or an OS key store).
func LoadCA(cert *x509.Certificate, signer crypto.Signer) (*CA, error) {
	if cert == nil || signer == nil || !cert.IsCA {
		return nil, errors.New("enroll: not a CA")
	}
	return &CA{Cert: cert, signer: signer}, nil
}

// Pin is the value agents compare: SHA-256 of the CA SubjectPublicKeyInfo.
func (ca *CA) Pin() [32]byte { return sha256.Sum256(ca.Cert.RawSubjectPublicKeyInfo) }

// CertPEM encodes the CA certificate.
func (ca *CA) CertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw})
}

// IssueServer issues the gateway certificate for every name and IP agents
// may use, for example localhost, 127.0.0.1, the LAN IP and a public name.
func (ca *CA) IssueServer(pub crypto.PublicKey, names []string, ips []net.IP, now time.Time) (*x509.Certificate, error) {
	if len(names) == 0 && len(ips) == 0 {
		return nil, errors.New("enroll: server certificate needs at least 1 name or IP")
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Ruru Server"},
		NotBefore:    now.Add(-backdate),
		NotAfter:     now.Add(ServerValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     names,
		IPAddresses:  ips,
	}
	return ca.sign(tmpl, pub)
}

// issueDevice issues a client certificate whose identity comes only from
// the Server: tenant and device ids in SAN URIs and the device id as CN.
func (ca *CA) issueDevice(pub crypto.PublicKey, tenantID, deviceID string, now time.Time) (*x509.Certificate, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	tu, _ := url.Parse("urn:ruru:tenant:" + tenantID)
	du, _ := url.Parse("urn:ruru:device:" + deviceID)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: deviceID},
		NotBefore:    now.Add(-backdate),
		NotAfter:     now.Add(DeviceValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{tu, du},
	}
	return ca.sign(tmpl, pub)
}

func (ca *CA) sign(tmpl *x509.Certificate, pub crypto.PublicKey) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, pub, ca.signer)
	if err != nil {
		return nil, fmt.Errorf("enroll: sign: %w", err)
	}
	return x509.ParseCertificate(der)
}

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}
