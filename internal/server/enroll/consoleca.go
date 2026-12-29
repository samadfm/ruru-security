// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net"
	"strings"
	"time"
)

// Console CA: a second, separate CA used only for the admin console on port
// 9443, so browsers can trust the console without a warning.
//
// Why separate: an admin may import this CA into a PC's trusted root store.
// If it could sign for any name, a stolen key would let an attacker
// impersonate every website on that PC (bank, Microsoft 365). So it carries
// critical X.509 name constraints: it can only sign for the Ruru console's
// own names and addresses. The agent CA (NewCA) is never imported anywhere;
// agents pin it.

// ConsoleCAValidity is shorter than the agent CA; renew with the installer.
const ConsoleCAValidity = 2 * 365 * 24 * time.Hour

// isAllowedConsoleCANet permits exact RFC 1918 private ranges (10.0.0.0/8,
// 172.16.0.0/12, 192.168.0.0/16), loopback ranges (127.0.0.0/8, ::1/128), or
// narrower subnets (/16+ IPv4, /48+ IPv6) while refusing wide public ranges (A2).
func isAllowedConsoleCANet(n *net.IPNet) bool {
	if n == nil {
		return false
	}
	ones, bits := n.Mask.Size()
	if bits == 0 {
		return false
	}
	canonical := (&net.IPNet{IP: n.IP.Mask(n.Mask), Mask: n.Mask}).String()
	switch canonical {
	case "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128":
		return true
	}
	if bits == 32 {
		return ones >= 16
	}
	if bits == 128 {
		return ones >= 48
	}
	return false
}

// NewConsoleCA creates a name constrained CA. names are exact DNS names (and
// their subdomains, per RFC 5280); nets are permitted IP ranges such as the
// RFC 1918 private and loopback ranges (A2).
func NewConsoleCA(installation string, names []string, nets []*net.IPNet, now time.Time) (*CA, error) {
	if len(names) == 0 && len(nets) == 0 {
		return nil, errors.New("enroll: console CA needs at least 1 permitted name or network")
	}
	for _, n := range names {
		if n == "" || strings.HasPrefix(n, ".") || strings.Contains(n, "*") {
			return nil, errors.New("enroll: console CA names must be exact host names")
		}
	}
	for _, n := range nets {
		if !isAllowedConsoleCANet(n) {
			return nil, errors.New("enroll: console CA network too wide")
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:                serial,
		Subject:                     pkix.Name{CommonName: "Ruru Console CA (restricted)", Organization: []string{installation}},
		NotBefore:                   now.Add(-backdate),
		NotAfter:                    now.Add(ConsoleCAValidity),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         names,
		PermittedIPRanges:           nets,
		// Forbid every email and URI name outright.
		ExcludedEmailAddresses: []string{""},
		ExcludedURIDomains:     []string{""},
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

// IssueConsole issues the console server certificate from a console CA.
func (ca *CA) IssueConsole(pub crypto.PublicKey, names []string, ips []net.IP, now time.Time) (*x509.Certificate, error) {
	if !ca.Cert.PermittedDNSDomainsCritical {
		return nil, errors.New("enroll: console certificates must come from a name constrained console CA")
	}
	return ca.IssueServer(pub, names, ips, now)
}
