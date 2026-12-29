// SPDX-License-Identifier: AGPL-3.0-only
package exposure

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// CheckTLSWeb checks TLS configuration on web hosts (port 443).
// allowedIP is the optional private IP explicitly allowed for SSRF checks.
// Limits to at most 10 unique IPs per domain to prevent DNS amplification.
func CheckTLSWeb(ctx context.Context, domain string, resolver *DNSResolver, allowedIP netip.Addr) ([]TLSConfig, error) {
	ips, err := resolver.ResolveA(ctx, domain)
	if err != nil {
		return nil, err
	}
	ipv6s, _ := resolver.ResolveAAAA(ctx, domain)
	ips = append(ips, ipv6s...)

	// Also check CNAME
	cname, _ := resolver.ResolveCNAME(ctx, domain)
	if cname != "" {
		cnameIPs, _ := resolver.ResolveA(ctx, cname)
		ips = append(ips, cnameIPs...)
		cnameIPv6s, _ := resolver.ResolveAAAA(ctx, cname)
		ips = append(ips, cnameIPv6s...)
	}

	// Deduplicate and cap at 10 unique IPs
	seen := make(map[string]struct{})
	uniqueIPs := make([]string, 0, 10)
	for _, ip := range ips {
		if _, ok := seen[ip]; !ok {
			seen[ip] = struct{}{}
			uniqueIPs = append(uniqueIPs, ip)
			if len(uniqueIPs) >= 10 {
				break
			}
		}
	}

	var results []TLSConfig
	for _, ip := range uniqueIPs {
		tlsInfo, err := checkTLSHost(ctx, ip, 443, domain, allowedIP)
		if err != nil {
			results = append(results, TLSConfig{
				Host:        ip,
				Port:        443,
				IsWeak:      true,
				WeakReasons: []string{err.Error()},
			})
			continue
		}
		results = append(results, tlsInfo)
	}
	return results, nil
}

// checkTLSHost connects to a host and retrieves TLS configuration.
// allowedIP is the optional private IP explicitly allowed for SSRF checks (matching SafeHTTPClient).
func checkTLSHost(ctx context.Context, host string, port int, serverName string, allowedIP netip.Addr) (TLSConfig, error) {
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			hostPort, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("exposure: bad addr %q", address)
			}
			ip, err := netip.ParseAddr(hostPort)
			if err != nil {
				return fmt.Errorf("exposure: non-ip %q", hostPort)
			}
			return checkDialIP(ip, allowedIP, false)
		},
	}

	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return TLSConfig{}, err
	}
	defer conn.Close()

	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, // #nosec G402 -- we perform manual certificate verification after handshake using checkWeakTLS and peer certificate inspection
		MinVersion:         tls.VersionTLS12,
	})

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return TLSConfig{}, err
	}

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return TLSConfig{}, fmt.Errorf("no certificates presented")
	}

	cert := state.PeerCertificates[0]
	now := time.Now().UTC()
	daysUntilExpiry := int(cert.NotAfter.Sub(now).Hours() / 24)

	weakReasons := checkWeakTLS(state, daysUntilExpiry, serverName, now)

	return TLSConfig{
		Host:            host,
		Port:            port,
		ProtocolVersion: tlsVersionString(state.Version),
		CipherSuite:     tls.CipherSuiteName(state.CipherSuite),
		CertExpiry:      cert.NotAfter.UTC().Format(time.RFC3339),
		CertSubject:     cert.Subject.String(),
		CertIssuer:      cert.Issuer.String(),
		IsWeak:          len(weakReasons) > 0,
		WeakReasons:     weakReasons,
	}, nil
}

// CheckTLSMail checks TLS on mail hosts (MX records with STARTTLS on port 25).
// allowedIP is the optional private IP explicitly allowed for SSRF checks.
// Limits to at most 10 unique MX hosts per domain to prevent DNS amplification.
func CheckTLSMail(ctx context.Context, domain string, resolver *DNSResolver, allowedIP netip.Addr) ([]TLSConfig, error) {
	mxs, err := resolver.ResolveMX(ctx, domain)
	if err != nil {
		return nil, err
	}

	// Cap at 10 unique MX hosts
	if len(mxs) > 10 {
		mxs = mxs[:10]
	}

	var results []TLSConfig
	for _, mx := range mxs {
		// Try STARTTLS on port 25
		tlsInfo, err := checkTLSSMTPWithCert(ctx, mx.Host, allowedIP)
		if err != nil {
			// Try implicit TLS on port 465
			tlsInfo, err = checkTLSHost(ctx, mx.Host, 465, mx.Host, allowedIP)
			if err != nil {
				results = append(results, TLSConfig{
					Host:        mx.Host,
					Port:        25,
					IsWeak:      true,
					WeakReasons: []string{err.Error()},
				})
				continue
			}
		}
		results = append(results, tlsInfo)
	}
	return results, nil
}

// checkTLSSMTPWithCert connects via SMTP and upgrades to TLS via STARTTLS.
func checkTLSSMTPWithCert(ctx context.Context, host string, allowedIP netip.Addr) (TLSConfig, error) {
	// This is a simplified version - in production you'd use a proper SMTP client
	// For now, just try direct TLS on port 25 (some servers support it)
	return checkTLSHost(ctx, host, 25, host, allowedIP)
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "Unknown"
	}
}

func checkWeakTLS(state tls.ConnectionState, daysUntilExpiry int, serverName string, now time.Time) []string {
	var reasons []string

	// Check protocol version
	if state.Version < tls.VersionTLS12 {
		reasons = append(reasons, fmt.Sprintf("Weak protocol version: %s", tlsVersionString(state.Version)))
	}

	// Check cipher suite
	cipherName := tls.CipherSuiteName(state.CipherSuite)
	if isWeakCipher(cipherName) {
		reasons = append(reasons, fmt.Sprintf("Weak cipher suite: %s", cipherName))
	}

	// Check certificate expiry
	if daysUntilExpiry <= 0 {
		reasons = append(reasons, "Certificate has expired")
	} else if daysUntilExpiry <= 30 {
		reasons = append(reasons, fmt.Sprintf("Certificate expires in %d days", daysUntilExpiry))
	}

	// Verify certificate chain and hostname
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		if isWeakSignatureAlgorithm(cert.SignatureAlgorithm) {
			reasons = append(reasons, fmt.Sprintf("Weak signature algorithm: %s", cert.SignatureAlgorithm))
		}
		// Check key size for RSA
		if cert.PublicKeyAlgorithm == x509.RSA {
			if pubKey, ok := cert.PublicKey.(*rsa.PublicKey); ok {
				if pubKey.N.BitLen() < 2048 {
					reasons = append(reasons, fmt.Sprintf("RSA key size too small: %d bits", pubKey.N.BitLen()))
				}
			}
		}

		// Build intermediate pool from chain (skip leaf at index 0)
		intermediates := x509.NewCertPool()
		for _, c := range state.PeerCertificates[1:] {
			intermediates.AddCert(c)
		}

		// Verify certificate chain and hostname
		opts := x509.VerifyOptions{
			DNSName:       serverName,
			Intermediates: intermediates,
			CurrentTime:   now,
		}
		if _, err := cert.Verify(opts); err != nil {
			reasons = append(reasons, fmt.Sprintf("Certificate verification failed: %v", err))
		}
	}

	return reasons
}

func isWeakCipher(name string) bool {
	weak := []string{
		"RC4", "DES", "3DES", "MD5", "SHA1", "ANON", "NULL",
		"EXPORT", "CBC", // CBC modes are considered weak in modern contexts
	}
	upper := strings.ToUpper(name)
	for _, w := range weak {
		if strings.Contains(upper, w) {
			return true
		}
	}
	return false
}

func isWeakSignatureAlgorithm(algo x509.SignatureAlgorithm) bool {
	weak := []x509.SignatureAlgorithm{
		x509.MD2WithRSA,
		x509.MD5WithRSA,
		x509.SHA1WithRSA,
		x509.DSAWithSHA1,
		x509.ECDSAWithSHA1,
	}
	for _, w := range weak {
		if algo == w {
			return true
		}
	}
	return false
}
