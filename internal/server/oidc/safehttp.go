// SPDX-License-Identifier: AGPL-3.0-only
package oidc

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

var (
	// ErrSSRFBlocked is returned when an outbound OIDC discovery/token/JWKS
	// connection resolves to a forbidden IP range.
	ErrSSRFBlocked = errors.New("oidc: outbound target IP blocked by SSRF guard")
	// ErrRedirectBlocked is returned whenever an OIDC endpoint attempts a redirect.
	ErrRedirectBlocked = errors.New("oidc: HTTP redirects are forbidden")
)

var (
	blockedIPv4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),     // "this network"
		netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
		netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments
		netip.MustParsePrefix("198.18.0.0/15"), // benchmark testing
		netip.MustParsePrefix("240.0.0.0/4"),   // reserved + 255.255.255.255 broadcast
		netip.MustParsePrefix("255.255.255.255/32"),
	}
	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalPrefix     = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFourPrefix      = netip.MustParsePrefix("2002::/16")
	ipv4CompatPrefix     = netip.MustParsePrefix("::/96")
)

// CheckDialIP enforces SSRF IP rules at TCP connect time:
//   - Always blocks loopback (127.0.0.0/8, ::1), link-local & cloud metadata
//     (169.254.0.0/16, fe80::/10), unspecified, multicast, CGNAT, and reserved
//     IPv4 blocks (0.0.0.0/8, 192.0.0.0/24, 198.18.0.0/15, 240.0.0.0/4, 255.255.255.255).
//   - Extracts embedded IPv4 addresses from IPv6 NAT64 (64:ff9b::/96), 6to4
//     (2002::/16), and IPv4-compatible (::/96) prefixes and enforces all IPv4
//     rules against the embedded IPv4 address.
//   - Blocks RFC 1918 / ULA private ranges by default, UNLESS allowedPrivateIP
//     is valid and equals the resolved IP (explicit LAN Keycloak/Authentik opt-in).
func CheckDialIP(ip netip.Addr, allowedPrivateIP netip.Addr) error {
	addr := ip.Unmap()
	if !addr.IsValid() || addr.Zone() != "" ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return fmt.Errorf("%w: %s", ErrSSRFBlocked, addr)
	}
	if addr.Is4() {
		for _, pfx := range blockedIPv4Prefixes {
			if pfx.Contains(addr) {
				return fmt.Errorf("%w: reserved IPv4 %s", ErrSSRFBlocked, addr)
			}
		}
	}
	if addr.Is6() {
		b := addr.As16()
		if nat64WellKnownPrefix.Contains(addr) || nat64LocalPrefix.Contains(addr) || ipv4CompatPrefix.Contains(addr) {
			embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
			if err := CheckDialIP(embedded, allowedPrivateIP); err != nil {
				return fmt.Errorf("%w: embedded IPv4 in %s (%v)", ErrSSRFBlocked, addr, err)
			}
		}
		if sixToFourPrefix.Contains(addr) {
			embedded := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
			if err := CheckDialIP(embedded, allowedPrivateIP); err != nil {
				return fmt.Errorf("%w: 6to4 embedded IPv4 in %s (%v)", ErrSSRFBlocked, addr, err)
			}
		}
	}
	if addr.IsPrivate() {
		if allowedPrivateIP.IsValid() && addr == allowedPrivateIP.Unmap() {
			return nil
		}
		return fmt.Errorf("%w: private IP %s not explicitly allowed", ErrSSRFBlocked, addr)
	}
	return nil
}

// NewSafeHTTPClient builds an outbound HTTPS-only HTTP client for OIDC
// discovery, JWKS, and token exchange with connect-time IP pinning and zero
// redirects.
func NewSafeHTTPClient(allowedPrivateHost string, tlsCfg *tls.Config) (*http.Client, error) {
	var allowedIP netip.Addr
	if trimmed := strings.TrimSpace(allowedPrivateHost); trimmed != "" {
		if parsed, err := netip.ParseAddr(trimmed); err == nil {
			if parsed.IsLoopback() || parsed.IsLinkLocalUnicast() || parsed.IsMulticast() || parsed.IsUnspecified() {
				return nil, fmt.Errorf("%w: cannot allow %s", ErrSSRFBlocked, trimmed)
			}
			allowedIP = parsed.Unmap()
		} else {
			ips, err := net.LookupIP(trimmed)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("oidc: resolve allowed private host %q: %w", trimmed, err)
			}
			if addr, ok := netip.AddrFromSlice(ips[0]); ok {
				allowedIP = addr.Unmap()
			}
		}
	}

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: bad addr %q", ErrSSRFBlocked, address)
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("%w: non-ip %q", ErrSSRFBlocked, host)
			}
			return CheckDialIP(ip, allowedIP)
		},
	}

	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if tlsCfg != nil {
		cfg = tlsCfg.Clone()
		if cfg.MinVersion < tls.VersionTLS12 {
			cfg.MinVersion = tls.VersionTLS12
		}
	}

	transport := &http.Transport{
		Proxy:                 nil, // never follow ambient proxy env vars
		DialContext:           dialer.DialContext,
		TLSClientConfig:       cfg,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		DisableKeepAlives:     true,
	}

	return &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return ErrRedirectBlocked
		},
	}, nil
}

// ValidateHTTPSOutboundURL enforces https:// with no userinfo before issuing a request.
func ValidateHTTPSOutboundURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil {
		return nil, fmt.Errorf("%w: outbound URL must be https:// without credentials", ErrProvider)
	}
	return u, nil
}

// CheckDialAddress is a convenience wrapper used by tests and pre-flight checks.
func CheckDialAddress(ctx context.Context, host string, allowedPrivateIP netip.Addr) error {
	if ip, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		return CheckDialIP(ip, allowedPrivateIP)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("%w: lookup %q failed", ErrSSRFBlocked, host)
	}
	for _, ip := range ips {
		if err := CheckDialIP(ip, allowedPrivateIP); err != nil {
			return err
		}
	}
	return nil
}
