// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/netaddr"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

// collectLocalSANs gathers localhost, the machine hostname, 127.0.0.1, ::1,
// all active non-loopback LAN IPv4 addresses, plus any configured extra hosts/IPs
// so both local and LAN agents pass pinned TLS verification (ADR-030, T-089).
func collectLocalSANs(extraNames []string, extraIPs []net.IP) ([]string, []net.IP) {
	nameSet := map[string]struct{}{
		"localhost": {},
	}
	if hn, err := os.Hostname(); err == nil && strings.TrimSpace(hn) != "" {
		lower := strings.ToLower(strings.TrimSpace(hn))
		nameSet[lower] = struct{}{}
		if lower != "localhost" && !strings.Contains(lower, ".") {
			nameSet[lower+".local"] = struct{}{}
		}
	}
	for _, n := range extraNames {
		if trimmed := strings.TrimSpace(n); trimmed != "" {
			if ip := net.ParseIP(trimmed); ip != nil {
				extraIPs = append(extraIPs, ip)
			} else {
				nameSet[strings.ToLower(trimmed)] = struct{}{}
			}
		}
	}

	ipMap := map[string]net.IP{
		"127.0.0.1": net.ParseIP("127.0.0.1"),
		"::1":       net.ParseIP("::1"),
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() || ipNet.IP.IsMulticast() {
				continue
			}
			if v4 := ipNet.IP.To4(); v4 != nil {
				ipMap[v4.String()] = v4
			}
		}
	}
	for _, ip := range extraIPs {
		if ip != nil {
			ipMap[ip.String()] = ip
		}
	}

	names := make([]string, 0, len(nameSet))
	for n := range nameSet {
		names = append(names, n)
	}
	sort.Strings(names)

	ips := make([]net.IP, 0, len(ipMap))
	keys := make([]string, 0, len(ipMap))
	for k := range ipMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ips = append(ips, ipMap[k])
	}
	return names, ips
}

// buildServerTLSConfig issues a server leaf certificate signed by ca carrying
// localhost, 127.0.0.1, ::1, LAN IPs, and hostname, and configures the TLS
// server to present the full [leaf, CA] chain required by pinned agents.
func buildServerTLSConfig(ca *serverenroll.CA, extraNames []string, extraIPs []net.IP, clientAuth tls.ClientAuthType, alpn []string) (*tls.Config, []string, []net.IP, error) {
	names, ips := collectLocalSANs(extraNames, extraIPs)
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate server TLS key: %w", err)
	}
	leaf, err := ca.IssueServer(&srvKey.PublicKey, names, ips, time.Now().UTC())
	if err != nil {
		return nil, nil, nil, fmt.Errorf("issue server TLS cert: %w", err)
	}

	caPool := x509.NewCertPool()
	caPool.AddCert(ca.Cert)

	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientCAs:  caPool,
		ClientAuth: clientAuth,
		NextProtos: alpn,
		Certificates: []tls.Certificate{
			{
				// Present [server leaf, installation CA] so agents pinning CA SPKI verify cleanly.
				Certificate: [][]byte{leaf.Raw, ca.Cert.Raw},
				PrivateKey:  srvKey,
				Leaf:        leaf,
			},
		},
	}
	return cfg, names, ips, nil
}

// buildConsoleTLSConfig issues the console listener certificate strictly from a
// name-constrained Console CA so importing ruru-console-ca.crt into
// a local PC root store can never be abused to sign arbitrary external domains.
func buildConsoleTLSConfig(consoleCA *serverenroll.CA, extraNames []string, extraIPs []net.IP, alpn []string) (*tls.Config, []string, []net.IP, error) {
	names, ips := collectLocalSANs(extraNames, extraIPs)
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate console TLS key: %w", err)
	}
	leaf, err := consoleCA.IssueConsole(&srvKey.PublicKey, names, ips, time.Now().UTC())
	if err != nil {
		return nil, nil, nil, fmt.Errorf("issue console TLS cert: %w", err)
	}

	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.NoClientCert,
		NextProtos: alpn,
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{leaf.Raw, consoleCA.Cert.Raw},
				PrivateKey:  srvKey,
				Leaf:        leaf,
			},
		},
	}
	return cfg, names, ips, nil
}

// detectRecommendedAgentAddresses returns ordered HTTPS agent URLs using the
// configured agent port: default-route primary physical LAN IP first, other
// non-virtual Up LAN IPs second, machine hostname and extra configured TLS
// hosts third, and localhost last (W1.a, B-004). Virtual adapters (Hyper-V
// vEthernet, WSL, Docker, VPN, loopback, link-local) are excluded from the
// default recommendations unless entered manually.
func detectRecommendedAgentAddresses(agentAddr string, extraNames []string) []string {
	return orderRecommendedAgentAddresses(agentAddr, extraNames, netaddr.Discover())
}

func orderRecommendedAgentAddresses(agentAddr string, extraNames []string, discovered netaddr.Result) []string {
	_, port, err := net.SplitHostPort(agentAddr)
	if err != nil || port == "" || port == "0" {
		port = "8443"
	}
	var out []string
	seen := map[string]struct{}{}
	add := func(host string) {
		h := strings.TrimSpace(host)
		if h == "" {
			return
		}
		u := "https://" + net.JoinHostPort(h, port)
		if _, dup := seen[u]; !dup {
			seen[u] = struct{}{}
			out = append(out, u)
		}
	}
	// 1. Primary default-route physical LAN IP first (e.g. 192.168.77.15).
	if discovered.PrimaryIP != "" {
		add(discovered.PrimaryIP)
	}
	// 2. Remaining non-virtual Up adapters (skipping Hyper-V, WSL, Docker, VPN, loopback).
	for _, a := range discovered.Adapters {
		if a.Virtual || !a.Up || a.PrimaryIP == "" {
			continue
		}
		add(a.PrimaryIP)
	}
	// 3. Machine hostname and explicitly configured extra TLS hosts/IPs.
	if hn, err := os.Hostname(); err == nil && strings.TrimSpace(hn) != "" && !strings.EqualFold(strings.TrimSpace(hn), "localhost") {
		add(hn)
	}
	for _, n := range extraNames {
		if trimmed := strings.TrimSpace(n); trimmed != "" && !strings.EqualFold(trimmed, "localhost") {
			add(trimmed)
		}
	}
	// 4. Localhost last as local PC failover.
	add("localhost")
	return out
}

// certSHA256Fingerprint formats a certificate's SHA-256 fingerprint as
// colon-separated uppercase hex (e.g. AA:BB:CC:...) for owner verification (B-012).
func certSHA256Fingerprint(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	raw := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, len(raw)/2)
	for i := 0; i < len(raw); i += 2 {
		parts = append(parts, raw[i:i+2])
	}
	return strings.Join(parts, ":")
}

// resolveConsoleRPs selects the primary WebAuthn RelyingParty, all exact
// allowed WebAuthn RelyingParties, and the exact allowed HTTP Origin list for
// Origin/CSRF checks (B-012).
//   - In localhost mode: RP ID is "localhost", origins = ["https://localhost:<port>"].
//   - In LAN mode: primary RP ID is ConsoleHostname (or lowercase osHostname),
//     localhost remains allowed so existing localhost passkeys keep working on
//     localhost, and allowedOrigins accepts only the exact configured origins
//     (LAN hostname, localhost, primary LAN IP for password+TOTP, and explicit
//     TLSHosts on the console port) — nothing wider.
func resolveConsoleRPs(cfg Config, osHostname, primaryLANIP string) (approval.RelyingParty, []approval.RelyingParty, []string) {
	host, port, err := net.SplitHostPort(cfg.ConsoleAddr)
	if err != nil || port == "" {
		port = "9443"
	}
	formatOrigin := func(h string) string {
		if port == "443" {
			return "https://" + h
		}
		return "https://" + net.JoinHostPort(h, port)
	}

	localhostRP := approval.RelyingParty{
		ID:     "localhost",
		Origin: formatOrigin("localhost"),
	}

	if cfg.EffectiveConsoleMode() != ConsoleModeLAN {
		// If a specific non-loopback DNS hostname was explicitly bound in ConsoleAddr, honour it;
		// for 127.0.0.1 / ::1 / localhost, WebAuthn uses "localhost".
		if host != "" && host != "0.0.0.0" && host != "::" && net.ParseIP(host) == nil && !strings.EqualFold(host, "localhost") {
			lh := strings.ToLower(host)
			rp := approval.RelyingParty{ID: lh, Origin: formatOrigin(lh)}
			return rp, []approval.RelyingParty{rp}, []string{rp.Origin}
		}
		return localhostRP, []approval.RelyingParty{localhostRP}, []string{localhostRP.Origin}
	}

	// LAN mode: pick configured ConsoleHostname or lowercase machine hostname (never an IP).
	lanHost := strings.ToLower(strings.TrimSpace(cfg.ConsoleHostname))
	if lanHost == "" {
		cand := strings.ToLower(strings.TrimSpace(osHostname))
		if isValidConsoleHostname(cand) {
			lanHost = cand
		}
	}
	if lanHost == "" {
		lanHost = "localhost"
	}

	lanRP := approval.RelyingParty{
		ID:     lanHost,
		Origin: formatOrigin(lanHost),
	}

	allowedRPs := []approval.RelyingParty{lanRP}
	if lanHost != "localhost" && !strings.Contains(lanHost, ".") {
		localHost := lanHost + ".local"
		localRP := approval.RelyingParty{
			ID:     localHost,
			Origin: formatOrigin(localHost),
		}
		allowedRPs = append(allowedRPs, localRP)
	}
	if lanRP.ID != localhostRP.ID || lanRP.Origin != localhostRP.Origin {
		allowedRPs = append(allowedRPs, localhostRP)
	}

	originSet := map[string]struct{}{}
	var allowedOrigins []string
	addOrigin := func(o string) {
		if o == "" {
			return
		}
		if _, dup := originSet[o]; !dup {
			originSet[o] = struct{}{}
			allowedOrigins = append(allowedOrigins, o)
		}
	}
	for _, rp := range allowedRPs {
		addOrigin(rp.Origin)
	}
	if ip := net.ParseIP(strings.TrimSpace(primaryLANIP)); ip != nil && !ip.IsLoopback() {
		addOrigin(formatOrigin(ip.String()))
	}
	for _, h := range cfg.TLSHosts {
		trimmed := strings.ToLower(strings.TrimSpace(h))
		if trimmed == "" {
			continue
		}
		if ip := net.ParseIP(trimmed); ip != nil {
			addOrigin(formatOrigin(ip.String()))
		} else if isValidConsoleHostname(trimmed) {
			addOrigin(formatOrigin(trimmed))
			rp := approval.RelyingParty{ID: trimmed, Origin: formatOrigin(trimmed)}
			dupRP := false
			for _, existing := range allowedRPs {
				if existing.ID == rp.ID && existing.Origin == rp.Origin {
					dupRP = true
					break
				}
			}
			if !dupRP {
				allowedRPs = append(allowedRPs, rp)
			}
		}
	}
	return lanRP, allowedRPs, allowedOrigins
}
