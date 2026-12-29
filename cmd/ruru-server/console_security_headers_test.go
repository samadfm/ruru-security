// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/masterkey"
)

// TestB006ConsoleSecurityHeaders verifies every mandatory B-006 browser
// security header is present with exact expected directives on console responses.
func TestB006ConsoleSecurityHeaders(t *testing.T) {
	t.Parallel()

	h := withSecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	csp := rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{
		"default-src 'self'",
		"script-src 'self'",
		"style-src 'self'",
		"style-src-attr 'unsafe-inline'",
		"img-src 'self' data:",
		"connect-src 'self'",
		"object-src 'none'",
		"base-uri 'none'",
		"frame-ancestors 'none'",
		"form-action 'self'",
		"require-trusted-types-for 'script'",
		"trusted-types svelte-trusted-html ruru",
	} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP missing directive %q (got %q)", want, csp)
		}
	}
	if strings.Contains(csp, "style-src 'unsafe-inline'") || strings.Contains(csp, "script-src 'unsafe-inline'") || strings.Contains(csp, "unsafe-eval") {
		t.Errorf("CSP must never allow unsafe-inline in style-src or script-src, or unsafe-eval: %q", csp)
	}

	checks := map[string]string{
		"Strict-Transport-Security":    "max-age=31536000",
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "no-referrer",
		"Permissions-Policy":           ConsolePermissionsPolicy,
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
	}
	for k, want := range checks {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}
	pp := rec.Header().Get("Permissions-Policy")
	for _, want := range []string{"camera=()", "microphone=()", "geolocation=()", "usb=()", "publickey-credentials-get=(self)"} {
		if !strings.Contains(pp, want) {
			t.Errorf("Permissions-Policy missing %q: %q", want, pp)
		}
	}
}

// TestMSG0138RejectsNumericAndWHATWGIPv4Hostnames proves that all-numeric hosts,
// trailing all-digit labels, and WHATWG IPv4 number forms (decimal, hex, octal,
// dotted shorthand) are strictly rejected as RURU_CONSOLE_HOSTNAME.
func TestMSG0138RejectsNumericAndWHATWGIPv4Hostnames(t *testing.T) {
	t.Parallel()

	invalid := []string{
		"",
		"123456",
		"2130706433",
		"0x7f000001",
		"0X7F000001",
		"0xc0.0xa8.0x58.0x0f",
		"0177.0.0.1",
		"017700000001",
		"127.1",
		"192.168.1",
		"192.168.77.15",
		"::1",
		"host.12345",
		"ruru.0",
		"*.home.lan",
		"https://ruru.home.lan",
		"-badstart",
		"badend-",
		"has space",
	}
	for _, h := range invalid {
		if isValidConsoleHostname(h) {
			t.Errorf("isValidConsoleHostname(%q) = true, want false", h)
		}
	}

	valid := []string{
		"localhost",
		"lab-pc-01",
		"ruru.home.lan",
		"srv01.office.nz",
		"123abc.local",
		"a1.b2.example.com",
	}
	for _, h := range valid {
		if !isValidConsoleHostname(h) {
			t.Errorf("isValidConsoleHostname(%q) = false, want true", h)
		}
	}
}

// TestMSG0138ConsoleCANameConstraintsRejectOtherDomains proves that trusting
// ruru-console-ca.crt cannot be abused to impersonate other domains or public IPs:
// a leaf certificate signed by the Console CA for evil.example.com, google.com,
// or 8.8.8.8 MUST fail x509 chain verification due to critical X.509 name constraints.
func TestMSG0138ConsoleCANameConstraintsRejectOtherDomains(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	mk, err := masterkey.Generate()
	if err != nil {
		t.Fatalf("masterkey.Generate: %v", err)
	}
	defer mk.Zero()

	consoleCA, err := loadOrCreatePersistedConsoleCA(dataDir, mk, []string{"ruru.home.lan"})
	if err != nil {
		t.Fatalf("loadOrCreatePersistedConsoleCA: %v", err)
	}
	if !consoleCA.Cert.PermittedDNSDomainsCritical {
		t.Fatal("Console CA must mark X.509 Name Constraints critical")
	}

	roots := x509.NewCertPool()
	roots.AddCert(consoleCA.Cert)
	now := time.Now().UTC()

	// Attempt to verify a leaf signed by the Console CA for an unrelated website -> MUST FAIL!
	evilKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	evilLeaf, err := consoleCA.IssueConsole(&evilKey.PublicKey, []string{"google.com", "evil.example.com"}, []net.IP{net.ParseIP("8.8.8.8")}, now)
	if err != nil {
		t.Fatalf("IssueConsole (for negative verification test): %v", err)
	}
	for _, badTarget := range []string{"google.com", "evil.example.com", "8.8.8.8"} {
		if _, err := evilLeaf.Verify(x509.VerifyOptions{
			DNSName:     badTarget,
			Roots:       roots,
			CurrentTime: now,
		}); err == nil {
			t.Fatalf("Console CA name constraints FAILED to reject unauthorized leaf target %q", badTarget)
		}
	}
}

// FuzzIsValidConsoleHostname tests hostname validation invariants against
// arbitrary untrusted input.
func FuzzIsValidConsoleHostname(f *testing.F) {
	f.Add("lab-pc-01")
	f.Add("123456")
	f.Add("0x7f000001")
	f.Add("0177.0.0.1")
	f.Add("192.168.77.15")
	f.Add("ruru.home.lan")
	f.Add("host.123")
	f.Add("*.example.com")

	f.Fuzz(func(t *testing.T, host string) {
		if !isValidConsoleHostname(host) {
			return
		}
		trimmed := strings.TrimSpace(host)
		if net.ParseIP(trimmed) != nil {
			t.Fatalf("accepted IP literal %q", host)
		}
		if isWHATWGIPv4Number(trimmed) {
			t.Fatalf("accepted WHATWG IPv4 number %q", host)
		}
		parts := strings.Split(trimmed, ".")
		if isAllDigits(parts[len(parts)-1]) {
			t.Fatalf("accepted all-digit final label %q", host)
		}
	})
}

// FuzzParseEnvReader tests server.env parsing against arbitrary malformed input
// (BOMs, binary garbage, missing '=', huge lines, non-RURU keys).
func FuzzParseEnvReader(f *testing.F) {
	f.Add("\ufeffRURU_CONSOLE_MODE=lan\nRURU_CONSOLE_ADDR=0.0.0.0:9443\n")
	f.Add("# comment\nPATH=/evil\nRURU_AGENT_ADDR=:8444\n")
	f.Add("===\x00\xff\nRURU_FOO=bar=baz\n")

	f.Fuzz(func(t *testing.T, raw string) {
		got := parseEnvReader(strings.NewReader(raw))
		for k := range got {
			if !strings.HasPrefix(k, "RURU_") {
				t.Fatalf("non-RURU key %q accepted by parseEnvReader", k)
			}
		}
	})
}

// TestConsoleSANAndCAIncludeHostnameLocal verifies Item 7:
// <hostname>.local is included in collectLocalSANs and Console CA name constraints,
// and resolveConsoleRPs permits <hostname>.local in LAN mode.
func TestConsoleSANAndCAIncludeHostnameLocal(t *testing.T) {
	hn, err := os.Hostname()
	if err != nil || strings.TrimSpace(hn) == "" {
		t.Skip("hostname unavailable")
	}
	lower := strings.ToLower(strings.TrimSpace(hn))
	if lower != "localhost" && !strings.Contains(lower, ".") {
		wantLocal := lower + ".local"
		names, _ := collectLocalSANs(nil, nil)
		found := false
		for _, n := range names {
			if strings.EqualFold(n, wantLocal) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("collectLocalSANs missing %q: %v", wantLocal, names)
		}

		ca, err := loadOrCreatePersistedConsoleCA("", nil, nil)
		if err != nil {
			t.Fatalf("loadOrCreatePersistedConsoleCA: %v", err)
		}
		caHasLocal := false
		for _, d := range ca.Cert.PermittedDNSDomains {
			if strings.EqualFold(d, wantLocal) {
				caHasLocal = true
				break
			}
		}
		if !caHasLocal {
			t.Fatalf("Console CA PermittedDNSDomains missing %q: %v", wantLocal, ca.Cert.PermittedDNSDomains)
		}
	}

	_, rps, origins := resolveConsoleRPs(Config{ConsoleMode: ConsoleModeLAN, ConsoleAddr: "0.0.0.0:9443"}, "ruru-srv", "192.168.1.10")
	hasLocalRP := false
	for _, rp := range rps {
		if rp.ID == "ruru-srv.local" {
			hasLocalRP = true
		}
	}
	if !hasLocalRP {
		t.Fatalf("resolveConsoleRPs missing ruru-srv.local RP: %+v", rps)
	}
	hasLocalOrigin := false
	for _, o := range origins {
		if o == "https://ruru-srv.local:9443" {
			hasLocalOrigin = true
		}
	}
	if !hasLocalOrigin {
		t.Fatalf("resolveConsoleRPs missing https://ruru-srv.local:9443 origin: %v", origins)
	}
}

// TestConsoleCADERFileMatchesFingerprint verifies F11:
// loadOrCreatePersistedConsoleCA writes ruru-console-ca.der next to ruru-console-ca.crt
// both on creation and on restart if missing, and sha256(ruru-console-ca.der) matches
// certSHA256Fingerprint(ca.Cert).
func TestConsoleCADERFileMatchesFingerprint(t *testing.T) {
	dir := t.TempDir()
	mk, err := masterkey.Generate()
	if err != nil {
		t.Fatalf("masterkey.Generate: %v", err)
	}

	ca, err := loadOrCreatePersistedConsoleCA(dir, mk, nil)
	if err != nil {
		t.Fatalf("loadOrCreatePersistedConsoleCA: %v", err)
	}
	derPath := filepath.Join(dir, "ruru-console-ca.der")
	rawDER, err := os.ReadFile(derPath)
	if err != nil {
		t.Fatalf("ReadFile(ruru-console-ca.der): %v", err)
	}
	sum := sha256.Sum256(rawDER)
	gotHex := hex.EncodeToString(sum[:])
	wantHex := strings.ToLower(strings.ReplaceAll(certSHA256Fingerprint(ca.Cert), ":", ""))
	if gotHex != wantHex {
		t.Fatalf("ruru-console-ca.der SHA-256 = %s, want %s", gotHex, wantHex)
	}

	// Delete .der and reload to prove server startup recreates it if missing.
	if err := os.Remove(derPath); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	ca2, err := loadOrCreatePersistedConsoleCA(dir, mk, nil)
	if err != nil {
		t.Fatalf("reload loadOrCreatePersistedConsoleCA: %v", err)
	}
	rawDER2, err := os.ReadFile(derPath)
	if err != nil {
		t.Fatalf("ReadFile after reload: %v", err)
	}
	sum2 := sha256.Sum256(rawDER2)
	if hex.EncodeToString(sum2[:]) != strings.ToLower(strings.ReplaceAll(certSHA256Fingerprint(ca2.Cert), ":", "")) {
		t.Fatal("recreated ruru-console-ca.der hash mismatch")
	}
}

// TestConsoleNoInlineStyleInjection fails if any Svelte source file uses
// element.setAttribute('style', ...) or injects <style> elements at runtime.
// These patterns are blocked by CSP (style-src-elem stays 'self') and must
// use CSS classes or element.style.setProperty instead.
func TestConsoleNoInlineStyleInjection(t *testing.T) {
	t.Parallel()
	consoleSrc := filepath.Join("..", "..", "console", "src")
	if _, err := os.Stat(consoleSrc); err != nil {
		t.Skip("console source not found at " + consoleSrc)
	}

	var violations []string
	err := filepath.Walk(consoleSrc, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(info.Name(), ".svelte") {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(consoleSrc, path)
		lines := strings.Split(string(content), "\n")
		for i, line := range lines {
			trimmed := strings.TrimSpace(line)
			if strings.Contains(trimmed, "setAttribute('style'") || strings.Contains(trimmed, `setAttribute("style"`) {
				violations = append(violations, fmt.Sprintf("%s:%d: uses setAttribute('style', ...) - use element.style.setProperty instead", rel, i+1))
			}
			if strings.Contains(trimmed, "<style") && !strings.HasPrefix(trimmed, "<style>") && !strings.HasPrefix(trimmed, "<style ") {
				violations = append(violations, fmt.Sprintf("%s:%d: injects <style> element - use static <style> blocks or CSS classes", rel, i+1))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk console src: %v", err)
	}
	if len(violations) > 0 {
		t.Errorf("Found %d inline style injection violations:\n%s", len(violations), strings.Join(violations, "\n"))
	}
}

// TestConsoleNoNonNullAssertionQuerySelectorAll fails if any Svelte source
// file uses a non-null assertion (!.) on a bind:this element followed by
// querySelectorAll. This pattern crashes when the element is undefined
// (e.g. during unmount or before mount).
func TestConsoleNoNonNullAssertionQuerySelectorAll(t *testing.T) {
	t.Parallel()
	consoleSrc := filepath.Join("..", "..", "console", "src")
	if _, err := os.Stat(consoleSrc); err != nil {
		t.Skip("console source not found at " + consoleSrc)
	}

	var violations []string
	err := filepath.Walk(consoleSrc, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(info.Name(), ".svelte") {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(consoleSrc, path)
		lines := strings.Split(string(content), "\n")
		for i, line := range lines {
			if strings.Contains(line, "!.") && strings.Contains(line, "querySelectorAll") {
				violations = append(violations, fmt.Sprintf("%s:%d: uses non-null assertion with querySelectorAll - guard the element first", rel, i+1))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk console src: %v", err)
	}
	if len(violations) > 0 {
		t.Errorf("Found %d non-null assertion with querySelectorAll violations:\n%s", len(violations), strings.Join(violations, "\n"))
	}
}
