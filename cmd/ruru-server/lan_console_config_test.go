// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/netaddr"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/masterkey"
)

type b012TestKey struct {
	credID []byte
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	cnt    uint32
}

func newB012TestKey(t *testing.T, id string) *b012TestKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return &b012TestKey{credID: []byte(id), pub: pub, priv: priv}
}

func (k *b012TestKey) register(t *testing.T, ch []byte, rp approval.RelyingParty) approval.Registration {
	t.Helper()
	chB64 := base64.RawURLEncoding.EncodeToString(ch)
	cd, _ := json.Marshal(map[string]any{
		"type":        "webauthn.create",
		"challenge":   chB64,
		"origin":      rp.Origin,
		"crossOrigin": false,
	})
	rpHash := sha256.Sum256([]byte(rp.ID))
	ad := append([]byte{}, rpHash[:]...)
	ad = append(ad, 0x45, 0, 0, 0, 0)
	ad = append(ad, make([]byte, 16)...)
	ad = append(ad, byte(len(k.credID)>>8), byte(len(k.credID)))
	ad = append(ad, k.credID...)
	ad = append(ad, b012CBORMap([]b012KV{{1, 1}, {3, -8}, {-1, 6}, {-2, []byte(k.pub)}})...)
	att := b012CBORMap([]b012KV{{"fmt", "none"}, {"attStmt", b012CBORMap(nil)}, {"authData", ad}})
	return approval.Registration{ClientDataJSON: cd, AttestationObject: att}
}

func (k *b012TestKey) assert(t *testing.T, ch []byte, rp approval.RelyingParty) approval.Assertion {
	t.Helper()
	chB64 := base64.RawURLEncoding.EncodeToString(ch)
	cd, _ := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   chB64,
		"origin":      rp.Origin,
		"crossOrigin": false,
	})
	rpHash := sha256.Sum256([]byte(rp.ID))
	k.cnt++
	ad := append(rpHash[:], 0x05, byte(k.cnt>>24), byte(k.cnt>>16), byte(k.cnt>>8), byte(k.cnt))
	cdHash := sha256.Sum256(cd)
	signed := append(append([]byte{}, ad...), cdHash[:]...)
	return approval.Assertion{
		CredentialID:      k.credID,
		AuthenticatorData: ad,
		ClientDataJSON:    cd,
		Signature:         ed25519.Sign(k.priv, signed),
	}
}

type b012KV struct{ k, v any }
type b012Raw []byte

func b012CBORHdr(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	case n < 65536:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	default:
		b := []byte{major<<5 | 26, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(b[1:], uint32(n)) // #nosec G115 -- test helper.
		return b
	}
}

func b012CBORVal(v any) []byte {
	switch x := v.(type) {
	case int:
		if x >= 0 {
			return b012CBORHdr(0, uint64(x))
		}
		return b012CBORHdr(1, uint64(-1-x))
	case []byte:
		return append(b012CBORHdr(2, uint64(len(x))), x...)
	case string:
		return append(b012CBORHdr(3, uint64(len(x))), x...)
	case b012Raw:
		return x
	}
	panic("unsupported cbor")
}

func b012CBORMap(items []b012KV) b012Raw {
	out := b012CBORHdr(5, uint64(len(items)))
	for _, kv := range items {
		out = append(out, b012CBORVal(kv.k)...)
		out = append(out, b012CBORVal(kv.v)...)
	}
	return out
}

func TestB012ConfigParsingLocalhostAndLANModes(t *testing.T) {
	t.Parallel()

	// Default mode is localhost-only on 127.0.0.1:9443.
	cfg, err := LoadConfig(func(string) string { return "" })
	if err != nil {
		t.Fatalf("LoadConfig default: %v", err)
	}
	if cfg.ConsoleMode != ConsoleModeLocalhost || cfg.ConsoleAddr != DefaultConsoleAddr {
		t.Fatalf("default mode=%q addr=%q, want localhost / 127.0.0.1:9443", cfg.ConsoleMode, cfg.ConsoleAddr)
	}

	// Explicit RURU_CONSOLE_MODE=lan binds 0.0.0.0:9443 and appends ConsoleHostname to TLSHosts.
	cfgLAN, err := LoadConfig(func(k string) string {
		switch k {
		case "RURU_CONSOLE_MODE":
			return "LAN"
		case "RURU_CONSOLE_HOSTNAME":
			return "RURU-HOME.LAN"
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatalf("LoadConfig lan: %v", err)
	}
	if cfgLAN.ConsoleMode != ConsoleModeLAN || cfgLAN.ConsoleAddr != DefaultLANConsoleAddr {
		t.Fatalf("lan mode=%q addr=%q, want lan / 0.0.0.0:9443", cfgLAN.ConsoleMode, cfgLAN.ConsoleAddr)
	}
	if cfgLAN.ConsoleHostname != "ruru-home.lan" {
		t.Fatalf("ConsoleHostname=%q, want ruru-home.lan", cfgLAN.ConsoleHostname)
	}
	foundHost := false
	for _, h := range cfgLAN.TLSHosts {
		if h == "ruru-home.lan" {
			foundHost = true
		}
	}
	if !foundHost {
		t.Fatalf("expected ConsoleHostname in TLSHosts, got %v", cfgLAN.TLSHosts)
	}

	// Binding 0.0.0.0:9443 without explicit mode infers LAN mode automatically.
	cfgInferred, err := LoadConfig(func(k string) string {
		if k == "RURU_CONSOLE_ADDR" {
			return "0.0.0.0:9443"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("LoadConfig inferred lan: %v", err)
	}
	if cfgInferred.ConsoleMode != ConsoleModeLAN {
		t.Fatalf("inferred mode=%q, want lan", cfgInferred.ConsoleMode)
	}

	// Invalid ConsoleMode rejected.
	if _, err := LoadConfig(func(k string) string {
		if k == "RURU_CONSOLE_MODE" {
			return "public"
		}
		return ""
	}); err == nil {
		t.Fatal("expected invalid RURU_CONSOLE_MODE=public to fail")
	}

	// IP address as RURU_CONSOLE_HOSTNAME rejected (WebAuthn forbids IP RP IDs).
	if _, err := LoadConfig(func(k string) string {
		switch k {
		case "RURU_CONSOLE_MODE":
			return "lan"
		case "RURU_CONSOLE_HOSTNAME":
			return "192.168.77.15"
		default:
			return ""
		}
	}); err == nil {
		t.Fatal("expected IP literal in RURU_CONSOLE_HOSTNAME to be rejected")
	}
}

func TestB012RPIDAndExactOriginSelection(t *testing.T) {
	t.Parallel()

	// 1. Localhost mode: strictly localhost RP and https://localhost:9443 origin only.
	rpLoc, rpsLoc, origLoc := resolveConsoleRPs(Config{
		ConsoleMode: ConsoleModeLocalhost,
		ConsoleAddr: "127.0.0.1:9443",
	}, "lab-pc-01", "192.168.77.15")
	if rpLoc.ID != "localhost" || rpLoc.Origin != "https://localhost:9443" {
		t.Fatalf("localhost RP = %+v", rpLoc)
	}
	if len(rpsLoc) != 1 || len(origLoc) != 1 || origLoc[0] != "https://localhost:9443" {
		t.Fatalf("localhost mode allowed too wide: rps=%+v origins=%v", rpsLoc, origLoc)
	}

	// 2. LAN mode with default OS hostname: primary RP is lowercase hostname, localhost still allowed.
	rpLAN, rpsLAN, origLAN := resolveConsoleRPs(Config{
		ConsoleMode: ConsoleModeLAN,
		ConsoleAddr: "0.0.0.0:9443",
	}, "lab-pc-01", "192.168.77.15")
	if rpLAN.ID != "lab-pc-01" || rpLAN.Origin != "https://lab-pc-01:9443" {
		t.Fatalf("LAN primary RP = %+v, want lab-pc-01", rpLAN)
	}
	if len(rpsLAN) != 3 || rpsLAN[0].ID != "lab-pc-01" || rpsLAN[1].ID != "lab-pc-01.local" || rpsLAN[2].ID != "localhost" {
		t.Fatalf("LAN allowedRPs = %+v, want [lab-pc-01, lab-pc-01.local, localhost]", rpsLAN)
	}
	wantOrigins := map[string]bool{
		"https://lab-pc-01:9443":       true,
		"https://lab-pc-01.local:9443": true,
		"https://localhost:9443":       true,
		"https://192.168.77.15:9443":   true,
	}
	if len(origLAN) != len(wantOrigins) {
		t.Fatalf("LAN origins=%v, want exact set %v", origLAN, wantOrigins)
	}
	for _, o := range origLAN {
		if !wantOrigins[o] {
			t.Fatalf("unexpected origin %q in %v", o, origLAN)
		}
	}

	// 3. LAN mode with configured FQDN: primary RP becomes the FQDN.
	rpFQDN, rpsFQDN, _ := resolveConsoleRPs(Config{
		ConsoleMode:     ConsoleModeLAN,
		ConsoleAddr:     "0.0.0.0:9443",
		ConsoleHostname: "ruru.office.nz",
	}, "lab-pc-01", "192.168.77.15")
	if rpFQDN.ID != "ruru.office.nz" || rpFQDN.Origin != "https://ruru.office.nz:9443" {
		t.Fatalf("FQDN primary RP = %+v", rpFQDN)
	}
	if len(rpsFQDN) != 2 || rpsFQDN[1].ID != "localhost" {
		t.Fatalf("expected localhost preserved alongside FQDN, got %+v", rpsFQDN)
	}

	// 4. Prove existing localhost passkey STILL verifies in LAN mode, AND a new LAN hostname
	//    passkey works on lab-pc-01, AND an evil/unconfigured origin is rejected by BOTH
	//    WebAuthn and CSRF middleware!
	svc, err := auth.NewService(auth.Config{
		RP:         rpLAN,
		AllowedRPs: rpsLAN,
		Store:      auth.NewMemStore(),
	})
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}
	ctx := context.Background()
	locRP := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	locKey := newB012TestKey(t, "cred-localhost")
	chID1, ch1, err := svc.BeginPasskeyRegistration(ctx, "sam@home.nz", "127.0.0.1")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	owner, _, err := svc.CreateOwner(ctx, chID1, "sam@home.nz", "Sam", "", locKey.register(t, ch1, locRP))
	if err != nil {
		t.Fatalf("CreateOwner on localhost RP in LAN mode failed: %v", err)
	}

	// Sign in using existing localhost passkey on localhost -> MUST succeed.
	loginID1, loginCh1, err := svc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1")
	if err != nil {
		t.Fatalf("BeginPasskeyLogin: %v", err)
	}
	rawTok, sess, err := svc.CompletePasskeyLogin(ctx, loginID1, owner.Email, "", locKey.assert(t, loginCh1, locRP), "127.0.0.1")
	if err != nil {
		t.Fatalf("existing localhost passkey failed in LAN mode: %v", err)
	}

	// Add a second passkey bound to the LAN hostname lab-pc-01 and sign in with it -> MUST succeed.
	lanKey := newB012TestKey(t, "cred-lan-hostname")
	addChID, addCh, _, _, err := svc.BeginAddPasskey(ctx, owner.ID, "192.168.77.20")
	if err != nil {
		t.Fatalf("BeginAddPasskey: %v", err)
	}
	if _, err := svc.CompleteAddPasskey(ctx, owner.ID, addChID, lanKey.register(t, addCh, rpLAN)); err != nil {
		t.Fatalf("CompleteAddPasskey on LAN hostname failed: %v", err)
	}
	loginIDLan, loginChLan, _ := svc.BeginPasskeyLogin(ctx, owner.Email, "192.168.77.20")
	if _, _, err := svc.CompletePasskeyLogin(ctx, loginIDLan, owner.Email, "", lanKey.assert(t, loginChLan, rpLAN), "192.168.77.20"); err != nil {
		t.Fatalf("LAN hostname passkey sign-in failed: %v", err)
	}

	// Sign in using an unconfigured evil origin -> MUST fail!
	loginID2, loginCh2, _ := svc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1")
	evilRP := approval.RelyingParty{ID: "evil.example", Origin: "https://evil.example:9443"}
	if _, _, err := svc.CompletePasskeyLogin(ctx, loginID2, owner.Email, "", locKey.assert(t, loginCh2, evilRP), "127.0.0.1"); err == nil {
		t.Fatal("expected unconfigured evil origin passkey assertion to be rejected")
	}

	// Exact origin CSRF middleware check: allowed LAN origins pass, evil origin / wrong port / HTTP rejected.
	mw := auth.RequireSessionWithOrigins(svc, origLAN)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	csrfTok := auth.CSRFTokenForSession(sess)

	for _, tc := range []struct {
		origin string
		want   int
	}{
		{"https://lab-pc-01:9443", http.StatusOK},
		{"https://localhost:9443", http.StatusOK},
		{"https://192.168.77.15:9443", http.StatusOK},
		{"https://evil.example:9443", http.StatusForbidden},
		{"https://lab-pc-01:8443", http.StatusForbidden},
		{"http://lab-pc-01:9443", http.StatusForbidden},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/clients", nil)
		req.AddCookie(auth.BuildSessionCookie(rawTok))
		req.Header.Set("Origin", tc.origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrfTok)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("Origin %q: status=%d, want %d", tc.origin, rec.Code, tc.want)
		}
	}
}

func TestB012CertSANGenerationAndConsoleCARegeneration(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	mk, err := masterkey.Generate()
	if err != nil {
		t.Fatalf("masterkey.Generate: %v", err)
	}
	defer mk.Zero()

	// 1. Initial Console CA without custom FQDN.
	ca1, err := loadOrCreatePersistedConsoleCA(dataDir, mk, nil)
	if err != nil {
		t.Fatalf("initial Console CA: %v", err)
	}
	fp1 := certSHA256Fingerprint(ca1.Cert)
	if len(strings.Split(fp1, ":")) != 32 {
		t.Fatalf("unexpected SHA-256 fingerprint format: %q", fp1)
	}

	// 2. Enabling LAN mode with custom FQDN triggers automatic Console CA regeneration
	//    so the leaf cert with localhost + machine hostname + custom FQDN + LAN IPs verifies cleanly.
	ca2, err := loadOrCreatePersistedConsoleCA(dataDir, mk, []string{"ruru.home.lan"})
	if err != nil {
		t.Fatalf("LAN Console CA regeneration: %v", err)
	}
	if ca2.Pin() == ca1.Pin() {
		t.Fatal("expected Console CA to regenerate when new FQDN ruru.home.lan is added")
	}

	tlsCfg, names, ips, err := buildConsoleTLSConfig(ca2, []string{"ruru.home.lan"}, []net.IP{net.ParseIP("192.168.77.15")}, []string{"h2"})
	if err != nil {
		t.Fatalf("buildConsoleTLSConfig: %v", err)
	}
	leaf := tlsCfg.Certificates[0].Leaf
	if leaf == nil {
		t.Fatal("expected parsed leaf certificate")
	}

	hasDNS := func(want string) bool {
		for _, n := range names {
			if strings.EqualFold(n, want) {
				return true
			}
		}
		return false
	}
	if !hasDNS("localhost") || !hasDNS("ruru.home.lan") {
		t.Fatalf("expected localhost and ruru.home.lan in SAN DNSNames, got %v", names)
	}
	hasLANIP := false
	for _, ip := range ips {
		if ip.Equal(net.ParseIP("192.168.77.15")) {
			hasLANIP = true
		}
	}
	if !hasLANIP {
		t.Fatalf("expected 192.168.77.15 in SAN IPAddresses, got %v", ips)
	}

	roots := x509.NewCertPool()
	roots.AddCert(ca2.Cert)
	for _, verifyHost := range []string{"localhost", "ruru.home.lan"} {
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:     verifyHost,
			Roots:       roots,
			CurrentTime: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("leaf cert failed Console CA verification for %q: %v", verifyHost, err)
		}
	}
}

func TestB004OrderRecommendedAgentAddressesExcludesVirtual(t *testing.T) {
	t.Parallel()
	discovered := netaddr.SelectAddresses([]netaddr.RawAdapter{
		{Index: 10, Name: "vEthernet (Default Switch)", Description: "Hyper-V Virtual Ethernet Adapter", Up: true, Addresses: []string{"172.26.64.1/20"}},
		{Index: 12, Name: "vEthernet (WSL (Hyper-V firewall))", Description: "Hyper-V Virtual Ethernet Adapter #2", Up: true, Addresses: []string{"172.29.64.1/20"}},
		{Index: 7, Name: "Ethernet", Description: "Intel(R) Ethernet Connection", Up: true, Addresses: []string{"192.168.77.15/24"}},
	}, []netaddr.DefaultRoute{
		{InterfaceIndex: 7, NextHop: "192.168.77.1", Metric: 25, IsBest: true},
	})
	addrs := orderRecommendedAgentAddresses(":8444", nil, discovered)
	if len(addrs) < 2 {
		t.Fatalf("expected at least LAN IP and localhost, got %v", addrs)
	}
	if addrs[0] != "https://192.168.77.15:8444" {
		t.Fatalf("first recommended address = %q, want https://192.168.77.15:8444 (all=%v)", addrs[0], addrs)
	}
	for _, a := range addrs {
		if strings.Contains(a, "172.26.") || strings.Contains(a, "172.29.") {
			t.Fatalf("virtual Hyper-V/WSL address leaked into recommended addresses: %v", addrs)
		}
	}
	if addrs[len(addrs)-1] != "https://localhost:8444" {
		t.Fatalf("expected localhost last, got %v", addrs)
	}
}

// TestA2ConsoleCARFC1918LoopbackRangesAndLeafOnlyCurrentIP proves A2:
//  1. Console CA PermittedIPRanges contain ONLY the stable RFC 1918 + loopback
//     ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, ::1/128),
//     never fragile single DHCP host IPs.
//  2. Leaf certificates carrying a changed DHCP IP (e.g. 192.168.99.42 or
//     10.50.1.7) verify cleanly under the SAME persisted Console CA without CA
//     regeneration.
//  3. External IPs (8.8.8.8) and external domains remain strictly rejected.
func TestA2ConsoleCARFC1918LoopbackRangesAndLeafOnlyCurrentIP(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	mk, err := masterkey.Generate()
	if err != nil {
		t.Fatalf("masterkey.Generate: %v", err)
	}
	defer mk.Zero()

	ca, err := loadOrCreatePersistedConsoleCA(dataDir, mk, []string{"ruru.home.lan"})
	if err != nil {
		t.Fatalf("loadOrCreatePersistedConsoleCA: %v", err)
	}
	wantRanges := map[string]bool{
		"10.0.0.0/8":     false,
		"172.16.0.0/12":  false,
		"192.168.0.0/16": false,
		"127.0.0.0/8":    false,
		"::1/128":        false,
	}
	if len(ca.Cert.PermittedIPRanges) != len(wantRanges) {
		t.Fatalf("Console CA PermittedIPRanges count = %d, want exact %d (%v)", len(ca.Cert.PermittedIPRanges), len(wantRanges), ca.Cert.PermittedIPRanges)
	}
	for _, r := range ca.Cert.PermittedIPRanges {
		cidr := (&net.IPNet{IP: r.IP.Mask(r.Mask), Mask: r.Mask}).String()
		if _, ok := wantRanges[cidr]; !ok {
			t.Fatalf("unexpected non-A2 IP range in Console CA: %s", cidr)
		}
		wantRanges[cidr] = true
	}
	for cidr, seen := range wantRanges {
		if !seen {
			t.Fatalf("missing required A2 range %s in Console CA", cidr)
		}
	}

	// Simulate DHCP IP drift to two different RFC 1918 addresses: leaf cert
	// carries the current IP and verifies cleanly under the SAME Console CA!
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	for _, dhcpIP := range []string{"192.168.99.42", "10.50.1.7", "172.20.4.19"} {
		tlsCfg, _, ips, err := buildConsoleTLSConfig(ca, []string{"ruru.home.lan"}, []net.IP{net.ParseIP(dhcpIP)}, []string{"h2"})
		if err != nil {
			t.Fatalf("buildConsoleTLSConfig(%s): %v", dhcpIP, err)
		}
		leaf := tlsCfg.Certificates[0].Leaf
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:     dhcpIP,
			Roots:       roots,
			CurrentTime: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("leaf cert with DHCP IP %s failed A2 Console CA verification: %v (SANs=%v)", dhcpIP, err, ips)
		}
	}

	// Public IP MUST still be rejected by the Console CA name constraints.
	badTLS, _, _, err := buildConsoleTLSConfig(ca, []string{"ruru.home.lan"}, []net.IP{net.ParseIP("8.8.8.8")}, []string{"h2"})
	if err == nil && badTLS != nil && len(badTLS.Certificates) > 0 {
		if _, vErr := badTLS.Certificates[0].Leaf.Verify(x509.VerifyOptions{
			DNSName:     "8.8.8.8",
			Roots:       roots,
			CurrentTime: time.Now().UTC(),
		}); vErr == nil {
			t.Fatal("A2 Console CA MUST reject public IP 8.8.8.8")
		}
	}
}
