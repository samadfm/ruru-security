// SPDX-License-Identifier: AGPL-3.0-only
package oidc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"
)

// TestStage2OIDCSSRFMixUpBindingsAndReplay verifies EVERY mandatory test from
// Section F:
//  1. Mix-up issuer callback aborts (ErrIssuerParam).
//  2. HS256 and alg=none tokens are refused (ErrAlgorithm).
//  3. Dialer blocks 169.254.169.254, 127.0.0.1, and private IPs by default,
//     while permitting 1 explicitly allowed LAN host (still blocking loopback/metadata).
//  4. email_verified=false, wrong Entra tid, or multi-tenant common issuer without
//     allowed_tenants cannot claim an invite.
//  5. State replay and browser-binding cookie mismatch return ErrState.
func TestStage2OIDCSSRFMixUpBindingsAndReplay(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 2, 8, 20, 0, 0, time.UTC)

	// 1. SSRF IP dialer rules.
	for _, blocked := range []string{
		"169.254.169.254", "127.0.0.1", "::1", "fe80::1",
		"10.0.0.5", "192.168.1.50", "172.16.0.10", "100.64.0.1",
		"0.0.0.1", "192.0.0.1", "198.18.0.1", "240.0.0.1", "255.255.255.255",
		"64:ff9b::a9fe:a9fe", // NAT64 -> 169.254.169.254 cloud metadata
		"64:ff9b::7f00:1",    // NAT64 -> 127.0.0.1 loopback
		"2002:a9fe:a9fe::1",  // 6to4 -> 169.254.169.254
		"2002:0a00:0001::1",  // 6to4 -> 10.0.0.1
		"::169.254.169.254",  // IPv4-compatible -> 169.254.169.254
		"::127.0.0.1",        // IPv4-compatible -> 127.0.0.1
	} {
		ip := netip.MustParseAddr(blocked)
		if err := CheckDialIP(ip, netip.Addr{}); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("expected SSRF block for %s by default, got %v", blocked, err)
		}
	}
	// Public IP allowed.
	if err := CheckDialIP(netip.MustParseAddr("142.250.70.206"), netip.Addr{}); err != nil {
		t.Fatalf("public IP should be allowed: %v", err)
	}
	// Explicitly allowed LAN Keycloak/Authentik IP permitted, while other private/loopback/metadata STAY blocked!
	allowedLAN := netip.MustParseAddr("192.168.1.50")
	if err := CheckDialIP(allowedLAN, allowedLAN); err != nil {
		t.Fatalf("explicitly allowed LAN IP should succeed: %v", err)
	}
	if err := CheckDialIP(netip.MustParseAddr("192.168.1.51"), allowedLAN); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("other private IP must still be blocked: %v", err)
	}
	if err := CheckDialIP(netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1")); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("loopback must ALWAYS be blocked even if passed as allowed: %v", err)
	}
	if err := CheckDialIP(netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("169.254.169.254")); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("cloud metadata IP must ALWAYS be blocked: %v", err)
	}

	// 2. Entra multi-tenant issuer rejection.
	if err := ValidateProviderIssuer("https://login.microsoftonline.com/common/v2.0", nil); !errors.Is(err, ErrEntraMultiTenantForbidden) {
		t.Fatalf("expected ErrEntraMultiTenantForbidden for /common without allowed tenants, got %v", err)
	}
	if err := ValidateProviderIssuer("https://login.microsoftonline.com/organizations/v2.0", nil); !errors.Is(err, ErrEntraMultiTenantForbidden) {
		t.Fatalf("expected ErrEntraMultiTenantForbidden for /organizations without allowed tenants, got %v", err)
	}
	if err := ValidateProviderIssuer("https://login.microsoftonline.com/common/v2.0", []string{"tenant-nz-111"}); err != nil {
		t.Fatalf("expected /common WITH explicit allowed tenant to pass validation: %v", err)
	}

	// 3. Invite binding checks: email_verified=false, wrong Entra tid, wrong Google hd refused.
	unverified := &Identity{Issuer: "https://accounts.google.com", Subject: "sub-1", Email: "sam@msp.nz", EmailVerified: false, HostedDomain: "msp.nz"}
	if err := VerifyIdentityForInvite(unverified, "sam@msp.nz", BindingPolicy{RequiredGoogleHD: "msp.nz"}); !errors.Is(err, ErrBindingDenied) {
		t.Fatalf("email_verified=false must be denied: %v", err)
	}
	wrongHD := &Identity{Issuer: "https://accounts.google.com", Subject: "sub-1", Email: "sam@msp.nz", EmailVerified: true, HostedDomain: "evil.com"}
	if err := VerifyIdentityForInvite(wrongHD, "sam@msp.nz", BindingPolicy{RequiredGoogleHD: "msp.nz"}); !errors.Is(err, ErrBindingDenied) {
		t.Fatalf("wrong Google hd must be denied: %v", err)
	}
	wrongTID := &Identity{Issuer: "https://login.microsoftonline.com/tenant-nz-111/v2.0", Subject: "sub-2", Email: "sam@msp.nz", EmailVerified: true, TenantID: "evil-tenant-999"}
	if err := VerifyIdentityForInvite(wrongTID, "sam@msp.nz", BindingPolicy{AllowedEntraTenants: []string{"tenant-nz-111"}}); !errors.Is(err, ErrBindingDenied) {
		t.Fatalf("wrong Entra tid must be denied: %v", err)
	}
	goodEntra := &Identity{Issuer: "https://login.microsoftonline.com/tenant-nz-111/v2.0", Subject: "sub-2", Email: "sam@msp.nz", EmailVerified: true, TenantID: "tenant-nz-111"}
	if err := VerifyIdentityForInvite(goodEntra, "sam@msp.nz", BindingPolicy{AllowedEntraTenants: []string{"tenant-nz-111"}}); err != nil {
		t.Fatalf("valid Entra identity should bind: %v", err)
	}

	// 4. HS256 & alg=none refused, plus mix-up iss callback abort & state replay -> ErrState!
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	xBytes := priv.X.FillBytes(make([]byte, 32))
	yBytes := priv.Y.FillBytes(make([]byte, 32))
	jwks, _ := json.Marshal(map[string]any{
		"keys": []map[string]any{{
			"kty": "EC", "kid": "k1", "use": "sig", "alg": "ES256", "crv": "P-256",
			"x": base64.RawURLEncoding.EncodeToString(xBytes),
			"y": base64.RawURLEncoding.EncodeToString(yBytes),
		}},
	})
	prov := &Provider{ID: "prov-1", Issuer: "https://idp.example.nz", ClientID: "ruru-client", RequireIssParam: true}
	if err := prov.SetJWKS(jwks); err != nil {
		t.Fatalf("SetJWKS: %v", err)
	}
	for _, badAlg := range []string{"HS256", "none"} {
		hdr, _ := json.Marshal(map[string]string{"alg": badAlg, "kid": "k1", "typ": "JWT"})
		pl, _ := json.Marshal(map[string]any{"iss": prov.Issuer, "sub": "u1", "aud": prov.ClientID, "exp": now.Add(time.Minute).Unix(), "iat": now.Unix(), "nonce": "n1"})
		tok := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pl) + "." + base64.RawURLEncoding.EncodeToString([]byte("fakesig"))
		if _, err := prov.VerifyIDToken(tok, "n1", now); !errors.Is(err, ErrAlgorithm) {
			t.Fatalf("alg=%s expected ErrAlgorithm, got %v", badAlg, err)
		}
	}

	store := NewBoundTransactionStore(16)
	tx1, cookie1, err := store.Begin(prov.ID, "localhost:9443", now)
	if err != nil {
		t.Fatalf("Begin 1: %v", err)
	}
	// Mix-up issuer callback MUST abort with ErrIssuerParam.
	if _, err := store.Finish(tx1.State, "localhost:9443", "https://evil-idp.example", cookie1, prov, now); !errors.Is(err, ErrIssuerParam) {
		t.Fatalf("mix-up issuer expected ErrIssuerParam, got %v", err)
	}
	// State replay MUST return ErrState (HTTP 400).
	if _, err := store.Finish(tx1.State, "localhost:9443", prov.Issuer, cookie1, prov, now); !errors.Is(err, ErrState) {
		t.Fatalf("replayed state expected ErrState, got %v", err)
	}

	// Browser binding cookie mismatch MUST return ErrState.
	tx2, cookie2, _ := store.Begin(prov.ID, "localhost:9443", now)
	if _, err := store.Finish(tx2.State, "localhost:9443", prov.Issuer, "stolen-in-other-browser", prov, now); !errors.Is(err, ErrState) {
		t.Fatalf("wrong browser cookie expected ErrState, got %v", err)
	}
	// Valid flow succeeds once and rejects immediate replay.
	tx3, cookie3, _ := store.Begin(prov.ID, "localhost:9443", now)
	if _, err := store.Finish(tx3.State, "localhost:9443", prov.Issuer, cookie3, prov, now); err != nil {
		t.Fatalf("valid bound Finish failed: %v", err)
	}
	if _, err := store.Finish(tx3.State, "localhost:9443", prov.Issuer, cookie3, prov, now); !errors.Is(err, ErrState) {
		t.Fatalf("2nd Finish replay expected ErrState, got %v", err)
	}
	_ = cookie2
}

func TestStage26Item1OIDCInviteScopeBinding(t *testing.T) {
	t.Parallel()

	id := &Identity{
		Issuer:        "https://accounts.google.com",
		Subject:       "sub-123",
		Email:         "tech@msp.nz",
		EmailVerified: true,
		HostedDomain:  "msp.nz",
	}
	clientPolicy := BindingPolicy{
		Issuer:           "https://accounts.google.com",
		RequiredGoogleHD: "msp.nz",
		ProviderScope:    ProviderScopeClient,
		ProviderClientID: "client-a",
	}
	installPolicy := BindingPolicy{
		Issuer:           "https://accounts.google.com",
		RequiredGoogleHD: "msp.nz",
		ProviderScope:    ProviderScopeInstallation,
	}

	// Client-scoped OIDC provider MUST NOT claim an MSP invite.
	if err := VerifyIdentityForInviteWithScope(id, "tech@msp.nz", clientPolicy, InviteClaimContext{Scope: "msp"}); !errors.Is(err, ErrInviteScopeMismatch) {
		t.Fatalf("client provider claiming msp invite: got %v want ErrInviteScopeMismatch", err)
	}
	// Installation-level OIDC provider CAN claim an MSP invite.
	if err := VerifyIdentityForInviteWithScope(id, "tech@msp.nz", installPolicy, InviteClaimContext{Scope: "msp"}); err != nil {
		t.Fatalf("installation provider claiming msp invite failed: %v", err)
	}
	// Client A provider CANNOT claim Client B invite, and installation provider CANNOT claim Client A invite.
	if err := VerifyIdentityForInviteWithScope(id, "tech@msp.nz", clientPolicy, InviteClaimContext{Scope: "client", ClientID: "client-b"}); !errors.Is(err, ErrInviteScopeMismatch) {
		t.Fatalf("client A provider claiming client B invite: got %v want ErrInviteScopeMismatch", err)
	}
	if err := VerifyIdentityForInviteWithScope(id, "tech@msp.nz", installPolicy, InviteClaimContext{Scope: "client", ClientID: "client-a"}); !errors.Is(err, ErrInviteScopeMismatch) {
		t.Fatalf("installation provider claiming client A invite: got %v want ErrInviteScopeMismatch", err)
	}
	// Matching Client A provider CAN claim Client A invite.
	if err := VerifyIdentityForInviteWithScope(id, "tech@msp.nz", clientPolicy, InviteClaimContext{Scope: "client", ClientID: "client-a"}); err != nil {
		t.Fatalf("matching client provider claiming client invite failed: %v", err)
	}
}
