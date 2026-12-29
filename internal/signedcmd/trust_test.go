// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"
)

func TestVerifyDelegationAndScope(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	rootPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	adminPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	const (
		instID   = "22222222-2222-4222-8222-222222222222"
		clientID = "33333333-3333-4333-8333-333333333333"
		origin   = "https://console.example.co.nz"
		rpID     = "console.example.co.nz"
	)

	trust := TrustStore{
		InstallationID: instID,
		Roots: []RootAuthenticator{{
			KeyID:         "root-cred-1",
			AdminID:       "owner-1",
			Algorithm:     "ES256",
			PublicKeySPKI: spkiB64(t, &rootPriv.PublicKey),
		}},
		WebAuthn: WebAuthnPolicy{AllowedOrigins: []string{origin}},
	}

	rec := DelegationRecord{
		V:              1,
		DelegationID:   "55555555-5555-4555-8555-555555555555",
		InstallationID: instID,
		AdminID:        "admin-2",
		KeyID:          "admin-cred-2",
		Algorithm:      "ES256",
		PublicKeySPKI:  spkiB64(t, &adminPriv.PublicKey),
		AllowedClients: []string{clientID},
		AllowedActions: []string{ActionFirewallEnable},
		IssuedAt:       now.Format(time.RFC3339),
		ExpiresAt:      now.Add(7 * 24 * time.Hour).Format(time.RFC3339),
	}
	ch, err := rec.SigningChallenge()
	if err != nil {
		t.Fatal(err)
	}
	sig := makeTestWebAuthnAssertion(t, "root-cred-1", rootPriv, rpID, origin, ch, webAuthnFlagUP|webAuthnFlagUV, 1)
	rec.RootSignature = &sig

	pub, sc, err := VerifyDelegation(rec, trust, now.Add(time.Hour), 0)
	if err != nil || pub == nil || sc != 1 {
		t.Fatalf("VerifyDelegation failed: pub=%v sc=%d err=%v", pub, sc, err)
	}
	if !DelegationAllows(rec, clientID, ActionFirewallEnable) {
		t.Fatal("expected delegation to allow clientID + firewall.enable")
	}
	if DelegationAllows(rec, clientID, ActionScriptRun) {
		t.Fatal("delegation must not allow unlisted action")
	}

	// Expired delegation refused.
	if _, _, err := VerifyDelegation(rec, trust, now.Add(8*24*time.Hour), 0); err == nil {
		t.Fatal("expected expired delegation to fail")
	}

	// TTL > 30 days refused.
	tooLong := rec
	tooLong.ExpiresAt = now.Add(31 * 24 * time.Hour).Format(time.RFC3339)
	chLong, _ := tooLong.SigningChallenge()
	sigLong := makeTestWebAuthnAssertion(t, "root-cred-1", rootPriv, rpID, origin, chLong, webAuthnFlagUP|webAuthnFlagUV, 2)
	tooLong.RootSignature = &sigLong
	if _, _, err := VerifyDelegation(tooLong, trust, now, 0); err == nil {
		t.Fatal("expected >30d delegation TTL to fail")
	}

	// Unpinned root key refused.
	roguePriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rogueRec := rec
	rogueSig := makeTestWebAuthnAssertion(t, "rogue-root", roguePriv, rpID, origin, ch, webAuthnFlagUP|webAuthnFlagUV, 1)
	rogueRec.RootSignature = &rogueSig
	if _, _, err := VerifyDelegation(rogueRec, trust, now, 0); err == nil {
		t.Fatal("expected unpinned root signature to fail")
	}
}
