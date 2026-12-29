// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestVerifyPipelineSuccessAndTamperRejections(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	root1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	root2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rogue, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	const (
		origin   = "https://console.example.co.nz"
		rpID     = "console.example.co.nz"
		instID   = "22222222-2222-4222-8222-222222222222"
		clientID = "33333333-3333-4333-8333-333333333333"
		deviceID = "44444444-4444-4444-8444-444444444444"
	)

	trust := TrustStore{
		InstallationID: instID,
		Roots: []RootAuthenticator{
			{KeyID: "root-1", AdminID: "owner-1", Algorithm: "ES256", PublicKeySPKI: spkiB64(t, &root1.PublicKey)},
			{KeyID: "root-2", AdminID: "owner-2", Algorithm: "ES256", PublicKeySPKI: spkiB64(t, &root2.PublicKey)},
		},
		WebAuthn: WebAuthnPolicy{AllowedOrigins: []string{origin}},
	}
	dev := DeviceContext{DeviceID: deviceID, ClientID: clientID}

	store, err := OpenStateStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateLastTrustedUTC(now); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateCRL(1, nil, nil, now); err != nil {
		t.Fatal(err)
	}

	signEnv := func(env Envelope, keyID string, priv *ecdsa.PrivateKey, sc uint32) Signature {
		ch, err := env.SigningChallenge()
		if err != nil {
			t.Fatal(err)
		}
		return makeTestWebAuthnAssertion(t, keyID, priv, rpID, origin, ch, webAuthnFlagUP|webAuthnFlagUV, sc)
	}

	// 1. Valid single-signature firewall.enable passes.
	env := sampleEnvelope(now)
	env.Signatures = []Signature{signEnv(env, "root-1", root1, 1)}
	vc, alert, err := Verify(env, dev, trust, store, now.Add(time.Minute))
	if err != nil || alert != nil || vc == nil {
		t.Fatalf("expected valid firewall.enable to pass: vc=%v alert=%v err=%v", vc, alert, err)
	}
	if err := store.RecordExecuted(vc.Envelope.CommandID, vc.ExpiresAt, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	// 2. Replay of the same command_id fails with tamper alert.
	if _, alert, err := Verify(env, dev, trust, store, now.Add(2*time.Minute)); err == nil || alert == nil || alert.Stage != "replay" {
		t.Fatalf("expected replay tamper alert, got alert=%+v err=%v", alert, err)
	}

	// 3. Forged signature from unpinned key fails.
	forged := sampleEnvelope(now)
	forged.CommandID = "11111111-1111-4111-8111-111111111112"
	forged.Signatures = []Signature{signEnv(forged, "rogue", rogue, 1)}
	if _, alert, err := Verify(forged, dev, trust, store, now.Add(time.Minute)); err == nil || alert == nil || alert.Stage != "signature" {
		t.Fatalf("expected signature tamper alert, got alert=%+v err=%v", alert, err)
	}

	// 4. >5 targets requires 2 distinct admin signatures.
	bulk := sampleEnvelope(now)
	bulk.CommandID = "11111111-1111-4111-8111-111111111113"
	bulk.Targets = []string{
		deviceID,
		"44444444-4444-4444-8444-444444444445",
		"44444444-4444-4444-8444-444444444446",
		"44444444-4444-4444-8444-444444444447",
		"44444444-4444-4444-8444-444444444448",
		"44444444-4444-4444-8444-444444444449",
	}
	bulk.Signatures = []Signature{signEnv(bulk, "root-1", root1, 2)}
	if _, alert, err := Verify(bulk, dev, trust, store, now.Add(time.Minute)); err == nil || alert == nil || alert.Stage != "approval" {
		t.Fatalf("expected 2-signature approval failure for 6 targets, got alert=%+v err=%v", alert, err)
	}
	// Adding second distinct admin signature makes it pass.
	bulk.Signatures = append(bulk.Signatures, signEnv(bulk, "root-2", root2, 1))
	if vc, alert, err := Verify(bulk, dev, trust, store, now.Add(time.Minute)); err != nil || alert != nil || len(vc.SignerAdminID) != 2 {
		t.Fatalf("expected 2-signature bulk command to pass, got vc=%+v alert=%+v err=%v", vc, alert, err)
	}

	// 5. Hardcoded process.kill denylist cannot be overridden even with 2 signatures.
	kill := sampleEnvelope(now)
	kill.CommandID = "11111111-1111-4111-8111-111111111114"
	kill.Action = ActionProcessKill
	kill.Params = json.RawMessage(`{"process_name":"lsass.exe"}`)
	kill.Signatures = []Signature{signEnv(kill, "root-1", root1, 3), signEnv(kill, "root-2", root2, 2)}
	if _, alert, err := Verify(kill, dev, trust, store, now.Add(time.Minute)); err == nil || alert == nil || alert.Stage != "policy" {
		t.Fatalf("expected process.kill denylist rejection, got alert=%+v err=%v", alert, err)
	}

	// 6. Agent with no pinned roots refuses cleanly.
	noRoots := trust
	noRoots.Roots = nil
	if _, alert, err := Verify(bulk, dev, noRoots, store, now.Add(time.Minute)); err == nil || alert == nil || alert.Stage != "trust" {
		t.Fatalf("expected no-roots trust failure, got alert=%+v err=%v", alert, err)
	}
}

func TestSoftwareUninstallIdentityOnlyParams(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	root1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	root2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	const (
		origin   = "https://console.example.co.nz"
		rpID     = "console.example.co.nz"
		instID   = "22222222-2222-4222-8222-222222222222"
		clientID = "33333333-3333-4333-8333-333333333333"
		deviceID = "44444444-4444-4444-8444-444444444444"
	)

	trust := TrustStore{
		InstallationID: instID,
		Roots: []RootAuthenticator{
			{KeyID: "root-1", AdminID: "owner-1", Algorithm: "ES256", PublicKeySPKI: spkiB64(t, &root1.PublicKey)},
			{KeyID: "root-2", AdminID: "owner-2", Algorithm: "ES256", PublicKeySPKI: spkiB64(t, &root2.PublicKey)},
		},
		WebAuthn: WebAuthnPolicy{AllowedOrigins: []string{origin}},
	}
	dev := DeviceContext{DeviceID: deviceID, ClientID: clientID}

	store, err := OpenStateStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateLastTrustedUTC(now); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateCRL(1, nil, nil, now); err != nil {
		t.Fatal(err)
	}

	signEnv := func(env Envelope, keyID string, priv *ecdsa.PrivateKey, sc uint32) Signature {
		ch, err := env.SigningChallenge()
		if err != nil {
			t.Fatal(err)
		}
		return makeTestWebAuthnAssertion(t, keyID, priv, rpID, origin, ch, webAuthnFlagUP|webAuthnFlagUV, sc)
	}

	uninstallParams := func(source, msiProductCode, packageID, displayName, publisher, version string) json.RawMessage {
		p := map[string]any{
			"source":       source,
			"display_name": displayName,
			"publisher":    publisher,
			"version":      version,
		}
		if msiProductCode != "" {
			p["msi_product_code"] = msiProductCode
		}
		if packageID != "" {
			p["package_id"] = packageID
		}
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	cid := 0
	nextCommandID := func() string {
		cid++
		return fmt.Sprintf("11111111-1111-4111-8111-11111111%04d", cid)
	}

	root1SC, root2SC := uint32(1), uint32(1)

	// signBoth attaches two distinct admin signatures (software.uninstall requires 2 in multi-admin mode).
	signBoth := func(t *testing.T, env Envelope) Envelope {
		t.Helper()
		s1, s2 := root1SC, root2SC
		root1SC++
		root2SC++
		env.Signatures = []Signature{
			signEnv(env, "root-1", root1, s1),
			signEnv(env, "root-2", root2, s2),
		}
		return env
	}

	verify := func(t *testing.T, env Envelope) (*VerifiedCommand, *TamperAlert, error) {
		t.Helper()
		return Verify(env, dev, trust, store, now.Add(time.Minute))
	}

	// 1. Valid identity-only MSI uninstall passes with 2 distinct admin signatures.
	env := sampleEnvelope(now)
	env.CommandID = nextCommandID()
	env.Action = ActionSoftwareUninstall
	env.Params = uninstallParams("msi", "{6F6E3F6E-1234-4123-8123-123456789ABC}", "", "Example App", "Example Corp", "1.2.3")
	env = signBoth(t, env)
	vc, alert, err := verify(t, env)
	if err != nil || alert != nil || vc == nil {
		t.Fatalf("expected valid identity-only MSI uninstall to pass: vc=%v alert=%v err=%v", vc, alert, err)
	}
	if len(vc.SignerAdminID) != 2 {
		t.Fatalf("expected 2 distinct admin signers, got %d: %v", len(vc.SignerAdminID), vc.SignerAdminID)
	}

	// 2. Valid identity-only winget uninstall passes with 2 distinct admin signatures.
	env = sampleEnvelope(now)
	env.CommandID = nextCommandID()
	env.Action = ActionSoftwareUninstall
	env.Params = uninstallParams("winget", "", "Microsoft.VSCode", "Visual Studio Code", "Microsoft Corporation", "1.99.0")
	env = signBoth(t, env)
	vc, alert, err = verify(t, env)
	if err != nil || alert != nil || vc == nil {
		t.Fatalf("expected valid identity-only winget uninstall to pass: vc=%v alert=%v err=%v", vc, alert, err)
	}
	if len(vc.SignerAdminID) != 2 {
		t.Fatalf("expected 2 distinct admin signers, got %d: %v", len(vc.SignerAdminID), vc.SignerAdminID)
	}

	// 3. Tampered msi_product_code (altered after signing) is rejected at signature verification.
	env = sampleEnvelope(now)
	env.CommandID = nextCommandID()
	env.Action = ActionSoftwareUninstall
	env.Params = uninstallParams("msi", "{6F6E3F6E-1234-4123-8123-123456789ABC}", "", "Example App", "Example Corp", "1.2.3")
	env = signBoth(t, env)
	env.Params = uninstallParams("msi", "{1F6E3F6E-1234-4123-8123-123456789ABC}", "", "Example App", "Example Corp", "1.2.3")
	if vc, alert, err := verify(t, env); err == nil {
		t.Fatalf("expected tampered msi_product_code to be rejected, got vc=%+v alert=%+v", vc, alert)
	}

	// 4. Changed source (msi -> winget, altered after signing) is rejected at signature verification.
	env = sampleEnvelope(now)
	env.CommandID = nextCommandID()
	env.Action = ActionSoftwareUninstall
	env.Params = uninstallParams("msi", "{6F6E3F6E-1234-4123-8123-123456789ABC}", "", "Example App", "Example Corp", "1.2.3")
	env = signBoth(t, env)
	env.Params = uninstallParams("winget", "", "Microsoft.VSCode", "Example App", "Example Corp", "1.2.3")
	if vc, alert, err := verify(t, env); err == nil {
		t.Fatalf("expected changed source to be rejected, got vc=%+v alert=%+v", vc, alert)
	}

	// 5. Re-signed with an invalid msi_product_code is rejected at params validation.
	env = sampleEnvelope(now)
	env.CommandID = nextCommandID()
	env.Action = ActionSoftwareUninstall
	env.Params = uninstallParams("msi", "not-a-guid", "", "Example App", "Example Corp", "1.2.3")
	env = signBoth(t, env)
	if vc, alert, err := verify(t, env); err == nil || alert == nil || alert.Stage != "params" {
		t.Fatalf("expected invalid msi_product_code rejection at params stage, got vc=%+v alert=%+v err=%v", vc, alert, err)
	}
}
