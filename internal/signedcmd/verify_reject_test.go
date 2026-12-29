// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"
)

// TestVerifyRejectsExpiredEnvelope proves Verify rejects a correctly signed
// envelope whose expires_at is in the past. The clock check runs before
// signature verification, so an expired command never reaches the agent.
func TestVerifyRejectsExpiredEnvelope(t *testing.T) {
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	root1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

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
		},
		WebAuthn: WebAuthnPolicy{AllowedOrigins: []string{origin}},
	}
	dev := DeviceContext{DeviceID: deviceID, ClientID: clientID}

	store, err := OpenStateStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateLastTrustedUTC(base); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateCRL(1, nil, nil, base); err != nil {
		t.Fatal(err)
	}

	signEnv := func(env Envelope) Signature {
		ch, err := env.SigningChallenge()
		if err != nil {
			t.Fatal(err)
		}
		return makeTestWebAuthnAssertion(t, "root-1", root1, rpID, origin, ch, webAuthnFlagUP|webAuthnFlagUV, 1)
	}

	// expires_at is 50 minutes in the past but still after not_before, so the
	// envelope passes schema validation. Verifying an hour later is well past
	// expires_at plus the 5 minute clock skew allowance.
	env := sampleEnvelope(base.Add(-time.Hour))
	env.CommandID = "11111111-1111-4111-8111-111111111121"
	env.NotBefore = base.Add(-time.Hour).UTC().Format(time.RFC3339)
	env.ExpiresAt = base.Add(-50 * time.Minute).UTC().Format(time.RFC3339)
	env.Signatures = []Signature{signEnv(env)}

	vc, alert, err := Verify(env, dev, trust, store, base)
	if err == nil || alert == nil || alert.Stage != "clock" || vc != nil {
		t.Fatalf("expected expired envelope to fail at clock stage, got vc=%v alert=%+v err=%v", vc, alert, err)
	}
}

// TestVerifyRejectsNotYetValidEnvelope proves Verify rejects a correctly signed
// envelope whose not_before is in the future. The not-yet-due clock check runs
// before signature verification, so a command cannot run before its signed time.
func TestVerifyRejectsNotYetValidEnvelope(t *testing.T) {
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	root1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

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
		},
		WebAuthn: WebAuthnPolicy{AllowedOrigins: []string{origin}},
	}
	dev := DeviceContext{DeviceID: deviceID, ClientID: clientID}

	store, err := OpenStateStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateLastTrustedUTC(base); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateCRL(1, nil, nil, base); err != nil {
		t.Fatal(err)
	}

	signEnv := func(env Envelope) Signature {
		ch, err := env.SigningChallenge()
		if err != nil {
			t.Fatal(err)
		}
		return makeTestWebAuthnAssertion(t, "root-1", root1, rpID, origin, ch, webAuthnFlagUP|webAuthnFlagUV, 1)
	}

	// not_before is 10 minutes in the future; verification at base is before
	// the command is due, so it must be rejected at the clock stage.
	env := sampleEnvelope(base)
	env.CommandID = "11111111-1111-4111-8111-111111111122"
	env.NotBefore = base.Add(10 * time.Minute).UTC().Format(time.RFC3339)
	env.ExpiresAt = base.Add(15 * time.Minute).UTC().Format(time.RFC3339)
	env.Signatures = []Signature{signEnv(env)}

	vc, alert, err := Verify(env, dev, trust, store, base)
	if err == nil || alert == nil || alert.Stage != "clock" || vc != nil {
		t.Fatalf("expected not-yet-valid envelope to fail at clock stage, got vc=%v alert=%+v err=%v", vc, alert, err)
	}
}

// TestVerifyRejectsReplayedNonce proves Verify rejects a command whose
// command_id (the signed nonce bound to the envelope) has already been
// executed. The replay check runs before signature verification, so replaying
// an executed command is refused even with a valid signature.
func TestVerifyRejectsReplayedNonce(t *testing.T) {
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	root1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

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
		},
		WebAuthn: WebAuthnPolicy{AllowedOrigins: []string{origin}},
	}
	dev := DeviceContext{DeviceID: deviceID, ClientID: clientID}

	store, err := OpenStateStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateLastTrustedUTC(base); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateCRL(1, nil, nil, base); err != nil {
		t.Fatal(err)
	}

	signEnv := func(env Envelope) Signature {
		ch, err := env.SigningChallenge()
		if err != nil {
			t.Fatal(err)
		}
		return makeTestWebAuthnAssertion(t, "root-1", root1, rpID, origin, ch, webAuthnFlagUP|webAuthnFlagUV, 1)
	}

	commandID := "11111111-1111-4111-8111-111111111123"
	env := sampleEnvelope(base)
	env.CommandID = commandID
	env.Signatures = []Signature{signEnv(env)}

	// First execution succeeds.
	if vc, alert, err := Verify(env, dev, trust, store, base.Add(time.Minute)); err != nil || alert != nil || vc == nil {
		t.Fatalf("expected first execution to pass, got vc=%v alert=%+v err=%v", vc, alert, err)
	}
	// Record the command as executed, exactly as the agent does after running it.
	if err := store.RecordExecuted(commandID, base.Add(10*time.Minute), base.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	// Replaying the same signed nonce must fail at the replay stage.
	if _, alert, err := Verify(env, dev, trust, store, base.Add(2*time.Minute)); err == nil || alert == nil || alert.Stage != "replay" {
		t.Fatalf("expected replay tamper alert, got alert=%+v err=%v", alert, err)
	}
}

// TestVerifyRejectsWrongTargetDevice proves Verify rejects a correctly signed
// envelope that does not list the verifying device in its targets. A command
// addressed to another device must never run on this device.
func TestVerifyRejectsWrongTargetDevice(t *testing.T) {
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	root1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	const (
		origin   = "https://console.example.co.nz"
		rpID     = "console.example.co.nz"
		instID   = "22222222-2222-4222-8222-222222222222"
		clientID = "33333333-3333-4333-8333-333333333333"
		deviceID = "44444444-4444-4444-8444-444444444444"
		otherDev = "55555555-5555-4555-8555-555555555555"
	)

	trust := TrustStore{
		InstallationID: instID,
		Roots: []RootAuthenticator{
			{KeyID: "root-1", AdminID: "owner-1", Algorithm: "ES256", PublicKeySPKI: spkiB64(t, &root1.PublicKey)},
		},
		WebAuthn: WebAuthnPolicy{AllowedOrigins: []string{origin}},
	}
	dev := DeviceContext{DeviceID: deviceID, ClientID: clientID}

	store, err := OpenStateStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateLastTrustedUTC(base); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateCRL(1, nil, nil, base); err != nil {
		t.Fatal(err)
	}

	signEnv := func(env Envelope) Signature {
		ch, err := env.SigningChallenge()
		if err != nil {
			t.Fatal(err)
		}
		return makeTestWebAuthnAssertion(t, "root-1", root1, rpID, origin, ch, webAuthnFlagUP|webAuthnFlagUV, 1)
	}

	// The envelope is valid and signed, but targets a different device.
	env := sampleEnvelope(base)
	env.CommandID = "11111111-1111-4111-8111-111111111124"
	env.Targets = []string{otherDev}
	env.Signatures = []Signature{signEnv(env)}

	vc, alert, err := Verify(env, dev, trust, store, base.Add(time.Minute))
	if err == nil || alert == nil || alert.Stage != "target" || vc != nil {
		t.Fatalf("expected wrong-target envelope to fail at target stage, got vc=%v alert=%+v err=%v", vc, alert, err)
	}
}
