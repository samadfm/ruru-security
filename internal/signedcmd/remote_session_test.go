// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"
)

func TestRemoteSessionStartVerifyRejectsUnsignedExpiredAndReplayed(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	root1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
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
			{KeyID: "root-remote-1", AdminID: "admin-remote-1", Algorithm: "ES256", PublicKeySPKI: spkiB64(t, &root1.PublicKey)},
		},
		WebAuthn: WebAuthnPolicy{AllowedOrigins: []string{origin}},
	}
	dev := DeviceContext{DeviceID: deviceID, ClientID: clientID}
	store, err := OpenStateStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenStateStore: %v", err)
	}
	if err := store.UpdateLastTrustedUTC(now); err != nil {
		t.Fatalf("UpdateLastTrustedUTC: %v", err)
	}
	if err := store.UpdateCRL(1, nil, nil, now); err != nil {
		t.Fatalf("UpdateCRL: %v", err)
	}

	signEnv := func(env Envelope, sc uint32) Signature {
		ch, err := env.SigningChallenge()
		if err != nil {
			t.Fatalf("SigningChallenge: %v", err)
		}
		return makeTestWebAuthnAssertion(t, "root-remote-1", root1, rpID, origin, ch, webAuthnFlagUP|webAuthnFlagUV, sc)
	}

	params, err := json.Marshal(RemoteSessionStartParams{
		SessionID:      "99999999-9999-4999-8999-999999999999",
		SessionKey:     "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789-",
		Mode:           "attended",
		TechnicianName: "Sam Support",
		ClientName:     "Acme Ltd",
	})
	if err != nil {
		t.Fatalf("marshal params: %v", err)
	}

	makeEnv := func(cmdID string, issued, expires time.Time) Envelope {
		return Envelope{
			V:              EnvelopeVersion,
			CommandID:      cmdID,
			InstallationID: instID,
			ClientID:       clientID,
			Targets:        []string{deviceID},
			Action:         ActionRemoteSessionStart,
			Params:         params,
			IssuedAt:       issued.Format(time.RFC3339),
			NotBefore:      issued.Format(time.RFC3339),
			ExpiresAt:      expires.Format(time.RFC3339),
			Nonce:          "nonce-remote-session-0123456789",
		}
	}

	// 1. Unsigned command must be rejected.
	unsignedEnv := makeEnv("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1", now, now.Add(10*time.Minute))
	if _, alert, err := Verify(unsignedEnv, dev, trust, store, now); err == nil {
		t.Fatal("expected unsigned remote.session.start to be rejected")
	} else if alert == nil {
		t.Fatal("expected TamperAlert for unsigned command")
	}

	// 2. Expired command must be rejected.
	expiredEnv := makeEnv("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2", now.Add(-20*time.Minute), now.Add(-10*time.Minute))
	expiredEnv.Signatures = []Signature{signEnv(expiredEnv, 1)}
	if _, alert, err := Verify(expiredEnv, dev, trust, store, now); err == nil {
		t.Fatal("expected expired remote.session.start to be rejected")
	} else if alert == nil || alert.Stage != "clock" {
		t.Fatalf("expected clock stage alert for expired command, got %+v", alert)
	}

	// 3. Valid signed command verifies cleanly.
	validEnv := makeEnv("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3", now, now.Add(10*time.Minute))
	validEnv.Signatures = []Signature{signEnv(validEnv, 2)}
	vc, alert, err := Verify(validEnv, dev, trust, store, now)
	if err != nil || alert != nil || vc == nil {
		t.Fatalf("expected valid remote.session.start to pass, got vc=%+v alert=%+v err=%v", vc, alert, err)
	}

	// 4. Replayed command must be rejected after recording execution.
	if err := store.RecordExecuted(vc.Envelope.CommandID, vc.ExpiresAt, now); err != nil {
		t.Fatalf("RecordExecuted: %v", err)
	}
	if _, alert, err := Verify(validEnv, dev, trust, store, now); err == nil {
		t.Fatal("expected replayed remote.session.start to be rejected")
	} else if alert == nil || alert.Stage != "replay" {
		t.Fatalf("expected replay stage alert, got %+v", alert)
	}

	// 5. Missing session_key or invalid session_id fails envelope validation.
	badEnv := makeEnv("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa4", now, now.Add(10*time.Minute))
	badEnv.Params = json.RawMessage(`{"session_id":"not-a-uuid","session_key":"short"}`)
	if err := ValidateEnvelope(badEnv); err == nil {
		t.Fatal("expected invalid remote.session.start params to fail ValidateEnvelope")
	}
}
