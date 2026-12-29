// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"
)

// TestVerifyNotBeforeClockStage covers the delayed-command clock behaviour:
// notBefore after issuedAt with now before notBefore fails at the clock stage,
// now exactly at notBefore passes, notBefore equal to issuedAt behaves like a
// normal command, and notBefore later than expiresAt is rejected.
func TestVerifyNotBeforeClockStage(t *testing.T) {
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

	// Fresh store per case so monotonic signCounts never leak between cases.
	newStore := func() *StateStore {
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
		return store
	}

	signEnv := func(env Envelope) Signature {
		ch, err := env.SigningChallenge()
		if err != nil {
			t.Fatal(err)
		}
		return makeTestWebAuthnAssertion(t, "root-1", root1, rpID, origin, ch, webAuthnFlagUP|webAuthnFlagUV, 1)
	}

	newEnvelope := func(issuedAt, notBefore, expiresAt time.Time) Envelope {
		env := sampleEnvelope(issuedAt)
		env.CommandID = "11111111-1111-4111-8111-111111111111"
		env.NotBefore = notBefore.UTC().Format(time.RFC3339)
		env.ExpiresAt = expiresAt.UTC().Format(time.RFC3339)
		return env
	}

	cases := []struct {
		name      string
		issuedAt  time.Time
		notBefore time.Time
		expiresAt time.Time
		verifyAt  time.Time
		wantPass  bool
		wantStage string
	}{
		{
			name:      "now before not_before fails at stage clock",
			issuedAt:  base,
			notBefore: base.Add(10 * time.Minute),
			expiresAt: base.Add(15 * time.Minute),
			verifyAt:  base,
			wantPass:  false,
			wantStage: "clock",
		},
		{
			name:      "now exactly at not_before passes",
			issuedAt:  base,
			notBefore: base.Add(10 * time.Minute),
			expiresAt: base.Add(15 * time.Minute),
			verifyAt:  base.Add(10 * time.Minute),
			wantPass:  true,
		},
		{
			name:      "not_before equal to issued_at behaves like a normal command",
			issuedAt:  base,
			notBefore: base,
			expiresAt: base.Add(10 * time.Minute),
			verifyAt:  base.Add(time.Minute),
			wantPass:  true,
		},
		{
			name:      "not_before later than expires_at is rejected",
			issuedAt:  base,
			notBefore: base.Add(10 * time.Minute),
			expiresAt: base.Add(5 * time.Minute),
			verifyAt:  base.Add(time.Minute),
			wantPass:  false,
			wantStage: "envelope",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newStore()
			env := newEnvelope(tc.issuedAt, tc.notBefore, tc.expiresAt)
			env.Signatures = []Signature{signEnv(env)}
			vc, alert, err := Verify(env, dev, trust, store, tc.verifyAt)
			if tc.wantPass {
				if err != nil || alert != nil || vc == nil {
					t.Fatalf("expected command to verify: vc=%v alert=%+v err=%v", vc, alert, err)
				}
				return
			}
			if err == nil || alert == nil || alert.Stage != tc.wantStage {
				t.Fatalf("expected failure at stage %q: alert=%+v err=%v", tc.wantStage, alert, err)
			}
		})
	}
}
