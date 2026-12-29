// SPDX-License-Identifier: AGPL-3.0-only
package sign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

type keyPair struct {
	kid  string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func mustGenKey(t *testing.T, kid string) keyPair {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(%s): %v", kid, err)
	}
	return keyPair{kid: kid, pub: pub, priv: priv}
}

func mustKeyEntry(t *testing.T, kp keyPair, purpose Purpose, notBefore, notAfter time.Time) KeyEntry {
	t.Helper()
	b64, err := EncodePublicKey(kp.pub)
	if err != nil {
		t.Fatalf("EncodePublicKey: %v", err)
	}
	return KeyEntry{
		KID:          kp.kid,
		Purpose:      purpose,
		Alg:          AlgEd25519,
		PublicKeyB64: b64,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
}

func TestEnvelopeVerifyBeforeParsingAndAllDomainPrefixes(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	root := mustGenKey(t, "root-2026")

	purposes := []Purpose{
		PurposePolicy,
		PurposeCommand,
		PurposeDNS,
		PurposeRenew,
		PurposeLicence,
	}

	keys := make(map[Purpose]keyPair, len(purposes))
	entries := make([]KeyEntry, 0, len(purposes))
	for _, p := range purposes {
		kp := mustGenKey(t, string(p)+"-k1")
		keys[p] = kp
		entries = append(entries, mustKeyEntry(t, kp, p, now.Add(-time.Hour), now.Add(365*24*time.Hour)))
	}

	ring, err := NewRing([]RootKey{{KID: root.kid, PublicKey: root.pub}})
	if err != nil {
		t.Fatalf("NewRing: %v", err)
	}
	manifestEnv, err := SignManifest(root.kid, root.priv, Manifest{
		Version:  1,
		IssuedAt: now,
		Keys:     entries,
	})
	if err != nil {
		t.Fatalf("SignManifest: %v", err)
	}
	if _, err := ring.ApplyManifestEnvelope(manifestEnv, now); err != nil {
		t.Fatalf("ApplyManifestEnvelope: %v", err)
	}

	// Verify each purpose succeeds and fails under every other purpose.
	for _, p := range purposes {
		kp := keys[p]
		payload := []byte(`{"purpose":"` + string(p) + `"}`)
		env, err := Sign(p, kp.kid, kp.priv, payload)
		if err != nil {
			t.Fatalf("Sign(%s): %v", p, err)
		}
		got, info, err := ring.Verify(p, env, now)
		if err != nil {
			t.Fatalf("Verify(%s): %v", p, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("payload mismatch for %s", p)
		}
		if info.KID != kp.kid || info.Purpose != p {
			t.Fatalf("unexpected VerifiedInfo %+v", info)
		}

		for _, other := range purposes {
			if other == p {
				continue
			}
			if _, _, err := ring.Verify(other, env, now); !errors.Is(err, ErrPurposeMismatch) {
				t.Fatalf("Verify(%s envelope as %s) err=%v, want ErrPurposeMismatch", p, other, err)
			}
		}
	}

	// PROTOCOL.md section 11: verification happens BEFORE JSON parsing.
	// 1) Payload is invalid JSON, but validly signed -> Verify MUST succeed and return exact bytes.
	malformedJSON := []byte(`{{{not valid json at all\x00`)
	cmdKey := keys[PurposeCommand]
	envMalformed, err := Sign(PurposeCommand, cmdKey.kid, cmdKey.priv, malformedJSON)
	if err != nil {
		t.Fatalf("Sign malformed payload: %v", err)
	}
	gotRaw, _, err := ring.Verify(PurposeCommand, envMalformed, now)
	if err != nil {
		t.Fatalf("Verify must succeed before JSON parsing on validly signed raw bytes: %v", err)
	}
	if !bytes.Equal(gotRaw, malformedJSON) {
		t.Fatalf("Verify altered payload bytes")
	}

	// 2) Payload is valid JSON, but signature is tampered -> Verify MUST fail with ErrInvalidSignature.
	validJSON := []byte(`{"cmd":"guard.isolate_enable"}`)
	envValid, err := Sign(PurposeCommand, cmdKey.kid, cmdKey.priv, validJSON)
	if err != nil {
		t.Fatalf("Sign valid payload: %v", err)
	}
	var parsed Envelope
	if err := json.Unmarshal(envValid, &parsed); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	rawSig, _ := base64.RawURLEncoding.DecodeString(parsed.Sig.Value)
	rawSig[0] ^= 0xFF
	parsed.Sig.Value = base64.RawURLEncoding.EncodeToString(rawSig)
	tamperedEnv, _ := json.Marshal(parsed)
	if _, _, err := ring.Verify(PurposeCommand, tamperedEnv, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered signature err=%v, want ErrInvalidSignature", err)
	}

	// 3) Tampered payload bytes -> ErrInvalidSignature.
	if err := json.Unmarshal(envValid, &parsed); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	tamperedPayload := append([]byte(nil), validJSON...)
	tamperedPayload[2] = 'X'
	parsed.PayloadB64 = base64.RawURLEncoding.EncodeToString(tamperedPayload)
	tamperedPayloadEnv, _ := json.Marshal(parsed)
	if _, _, err := ring.Verify(PurposeCommand, tamperedPayloadEnv, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered payload err=%v, want ErrInvalidSignature", err)
	}
}

func TestEnvelopeDomainSeparationSameKeyLowLevel(t *testing.T) {
	t.Parallel()

	kp := mustGenKey(t, "k1")
	payload := []byte(`{"v":1}`)
	sig, err := SignDetached(PurposePolicy, kp.priv, payload)
	if err != nil {
		t.Fatalf("SignDetached: %v", err)
	}
	if err := VerifyDetached(PurposePolicy, kp.pub, payload, sig); err != nil {
		t.Fatalf("VerifyDetached same purpose: %v", err)
	}
	if err := VerifyDetached(PurposeCommand, kp.pub, payload, sig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifyDetached wrong purpose err=%v, want ErrInvalidSignature", err)
	}
}

func TestKeyRingRotationOfflineOverlapAndEmergencyRevocation(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	root := mustGenKey(t, "root-1")
	cmdOld := mustGenKey(t, "cmd-2026-1")
	cmdNext := mustGenKey(t, "cmd-2027-1")
	attacker := mustGenKey(t, "attacker-1")

	ring, err := NewRing([]RootKey{{KID: root.kid, PublicKey: root.pub}})
	if err != nil {
		t.Fatalf("NewRing: %v", err)
	}

	// Manifest v1: cmdOld active for 1 year.
	m1Env, err := SignManifest(root.kid, root.priv, Manifest{
		Version:  1,
		IssuedAt: t0,
		Keys: []KeyEntry{
			mustKeyEntry(t, cmdOld, PurposeCommand, t0, t0.Add(365*24*time.Hour)),
		},
	})
	if err != nil {
		t.Fatalf("SignManifest v1: %v", err)
	}
	if _, err := ring.ApplyManifestEnvelope(m1Env, t0); err != nil {
		t.Fatalf("Apply v1: %v", err)
	}

	// Online operational key MUST NOT be able to rotate the key ring.
	mRoguePayload, _ := json.Marshal(Manifest{
		Version:  2,
		IssuedAt: t0.Add(time.Hour),
		Keys: []KeyEntry{
			mustKeyEntry(t, attacker, PurposeCommand, t0, t0.Add(365*24*time.Hour)),
		},
	})
	rogueEnv, err := Sign(PurposeKeyRing, cmdOld.kid, cmdOld.priv, mRoguePayload)
	if err != nil {
		t.Fatalf("Sign rogue manifest: %v", err)
	}
	if _, err := ring.ApplyManifestEnvelope(rogueEnv, t0.Add(time.Hour)); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("online key rotation err=%v, want ErrUnknownKey", err)
	}
	// Even if attacker spoofs root KID with cmdOld private key, signature fails.
	rogueSpoofedKID, _ := Sign(PurposeKeyRing, root.kid, cmdOld.priv, mRoguePayload)
	if _, err := ring.ApplyManifestEnvelope(rogueSpoofedKID, t0.Add(time.Hour)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("spoofed root KID err=%v, want ErrInvalidSignature", err)
	}

	// Phase 1 rotation (manifest v2): add cmdNext with >= 90-day overlap.
	overlapStart := t0.Add(270 * 24 * time.Hour)
	m2Env, err := SignManifest(root.kid, root.priv, Manifest{
		Version:  2,
		IssuedAt: overlapStart,
		Keys: []KeyEntry{
			mustKeyEntry(t, cmdOld, PurposeCommand, t0, t0.Add(365*24*time.Hour)),
			mustKeyEntry(t, cmdNext, PurposeCommand, overlapStart, overlapStart.Add(365*24*time.Hour)),
		},
	})
	if err != nil {
		t.Fatalf("SignManifest v2: %v", err)
	}
	// Simulate an offline laptop waking up 30 days later during overlap.
	tOverlap := overlapStart.Add(30 * 24 * time.Hour)
	if _, err := ring.ApplyManifestEnvelope(m2Env, tOverlap); err != nil {
		t.Fatalf("Apply v2: %v", err)
	}
	if ring.Version() != 2 || ring.KeyCount() != 2 {
		t.Fatalf("unexpected ring state: version=%d keys=%d", ring.Version(), ring.KeyCount())
	}

	// Both cmdOld and cmdNext verify during the overlap window.
	envOld, _ := Sign(PurposeCommand, cmdOld.kid, cmdOld.priv, []byte(`{"seq":1}`))
	envNext, _ := Sign(PurposeCommand, cmdNext.kid, cmdNext.priv, []byte(`{"seq":2}`))
	if _, _, err := ring.Verify(PurposeCommand, envOld, tOverlap); err != nil {
		t.Fatalf("cmdOld should verify in overlap: %v", err)
	}
	if _, _, err := ring.Verify(PurposeCommand, envNext, tOverlap); err != nil {
		t.Fatalf("cmdNext should verify in overlap: %v", err)
	}

	// Validity window bounds: before NotBefore and after NotAfter fail.
	if _, _, err := ring.Verify(PurposeCommand, envNext, overlapStart.Add(-time.Second)); !errors.Is(err, ErrKeyNotYetValid) {
		t.Fatalf("before NotBefore err=%v, want ErrKeyNotYetValid", err)
	}
	if _, _, err := ring.Verify(PurposeCommand, envOld, t0.Add(365*24*time.Hour+time.Second)); !errors.Is(err, ErrKeyExpired) {
		t.Fatalf("after NotAfter err=%v, want ErrKeyExpired", err)
	}

	// Emergency revocation (manifest v3): remove cmdOld immediately.
	m3Env, err := SignManifest(root.kid, root.priv, Manifest{
		Version:  3,
		IssuedAt: tOverlap,
		Keys: []KeyEntry{
			mustKeyEntry(t, cmdNext, PurposeCommand, overlapStart, overlapStart.Add(365*24*time.Hour)),
		},
	})
	if err != nil {
		t.Fatalf("SignManifest v3: %v", err)
	}
	if _, err := ring.ApplyManifestEnvelope(m3Env, tOverlap); err != nil {
		t.Fatalf("Apply v3: %v", err)
	}
	if _, _, err := ring.Verify(PurposeCommand, envOld, tOverlap); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("revoked cmdOld err=%v, want ErrUnknownKey", err)
	}
	if _, _, err := ring.Verify(PurposeCommand, envNext, tOverlap); err != nil {
		t.Fatalf("cmdNext after revocation: %v", err)
	}

	// Replay of older manifest v2 (which still trusted cmdOld) MUST fail.
	if _, err := ring.ApplyManifestEnvelope(m2Env, tOverlap); !errors.Is(err, ErrManifestReplay) {
		t.Fatalf("manifest replay err=%v, want ErrManifestReplay", err)
	}
}

func TestManifestValidationRejectsKeyReuseAndBadEntries(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	root := mustGenKey(t, "root-1")
	shared := mustGenKey(t, "shared-1")

	ring, err := NewRing([]RootKey{{KID: root.kid, PublicKey: root.pub}})
	if err != nil {
		t.Fatalf("NewRing: %v", err)
	}

	// Helper signs raw manifest bytes directly so we test ApplyManifestEnvelope's validation.
	signRaw := func(m Manifest) []byte {
		b, _ := json.Marshal(m)
		env, err := Sign(PurposeKeyRing, root.kid, root.priv, b)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		return env
	}

	// 1. Same public key reused for 2 purposes -> rejected.
	shared2 := keyPair{kid: "shared-2", pub: shared.pub, priv: shared.priv}
	envReuse := signRaw(Manifest{
		Version:  1,
		IssuedAt: now,
		Keys: []KeyEntry{
			mustKeyEntry(t, shared, PurposePolicy, now, now.Add(time.Hour)),
			mustKeyEntry(t, shared2, PurposeCommand, now, now.Add(time.Hour)),
		},
	})
	if _, err := ring.ApplyManifestEnvelope(envReuse, now); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("reused key err=%v, want ErrInvalidManifest", err)
	}

	// 2. Operational key trying to register PurposeKeyRing -> rejected.
	envKeyRingPurpose := signRaw(Manifest{
		Version:  1,
		IssuedAt: now,
		Keys: []KeyEntry{
			mustKeyEntry(t, shared, PurposeKeyRing, now, now.Add(time.Hour)),
		},
	})
	if _, err := ring.ApplyManifestEnvelope(envKeyRingPurpose, now); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("keyring purpose in manifest err=%v, want ErrInvalidManifest", err)
	}

	// 3. Operational key matching root public key -> rejected.
	rootAsOp := keyPair{kid: "op-root", pub: root.pub, priv: root.priv}
	envRootReuse := signRaw(Manifest{
		Version:  1,
		IssuedAt: now,
		Keys: []KeyEntry{
			mustKeyEntry(t, rootAsOp, PurposePolicy, now, now.Add(time.Hour)),
		},
	})
	if _, err := ring.ApplyManifestEnvelope(envRootReuse, now); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("root key reuse err=%v, want ErrInvalidManifest", err)
	}
}

func TestDecodeEnvelopeStrictnessAndLimits(t *testing.T) {
	t.Parallel()

	kp := mustGenKey(t, "cmd-1")
	validEnv, err := Sign(PurposeCommand, kp.kid, kp.priv, []byte(`{"ok":true}`))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	cases := []struct {
		name string
		raw  []byte
		want error
	}{
		{
			name: "oversized_envelope",
			raw:  bytes.Repeat([]byte{' '}, MaxEnvelopeBytes+1),
			want: ErrEnvelopeTooLarge,
		},
		{
			name: "duplicate_key",
			raw:  []byte(`{"payload_b64":"e30","payload_b64":"e30","sig":{"kid":"cmd-1","alg":"ed25519","value":"AAAA"}}`),
			want: ErrInvalidEnvelope,
		},
		{
			name: "unknown_field",
			raw:  []byte(`{"payload_b64":"e30","extra":1,"sig":{"kid":"cmd-1","alg":"ed25519","value":"AAAA"}}`),
			want: ErrInvalidEnvelope,
		},
		{
			name: "wrong_alg",
			raw:  []byte(`{"payload_b64":"e30","sig":{"kid":"cmd-1","alg":"none","value":"AAAA"}}`),
			want: ErrUnsupportedAlg,
		},
		{
			name: "invalid_kid_uppercase",
			raw:  []byte(`{"payload_b64":"e30","sig":{"kid":"CMD-1","alg":"ed25519","value":"AAAA"}}`),
			want: ErrInvalidKID,
		},
		{
			name: "padded_base64_rejected",
			raw:  []byte(`{"payload_b64":"e30=","sig":{"kid":"cmd-1","alg":"ed25519","value":"AAAA"}}`),
			want: ErrInvalidEnvelope,
		},
		{
			name: "trailing_json_rejected",
			raw:  append(append([]byte(nil), validEnv...), []byte(`{}`)...),
			want: ErrInvalidEnvelope,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := DecodeEnvelope(tc.raw); !errors.Is(err, tc.want) {
				t.Fatalf("DecodeEnvelope err=%v, want %v", err, tc.want)
			}
		})
	}

	// Oversized payload rejected on Sign.
	if _, err := Sign(PurposeCommand, kp.kid, kp.priv, bytes.Repeat([]byte{'a'}, MaxPayloadBytes+1)); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("oversized Sign err=%v, want ErrPayloadTooLarge", err)
	}
}

func FuzzDecodeAndVerifyEnvelope(f *testing.F) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rootPub, rootPriv, _ := ed25519.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x11}, 64)))
	cmdPub, cmdPriv, _ := ed25519.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x22}, 64)))
	cmdPubB64, _ := EncodePublicKey(cmdPub)

	ring, err := NewRing([]RootKey{{KID: "root-1", PublicKey: rootPub}})
	if err != nil {
		f.Fatalf("NewRing: %v", err)
	}
	mEnv, err := SignManifest("root-1", rootPriv, Manifest{
		Version:  1,
		IssuedAt: now,
		Keys: []KeyEntry{{
			KID:          "cmd-1",
			Purpose:      PurposeCommand,
			Alg:          AlgEd25519,
			PublicKeyB64: cmdPubB64,
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
		}},
	})
	if err != nil {
		f.Fatalf("SignManifest: %v", err)
	}
	if _, err := ring.ApplyManifestEnvelope(mEnv, now); err != nil {
		f.Fatalf("ApplyManifestEnvelope: %v", err)
	}

	validEnv, _ := Sign(PurposeCommand, "cmd-1", cmdPriv, []byte(`{"cmd":"guard.isolate_enable"}`))

	seeds := [][]byte{
		validEnv,
		mEnv,
		[]byte(`{}`),
		[]byte(`[]`),
		[]byte(`{"payload_b64":"e30","sig":{"kid":"cmd-1","alg":"ed25519","value":"abc"}}`),
		[]byte(`{"payload_b64":"e30","payload_b64":"e30","sig":{"kid":"cmd-1","alg":"ed25519","value":"abc"}}`),
		[]byte(`{"payload_b64":"","sig":{"kid":"../bad","alg":"ed25519","value":""}}`),
		[]byte(`not json`),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeEnvelope(data)
		_, _, _ = ring.Verify(PurposeCommand, data, now)
		_, _ = ring.ApplyManifestEnvelope(data, now)
	})
}
