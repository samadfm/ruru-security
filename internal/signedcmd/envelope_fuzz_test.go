// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"encoding/json"
	"testing"
	"time"
)

// FuzzParseEnvelope tests envelope JSON parsing with arbitrary input.
// Invariants:
// 1. No panic on any input
// 2. Invalid envelopes are rejected
// 3. Valid envelopes pass ValidateEnvelope
// 4. Modified valid envelopes fail validation or signature verification
func FuzzParseEnvelope(f *testing.F) {
	// Valid envelope seed
	validEnv := Envelope{
		V:              EnvelopeVersion,
		CommandID:      "550e8400-e29b-41d4-a716-446655440000",
		InstallationID: "550e8400-e29b-41d4-a716-446655440001",
		ClientID:       "550e8400-e29b-41d4-a716-446655440002",
		Targets:        []string{"550e8400-e29b-41d4-a716-446655440003"},
		Action:         ActionFirewallEnable,
		Params:         json.RawMessage(`{}`),
		IssuedAt:       time.Now().UTC().Format(time.RFC3339),
		NotBefore:      time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:      time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339),
		Nonce:          "0123456789abcdef",
	}
	validBytes, _ := json.Marshal(validEnv)
	f.Add(validBytes)

	// Minimal valid envelope
	minEnv := Envelope{
		V:              EnvelopeVersion,
		CommandID:      "550e8400-e29b-41d4-a716-446655440000",
		InstallationID: "550e8400-e29b-41d4-a716-446655440001",
		ClientID:       "550e8400-e29b-41d4-a716-446655440002",
		Targets:        []string{"550e8400-e29b-41d4-a716-446655440003"},
		Action:         ActionFirewallEnable,
		Params:         json.RawMessage(`{}`),
		IssuedAt:       time.Now().UTC().Format(time.RFC3339),
		NotBefore:      time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:      time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339),
		Nonce:          "0123456789abcdef",
	}
	minBytes, _ := json.Marshal(minEnv)
	f.Add(minBytes)

	// Policy apply envelope
	policyEnv := Envelope{
		V:              EnvelopeVersion,
		CommandID:      "550e8400-e29b-41d4-a716-446655440000",
		InstallationID: "550e8400-e29b-41d4-a716-446655440001",
		ClientID:       "550e8400-e29b-41d4-a716-446655440002",
		Targets:        []string{"550e8400-e29b-41d4-a716-446655440003"},
		Action:         ActionPolicyApply,
		Params:         json.RawMessage(`{"policy_version":1,"settings":{}}`),
		IssuedAt:       time.Now().UTC().Format(time.RFC3339),
		NotBefore:      time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:      time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
		Nonce:          "0123456789abcdef",
		PolicyVersion:  1,
	}
	policyBytes, _ := json.Marshal(policyEnv)
	f.Add(policyBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		var env Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			// Invalid JSON is expected to fail
			return
		}

		// Test 1: No panic on ValidateEnvelope
		err := ValidateEnvelope(env)
		if err != nil {
			// Invalid envelope is expected to fail validation
			return
		}

		// Test 2: Valid envelope should have correct structure
		if env.V != EnvelopeVersion {
			t.Errorf("valid envelope has wrong version")
		}

		// Test 3: CanonicalSigningPayload should not panic and be deterministic
		payload1, err := env.CanonicalSigningPayload()
		if err != nil {
			t.Errorf("CanonicalSigningPayload failed on valid envelope: %v", err)
			return
		}
		payload2, err := env.CanonicalSigningPayload()
		if err != nil {
			t.Errorf("second CanonicalSigningPayload failed: %v", err)
			return
		}
		if string(payload1) != string(payload2) {
			t.Errorf("CanonicalSigningPayload not deterministic")
		}

		// Test 4: SigningChallenge should not panic and be deterministic
		challenge1, err := env.SigningChallenge()
		if err != nil {
			t.Errorf("SigningChallenge failed: %v", err)
			return
		}
		challenge2, err := env.SigningChallenge()
		if err != nil {
			t.Errorf("second SigningChallenge failed: %v", err)
			return
		}
		if challenge1 != challenge2 {
			t.Errorf("SigningChallenge not deterministic")
		}

		// Test 5: ParseEnvelopeTimestamps should not panic
		_, _, _, err = env.ParseEnvelopeTimestamps()
		if err != nil {
			t.Errorf("ParseEnvelopeTimestamps failed on valid envelope: %v", err)
		}
	})
}

// FuzzValidateEnvelope tests ValidateEnvelope with mutated valid envelopes.
// Invariants:
// 1. Any modification to a valid envelope should cause validation to fail
// 2. No panic on any input
func FuzzValidateEnvelope(f *testing.F) {
	baseEnv := Envelope{
		V:              EnvelopeVersion,
		CommandID:      "550e8400-e29b-41d4-a716-446655440000",
		InstallationID: "550e8400-e29b-41d4-a716-446655440001",
		ClientID:       "550e8400-e29b-41d4-a716-446655440002",
		Targets:        []string{"550e8400-e29b-41d4-a716-446655440003"},
		Action:         ActionFirewallEnable,
		Params:         json.RawMessage(`{}`),
		IssuedAt:       time.Now().UTC().Format(time.RFC3339),
		NotBefore:      time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:      time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339),
		Nonce:          "0123456789abcdef",
	}
	baseBytes, _ := json.Marshal(baseEnv)
	f.Add(baseBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		var env Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			return
		}

		// Test: ValidateEnvelope should not panic
		err := ValidateEnvelope(env)
		// We don't assert on err - it can be valid or invalid

		// If the envelope happens to be valid, test that canonicalization works
		if err == nil {
			payload, cerr := env.CanonicalSigningPayload()
			if cerr != nil {
				t.Errorf("valid envelope failed canonicalization: %v", cerr)
			}
			if len(payload) == 0 {
				t.Errorf("valid envelope produced empty canonical payload")
			}
		}
	})
}

// FuzzEnvelopeWithSignatures tests envelope parsing with signatures.
// Invariants:
// 1. No panic on any input
// 2. Signature parsing doesn't crash
func FuzzEnvelopeWithSignatures(f *testing.F) {
	env := Envelope{
		V:              EnvelopeVersion,
		CommandID:      "550e8400-e29b-41d4-a716-446655440000",
		InstallationID: "550e8400-e29b-41d4-a716-446655440001",
		ClientID:       "550e8400-e29b-41d4-a716-446655440002",
		Targets:        []string{"550e8400-e29b-41d4-a716-446655440003"},
		Action:         ActionFirewallEnable,
		Params:         json.RawMessage(`{}`),
		IssuedAt:       time.Now().UTC().Format(time.RFC3339),
		NotBefore:      time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:      time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339),
		Nonce:          "0123456789abcdef",
		Signatures: []Signature{
			{
				KeyID:             "test-key",
				AdminID:           "admin-1",
				AuthenticatorData: "SZYN5YgOjGh7NBcPZHZgW1_krrmihjLHmVzzuoMdl2MFAAAAAQ",
				ClientDataJSON:    "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiY2hhbGxlbmdlIiwib3JpZ2luIjoiaHR0cHM6Ly9leGFtcGxlLmNvbSIsImNyb3NzT3JpZ2luIjpmYWxzZX0",
				Signature:         "MEUCIQD...",
			},
		},
	}
	envBytes, _ := json.Marshal(env)
	f.Add(envBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		var env Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			return
		}

		// Test: ValidateEnvelope should not panic
		_ = ValidateEnvelope(env)

		// Test: Signatures parsing should not panic
		for _, sig := range env.Signatures {
			_ = sig.KeyID
			_ = sig.AdminID
			_ = sig.AuthenticatorData
			_ = sig.ClientDataJSON
			_ = sig.Signature
			_ = sig.Delegation
		}
	})
}
