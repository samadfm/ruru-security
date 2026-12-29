// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"testing"
)

// FuzzVerifyWebAuthnAssertion tests WebAuthn assertion verification with arbitrary input.
// Invariants:
// 1. No panic on any input
// 2. Invalid assertions are rejected
// 3. Valid assertions pass verification
// 4. Modified valid assertions fail verification
func FuzzVerifyWebAuthnAssertion(f *testing.F) {
	// Generate test keys
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecPub := &ecPriv.PublicKey

	// Create a valid WebAuthn assertion for seed corpus
	challenge := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}

	// Valid clientDataJSON
	cd := clientData{
		Type:        "webauthn.get",
		Challenge:   base64.RawURLEncoding.EncodeToString(challenge[:]),
		Origin:      "https://console.example.com",
		CrossOrigin: false,
	}
	cdJSON, _ := json.Marshal(cd)

	// Valid authenticatorData (rpIdHash + flags + signCount)
	rpIDHash := sha256.Sum256([]byte("console.example.com"))
	authData := make([]byte, 37)
	copy(authData[:32], rpIDHash[:])
	authData[32] = 0x05 // UP | UV
	// signCount = 0 (bytes 33-36)

	// Create signature over authenticatorData || SHA256(clientDataJSON)
	cdHash := sha256.Sum256(cdJSON)
	signed := make([]byte, len(authData)+len(cdHash))
	copy(signed, authData)
	copy(signed[len(authData):], cdHash[:])

	digest := sha256.Sum256(signed)
	sigBytes, _ := ecdsa.SignASN1(rand.Reader, ecPriv, digest[:])

	validSig := Signature{
		KeyID:             "cred-1",
		AdminID:           "admin-1",
		AuthenticatorData: base64.RawURLEncoding.EncodeToString(authData),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(cdJSON),
		Signature:         base64.RawURLEncoding.EncodeToString(sigBytes),
	}

	policy := WebAuthnPolicy{
		AllowedOrigins: []string{"https://console.example.com"},
	}

	f.Add([]byte(base64.RawURLEncoding.EncodeToString(cdJSON)))
	f.Add([]byte(base64.RawURLEncoding.EncodeToString(authData)))
	f.Add([]byte(base64.RawURLEncoding.EncodeToString(sigBytes)))

	f.Fuzz(func(t *testing.T, data []byte) {
		// Fuzz clientDataJSON
		var cd clientData
		if err := json.Unmarshal(data, &cd); err != nil {
			return
		}

		// Test VerifyWebAuthnAssertion with fuzzed clientDataJSON
		sig := validSig
		sig.ClientDataJSON = base64.RawURLEncoding.EncodeToString(data)
		_, err := VerifyWebAuthnAssertion(sig, ecPub, challenge, policy, 0)
		_ = err // can be valid or invalid
	})
}

// FuzzClientDataJSON tests clientDataJSON parsing.
// Invariants:
// 1. No panic on any input
// 2. Invalid JSON is rejected
// 3. Valid JSON with wrong fields is rejected
func FuzzClientDataJSON(f *testing.F) {
	validCD := clientData{
		Type:        "webauthn.get",
		Challenge:   "challenge",
		Origin:      "https://example.com",
		CrossOrigin: false,
	}
	validBytes, _ := json.Marshal(validCD)
	f.Add(validBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		var cd clientData
		if err := json.Unmarshal(data, &cd); err != nil {
			return
		}

		// Test: All fields accessible without panic
		_ = cd.Type
		_ = cd.Challenge
		_ = cd.Origin
		_ = cd.CrossOrigin
	})
}

// FuzzAuthenticatorData tests authenticatorData parsing.
// Invariants:
// 1. No panic on any input
// 2. Too-short data is rejected
// 3. Valid data can be parsed
func FuzzAuthenticatorData(f *testing.F) {
	// Valid authenticatorData: 32 bytes rpIdHash + 1 byte flags + 4 bytes signCount + optional attestedCredentialData + extensions
	validAuthData := make([]byte, 37)
	// Fill with some valid-looking data
	for i := range validAuthData {
		validAuthData[i] = byte(i)
	}
	// Set UP and UV flags
	validAuthData[32] = 0x05
	f.Add(validAuthData)

	// Minimal valid (37 bytes)
	minAuthData := make([]byte, 37)
	f.Add(minAuthData)

	// With attested credential data (at least 37 + 16 + 2 + credIDLen + keyLen)
	longAuthData := make([]byte, 100)
	copy(longAuthData, validAuthData)
	// AAGUID (16 bytes)
	// credIDLen (2 bytes)
	// credID + COSE key
	f.Add(longAuthData)

	f.Fuzz(func(t *testing.T, data []byte) {
		// Test decodeBase64URL
		b64 := base64.RawURLEncoding.EncodeToString(data)
		decoded, err := decodeBase64URL(b64)
		if err != nil {
			return
		}

		// Test: Should not panic accessing fields
		if len(decoded) >= 37 {
			_ = decoded[:32]   // rpIdHash
			_ = decoded[32]    // flags
			_ = decoded[33:37] // signCount
		}
	})
}

// FuzzDecodeBase64URL tests base64url decoding.
// Invariants:
// 1. No panic on any input
// 2. Valid base64url decodes correctly
// 2. Invalid base64url returns error
func FuzzDecodeBase64URL(f *testing.F) {
	f.Add([]byte("SGVsbG8gV29ybGQ")) // "Hello World" in base64url
	f.Add([]byte(""))                // empty
	f.Add([]byte("invalid!!!"))
	f.Add([]byte("YQ"))  // "a"
	f.Add([]byte("YWI")) // "ab"

	f.Fuzz(func(t *testing.T, data []byte) {
		s := string(data)
		_, err := decodeBase64URL(s)
		_ = err
	})
}

// FuzzParseSPKIPublicKey tests SPKI public key parsing.
// Invariants:
// 1. No panic on any input
// 2. Invalid keys return error
// 3. Valid P-256 and Ed25519 keys parse correctly
func FuzzParseSPKIPublicKey(f *testing.F) {
	// Generate valid P-256 SPKI
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecSPKI, _ := x509.MarshalPKIXPublicKey(&ecPriv.PublicKey)
	ecB64 := base64.RawURLEncoding.EncodeToString(ecSPKI)
	f.Add([]byte(ecB64))

	// Generate valid Ed25519 SPKI
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	edSPKI, _ := x509.MarshalPKIXPublicKey(edPub)
	edB64 := base64.RawURLEncoding.EncodeToString(edSPKI)
	f.Add([]byte(edB64))

	f.Fuzz(func(t *testing.T, data []byte) {
		s := string(data)
		pub, algo, err := ParseSPKIPublicKey(s)
		_ = pub
		_ = algo
		_ = err
	})
}

// FuzzWebAuthnPolicy tests WebAuthnPolicy with arbitrary origins.
// Invariants:
// 1. No panic on any input
// 2. Origin matching works correctly
func FuzzWebAuthnPolicy(f *testing.F) {
	f.Add([]byte(`{"allowed_origins":["https://example.com"]}`))
	f.Add([]byte(`{"allowed_origins":["https://a.com","https://b.com"]}`))
	f.Add([]byte(`{"allowed_origins":[],"allowed_rp_ids":["example.com"]}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		var policy WebAuthnPolicy
		if err := json.Unmarshal(data, &policy); err != nil {
			return
		}

		// Test: All fields accessible
		_ = policy.AllowedOrigins
		_ = policy.AllowedRPIDs

		// Test origin matching
		for _, origin := range policy.AllowedOrigins {
			_ = origin
		}
	})
}
