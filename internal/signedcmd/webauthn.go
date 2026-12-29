// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const (
	webAuthnFlagUP = 0x01 // User Present
	webAuthnFlagUV = 0x04 // User Verified
)

// WebAuthnPolicy defines the pinned RP origins and RP IDs trusted by the agent
// when verifying WebAuthn command or delegation assertions (B-017 R2.2).
type WebAuthnPolicy struct {
	AllowedOrigins []string
	AllowedRPIDs   []string // Optional; if empty, derived from AllowedOrigins hostnames
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin,omitempty"`
}

// ParseSPKIPublicKey decodes a base64url-encoded PKIX SPKI public key,
// accepting only P-256 ECDSA (ES256) or Ed25519 keys.
func ParseSPKIPublicKey(spkiB64 string) (crypto.PublicKey, string, error) {
	der, err := decodeBase64URL(spkiB64)
	if err != nil {
		return nil, "", fmt.Errorf("webauthn: decode public key SPKI: %w", err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, "", fmt.Errorf("webauthn: parse SPKI: %w", err)
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return nil, "", errors.New("webauthn: only P-256 ECDSA is supported")
		}
		return k, "ES256", nil
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return nil, "", errors.New("webauthn: invalid Ed25519 key size")
		}
		return k, "Ed25519", nil
	default:
		return nil, "", fmt.Errorf("webauthn: unsupported public key type %T", pub)
	}
}

// VerifyWebAuthnAssertion verifies a WebAuthn assertion (R2.2) in pure Go:
//   - clientDataJSON type == "webauthn.get", crossOrigin == false
//   - challenge == base64url(expectedChallenge)
//   - origin in policy.AllowedOrigins
//   - authenticatorData rpIdHash matches an allowed RP ID
//   - UP and UV flags both set
//   - signCount monotonic (never decreases; strictly increases when non-zero)
//   - ES256 or Ed25519 signature valid over authenticatorData || SHA256(clientDataJSON)
func VerifyWebAuthnAssertion(sig Signature, pub crypto.PublicKey, expectedChallenge [32]byte, policy WebAuthnPolicy, prevSignCount uint32) (uint32, error) {
	if len(policy.AllowedOrigins) == 0 {
		return 0, errors.New("webauthn: no pinned origins configured")
	}
	// Enforce maximum input lengths before decoding
	const (
		maxAuthDataB64       = 4096
		maxClientDataB64     = 4096
		maxSignatureB64      = 4096
		maxAuthDataDecoded   = 1024
		maxClientDataDecoded = 2048
		maxSignatureDecoded  = 128
	)
	if len(sig.AuthenticatorData) > maxAuthDataB64 {
		return 0, errors.New("webauthn: authenticator_data too long")
	}
	if len(sig.ClientDataJSON) > maxClientDataB64 {
		return 0, errors.New("webauthn: client_data_json too long")
	}
	if len(sig.Signature) > maxSignatureB64 {
		return 0, errors.New("webauthn: signature too long")
	}
	authData, err := decodeBase64URL(sig.AuthenticatorData)
	if err != nil {
		return 0, fmt.Errorf("webauthn: decode authenticator_data: %w", err)
	}
	if len(authData) < 37 || len(authData) > maxAuthDataDecoded {
		return 0, errors.New("webauthn: authenticator_data length out of bounds")
	}
	cdRaw, err := decodeBase64URL(sig.ClientDataJSON)
	if err != nil {
		return 0, fmt.Errorf("webauthn: decode client_data_json: %w", err)
	}
	if len(cdRaw) > maxClientDataDecoded {
		return 0, errors.New("webauthn: client_data_json too long after decode")
	}
	sigBytes, err := decodeBase64URL(sig.Signature)
	if err != nil {
		return 0, fmt.Errorf("webauthn: decode signature: %w", err)
	}
	if len(sigBytes) > maxSignatureDecoded {
		return 0, errors.New("webauthn: signature too long after decode")
	}

	var cd clientData
	if err := json.Unmarshal(cdRaw, &cd); err != nil {
		return 0, fmt.Errorf("webauthn: parse client_data_json: %w", err)
	}
	if cd.Type != "webauthn.get" {
		return 0, fmt.Errorf("webauthn: unexpected type %q", cd.Type)
	}
	if cd.CrossOrigin {
		return 0, errors.New("webauthn: crossOrigin assertion refused")
	}
	wantChallenge := base64.RawURLEncoding.EncodeToString(expectedChallenge[:])
	if subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(wantChallenge)) != 1 {
		return 0, errors.New("webauthn: challenge mismatch")
	}
	originOK := false
	for _, o := range policy.AllowedOrigins {
		if cd.Origin == o {
			originOK = true
			break
		}
	}
	if !originOK {
		return 0, fmt.Errorf("webauthn: origin %q is not in pinned installation origins", cd.Origin)
	}

	rpIDs := policy.AllowedRPIDs
	if len(rpIDs) == 0 {
		for _, o := range policy.AllowedOrigins {
			if u, perr := url.Parse(o); perr == nil && u.Hostname() != "" {
				rpIDs = append(rpIDs, strings.ToLower(u.Hostname()))
			}
		}
	}
	rpHashOK := false
	for _, rpID := range rpIDs {
		h := sha256.Sum256([]byte(rpID))
		if subtle.ConstantTimeCompare(authData[:32], h[:]) == 1 {
			rpHashOK = true
			break
		}
	}
	if !rpHashOK {
		return 0, errors.New("webauthn: rpIdHash mismatch")
	}

	flags := authData[32]
	if (flags&webAuthnFlagUP) == 0 || (flags&webAuthnFlagUV) == 0 {
		return 0, errors.New("webauthn: UP and UV flags must both be set")
	}

	signCount := binary.BigEndian.Uint32(authData[33:37])
	if prevSignCount > 0 && signCount <= prevSignCount {
		return 0, fmt.Errorf("webauthn: signCount rollback (%d <= %d)", signCount, prevSignCount)
	}

	cdHash := sha256.Sum256(cdRaw)
	signed := make([]byte, len(authData)+len(cdHash))
	copy(signed, authData)
	copy(signed[len(authData):], cdHash[:])

	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return 0, errors.New("webauthn: unsupported ECDSA curve")
		}
		digest := sha256.Sum256(signed)
		if !ecdsa.VerifyASN1(k, digest[:], sigBytes) {
			return 0, errors.New("webauthn: invalid ES256 signature")
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(k, signed, sigBytes) {
			return 0, errors.New("webauthn: invalid Ed25519 signature")
		}
	default:
		return 0, fmt.Errorf("webauthn: unsupported public key type %T", pub)
	}

	return signCount, nil
}

func decodeBase64URL(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty base64url value")
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}
