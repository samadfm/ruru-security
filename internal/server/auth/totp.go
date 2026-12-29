// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6238 standard TOTP HMAC-SHA1 interoperability with authenticator apps.
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// TOTPPeriodSeconds is the standard 30-second RFC 6238 time step.
	TOTPPeriodSeconds = 30
	// TOTPDigits is the standard 6-digit authenticator code length.
	TOTPDigits = 6
	// TOTPSecretBytes provides 160 bits of entropy per RFC 4226 / RFC 6238.
	TOTPSecretBytes = 20
	// ActionStepUpTTL bounds single-use action-bound WebAuthn step-up challenges.
	ActionStepUpTTL = 60 * time.Second
	// TOTPCiphertextVersion1 is the current TOTP master-key sealing version.
	TOTPCiphertextVersion1 = 1
	// TOTPCiphertextPrefixV1 tags newly sealed TOTP ciphertexts for clean key rotation (A7).
	TOTPCiphertextPrefixV1 = "v1:"
)

var totpBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret creates a fresh 160-bit cryptographically random TOTP secret.
func GenerateTOTPSecret() ([]byte, string, error) {
	raw := make([]byte, TOTPSecretBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", fmt.Errorf("auth: generate TOTP secret: %w", err)
	}
	return raw, totpBase32.EncodeToString(raw), nil
}

// TOTPAAD builds the domain-separated AES-GCM AAD binding a sealed TOTP secret
// to one specific admin ID and key version (prevents cross-user ciphertext swaps, D.3).
func TOTPAAD(adminID string, keyVersion int) []byte {
	return []byte("ruru-totp-v1:" + adminID + ":v" + strconv.Itoa(keyVersion))
}

// TagTOTPCiphertext prefixes a sealed TOTP ciphertext with "v<version>:" so
// future master-key rotations can select the right key version cleanly (A7).
func TagTOTPCiphertext(keyVersion int, sealed []byte) []byte {
	prefix := "v" + strconv.Itoa(keyVersion) + ":"
	out := make([]byte, 0, len(prefix)+len(sealed))
	out = append(out, prefix...)
	out = append(out, sealed...)
	return out
}

// ParseTOTPCiphertext extracts the key version and raw sealed blob from a
// stored TOTP ciphertext. Legacy untagged blobs created before A7 default to
// version 1 so existing enrolled accounts never break on upgrade.
func ParseTOTPCiphertext(stored []byte) (keyVersion int, sealed []byte, tagged bool, err error) {
	if len(stored) == 0 {
		return 0, nil, false, ErrTOTPInvalid
	}
	// Check for ASCII "v<digits>:" prefix (e.g. "v1:").
	if stored[0] == 'v' {
		colon := -1
		maxScan := 8
		if len(stored) < maxScan {
			maxScan = len(stored)
		}
		for i := 1; i < maxScan; i++ {
			if stored[i] == ':' {
				colon = i
				break
			}
			if stored[i] < '0' || stored[i] > '9' {
				break
			}
		}
		if colon > 1 {
			ver, convErr := strconv.Atoi(string(stored[1:colon]))
			if convErr != nil || ver <= 0 || colon+1 >= len(stored) {
				return 0, nil, true, ErrTOTPInvalid
			}
			return ver, stored[colon+1:], true, nil
		}
	}
	// Legacy untagged v1 ciphertext.
	return TOTPCiphertextVersion1, stored, false, nil
}

// BuildOTPAuthURI constructs a standard otpauth://totp/ URI for QR/manual entry.
// Default issuer is "Ruru" (B-003) so authenticator apps show Ruru:email and the
// URI stays compact for QR scanning.
func BuildOTPAuthURI(issuer, email string, secret []byte) string {
	iss := strings.TrimSpace(issuer)
	if iss == "" {
		iss = "Ruru"
	}
	label := url.PathEscape(iss + ":" + email)
	q := url.Values{}
	q.Set("secret", totpBase32.EncodeToString(secret))
	q.Set("issuer", iss)
	q.Set("algorithm", "SHA1")
	q.Set("digits", strconv.Itoa(TOTPDigits))
	q.Set("period", strconv.Itoa(TOTPPeriodSeconds))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// ComputeTOTPCode calculates the 6-digit RFC 6238 code for secret at time step.
func ComputeTOTPCode(secret []byte, step int64) string {
	var msg [8]byte
	if step < 0 {
		step = 0
	}
	binary.BigEndian.PutUint64(msg[:], uint64(step)) // #nosec G115 -- non-negative step checked directly above.
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", binCode%1_000_000)
}

// VerifyTOTPCode verifies code against T-1, T, and T+1 time steps ONLY for
// steps strictly greater than lastStep (anti-replay inside skew window, D.2).
func VerifyTOTPCode(secret []byte, code string, now time.Time, lastStep int64) (int64, bool) {
	cleaned := strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(cleaned) != TOTPDigits || len(secret) == 0 {
		return 0, false
	}
	for i := 0; i < len(cleaned); i++ {
		if cleaned[i] < '0' || cleaned[i] > '9' {
			return 0, false
		}
	}
	curStep := now.UTC().Unix() / TOTPPeriodSeconds
	for delta := int64(-1); delta <= 1; delta++ {
		candidate := curStep + delta
		if candidate <= lastStep || candidate <= 0 {
			continue
		}
		expected := ComputeTOTPCode(secret, candidate)
		if subtle.ConstantTimeCompare([]byte(cleaned), []byte(expected)) == 1 {
			return candidate, true
		}
	}
	return 0, false
}

// DeriveActionStepUpChallenge computes the deterministic WebAuthn challenge
// bound strictly to (nonce, sessionID, actionType, canonicalTargetHash) D.1.
func DeriveActionStepUpChallenge(nonce []byte, sessionID, actionType, canonicalTarget string) []byte {
	targetHash := sha256.Sum256([]byte(strings.TrimSpace(canonicalTarget)))
	h := sha256.New()
	_, _ = h.Write([]byte("ruru-stepup-v1:"))
	_, _ = h.Write(nonce)
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(sessionID))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(strings.TrimSpace(actionType)))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write(targetHash[:])
	return h.Sum(nil)
}
