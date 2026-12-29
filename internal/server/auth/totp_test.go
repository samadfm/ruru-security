// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/masterkey"
)

// TestStage2TOTPReplayCrossUserSwapStepUpAndCLIReset verifies EVERY mandatory
// test Section D:
//  1. TOTP replay inside the T-1..T+1 skew window is REFUSED.
//  2. Cross-user TOTP ciphertext swap FAILS AES-GCM AAD verification.
//  3. Action-bound WebAuthn step-up for isolate:devA is REFUSED for isolate:devB or reveal:devA.
//  4. Existing session cookie immediately gets 401 right after CLI ResetMFACLI.
func TestStage2TOTPReplayCrossUserSwapStepUpAndCLIReset(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 2, 8, 15, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	mk, err := masterkey.Generate()
	if err != nil {
		t.Fatalf("masterkey.Generate: %v", err)
	}
	defer mk.Zero()

	store := NewMemStore()
	audit := &recordingAudit{}
	svc, err := NewService(Config{
		RP:       rp,
		Store:    store,
		Audit:    audit,
		SealTOTP: mk.Seal,
		OpenTOTP: mk.Open,
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Create Owner with password + passkey.
	ownerKey := newTestPasskey(t, "owner-stepup-key")
	regID, regCh, err := svc.BeginPasskeyRegistration(ctx, "owner@msp.nz", "127.0.0.1:4000")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	owner, _, err := svc.CreateOwner(ctx, regID, "owner@msp.nz", "Sam Owner", "CorrectHorseBatteryStaple99!", ownerKey.register(t, regCh, rp, 0x45))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}

	// 1. Enroll TOTP for Owner with product issuer "Ruru" (B-003).
	b32Secret, uri, err := svc.BeginTOTPEnrollment(ctx, owner.ID, "")
	if err != nil || b32Secret == "" || uri == "" {
		t.Fatalf("BeginTOTPEnrollment failed: err=%v uri=%q", err, uri)
	}
	if !strings.HasPrefix(uri, "otpauth://totp/Ruru:owner@msp.nz?") || !strings.Contains(uri, "issuer=Ruru") {
		t.Fatalf("expected compact Ruru issuer otpauth URI, got %q", uri)
	}
	rawSecret, err := totpBase32.DecodeString(b32Secret)
	if err != nil {
		t.Fatalf("decode TOTP secret: %v", err)
	}
	step0 := now.Unix() / TOTPPeriodSeconds
	code0 := ComputeTOTPCode(rawSecret, step0)
	if err := svc.ConfirmTOTPEnrollment(ctx, owner.ID, code0); err != nil {
		t.Fatalf("ConfirmTOTPEnrollment: %v", err)
	}

	// Replaying the enrollment code inside the T-1..T+1 window MUST be refused!
	if _, _, err := svc.CompletePasswordTOTPLogin(ctx, "owner@msp.nz", "CorrectHorseBatteryStaple99!", code0, "127.0.0.1:4001"); !errors.Is(err, ErrTOTPInvalid) {
		t.Fatalf("TOTP replay at step0 expected ErrTOTPInvalid, got %v", err)
	}

	// Next valid step (T+1 inside skew window) succeeds, and immediate replay of that same code fails!
	code1 := ComputeTOTPCode(rawSecret, step0+1)
	rawCookie, sess, err := svc.CompletePasswordTOTPLogin(ctx, "owner@msp.nz", "CorrectHorseBatteryStaple99!", code1, "127.0.0.1:4002")
	if err != nil || rawCookie == "" {
		t.Fatalf("CompletePasswordTOTPLogin at step+1 failed: %v", err)
	}
	if _, _, err := svc.CompletePasswordTOTPLogin(ctx, "owner@msp.nz", "CorrectHorseBatteryStaple99!", code1, "127.0.0.1:4003"); !errors.Is(err, ErrTOTPInvalid) {
		t.Fatalf("TOTP replay at step+1 expected ErrTOTPInvalid, got %v", err)
	}

	// 2. Stored TOTP ciphertext carries the "v1:" key-version tag (A7), AND
	// cross-user ciphertext swap MUST fail AES-GCM AAD verification!
	storedOwner, _ := store.GetAdminByID(ctx, owner.ID)
	if !strings.HasPrefix(string(storedOwner.TOTPSecretEnc), TOTPCiphertextPrefixV1) {
		t.Fatalf("expected stored TOTP ciphertext to start with %q, got %x", TOTPCiphertextPrefixV1, storedOwner.TOTPSecretEnc[:min(8, len(storedOwner.TOTPSecretEnc))])
	}
	ver, rawSealed, tagged, parseErr := ParseTOTPCiphertext(storedOwner.TOTPSecretEnc)
	if parseErr != nil || !tagged || ver != TOTPCiphertextVersion1 {
		t.Fatalf("ParseTOTPCiphertext = (ver=%d, tagged=%v, err=%v)", ver, tagged, parseErr)
	}
	otherAdminID := "99999999-9999-4999-8999-999999999999"
	if _, err := mk.Open(TOTPAAD(otherAdminID, 1), rawSealed); err == nil {
		t.Fatal("SECURITY FAILURE: cross-user TOTP ciphertext unsealed under wrong adminID AAD!")
	}

	// 3. Action-bound WebAuthn step-up: minted for isolate:devA MUST be refused for isolate:devB and reveal:devA!
	suID1, suCh1, err := svc.BeginActionStepUp(ctx, owner.ID, sess.ID, "isolate", "devA")
	if err != nil {
		t.Fatalf("BeginActionStepUp 1: %v", err)
	}
	assertionDevA := ownerKey.assert(t, suCh1, rp)
	if err := svc.VerifyActionStepUp(ctx, suID1, owner.ID, sess.ID, "isolate", "devB", assertionDevA); !errors.Is(err, ErrStepUpMismatch) {
		t.Fatalf("step-up for devA accepted on devB! err=%v", err)
	}

	suID2, suCh2, err := svc.BeginActionStepUp(ctx, owner.ID, sess.ID, "isolate", "devA")
	if err != nil {
		t.Fatalf("BeginActionStepUp 2: %v", err)
	}
	assertionDevA2 := ownerKey.assert(t, suCh2, rp)
	if err := svc.VerifyActionStepUp(ctx, suID2, owner.ID, sess.ID, "reveal", "devA", assertionDevA2); !errors.Is(err, ErrStepUpMismatch) {
		t.Fatalf("step-up for isolate accepted on reveal! err=%v", err)
	}

	// Exact matching action + target succeeds, and replaying the same stepUpID fails!
	suID3, suCh3, err := svc.BeginActionStepUp(ctx, owner.ID, sess.ID, "isolate", "devA")
	if err != nil {
		t.Fatalf("BeginActionStepUp 3: %v", err)
	}
	assertionDevA3 := ownerKey.assert(t, suCh3, rp)
	if err := svc.VerifyActionStepUp(ctx, suID3, owner.ID, sess.ID, "isolate", "devA", assertionDevA3); err != nil {
		t.Fatalf("matching action-bound step-up failed: %v", err)
	}
	if err := svc.VerifyActionStepUp(ctx, suID3, owner.ID, sess.ID, "isolate", "devA", assertionDevA3); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("replayed step-up should fail with ErrInvalidChallenge, got %v", err)
	}

	// 4. Local CLI ResetMFACLI kills existing session cookie immediately (401) and records audit event with OS user!
	if _, _, err := svc.AuthenticateSession(ctx, rawCookie); err != nil {
		t.Fatalf("expected active session before CLI reset: %v", err)
	}
	if err := svc.ResetMFACLI(ctx, "owner@msp.nz", "NT AUTHORITY\\SYSTEM"); err != nil {
		t.Fatalf("ResetMFACLI: %v", err)
	}
	if _, _, err := svc.AuthenticateSession(ctx, rawCookie); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("existing cookie MUST fail immediately after reset-mfa, got %v", err)
	}
	// wrong password on an account in MustReenrolMFA MUST NOT leak
	// ErrMustReenrolMFA; it must return generic ErrInvalidCredentials!
	if _, _, err := svc.CompletePasswordTOTPLogin(ctx, "owner@msp.nz", "WrongPasswordAttempt99!", code1, "127.0.0.1:4004"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password during MustReenrolMFA leaked state: got %v, want ErrInvalidCredentials", err)
	}
	if _, _, err := svc.CompletePasswordTOTPLogin(ctx, "owner@msp.nz", "CorrectHorseBatteryStaple99!", code1, "127.0.0.1:4005"); !errors.Is(err, ErrMustReenrolMFA) {
		t.Fatalf("correct password during MustReenrolMFA expected ErrMustReenrolMFA, got %v", err)
	}
	foundAudit := false
	for _, ev := range audit.events {
		if ev.Action == "auth.cli_reset_mfa" && ev.Email == "owner@msp.nz" {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatalf("expected auth.cli_reset_mfa audit event, got %+v", audit.events)
	}
}

// FuzzBuildOTPAuthURI verifies otpauth URI construction never panics, always
// produces a well-formed otpauth://totp/ URI with required RFC 6238 query
// parameters, and never allows CR/LF injection.
func FuzzBuildOTPAuthURI(f *testing.F) {
	f.Add("Ruru", "sam@home.nz", []byte("12345678901234567890"))
	f.Add("", "user+tag@example.co.nz", []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9})
	f.Add("Issuer\r\nInject", "a@b.c?evil=1&issuer=Fake", []byte("secret-bytes"))

	f.Fuzz(func(t *testing.T, issuer, email string, secret []byte) {
		uri := BuildOTPAuthURI(issuer, email, secret)
		if !strings.HasPrefix(uri, "otpauth://totp/") {
			t.Fatalf("unexpected URI prefix: %q", uri)
		}
		if strings.ContainsAny(uri, "\r\n") {
			t.Fatalf("CR/LF leaked into otpauth URI: %q", uri)
		}
		if !strings.Contains(uri, "algorithm=SHA1") || !strings.Contains(uri, "digits=6") || !strings.Contains(uri, "period=30") {
			t.Fatalf("missing required TOTP query params in %q", uri)
		}
	})
}

// TestA7TOTPCiphertextVersionTagAndLegacyCompat verifies A7:
//   - Newly enrolled TOTP secrets are stored with the "v1:" prefix.
//   - Legacy untagged v1 ciphertexts continue to authenticate cleanly on upgrade.
//   - Unknown future version tags (e.g. "v2:") are strictly rejected.
func TestA7TOTPCiphertextVersionTagAndLegacyCompat(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 2, 16, 0, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	mk, err := masterkey.Generate()
	if err != nil {
		t.Fatalf("masterkey.Generate: %v", err)
	}
	defer mk.Zero()

	store := NewMemStore()
	svc, err := NewService(Config{
		RP:       rp,
		Store:    store,
		SealTOTP: mk.Seal,
		OpenTOTP: mk.Open,
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	key := newTestPasskey(t, "a7-totp-owner")
	regID, regCh, _ := svc.BeginPasskeyRegistration(ctx, "a7@ruru.nz", "127.0.0.1:4100")
	owner, _, err := svc.CreateOwner(ctx, regID, "a7@ruru.nz", "Owner", "StrongA7TestPassword2026!", key.register(t, regCh, rp, 0x45))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}

	// Simulate legacy pre-A7 untagged sealed TOTP secret in DB.
	rawSecret, _, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	legacySealed, err := mk.Seal(TOTPAAD(owner.ID, 1), rawSecret)
	if err != nil {
		t.Fatalf("mk.Seal: %v", err)
	}
	if err := store.SetAdminTOTP(ctx, owner.ID, legacySealed, 0); err != nil {
		t.Fatalf("SetAdminTOTP legacy: %v", err)
	}
	code0 := ComputeTOTPCode(rawSecret, now.Unix()/TOTPPeriodSeconds)
	if _, _, err := svc.CompletePasswordTOTPLogin(ctx, owner.Email, "StrongA7TestPassword2026!", code0, "127.0.0.1:4101"); err != nil {
		t.Fatalf("legacy untagged TOTP login failed: %v", err)
	}

	// Unknown future key version tag ("v2:") MUST be rejected cleanly.
	now = now.Add(35 * time.Second)
	futureTagged := TagTOTPCiphertext(2, legacySealed)
	if err := store.SetAdminTOTP(ctx, owner.ID, futureTagged, 0); err != nil {
		t.Fatalf("SetAdminTOTP v2: %v", err)
	}
	code1 := ComputeTOTPCode(rawSecret, now.Unix()/TOTPPeriodSeconds)
	if _, _, err := svc.CompletePasswordTOTPLogin(ctx, owner.Email, "StrongA7TestPassword2026!", code1, "127.0.0.1:4102"); !errors.Is(err, ErrTOTPInvalid) {
		t.Fatalf("v2 TOTP ciphertext expected ErrTOTPInvalid, got %v", err)
	}
}
