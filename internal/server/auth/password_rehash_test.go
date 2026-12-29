// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"context"
	"encoding/base32"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/masterkey"
)

// TestB011LegacyPasswordRehashWithPepperOnNextSignIn proves B-011:
//  1. A failed MFA attempt (right password + wrong TOTP or wrong passkey) does
//     NOT prematurely rehash or mutate the stored legacy password hash.
//  2. A successful Password+TOTP sign-in transparently upgrades a legacy
//     unpeppered hash ($argon2id$...) to a peppered hash (ruru-p1$$argon2id$...)
//     and emits the auth.password_rehashed_peppered audit event.
//  3. The upgraded hash cannot verify without the server pepper, and subsequent
//     sign-ins with it succeed without triggering another rehash.
//  4. A successful Password+Passkey sign-in ALSO transparently upgrades a
//     legacy unpeppered hash to ruru-p1$.
func TestB011LegacyPasswordRehashWithPepperOnNextSignIn(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 2, 16, 15, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	mk, err := masterkey.Generate()
	if err != nil {
		t.Fatalf("masterkey.Generate: %v", err)
	}
	defer mk.Zero()

	store := NewMemStore()
	audit := &recordingAudit{}
	pepper := mk.DeriveSubkey("ruru-password-pepper-v1")
	svc, err := NewService(Config{
		RP:             rp,
		Store:          store,
		Audit:          audit,
		SealTOTP:       mk.Seal,
		OpenTOTP:       mk.Open,
		PasswordPepper: pepper,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ownerKey := newTestPasskey(t, "b011-owner")
	regID, regCh, _ := svc.BeginPasskeyRegistration(ctx, "b011@ruru.nz", "127.0.0.1:4300")
	owner, _, err := svc.CreateOwner(ctx, regID, "b011@ruru.nz", "Owner", "", ownerKey.register(t, regCh, rp, 0x45))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}

	// Enroll TOTP.
	b32Secret, _, err := svc.BeginTOTPEnrollment(ctx, owner.ID, "Ruru")
	if err != nil {
		t.Fatalf("BeginTOTPEnrollment: %v", err)
	}
	rawSecret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(b32Secret)
	if err := svc.ConfirmTOTPEnrollment(ctx, owner.ID, ComputeTOTPCode(rawSecret, now.Unix()/TOTPPeriodSeconds)); err != nil {
		t.Fatalf("ConfirmTOTPEnrollment: %v", err)
	}

	// Seed a legacy pre-pepper unpeppered Argon2id hash in the database.
	legacyPW := "LegacyAucklandPassword2026!"
	legacyHash, err := ValidateAndHashPassword(legacyPW, nil)
	if err != nil || strings.HasPrefix(legacyHash, PasswordPepperPrefix) {
		t.Fatalf("expected unpeppered legacy hash, got %q err=%v", legacyHash, err)
	}
	if err := store.SetAdminPasswordHash(ctx, owner.ID, legacyHash); err != nil {
		t.Fatalf("SetAdminPasswordHash: %v", err)
	}

	// 1. Right password + WRONG TOTP code MUST NOT rehash the stored legacy hash.
	now = now.Add(35 * time.Second)
	if _, _, err := svc.CompletePasswordTOTPLogin(ctx, owner.Email, legacyPW, "000000", "127.0.0.1:4301"); err == nil {
		t.Fatal("expected wrong TOTP code to fail")
	}
	afterBadTOTP, _ := store.GetAdminByID(ctx, owner.ID)
	if afterBadTOTP.PasswordHash != legacyHash {
		t.Fatalf("legacy hash was mutated before TOTP MFA succeeded! got %q", afterBadTOTP.PasswordHash)
	}

	// 2. Right password + VALID TOTP code succeeds AND upgrades hash to ruru-p1$.
	goodCode := ComputeTOTPCode(rawSecret, now.Unix()/TOTPPeriodSeconds)
	if _, _, err := svc.CompletePasswordTOTPLogin(ctx, owner.Email, legacyPW, goodCode, "127.0.0.1:4302"); err != nil {
		t.Fatalf("legacy password+TOTP sign-in failed: %v", err)
	}
	upgradedAdm, _ := store.GetAdminByID(ctx, owner.ID)
	if !strings.HasPrefix(upgradedAdm.PasswordHash, PasswordPepperPrefix) {
		t.Fatalf("expected hash upgraded to %s, got %q", PasswordPepperPrefix, upgradedAdm.PasswordHash)
	}
	if ok, _ := VerifyPassword(legacyPW, upgradedAdm.PasswordHash); ok {
		t.Fatal("upgraded peppered hash must NOT verify without pepper")
	}
	rehashAuditCount := func() int {
		n := 0
		for _, ev := range audit.events {
			if ev.Action == "auth.password_rehashed_peppered" {
				n++
			}
		}
		return n
	}
	if rehashAuditCount() != 1 {
		t.Fatalf("expected 1 rehash audit event, got %d", rehashAuditCount())
	}

	// 3. Subsequent sign-in with upgraded peppered hash succeeds and does NOT rehash again.
	upgradedHash := upgradedAdm.PasswordHash
	now = now.Add(35 * time.Second)
	code2 := ComputeTOTPCode(rawSecret, now.Unix()/TOTPPeriodSeconds)
	if _, _, err := svc.CompletePasswordTOTPLogin(ctx, owner.Email, legacyPW, code2, "127.0.0.1:4303"); err != nil {
		t.Fatalf("second sign-in with peppered hash failed: %v", err)
	}
	stillSame, _ := store.GetAdminByID(ctx, owner.ID)
	if stillSame.PasswordHash != upgradedHash || rehashAuditCount() != 1 {
		t.Fatalf("already-peppered hash unexpectedly rehashed again (count=%d)", rehashAuditCount())
	}

	// 4. Passkey login with legacy unpeppered hash: wrong passkey does NOT rehash; valid passkey DOES rehash.
	if err := store.SetAdminPasswordHash(ctx, owner.ID, legacyHash); err != nil {
		t.Fatalf("reset legacy hash: %v", err)
	}
	otherKey := newTestPasskey(t, "b011-wrong-key")
	lID1, lCh1, _ := svc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4304")
	if _, _, err := svc.CompletePasskeyLogin(ctx, lID1, owner.Email, legacyPW, otherKey.assert(t, lCh1, rp), "127.0.0.1:4304"); err == nil {
		t.Fatal("expected unknown passkey to fail")
	}
	if admCheck, _ := store.GetAdminByID(ctx, owner.ID); admCheck.PasswordHash != legacyHash {
		t.Fatal("legacy hash mutated on failed passkey login")
	}

	lID2, lCh2, _ := svc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4305")
	if _, _, err := svc.CompletePasskeyLogin(ctx, lID2, owner.Email, legacyPW, ownerKey.assert(t, lCh2, rp), "127.0.0.1:4305"); err != nil {
		t.Fatalf("passkey login with legacy password failed: %v", err)
	}
	if admAfterPK, _ := store.GetAdminByID(ctx, owner.ID); !strings.HasPrefix(admAfterPK.PasswordHash, PasswordPepperPrefix) {
		t.Fatalf("expected passkey login to upgrade legacy hash to %s, got %q", PasswordPepperPrefix, admAfterPK.PasswordHash)
	}
}
