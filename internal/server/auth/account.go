// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/ruru-security/ruru/internal/approval"
)

// ErrLastCredential is returned when an admin attempts to remove their final
// remaining MFA credential (passkey or TOTP), preventing account lockout (B-001).
var ErrLastCredential = errors.New("auth: cannot remove your last remaining sign-in credential")

// PasskeySummary describes a registered WebAuthn passkey safely for My Account UI.
type PasskeySummary struct {
	CredentialID string `json:"credential_id"` // URL-safe base64
	IDPrefix     string `json:"id_prefix"`
	Algorithm    string `json:"algorithm"`
}

// AccountSecuritySummary describes the signed-in admin's credentials for My Account (B-001).
type AccountSecuritySummary struct {
	AdminID                string           `json:"admin_id"`
	Email                  string           `json:"email"`
	DisplayName            string           `json:"display_name"`
	Role                   Role             `json:"role"`
	HasPassword            bool             `json:"has_password"`
	PasswordPeppered       bool             `json:"password_peppered"`
	TOTPEnabled            bool             `json:"totp_enabled"`
	Passkeys               []PasskeySummary `json:"passkeys"`
	TotalMFAFactors        int              `json:"total_mfa_factors"`
	CanRemovePasskey       bool             `json:"can_remove_passkey"`
	CanDisableTOTP         bool             `json:"can_disable_totp"`
	RecoveryCodesRemaining int              `json:"recovery_codes_remaining"`
	IsOwner                bool             `json:"is_owner"`
}

func formatCOSEAlg(alg int) string {
	switch alg {
	case approval.AlgES256:
		return "ES256 (P-256)"
	case approval.AlgEdDSA:
		return "EdDSA (Ed25519)"
	case -257:
		return "RS256 (RSA)"
	default:
		return fmt.Sprintf("COSE(%d)", alg)
	}
}

func (s *Service) hashPassword(password string) (string, error) {
	return ValidateAndHashPasswordWithPepperAndPwned(password, s.passwordPepper, s.breached, s.pwnedChecker())
}

func (s *Service) verifyAdminPassword(adm *Admin, password string) (matched bool, needsRehash bool, err error) {
	return VerifyPasswordWithPepper(password, adm.PasswordHash, s.passwordPepper)
}

// upgradeAdminPasswordHash rehashes an authenticated admin's password with the
// current Argon2id parameters and server-side pepper (B-011). Callers MUST only
// invoke this AFTER all MFA factors for the sign-in have succeeded.
func (s *Service) upgradeAdminPasswordHash(ctx context.Context, adm *Admin, password string) {
	if len(s.passwordPepper) == 0 || adm == nil {
		return
	}
	upgraded, hErr := ValidateAndHashPasswordWithPepperAndPwned(password, s.passwordPepper, nil, s.pwnedChecker())
	if hErr != nil {
		return
	}
	if err := s.store.SetAdminPasswordHash(ctx, adm.ID, upgraded); err != nil {
		return
	}
	adm.PasswordHash = upgraded
	s.emitAudit(ctx, AuditEvent{
		Action:  "auth.password_rehashed_peppered",
		Outcome: "success",
		ActorID: adm.ID,
		Email:   adm.Email,
	})
}

func (s *Service) hashRecoveryCode(canonical string) []byte {
	if len(s.recoveryPepper) > 0 {
		mac := hmac.New(sha256.New, s.recoveryPepper)
		_, _ = mac.Write([]byte("ruru-recovery-v1:"))
		_, _ = mac.Write([]byte(canonical))
		return mac.Sum(nil)
	}
	sum := sha256.Sum256([]byte(canonical))
	return sum[:]
}

func (s *Service) generatePepperedRecoveryCodes(count int) ([]string, [][]byte, error) {
	codes, legacyHashes, err := generateRecoveryCodes(count)
	if err != nil {
		return nil, nil, err
	}
	if len(s.recoveryPepper) == 0 {
		return codes, legacyHashes, nil
	}
	hashes := make([][]byte, 0, len(codes))
	for _, formatted := range codes {
		canonical, _ := normalizeRecoveryCode(formatted)
		hashes = append(hashes, s.hashRecoveryCode(canonical))
	}
	return codes, hashes, nil
}

// GetAccountSecurity returns the signed-in admin's credential inventory for My Account (B-001).
func (s *Service) GetAccountSecurity(ctx context.Context, adminID string) (AccountSecuritySummary, error) {
	adm, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil || adm.Disabled {
		return AccountSecuritySummary{}, ErrForbidden
	}
	passkeys := make([]PasskeySummary, 0, len(adm.Passkeys))
	for _, k := range adm.Passkeys {
		b64 := base64.RawURLEncoding.EncodeToString(k.CredentialID)
		prefix := b64
		if len(prefix) > 12 {
			prefix = prefix[:12]
		}
		passkeys = append(passkeys, PasskeySummary{
			CredentialID: b64,
			IDPrefix:     prefix,
			Algorithm:    formatCOSEAlg(k.Alg),
		})
	}
	totalFactors := len(adm.Passkeys)
	if adm.TOTPEnabled {
		totalFactors++
	}
	canRemovePasskey := len(adm.Passkeys) > 1 || (len(adm.Passkeys) == 1 && adm.TOTPEnabled && adm.PasswordHash != "")
	canDisableTOTP := adm.TOTPEnabled && len(adm.Passkeys) >= 1

	recCount := 0
	if adm.Role == RoleOwner {
		if n, cErr := s.store.CountUnusedRecoveryCodes(ctx, adm.ID); cErr == nil {
			recCount = n
		}
	}
	return AccountSecuritySummary{
		AdminID:                adm.ID,
		Email:                  adm.Email,
		DisplayName:            adm.DisplayName,
		Role:                   adm.Role,
		HasPassword:            adm.PasswordHash != "",
		PasswordPeppered:       strings.HasPrefix(adm.PasswordHash, PasswordPepperPrefix),
		TOTPEnabled:            adm.TOTPEnabled,
		Passkeys:               passkeys,
		TotalMFAFactors:        totalFactors,
		CanRemovePasskey:       canRemovePasskey,
		CanDisableTOTP:         canDisableTOTP,
		RecoveryCodesRemaining: recCount,
		IsOwner:                adm.Role == RoleOwner,
	}, nil
}

// SetOrChangePassword validates policy, hashes with Argon2id + server pepper,
// persists the new hash with session_version bump, and records an audit event (B-001).
func (s *Service) SetOrChangePassword(ctx context.Context, adminID, newPassword string) error {
	adm, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil || adm.Disabled {
		return ErrForbidden
	}
	hash, err := s.hashPassword(newPassword)
	if err != nil {
		return err
	}
	if err := s.store.SetAdminPasswordHashAndBumpVersion(ctx, adm.ID, hash); err != nil {
		return err
	}
	s.emitAudit(ctx, AuditEvent{
		Action:  "auth.password_updated",
		Outcome: "success",
		ActorID: adm.ID,
		Email:   adm.Email,
	})
	return nil
}

// BeginAddPasskey mints a single-use WebAuthn registration challenge so the
// signed-in admin can add another passkey (e.g. Windows Hello in Edge, phone,
// or hardware security key) from My Account (B-001).
func (s *Service) BeginAddPasskey(ctx context.Context, adminID, sourceIP string) (challengeID string, challenge []byte, email, displayName string, err error) {
	if err := s.limiter.CheckIP(sourceIP); err != nil {
		return "", nil, "", "", ErrRateLimited
	}
	adm, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil || adm.Disabled {
		return "", nil, "", "", ErrForbidden
	}
	chID, ch, err := s.mintChallenge(adm.Email, purposeRegister)
	if err != nil {
		return "", nil, "", "", err
	}
	return chID, ch, adm.Email, adm.DisplayName, nil
}

// CompleteAddPasskey verifies the WebAuthn registration ceremony and adds the
// new passkey to adminID (B-001).
func (s *Service) CompleteAddPasskey(ctx context.Context, adminID, challengeID string, reg approval.Registration) (PasskeySummary, error) {
	adm, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil || adm.Disabled {
		return PasskeySummary{}, ErrForbidden
	}
	now := s.now().UTC()
	challenge, err := s.consumeChallenge(challengeID, adm.Email, purposeRegister, now)
	if err != nil {
		return PasskeySummary{}, err
	}
	passkey, _, err := s.verifyRegistration(reg, adm.ID, challenge)
	if err != nil {
		return PasskeySummary{}, fmt.Errorf("%w: %v", ErrPasskeyRequired, err)
	}
	if err := s.store.AddAdminPasskey(ctx, adm.ID, passkey, now); err != nil {
		return PasskeySummary{}, err
	}
	s.emitAudit(ctx, AuditEvent{
		Action:  "auth.passkey_added",
		Outcome: "success",
		ActorID: adm.ID,
		Email:   adm.Email,
	})
	b64 := base64.RawURLEncoding.EncodeToString(passkey.CredentialID)
	prefix := b64
	if len(prefix) > 12 {
		prefix = prefix[:12]
	}
	return PasskeySummary{
		CredentialID: b64,
		IDPrefix:     prefix,
		Algorithm:    formatCOSEAlg(passkey.Alg),
	}, nil
}

// RemovePasskey deletes 1 passkey credential while strictly refusing to remove
// the user's last remaining usable sign-in credential (B-001).
func (s *Service) RemovePasskey(ctx context.Context, adminID string, credID []byte) error {
	adm, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil || adm.Disabled {
		return ErrForbidden
	}
	// Never allow removing the last passkey unless BOTH password AND TOTP are configured.
	if len(adm.Passkeys) <= 1 && !(adm.TOTPEnabled && adm.PasswordHash != "") {
		return ErrLastCredential
	}
	if err := s.store.RemoveAdminPasskey(ctx, adm.ID, credID); err != nil {
		return err
	}
	s.emitAudit(ctx, AuditEvent{
		Action:  "auth.passkey_removed",
		Outcome: "success",
		ActorID: adm.ID,
		Email:   adm.Email,
	})
	return nil
}

// DisableTOTP disables TOTP for adminID while strictly refusing to remove the
// last remaining MFA factor (must keep at least 1 passkey, B-001).
func (s *Service) DisableTOTP(ctx context.Context, adminID string) error {
	adm, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil || adm.Disabled {
		return ErrForbidden
	}
	if len(adm.Passkeys) == 0 {
		return ErrLastCredential
	}
	if err := s.store.DisableAdminTOTP(ctx, adm.ID); err != nil {
		return err
	}
	s.emitAudit(ctx, AuditEvent{
		Action:  "auth.totp_disabled",
		Outcome: "success",
		ActorID: adm.ID,
		Email:   adm.Email,
	})
	return nil
}

// RegenerateRecoveryCodes replaces all existing Owner recovery codes with 8
// fresh 128-bit random codes hashed with the server recovery pepper (B-001).
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, adminID string) ([]string, error) {
	adm, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil || adm.Disabled || adm.Role != RoleOwner {
		return nil, ErrForbidden
	}
	codes, hashes, err := s.generatePepperedRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		return nil, err
	}
	if err := s.store.ReplaceRecoveryCodes(ctx, adm.ID, hashes, s.now().UTC()); err != nil {
		return nil, err
	}
	s.emitAudit(ctx, AuditEvent{
		Action:  "auth.recovery_codes_regenerated",
		Outcome: "success",
		ActorID: adm.ID,
		Email:   adm.Email,
	})
	return codes, nil
}
