// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net"
	"strings"
	"time"
)

// Password reset limits per docs/design/UX-STANDARD.md Accounts 3 and.
const (
	PasswordResetTTL      = 15 * time.Minute
	PasswordResetRateMax  = 5
	PasswordResetRateWin  = 15 * time.Minute
	PasswordResetMaxHosts = 4096
)

// ErrInvalidResetToken is returned when a password reset link is invalid,
// expired, or already used.
var ErrInvalidResetToken = errors.New("auth: reset link is invalid or has expired")

type pendingResetToken struct {
	adminID   string
	email     string
	expiresAt time.Time
}

func (s *Service) pruneResetRateLocked(cutoff time.Time) {
	for h, list := range s.resetRate {
		kept := list[:0]
		for _, ts := range list {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(s.resetRate, h)
		} else {
			s.resetRate[h] = kept
		}
	}
}

func (s *Service) checkResetRateLocked(sourceIP string, now time.Time) bool {
	if s.resetRate == nil {
		s.resetRate = make(map[string][]time.Time)
	}
	host := strings.TrimSpace(sourceIP)
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		host = "unknown"
	}

	cutoff := now.Add(-PasswordResetRateWin)
	if prev, exists := s.resetRate[host]; exists {
		kept := prev[:0]
		for _, ts := range prev {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(s.resetRate, host)
		} else {
			s.resetRate[host] = kept
			if len(kept) >= PasswordResetRateMax {
				return false
			}
			s.resetRate[host] = append(kept, now)
			return true
		}
	}

	// Host is not currently tracked; sweep expired hosts before checking the 4096 cap.
	if len(s.resetRate) >= PasswordResetMaxHosts {
		s.pruneResetRateLocked(cutoff)
		if len(s.resetRate) >= PasswordResetMaxHosts {
			return false
		}
	}
	s.resetRate[host] = []time.Time{now}
	return true
}

func (s *Service) issueResetTokenLocked(adminID, email string, now time.Time) (string, time.Time, error) {
	if s.passwordResets == nil {
		s.passwordResets = make(map[[32]byte]*pendingResetToken)
	}
	// Prune expired tokens and enforce at most 1 live token per admin:
	// a new request for the same admin replaces their previous live token.
	for h, ent := range s.passwordResets {
		if now.After(ent.expiresAt) || ent.adminID == adminID {
			delete(s.passwordResets, h)
		}
	}
	// Enforce max map size
	if len(s.passwordResets) >= maxPasswordResets {
		oldest := [32]byte{}
		oldestTime := now
		for h, ent := range s.passwordResets {
			if ent.expiresAt.Before(oldestTime) {
				oldest = h
				oldestTime = ent.expiresAt
			}
		}
		if oldest != [32]byte{} {
			delete(s.passwordResets, oldest)
		} else {
			// No expired entries, evict the first one
			for h := range s.passwordResets {
				delete(s.passwordResets, h)
				break
			}
		}
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", time.Time{}, err
	}
	plain := base64.RawURLEncoding.EncodeToString(raw[:])
	sum := sha256.Sum256([]byte(plain))
	exp := now.Add(PasswordResetTTL)
	s.passwordResets[sum] = &pendingResetToken{
		adminID:   adminID,
		email:     email,
		expiresAt: exp,
	}
	return plain, exp, nil
}

// ClearPasswordResetTokens removes any live password reset tokens for adminID.
func (s *Service) ClearPasswordResetTokens(adminID string) {
	id := strings.TrimSpace(adminID)
	if id == "" {
		return
	}
	s.chMu.Lock()
	for h, ent := range s.passwordResets {
		if ent.adminID == id {
			delete(s.passwordResets, h)
		}
	}
	s.chMu.Unlock()
}

// RequestPasswordReset validates the per-IP rate limit and, if email belongs to
// an active admin, issues a single-use 15-minute reset token and returns the
// stored canonical admin email (never the untrusted request input).
// Unknown or disabled emails return issued=false with err=nil so callers always
// return the exact same HTTP response (UX-STANDARD Accounts 3).
func (s *Service) RequestPasswordReset(ctx context.Context, email, sourceIP string) (plainToken, adminID, storedEmail string, expiresAt time.Time, issued bool, err error) {
	now := s.now().UTC()
	s.chMu.Lock()
	allowed := s.checkResetRateLocked(sourceIP, now)
	s.chMu.Unlock()
	if !allowed {
		return "", "", "", time.Time{}, false, ErrRateLimited
	}

	mail := normalizeEmail(email)
	if mail == "" {
		return "", "", "", time.Time{}, false, nil
	}
	adm, err := s.store.GetAdminByEmail(ctx, mail)
	if err != nil || adm == nil || adm.Disabled {
		return "", "", "", time.Time{}, false, nil
	}

	s.chMu.Lock()
	plain, exp, err := s.issueResetTokenLocked(adm.ID, adm.Email, now)
	s.chMu.Unlock()
	if err != nil {
		return "", "", "", time.Time{}, false, err
	}
	return plain, adm.ID, adm.Email, exp, true, nil
}

// OwnerCreatePasswordResetToken generates a single-use 15-minute reset token
// for targetAdminID when SMTP is not configured (or an owner assists a user).
func (s *Service) OwnerCreatePasswordResetToken(ctx context.Context, targetAdminID string) (plainToken, email string, expiresAt time.Time, err error) {
	adm, err := s.store.GetAdminByID(ctx, strings.TrimSpace(targetAdminID))
	if err != nil || adm == nil {
		return "", "", time.Time{}, ErrAdminNotFound
	}
	if adm.Disabled {
		return "", "", time.Time{}, ErrForbidden
	}
	now := s.now().UTC()
	s.chMu.Lock()
	plain, exp, err := s.issueResetTokenLocked(adm.ID, adm.Email, now)
	s.chMu.Unlock()
	if err != nil {
		return "", "", time.Time{}, err
	}
	return plain, adm.Email, exp, nil
}

// CompletePasswordReset atomically consumes plainToken (single-use, 15m TTL),
// updates the admin's password with the standard password policy, deletes any
// other reset tokens for that admin, revokes all active sessions for that admin
// , and keeps all second-factor requirements completely intact.
func (s *Service) CompletePasswordReset(ctx context.Context, plainToken, newPassword string) (adminID, email string, err error) {
	tok := strings.TrimSpace(plainToken)
	if len(tok) < 20 || len(tok) > 128 {
		return "", "", ErrInvalidResetToken
	}
	now := s.now().UTC()
	sum := sha256.Sum256([]byte(tok))

	s.chMu.Lock()
	ent, ok := s.passwordResets[sum]
	if ok {
		delete(s.passwordResets, sum)
	}
	s.chMu.Unlock()

	if !ok || ent == nil || now.After(ent.expiresAt) {
		return "", "", ErrInvalidResetToken
	}
	if err := s.SetOrChangePassword(ctx, ent.adminID, newPassword); err != nil {
		// Re-insert the token if the new password failed validation (e.g. too short)
		// and no newer token was issued for this admin in the meantime.
		if !now.After(ent.expiresAt) {
			s.chMu.Lock()
			if s.passwordResets != nil {
				hasNewer := false
				for _, other := range s.passwordResets {
					if other.adminID == ent.adminID {
						hasNewer = true
						break
					}
				}
				if !hasNewer {
					s.passwordResets[sum] = ent
				}
			}
			s.chMu.Unlock()
		}
		return "", "", err
	}

	// Delete any other reset tokens for this admin and revoke all active sessions.
	s.ClearPasswordResetTokens(ent.adminID)
	if err := s.RevokeAllSessions(ctx, ent.adminID); err != nil {
		return "", "", err
	}
	s.emitAudit(ctx, AuditEvent{
		Action:   "auth.password_reset_completed",
		Outcome:  "success",
		ActorID:  ent.adminID,
		TargetID: ent.adminID,
		Email:    ent.email,
	})
	return ent.adminID, ent.email, nil
}
