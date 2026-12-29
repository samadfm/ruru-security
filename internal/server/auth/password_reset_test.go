// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
)

func TestPasswordResetRateMapCapPruningPerAdminReplacementAndSessionRevoke(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 7, 13, 30, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	var auditActions []string
	svc, err := NewService(Config{
		RP:    rp,
		Store: NewMemStore(),
		Now:   func() time.Time { return now },
		Audit: auditSinkFunc(func(_ context.Context, ev AuditEvent) {
			auditActions = append(auditActions, ev.Action)
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	ownerKey := newTestPasskey(t, "auth-reset-owner")
	regID, regCh, err := svc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:1000")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := svc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "InitialStrongPass!1234", ownerKey.register(t, regCh, rp, 0x45))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Stored email returned even when caller passes mixed-case / padded input.
	tok1, gotID, storedEmail, _, issued, err := svc.RequestPasswordReset(ctx, "  OWNER@RURU.LOCAL ", "198.51.100.1:4000")
	if err != nil || !issued || gotID != owner.ID || storedEmail != "owner@ruru.local" {
		t.Fatalf("RequestPasswordReset = (%q, %q, %q, issued=%v, err=%v)", tok1, gotID, storedEmail, issued, err)
	}

	// 2. At most 1 live token per admin: a second request replaces tok1.
	tok2, _, _, _, issued2, err := svc.RequestPasswordReset(ctx, "owner@ruru.local", "198.51.100.2:4000")
	if err != nil || !issued2 || tok2 == tok1 {
		t.Fatalf("second RequestPasswordReset failed: issued=%v err=%v", issued2, err)
	}
	svc.chMu.Lock()
	liveCount := len(svc.passwordResets)
	svc.chMu.Unlock()
	if liveCount != 1 {
		t.Fatalf("live passwordResets count = %d, want 1", liveCount)
	}
	if _, _, err := svc.CompletePasswordReset(ctx, tok1, "ReplacedTokenPass!1234"); !errors.Is(err, ErrInvalidResetToken) {
		t.Fatalf("expected replaced tok1 to fail with ErrInvalidResetToken, got %v", err)
	}

	// 3. Successful reset revokes all active sessions for that admin and audits both.
	cookie, _, err := svc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4000", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.AuthenticateSession(ctx, cookie); err != nil {
		t.Fatalf("session should be valid before reset: %v", err)
	}
	auditActions = nil
	if _, _, err := svc.CompletePasswordReset(ctx, tok2, "UpdatedStrongPass!5678"); err != nil {
		t.Fatalf("CompletePasswordReset(tok2): %v", err)
	}
	if _, _, err := svc.AuthenticateSession(ctx, cookie); err == nil {
		t.Fatal("expected existing session to be revoked after password reset")
	}
	hasResetAudit, hasRevokeAudit := false, false
	for _, a := range auditActions {
		if a == "auth.password_reset_completed" {
			hasResetAudit = true
		}
		if a == "auth.sessions_revoked_all" {
			hasRevokeAudit = true
		}
	}
	if !hasResetAudit || !hasRevokeAudit {
		t.Fatalf("expected both reset and session-revoke audit events, got %v", auditActions)
	}

	// 4. resetRate map caps at 4096 hosts, refuses new hosts when full, and deletes empty hosts on prune.
	now = now.Add(20 * time.Minute) // expire earlier 2 hosts
	for i := 0; i < PasswordResetMaxHosts; i++ {
		ip := fmt.Sprintf("203.0.%d.%d", i/256, i%256)
		if _, _, _, _, _, err := svc.RequestPasswordReset(ctx, "nobody@ruru.local", ip); err != nil {
			t.Fatalf("host %d (%s) failed before 4096 cap: %v", i, ip, err)
		}
	}
	svc.chMu.Lock()
	mapLenAtCap := len(svc.resetRate)
	svc.chMu.Unlock()
	if mapLenAtCap != PasswordResetMaxHosts {
		t.Fatalf("resetRate len at cap = %d, want %d", mapLenAtCap, PasswordResetMaxHosts)
	}
	if _, _, _, _, _, err := svc.RequestPasswordReset(ctx, "nobody@ruru.local", "192.0.2.99"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("4097th distinct host = %v, want ErrRateLimited", err)
	}

	// Advance past window; next request sweeps expired entries so map shrinks to 1!
	now = now.Add(PasswordResetRateWin + time.Second)
	if _, _, _, _, _, err := svc.RequestPasswordReset(ctx, "nobody@ruru.local", "192.0.2.99"); err != nil {
		t.Fatalf("request after window expiry failed: %v", err)
	}
	svc.chMu.Lock()
	mapLenAfterPrune := len(svc.resetRate)
	svc.chMu.Unlock()
	if mapLenAfterPrune != 1 {
		t.Fatalf("resetRate len after pruning expired hosts = %d, want 1", mapLenAfterPrune)
	}
}

type auditSinkFunc func(ctx context.Context, ev AuditEvent)

func (f auditSinkFunc) RecordAuthEvent(ctx context.Context, ev AuditEvent) {
	f(ctx, ev)
}
