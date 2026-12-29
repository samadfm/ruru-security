// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/serverdb"
)

// TestAuthStateSurvivesServerRestart proves that restarting auth.Service
// against the same persistent Store retains the Owner, passkeys, sessions,
// invites, and consumed recovery codes.
func TestAuthStateSurvivesServerRestart(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "ruru.local", Origin: "https://ruru.local:9443"}
	sharedStore := NewMemStore()
	ownerKey := newTestPasskey(t, "owner-restart-key")

	// Process 1: create Owner, issue invite, sign in.
	svc1, err := NewService(Config{RP: rp, Store: sharedStore, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewService 1: %v", err)
	}
	chID, ch, err := svc1.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	owner, codes, err := svc1.CreateOwner(ctx, chID, "owner@ruru.nz", "Sam Owner", "", ownerKey.register(t, ch, rp, 0x45))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}

	loginChID, loginCh, err := svc1.BeginPasskeyLogin(ctx, "owner@ruru.nz", "127.0.0.1")
	if err != nil {
		t.Fatalf("BeginPasskeyLogin: %v", err)
	}
	cookie, _, err := svc1.CompletePasskeyLogin(ctx, loginChID, "owner@ruru.nz", "", ownerKey.assert(t, loginCh, rp), "127.0.0.1")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}

	invToken, _, err := svc1.CreateInvite(ctx, owner.ID, "analyst@ruru.nz", RoleAnalyst, []string{"11111111-1111-4111-8111-111111111111"})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}

	// Process 2 (simulated restart): brand-new Service attached to same persistent Store.
	svc2, err := NewService(Config{RP: rp, Store: sharedStore, Now: func() time.Time { return now.Add(2 * time.Minute) }})
	if err != nil {
		t.Fatalf("NewService 2: %v", err)
	}

	// 1. Existing Owner session MUST survive restart.
	sess, adm, err := svc2.AuthenticateSession(ctx, cookie)
	if err != nil || adm.ID != owner.ID || sess.AdminID != owner.ID {
		t.Fatalf("session did not survive restart: sess=%+v adm=%+v err=%v", sess, adm, err)
	}

	// 2. Owner MUST still be able to sign in with persisted passkey after restart.
	loginChID2, loginCh2, err := svc2.BeginPasskeyLogin(ctx, "owner@ruru.nz", "127.0.0.1")
	if err != nil {
		t.Fatalf("BeginPasskeyLogin post-restart: %v", err)
	}
	if _, _, err := svc2.CompletePasskeyLogin(ctx, loginChID2, "owner@ruru.nz", "", ownerKey.assert(t, loginCh2, rp), "127.0.0.1"); err != nil {
		t.Fatalf("CompletePasskeyLogin post-restart failed: %v", err)
	}

	// 3. Invite created before restart MUST be redeemable after restart, and only once.
	analystKey := newTestPasskey(t, "analyst-restart-key")
	aChID, aCh, err := svc2.BeginPasskeyRegistration(ctx, "analyst@ruru.nz", "127.0.0.1")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration analyst: %v", err)
	}
	if _, err := svc2.AcceptInvite(ctx, aChID, invToken, "Analyst", "", analystKey.register(t, aCh, rp, 0x45)); err != nil {
		t.Fatalf("AcceptInvite post-restart failed: %v", err)
	}
	// Replay of invite must fail.
	aChID2, aCh2, _ := svc2.BeginPasskeyRegistration(ctx, "analyst@ruru.nz", "127.0.0.1")
	if _, err := svc2.AcceptInvite(ctx, aChID2, invToken, "Analyst", "", analystKey.register(t, aCh2, rp, 0x45)); err == nil {
		t.Fatal("replayed invite succeeded after restart")
	}

	// 4. Recovery code works once after restart and invalidates old session.
	recoveryKey := newTestPasskey(t, "owner-recovery-key")
	recChID, recCh, err := svc2.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration recovery: %v", err)
	}
	if _, err := svc2.RecoverOwnerWithCode(ctx, recChID, "owner@ruru.nz", codes[0], "127.0.0.1", recoveryKey.register(t, recCh, rp, 0x45)); err != nil {
		t.Fatalf("RecoverOwnerWithCode post-restart failed: %v", err)
	}
	if _, _, err := svc2.AuthenticateSession(ctx, cookie); err == nil {
		t.Fatal("old session remained valid after recovery bumped session_version")
	}
}

// TestMigration0005AuthSchemaInvariants verifies migration 0005 enforces hashed
// tokens/recovery codes, single-Owner uniqueness, and least-privilege grants.
func TestMigration0005AuthSchemaInvariants(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "server", "migrations", "0005_auth_invites_recovery.sql"))
	if err != nil {
		t.Fatalf("read migration 0005: %v", err)
	}
	sql := string(raw)
	for _, want := range []string{
		"admins_single_owner_idx",
		"admin_invites",
		"admin_recovery_codes",
		"length(token_hash) = 32",
		"length(code_hash) = 32",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON admin_invites TO ruru_app",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON admin_recovery_codes TO ruru_app",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("0005_auth_invites_recovery.sql missing %q", want)
		}
	}
}

// TestPgStoreEndToEnd runs against a live PostgreSQL database when
// RURU_TEST_AUTH_DSN or RURU_TEST_API_DSN is set (migrations 0001 to 0005 applied).
func TestPgStoreEndToEnd(t *testing.T) {
	dsn := os.Getenv("RURU_TEST_AUTH_DSN")
	if dsn == "" {
		dsn = os.Getenv("RURU_TEST_API_DSN")
	}
	if dsn == "" {
		t.Skip("RURU_TEST_AUTH_DSN not set")
	}
	ctx := context.Background()
	db, err := serverdb.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("serverdb.Open: %v", err)
	}
	t.Cleanup(db.Close)

	now := time.Now().UTC()
	rp := approval.RelyingParty{ID: "ruru.local", Origin: "https://ruru.local:9443"}
	ownerKey := newTestPasskey(t, "pg-owner-key")
	svc1, err := NewService(Config{RP: rp, Store: NewPgStore(db), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	chID, ch, err := svc1.BeginPasskeyRegistration(ctx, "pg-owner@ruru.nz", "127.0.0.1")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	owner, codes, err := svc1.CreateOwner(ctx, chID, "pg-owner@ruru.nz", "PG Owner", "", ownerKey.register(t, ch, rp, 0x45))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	t.Cleanup(func() {
		_ = db.InInstallation(context.Background(), false, false, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `DELETE FROM admins WHERE id = $1::uuid`, owner.ID)
			return err
		})
	})

	// Simulated restart with fresh PgStore instance against same DB.
	svc2, err := NewService(Config{RP: rp, Store: NewPgStore(db), Now: func() time.Time { return now.Add(time.Minute) }})
	if err != nil {
		t.Fatalf("NewService 2: %v", err)
	}
	loginChID, loginCh, err := svc2.BeginPasskeyLogin(ctx, "pg-owner@ruru.nz", "127.0.0.1")
	if err != nil {
		t.Fatalf("BeginPasskeyLogin: %v", err)
	}
	cookie, _, err := svc2.CompletePasskeyLogin(ctx, loginChID, "pg-owner@ruru.nz", "", ownerKey.assert(t, loginCh, rp), "127.0.0.1")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	if _, adm, err := svc2.AuthenticateSession(ctx, cookie); err != nil || adm.ID != owner.ID {
		t.Fatalf("AuthenticateSession post-restart: adm=%+v err=%v", adm, err)
	}
	recoveryKey := newTestPasskey(t, "pg-owner-recovery-key")
	recChID, recCh, _ := svc2.BeginPasskeyRegistration(ctx, "pg-owner@ruru.nz", "127.0.0.1")
	if _, err := svc2.RecoverOwnerWithCode(ctx, recChID, "pg-owner@ruru.nz", codes[0], "127.0.0.1", recoveryKey.register(t, recCh, rp, 0x45)); err != nil {
		t.Fatalf("RecoverOwnerWithCode: %v", err)
	}
}
