// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestEmbeddedMigrationsChecksumAndMutationRefusal(t *testing.T) {
	files, err := loadEmbeddedMigrations()
	if err != nil {
		t.Fatalf("loadEmbeddedMigrations: %v", err)
	}
	if len(files) < 8 {
		t.Fatalf("expected >= 8 embedded migrations (0001..0008), got %d", len(files))
	}
	lastMig := files[len(files)-1].Name
	if files[0].Name != "0001_init.sql" || lastMig <= "0007_" {
		t.Fatalf("unexpected migration ordering: first=%s last=%s", files[0].Name, lastMig)
	}

	// Verify every legacy migration 0001..0005 has an accurate marker check in
	// legacyBaselineChecks whose object actually exists in that migration's SQL.
	wantObjects := map[string]string{
		"0001_init.sql":                  "tenants",
		"0002_audit_chain.sql":           "audit_chain_head",
		"0003_setup_done_lock.sql":       "trg_installation_setup_done_immutable",
		"0004_api_store.sql":             "smtp_settings",
		"0005_auth_invites_recovery.sql": "admin_recovery_codes",
	}
	for _, mf := range files[:5] {
		q, ok := legacyBaselineChecks[mf.Name]
		if !ok {
			t.Fatalf("missing legacyBaselineChecks entry for %s", mf.Name)
		}
		obj := wantObjects[mf.Name]
		if obj == "" || !strings.Contains(q, obj) || !strings.Contains(mf.SQL, obj) {
			t.Fatalf("legacy marker mismatch for %s: query=%q object=%q", mf.Name, q, obj)
		}
	}

	// Verify 0006 uses ruru_tenants (never non-existent ruru_tenant_allowed).
	for _, mf := range files {
		if strings.HasPrefix(mf.Name, "0006_") {
			if strings.Contains(mf.SQL, "ruru_tenant_allowed") || !strings.Contains(mf.SQL, "ruru_tenants()") {
				t.Fatalf("0006 must use tenant_id = ANY (ruru_tenants())")
			}
		}
	}

	// Recording all prior migrations leaves only the newest migration pending.
	applied := make(map[string]string)
	for _, f := range files[:len(files)-1] {
		applied[f.Name] = f.SHA256
	}
	pending, err := verifyAppliedChecksums(applied, files)
	if err != nil {
		t.Fatalf("verifyAppliedChecksums valid: %v", err)
	}
	if len(pending) != 1 || pending[0].Name != lastMig {
		t.Fatalf("expected only %s pending, got %+v", lastMig, pending)
	}

	// Mutated checksum MUST be refused.
	applied["0001_init.sql"] = strings.Repeat("0", 64)
	if _, err := verifyAppliedChecksums(applied, files); err == nil {
		t.Fatal("expected checksum mismatch error for mutated migration")
	}

	// Verify owner.env loader handles UTF-8 BOM cleanly.
	dir := t.TempDir()
	envPath := filepath.Join(dir, "owner.env")
	if err := os.WriteFile(envPath, []byte("\xef\xbb\xbfRURU_OWNER_DSN=postgres://ruru_owner@127.0.0.1:5432/ruru?sslmode=disable\n"), 0o600); err != nil {
		t.Fatalf("write owner.env: %v", err)
	}
	t.Setenv("RURU_OWNER_DSN", "")
	_ = os.Unsetenv("RURU_OWNER_DSN")
	got := loadOwnerDSNFromEnvFile(envPath)
	if got != "postgres://ruru_owner@127.0.0.1:5432/ruru?sslmode=disable" {
		t.Fatalf("loadOwnerDSNFromEnvFile = %q", got)
	}
}

// TestMigrateFromLegacy0001To0005Database verifies the exact real M1 upgrade path
// : a database built by running 0001..0005 directly (both with no
// applied_migrations table AND with a partially recorded applied_migrations table
// containing only 0001_init.sql) reconciles 0001..0005 cleanly and applies 0006+.
// Set RURU_TEST_OWNER_DSN to a disposable PostgreSQL database owned by ruru_owner.
func TestMigrateFromLegacy0001To0005Database(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("RURU_TEST_OWNER_DSN"))
	if dsn == "" {
		t.Skip("RURU_TEST_OWNER_DSN not set")
	}
	files, err := loadEmbeddedMigrations()
	if err != nil {
		t.Fatalf("loadEmbeddedMigrations: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	for _, tc := range []struct {
		name           string
		seedPartial001 bool
	}{
		{name: "no_applied_migrations_table", seedPartial001: false},
		{name: "partial_applied_migrations_only_0001", seedPartial001: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := pgx.Connect(ctx, dsn)
			if err != nil {
				t.Fatalf("pgx.Connect: %v", err)
			}
			defer func() { _ = conn.Close(context.Background()) }()

			// Reset public schema to an empty M1 starting state.
			if _, err := conn.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public; CREATE EXTENSION IF NOT EXISTS pgcrypto;`); err != nil {
				t.Fatalf("reset schema: %v", err)
			}
			// Apply 0001..0005 directly, matching M1 install-server.ps1.
			for _, mf := range files[:5] {
				if _, err := conn.Exec(ctx, mf.SQL); err != nil {
					t.Fatalf("direct apply %s: %v", mf.Name, err)
				}
			}
			if tc.seedPartial001 {
				if _, err := conn.Exec(ctx, `
					CREATE TABLE applied_migrations (
						filename   text PRIMARY KEY,
						sha256     text NOT NULL CHECK (length(sha256) = 64),
						applied_at timestamptz NOT NULL DEFAULT now()
					)`); err != nil {
					t.Fatalf("create partial applied_migrations: %v", err)
				}
				if _, err := conn.Exec(ctx,
					`INSERT INTO applied_migrations (filename, sha256) VALUES ($1, $2)`,
					files[0].Name, files[0].SHA256,
				); err != nil {
					t.Fatalf("seed partial applied_migrations: %v", err)
				}
			}

			appliedN, err := applyMigrations(ctx, conn, files)
			if err != nil {
				t.Fatalf("applyMigrations: %v", err)
			}
			if appliedN != len(files)-5 {
				t.Fatalf("applied %d migrations, want %d (0006+)", appliedN, len(files)-5)
			}
			// Re-running must be idempotent (0 pending).
			againN, err := applyMigrations(ctx, conn, files)
			if err != nil || againN != 0 {
				t.Fatalf("second applyMigrations: n=%d err=%v, want 0/nil", againN, err)
			}

			// Verify B-009 advisory lock against a second real connection.
			conn2, err := pgx.Connect(ctx, dsn)
			if err != nil {
				t.Fatalf("pgx.Connect conn2: %v", err)
			}
			defer func() { _ = conn2.Close(context.Background()) }()
			var locked bool
			if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, migrateAdvisoryLockID).Scan(&locked); err != nil || !locked {
				t.Fatalf("acquire test advisory lock: locked=%v err=%v", locked, err)
			}
			if _, err := applyMigrations(ctx, conn2, files); !errors.Is(err, ErrMigrateLocked) {
				t.Fatalf("concurrent applyMigrations expected ErrMigrateLocked, got %v", err)
			}
			_, _ = conn.Exec(ctx, `SELECT pg_advisory_unlock($1)`, migrateAdvisoryLockID)

			// Verify B-009 dirty flag blocks subsequent runs after a failed migration.
			badMig := append([]MigrationFile{}, files...)
			badMig = append(badMig, MigrationFile{
				Name:   "9999_broken_test.sql",
				SQL:    "THIS IS NOT VALID SQL;",
				SHA256: strings.Repeat("a", 64),
			})
			if _, err := applyMigrations(ctx, conn, badMig); err == nil {
				t.Fatal("expected broken migration to fail")
			}
			if _, err := applyMigrations(ctx, conn, files); !errors.Is(err, ErrMigrationDirty) {
				t.Fatalf("subsequent applyMigrations after dirty failure expected ErrMigrationDirty, got %v", err)
			}
		})
	}
}

type fakeMigrateState struct {
	mu          sync.Mutex
	lockHeld    bool
	applied     map[string]appliedRecord
	execCount   int
	failSQL     string
	execHook    func(sql string)
	unlockCount int
}

type fakeMigrateConn struct {
	state *fakeMigrateState
}

func (f *fakeMigrateConn) TryAdvisoryLock(_ context.Context, _ int64) (bool, error) {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.lockHeld {
		return false, nil
	}
	f.state.lockHeld = true
	return true, nil
}

func (f *fakeMigrateConn) AdvisoryUnlock(_ context.Context, _ int64) error {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	f.state.lockHeld = false
	f.state.unlockCount++
	return nil
}

func (f *fakeMigrateConn) EnsureAppliedTable(_ context.Context) error                 { return nil }
func (f *fakeMigrateConn) BootstrapLegacy(_ context.Context, _ []MigrationFile) error { return nil }

func (f *fakeMigrateConn) LoadApplied(_ context.Context) (map[string]appliedRecord, error) {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	out := make(map[string]appliedRecord, len(f.state.applied))
	for k, v := range f.state.applied {
		out[k] = v
	}
	return out, nil
}

func (f *fakeMigrateConn) MarkDirty(_ context.Context, name, sum string) error {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	f.state.applied[name] = appliedRecord{SHA256: sum, Dirty: true}
	return nil
}

func (f *fakeMigrateConn) ExecMigration(_ context.Context, sql string) error {
	if f.state.execHook != nil {
		f.state.execHook(sql)
	}
	f.state.mu.Lock()
	f.state.execCount++
	fail := f.state.failSQL != "" && strings.Contains(sql, f.state.failSQL)
	f.state.mu.Unlock()
	if fail {
		return errors.New("simulated SQL syntax error")
	}
	return nil
}

func (f *fakeMigrateConn) MarkClean(_ context.Context, name string) error {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	rec := f.state.applied[name]
	rec.Dirty = false
	f.state.applied[name] = rec
	return nil
}

// TestMigrationPrefixUniqueness verifies that no two migrations after 0045 share the same
// 4-digit numeric prefix (e.g., 0046). This prevents conflicts when the migration
// tooling uses lexical ordering. The 0045 prefix is known to have two migrations
// (0045_b062_home_customer_fixes.sql and 0045_b064_monthly_report_snapshots_fixes.sql)
// which is an existing issue documented in A2 audit findings.
func TestMigrationPrefixUniqueness(t *testing.T) {
	files, err := loadEmbeddedMigrations()
	if err != nil {
		t.Fatalf("loadEmbeddedMigrations: %v", err)
	}

	// Verify no prefix > 0045 is duplicated (per A2 audit finding)
	for _, mf := range files {
		if len(mf.Name) < 4 {
			continue
		}
		prefix := mf.Name[:4]
		// Only check numeric prefixes (0001, 0002, etc.)
		if _, err := strconv.Atoi(prefix); err != nil {
			continue
		}
		if prefix <= "0045" {
			continue // Skip 0045 and earlier, known issue with 0045 duplicate
		}
		// Count occurrences of this prefix
		count := 0
		for _, mf2 := range files {
			if len(mf2.Name) >= 4 && mf2.Name[:4] == prefix {
				count++
			}
		}
		if count > 1 {
			t.Fatalf("migration prefix %q (after 0045) is used by %d migrations", prefix, count)
		}
	}
}

// TestB009MigrateAdvisoryLockAndDirtyFlag verifies B-009 deterministically
// without requiring an external PostgreSQL instance:
//  1. Concurrent run while advisory lock is held fails immediately with ErrMigrateLocked.
//  2. A failing migration leaves dirty=true and unlocks the advisory lock.
//  3. Any subsequent run refuses with ErrMigrationDirty before executing any SQL.
//  4. Clean migrations mark dirty -> execute -> mark clean and are idempotent.
func TestB009MigrateAdvisoryLockAndDirtyFlag(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	m1 := MigrationFile{Name: "0001_a.sql", SQL: "CREATE TABLE a (id int);", SHA256: strings.Repeat("1", 64)}
	m2 := MigrationFile{Name: "0002_b.sql", SQL: "BROKEN_DDL;", SHA256: strings.Repeat("2", 64)}
	m3 := MigrationFile{Name: "0003_c.sql", SQL: "CREATE TABLE c (id int);", SHA256: strings.Repeat("3", 64)}

	// 1. Advisory lock refuses overlapping migrator.
	started := make(chan struct{})
	release := make(chan struct{})
	stLock := &fakeMigrateState{
		applied: make(map[string]appliedRecord),
		execHook: func(_ string) {
			close(started)
			<-release
		},
	}
	done := make(chan error, 1)
	go func() {
		_, err := applyMigrationsWithConn(ctx, &fakeMigrateConn{state: stLock}, []MigrationFile{m1})
		done <- err
	}()
	<-started
	if _, err := applyMigrationsWithConn(ctx, &fakeMigrateConn{state: stLock}, []MigrationFile{m1}); !errors.Is(err, ErrMigrateLocked) {
		t.Fatalf("concurrent migrator expected ErrMigrateLocked, got %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("first migrator failed: %v", err)
	}
	if stLock.lockHeld || stLock.unlockCount != 1 {
		t.Fatalf("advisory lock not cleanly released: held=%v unlocks=%d", stLock.lockHeld, stLock.unlockCount)
	}
	if stLock.applied[m1.Name].Dirty {
		t.Fatalf("completed migration %s still marked dirty", m1.Name)
	}

	// 2. Failed migration leaves dirty=true, releases lock, and blocks subsequent runs.
	stDirty := &fakeMigrateState{
		applied: make(map[string]appliedRecord),
		failSQL: "BROKEN_DDL",
	}
	if _, err := applyMigrationsWithConn(ctx, &fakeMigrateConn{state: stDirty}, []MigrationFile{m1, m2, m3}); err == nil {
		t.Fatal("expected m2 failure")
	}
	if stDirty.lockHeld {
		t.Fatal("advisory lock leaked after failed migration")
	}
	if !stDirty.applied[m2.Name].Dirty || stDirty.applied[m1.Name].Dirty {
		t.Fatalf("unexpected dirty state after failure: %+v", stDirty.applied)
	}
	prevExecs := stDirty.execCount
	if _, err := applyMigrationsWithConn(ctx, &fakeMigrateConn{state: stDirty}, []MigrationFile{m1, m2, m3}); !errors.Is(err, ErrMigrationDirty) {
		t.Fatalf("subsequent run after dirty failure expected ErrMigrationDirty, got %v", err)
	}
	if stDirty.execCount != prevExecs {
		t.Fatalf("dirty run executed SQL (%d -> %d)", prevExecs, stDirty.execCount)
	}
}
