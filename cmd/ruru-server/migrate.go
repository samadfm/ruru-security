// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ruru-security/ruru/server/migrations"
)

// MigrationFile represents 1 embedded SQL schema migration and its SHA-256 digest.
type MigrationFile struct {
	Name   string
	SQL    string
	SHA256 string
	// LineEndingSHA256 is the digest of the same text with the other line ending style
	// (LF written as CRLF, or CRLF written as LF). A database that recorded its migrations
	// from a Windows checkout with CRLF still matches a build made from LF files, and the
	// reverse, while any change to the text itself is still refused.
	LineEndingSHA256 string
}

// loadEmbeddedMigrations reads all *.sql files embedded in server/migrations in
// deterministic lexical order and computes each file's SHA-256 checksum.
func loadEmbeddedMigrations() ([]MigrationFile, error) {
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		return nil, fmt.Errorf("read embedded migrations: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	out := make([]MigrationFile, 0, len(names))
	for _, name := range names {
		raw, err := fs.ReadFile(migrations.FS, name)
		if err != nil {
			return nil, fmt.Errorf("read migration %s: %w", name, err)
		}
		sum := sha256.Sum256(raw)
		out = append(out, MigrationFile{
			Name:             name,
			SQL:              string(raw),
			SHA256:           hex.EncodeToString(sum[:]),
			LineEndingSHA256: otherLineEndingDigest(raw),
		})
	}
	return out, nil
}

func defaultOwnerEnvPath() string {
	if runtime.GOOS == "windows" {
		return `C:\ProgramData\Ruru\Keys\owner.env`
	}
	return "/etc/ruru/keys/owner.env"
}

// loadOwnerDSNFromEnvFile reads RURU_OWNER_DSN from ownerEnvPath (using os.OpenRoot)
// or falls back to the RURU_OWNER_DSN environment variable.
func loadOwnerDSNFromEnvFile(ownerEnvPath string) string {
	if dsn := strings.TrimSpace(os.Getenv("RURU_OWNER_DSN")); dsn != "" {
		return dsn
	}
	if ownerEnvPath == "" {
		ownerEnvPath = defaultOwnerEnvPath()
	}
	dir := filepath.Dir(ownerEnvPath)
	base := filepath.Base(ownerEnvPath)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return ""
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(base)
	if err != nil {
		return ""
	}
	text := strings.TrimPrefix(string(raw), "\xef\xbb\xbf")
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(k) == "RURU_OWNER_DSN" {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}

// B-009 migration safety constants and sentinel errors.
const migrateAdvisoryLockID int64 = 0x52555255_4d494731 // "RURUMIG1"

var (
	// ErrMigrateLocked is returned when another ruru-server migrate holds the PostgreSQL advisory lock.
	ErrMigrateLocked = errors.New("migrate: another migration is already running (advisory lock held)")
	// ErrMigrationDirty is returned when applied_migrations contains a dirty row from an interrupted/failed migration.
	ErrMigrationDirty = errors.New("migrate: database has a dirty migration; inspect and fix before retrying")
)

// appliedRecord represents one persisted row in applied_migrations.
type appliedRecord struct {
	SHA256 string
	Dirty  bool
}

// migrateConn abstracts the minimal PostgreSQL operations needed by applyMigrations
// so advisory locking and dirty-flag state transitions are testable with both real
// *pgx.Conn and deterministic unit mocks (B-009).
type migrateConn interface {
	TryAdvisoryLock(ctx context.Context, key int64) (bool, error)
	AdvisoryUnlock(ctx context.Context, key int64) error
	EnsureAppliedTable(ctx context.Context) error
	BootstrapLegacy(ctx context.Context, files []MigrationFile) error
	LoadApplied(ctx context.Context) (map[string]appliedRecord, error)
	MarkDirty(ctx context.Context, name, sha256 string) error
	ExecMigration(ctx context.Context, sql string) error
	MarkClean(ctx context.Context, name string) error
}

type pgxMigrateConn struct {
	conn *pgx.Conn
}

func (p *pgxMigrateConn) TryAdvisoryLock(ctx context.Context, key int64) (bool, error) {
	var locked bool
	err := p.conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&locked)
	return locked, err
}

func (p *pgxMigrateConn) AdvisoryUnlock(ctx context.Context, key int64) error {
	_, err := p.conn.Exec(ctx, `SELECT pg_advisory_unlock($1)`, key)
	return err
}

func (p *pgxMigrateConn) EnsureAppliedTable(ctx context.Context) error {
	if _, err := p.conn.Exec(ctx, `
		-- nosemgrep: ruru-sql-rls-required - applied_migrations is an installation-level table (tracks migration state)
		CREATE TABLE IF NOT EXISTS applied_migrations (
			filename   text        PRIMARY KEY,
			sha256     text        NOT NULL CHECK (length(sha256) = 64),
			dirty      boolean     NOT NULL DEFAULT false,
			applied_at timestamptz NOT NULL DEFAULT now()
		)`); err != nil {
		return err
	}
	_, err := p.conn.Exec(ctx, `ALTER TABLE applied_migrations ADD COLUMN IF NOT EXISTS dirty boolean NOT NULL DEFAULT false`)
	return err
}

func (p *pgxMigrateConn) BootstrapLegacy(ctx context.Context, files []MigrationFile) error {
	return bootstrapLegacyBaseline(ctx, p.conn, files)
}

func (p *pgxMigrateConn) LoadApplied(ctx context.Context) (map[string]appliedRecord, error) {
	applied := make(map[string]appliedRecord)
	rows, err := p.conn.Query(ctx, `SELECT filename, sha256, dirty FROM applied_migrations ORDER BY filename ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name, sum string
		var dirty bool
		if err := rows.Scan(&name, &sum, &dirty); err != nil {
			return nil, err
		}
		applied[name] = appliedRecord{SHA256: sum, Dirty: dirty}
	}
	return applied, rows.Err()
}

func (p *pgxMigrateConn) MarkDirty(ctx context.Context, name, sum string) error {
	_, err := p.conn.Exec(ctx, `INSERT INTO applied_migrations (filename, sha256, dirty) VALUES ($1, $2, true)`, name, sum)
	return err
}

func (p *pgxMigrateConn) ExecMigration(ctx context.Context, sql string) error {
	_, err := p.conn.Exec(ctx, sql)
	return err
}

func (p *pgxMigrateConn) MarkClean(ctx context.Context, name string) error {
	_, err := p.conn.Exec(ctx, `UPDATE applied_migrations SET dirty = false, applied_at = now() WHERE filename = $1`, name)
	return err
}

// verifyAppliedChecksums checks that no already-applied migration was mutated.
func verifyAppliedChecksums(applied map[string]string, files []MigrationFile) ([]MigrationFile, error) {
	recs := make(map[string]appliedRecord, len(applied))
	for k, v := range applied {
		recs[k] = appliedRecord{SHA256: v}
	}
	return verifyAppliedState(recs, files)
}

// verifyAppliedState refuses to run if any recorded migration is marked dirty
// or has a mismatched SHA-256 checksum, then returns the ordered pending files (B-009).
func verifyAppliedState(applied map[string]appliedRecord, files []MigrationFile) ([]MigrationFile, error) {
	// Check dirty flag across ALL recorded rows first (even unknown/future names).
	dirtyNames := make([]string, 0)
	for name, rec := range applied {
		if rec.Dirty {
			dirtyNames = append(dirtyNames, name)
		}
	}
	if len(dirtyNames) > 0 {
		sort.Strings(dirtyNames)
		return nil, fmt.Errorf("%w: %s", ErrMigrationDirty, strings.Join(dirtyNames, ", "))
	}

	pending := make([]MigrationFile, 0, len(files))
	for _, f := range files {
		if existing, ok := applied[f.Name]; ok {
			if existing.SHA256 != f.SHA256 && (f.LineEndingSHA256 == "" || existing.SHA256 != f.LineEndingSHA256) && !isLegacyMigrationChecksum(f.Name, existing.SHA256) {
				return nil, fmt.Errorf("migration checksum mismatch for %s (recorded=%s, current=%s): refusing to run mutated migration",
					f.Name, existing.SHA256, f.SHA256)
			}
			continue
		}
		pending = append(pending, f)
	}
	return pending, nil
}

// runMigrateCLI implements `ruru-server migrate [--owner-env PATH]`:
// reads RURU_OWNER_DSN from C:\ProgramData\Ruru\Keys\owner.env, tracks applied
// migrations with SHA-256 verification in applied_migrations, refuses mutated
// migrations, and applies pending migrations cleanly.
func runMigrateCLI(args []string) error {
	fsFlags := flag.NewFlagSet("migrate", flag.ContinueOnError)
	ownerEnv := fsFlags.String("owner-env", defaultOwnerEnvPath(), "Path to owner.env containing RURU_OWNER_DSN")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}

	dsn := loadOwnerDSNFromEnvFile(*ownerEnv)
	if dsn == "" {
		return fmt.Errorf("RURU_OWNER_DSN not found in %s or environment; run upgrade-local.ps1 to initialize owner.env", *ownerEnv)
	}

	files, err := loadEmbeddedMigrations()
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return errors.New("no embedded migrations found")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return fmt.Errorf("connect PostgreSQL as migration owner: %w", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()

	appliedCount, err := applyMigrations(ctx, conn, files)
	if err != nil {
		return err
	}
	if appliedCount == 0 {
		fmt.Printf("Database schema is up to date (%d migrations verified).\n", len(files))
	} else {
		fmt.Printf("Migration complete: applied %d pending migration(s).\n", appliedCount)
	}
	return nil
}

// applyMigrations acquires a PostgreSQL advisory lock, ensures applied_migrations
// (with dirty flag) exists, reconciles legacy 0001..0005 markers, refuses dirty
// or mutated migrations, and applies pending migrations in lexical order.
func applyMigrations(ctx context.Context, conn *pgx.Conn, files []MigrationFile) (int, error) {
	return applyMigrationsWithConn(ctx, &pgxMigrateConn{conn: conn}, files)
}

func applyMigrationsWithConn(ctx context.Context, db migrateConn, files []MigrationFile) (int, error) {
	locked, err := db.TryAdvisoryLock(ctx, migrateAdvisoryLockID)
	if err != nil {
		return 0, fmt.Errorf("acquire migration advisory lock: %w", err)
	}
	if !locked {
		return 0, ErrMigrateLocked
	}
	defer func() {
		_ = db.AdvisoryUnlock(context.Background(), migrateAdvisoryLockID)
	}()

	if err := db.EnsureAppliedTable(ctx); err != nil {
		return 0, fmt.Errorf("create applied_migrations table: %w", err)
	}

	// Always reconcile the legacy baseline: it only records 0001..0005 whose
	// objects already exist and are not yet recorded, so it is safe to repeat
	// and repairs a partially recorded baseline.
	if err := db.BootstrapLegacy(ctx, files); err != nil {
		return 0, fmt.Errorf("bootstrap legacy migration baseline: %w", err)
	}

	applied, err := db.LoadApplied(ctx)
	if err != nil {
		return 0, fmt.Errorf("read applied_migrations: %w", err)
	}

	pending, err := verifyAppliedState(applied, files)
	if err != nil {
		return 0, err
	}
	if len(pending) == 0 {
		return 0, nil
	}

	for _, mf := range pending {
		fmt.Printf("Applying migration %s...\n", mf.Name)
		if err := db.MarkDirty(ctx, mf.Name, mf.SHA256); err != nil {
			return 0, fmt.Errorf("mark migration %s dirty: %w", mf.Name, err)
		}
		if err := db.ExecMigration(ctx, mf.SQL); err != nil {
			return 0, fmt.Errorf("apply migration %s (marked dirty): %w", mf.Name, err)
		}
		if err := db.MarkClean(ctx, mf.Name); err != nil {
			return 0, fmt.Errorf("clear dirty flag for migration %s: %w", mf.Name, err)
		}
		fmt.Printf("Applied %s (sha256=%s).\n", mf.Name, mf.SHA256[:16])
	}
	return len(pending), nil
}

// legacyBaselineChecks maps each pre-Stage-2 migration (0001..0005) to a marker
// object query that ONLY that migration creates.
var legacyBaselineChecks = map[string]string{
	"0001_init.sql":                  `SELECT to_regclass('public.tenants') IS NOT NULL`,
	"0002_audit_chain.sql":           `SELECT to_regclass('public.audit_chain_head') IS NOT NULL`,
	"0003_setup_done_lock.sql":       `SELECT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_installation_setup_done_immutable')`,
	"0004_api_store.sql":             `SELECT to_regclass('public.smtp_settings') IS NOT NULL`,
	"0005_auth_invites_recovery.sql": `SELECT to_regclass('public.admin_recovery_codes') IS NOT NULL`,
}

// bootstrapLegacyBaseline detects tables/triggers created by migrations 0001..0005
// on pre-Stage-2 live installations and records their exact checksums once so
// 0006+ applies cleanly without re-running already-present DDL.
func bootstrapLegacyBaseline(ctx context.Context, conn *pgx.Conn, files []MigrationFile) error {
	for _, mf := range files {
		q, ok := legacyBaselineChecks[mf.Name]
		if !ok {
			continue
		}
		var exists bool
		if err := conn.QueryRow(ctx, q).Scan(&exists); err != nil {
			return err
		}
		if exists {
			if _, err := conn.Exec(ctx, `INSERT INTO applied_migrations (filename, sha256) VALUES ($1, $2) ON CONFLICT DO NOTHING`, mf.Name, mf.SHA256); err != nil {
				return err
			}
		}
	}
	return nil
}

// legacyMigrationChecksums lists digests recorded by earlier Windows builds for files whose
// text is unchanged but whose line endings were mixed (a few lines CRLF, the rest LF) in that
// checkout, so neither a pure LF nor a pure CRLF digest matches. Each entry is a fixed digest of
// one file name, so it cannot be used to accept different text.
var legacyMigrationChecksums = map[string]string{
	"0048_feature_flags.sql": "0882796558618f0806bcaed55142ce0174cd5cee476824960e5fbea51f7a8352",
}

// otherLineEndingDigest returns the SHA-256 of raw with its line endings switched:
// text that has CRLF is hashed with LF, text that has only LF is hashed with CRLF.
func otherLineEndingDigest(raw []byte) string {
	var other []byte
	if bytes.Contains(raw, []byte("\r\n")) {
		other = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	} else {
		other = bytes.ReplaceAll(raw, []byte("\n"), []byte("\r\n"))
	}
	sum := sha256.Sum256(other)
	return hex.EncodeToString(sum[:])
}

// isLegacyMigrationChecksum reports whether sum is the pinned legacy digest of this exact file name.
func isLegacyMigrationChecksum(name, sum string) bool {
	legacy, ok := legacyMigrationChecksums[name]
	return ok && sum == legacy
}
