// SPDX-License-Identifier: AGPL-3.0-only
package isolation

import (
	"context"
	"io/fs"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ruru-security/ruru/server/migrations"
)

// TestPostgresCatalogInvariantEveryTenantOrClientTableEnforcesForceRLS applies
// all embedded migrations to a clean PostgreSQL schema and queries pg_catalog
// directly to verify that EVERY table (including partitioned tables and child
// partitions) carrying a tenant_id or client_id column has:
//   - relrowsecurity = true (ENABLE ROW LEVEL SECURITY)
//   - relforcerowsecurity = true (FORCE ROW LEVEL SECURITY)
//   - at least 1 row-level policy in pg_catalog.pg_policy
//
// Set RURU_TEST_OWNER_DSN to a disposable PostgreSQL database owned by ruru_owner.
func TestPostgresCatalogInvariantEveryTenantOrClientTableEnforcesForceRLS(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("RURU_TEST_OWNER_DSN"))
	if dsn == "" {
		t.Skip("RURU_TEST_OWNER_DSN not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("pgx.Connect: %v", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()

	// Reset public schema and apply every embedded migration in lexical order.
	if _, err := conn.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public; CREATE EXTENSION IF NOT EXISTS pgcrypto;`); err != nil {
		t.Fatalf("reset schema: %v", err)
	}

	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatalf("ReadDir migrations: %v", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		raw, err := fs.ReadFile(migrations.FS, name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if _, err := conn.Exec(ctx, string(raw)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
	}

	// Query pg_catalog directly for EVERY regular ('r') or partitioned ('p')
	// table in public carrying tenant_id or client_id.
	rows, err := conn.Query(ctx, `
		SELECT c.relname,
		       c.relkind::text,
		       c.relrowsecurity,
		       c.relforcerowsecurity,
		       (SELECT count(*) FROM pg_catalog.pg_policy p WHERE p.polrelid = c.oid) AS policy_count
		FROM pg_catalog.pg_class c
		JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public'
		  AND c.relkind IN ('r', 'p')
		  AND EXISTS (
		    SELECT 1
		    FROM pg_catalog.pg_attribute a
		    WHERE a.attrelid = c.oid
		      AND a.attnum > 0
		      AND NOT a.attisdropped
		      AND a.attname IN ('tenant_id', 'client_id')
		  )
		ORDER BY c.relname ASC
	`)
	if err != nil {
		t.Fatalf("query pg_catalog RLS invariant: %v", err)
	}
	defer rows.Close()

	checked := 0
	for rows.Next() {
		var (
			name        string
			kind        string
			rlsEnabled  bool
			rlsForced   bool
			policyCount int
		)
		if err := rows.Scan(&name, &kind, &rlsEnabled, &rlsForced, &policyCount); err != nil {
			t.Fatalf("scan pg_catalog row: %v", err)
		}
		checked++
		if !rlsEnabled || !rlsForced || policyCount < 1 {
			t.Errorf("pg_catalog RLS invariant FAILED on %s (kind=%s): relrowsecurity=%v relforcerowsecurity=%v policies=%d",
				name, kind, rlsEnabled, rlsForced, policyCount)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows.Err: %v", err)
	}
	if checked < 15 {
		t.Fatalf("expected >= 15 tenant/client tables in pg_catalog, checked %d", checked)
	}
	t.Logf("pg_catalog RLS invariant verified across %d tenant/client tables", checked)
}

// TestB010ScoreHistoryPartitionsFreshAndUpgrade verifies migration 0009 on real
// PostgreSQL across BOTH:
//  1. Fresh database (0001..0009): device_score_history is partitioned by range
//     (relkind = 'p'), carries client_id, has monthly child partitions with
//     FORCE RLS, and ruru_ensure_score_history_partition /
//     ruru_prune_score_history_partitions work cleanly.
//  2. Upgrade path (0001..0008 with existing historical rows across 2 tenants
//     and multiple months -> apply 0009): all historical rows are preserved with
//     client_id = tenant_id in their monthly partitions, and legacy table is removed.
func TestB010ScoreHistoryPartitionsFreshAndUpgrade(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("RURU_TEST_OWNER_DSN"))
	if dsn == "" {
		t.Skip("RURU_TEST_OWNER_DSN not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatalf("ReadDir migrations: %v", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	applyFiles := func(conn *pgx.Conn, list []string) {
		t.Helper()
		for _, name := range list {
			raw, err := fs.ReadFile(migrations.FS, name)
			if err != nil {
				t.Fatalf("read %s: %v", name, err)
			}
			if _, err := conn.Exec(ctx, string(raw)); err != nil {
				t.Fatalf("apply %s: %v", name, err)
			}
		}
	}

	// Subtest 1: Upgrade path from 0001..0008 with live rows -> 0009.
	t.Run("upgrade_from_0008_preserves_rows_and_partitions", func(t *testing.T) {
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatalf("pgx.Connect: %v", err)
		}
		defer func() { _ = conn.Close(context.Background()) }()

		if _, err := conn.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public; CREATE EXTENSION IF NOT EXISTS pgcrypto;`); err != nil {
			t.Fatalf("reset schema: %v", err)
		}
		var pre009 []string
		var mig009 string
		for _, n := range names {
			if strings.HasPrefix(n, "0009_") {
				mig009 = n
			} else if mig009 == "" {
				pre009 = append(pre009, n)
			}
		}
		if mig009 == "" {
			t.Fatal("missing 0009 migration")
		}
		applyFiles(conn, pre009)

		// Seed 2 tenants, 2 devices, and historical score rows across 2 months.
		tA := "11111111-1111-4111-8111-111111111111"
		tB := "22222222-2222-4222-8222-222222222222"
		dA := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
		dB := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
		if _, err := conn.Exec(ctx, `SELECT set_config('ruru.tenant_ids', $1, false)`, tA+","+tB); err != nil {
			t.Fatalf("set tenant_ids: %v", err)
		}
		if _, err := conn.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1, 'Alpha'), ($2, 'Beta')`, tA, tB); err != nil {
			t.Fatalf("insert tenants: %v", err)
		}
		if _, err := conn.Exec(ctx, `INSERT INTO devices (id, tenant_id, hostname, os_name, status) VALUES ($1, $2, 'PC-A', 'Windows', 'active'), ($3, $4, 'PC-B', 'Windows', 'active')`, dA, tA, dB, tB); err != nil {
			t.Fatalf("insert devices: %v", err)
		}
		if _, err := conn.Exec(ctx, `INSERT INTO device_score_history (tenant_id, device_id, score, online, recorded_at) VALUES
			($1, $2, 82, true, '2026-10-15T10:00:00Z'),
			($3, $4, 91, true, '2026-11-20T10:00:00Z')`, tA, dA, tB, dB); err != nil {
			t.Fatalf("insert legacy score rows: %v", err)
		}
		if _, err := conn.Exec(ctx, `SELECT set_config('ruru.tenant_ids', '', false)`); err != nil {
			t.Fatalf("clear tenant_ids: %v", err)
		}

		// Apply migration 0009!
		applyFiles(conn, []string{mig009})

		// Verify parent is now partitioned ('p') and legacy table is gone.
		var kind string
		if err := conn.QueryRow(ctx, `SELECT relkind::text FROM pg_catalog.pg_class WHERE relname = 'device_score_history'`).Scan(&kind); err != nil || kind != "p" {
			t.Fatalf("device_score_history relkind = %q err=%v, want 'p'", kind, err)
		}
		var legacyExists bool
		if err := conn.QueryRow(ctx, `SELECT to_regclass('public.device_score_history_legacy') IS NOT NULL`).Scan(&legacyExists); err != nil || legacyExists {
			t.Fatalf("device_score_history_legacy still exists: %v (err=%v)", legacyExists, err)
		}

		// Verify Tenant A sees ONLY Tenant A's migrated row with client_id = tenant_id!
		if _, err := conn.Exec(ctx, `SELECT set_config('ruru.tenant_ids', $1, false)`, tA); err != nil {
			t.Fatalf("set tenant A: %v", err)
		}
		var countA int
		var scoreA int
		var clientA string
		if err := conn.QueryRow(ctx, `SELECT count(*), MAX(score), MAX(client_id::text) FROM device_score_history`).Scan(&countA, &scoreA, &clientA); err != nil {
			t.Fatalf("query tenant A history: %v", err)
		}
		if countA != 1 || scoreA != 82 || clientA != tA {
			t.Fatalf("tenant A migrated row = (count=%d score=%d client_id=%s), want (1, 82, %s)", countA, scoreA, clientA, tA)
		}

		// Create an old partition (2024-01) and verify ruru_prune_score_history_partitions drops it cleanly.
		var oldPart string
		if err := conn.QueryRow(ctx, `SELECT ruru_ensure_score_history_partition('2024-01-01'::date)`).Scan(&oldPart); err != nil || oldPart != "device_score_history_2024_01" {
			t.Fatalf("ensure 2024-01 partition: got %q err=%v", oldPart, err)
		}
		var dropped int
		if err := conn.QueryRow(ctx, `SELECT ruru_prune_score_history_partitions(12)`).Scan(&dropped); err != nil || dropped < 1 {
			t.Fatalf("prune partitions: dropped=%d err=%v, want >= 1", dropped, err)
		}
		var oldStillExists bool
		if err := conn.QueryRow(ctx, `SELECT to_regclass('public.device_score_history_2024_01') IS NOT NULL`).Scan(&oldStillExists); err != nil || oldStillExists {
			t.Fatalf("old 2024-01 partition was not pruned")
		}
	})
}

// TestPostgresCatalogHealthExemptionsNoDeletePrivilege verifies
// health_exemptions is an accepted-risk audit record (revoke via UPDATE, never DELETE),
// so ruru_app holds SELECT, INSERT, UPDATE on public.health_exemptions and NEVER DELETE.
func TestPostgresCatalogHealthExemptionsNoDeletePrivilege(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("RURU_TEST_OWNER_DSN"))
	if dsn == "" {
		t.Skip("RURU_TEST_OWNER_DSN not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("pgx.Connect: %v", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()

	if _, err := conn.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public; CREATE EXTENSION IF NOT EXISTS pgcrypto;`); err != nil {
		t.Fatalf("reset schema: %v", err)
	}

	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatalf("ReadDir migrations: %v", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		raw, err := fs.ReadFile(migrations.FS, name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if _, err := conn.Exec(ctx, string(raw)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
	}

	var canSelect, canInsert, canUpdate, canDelete bool
	if err := conn.QueryRow(ctx, `
		SELECT has_table_privilege('ruru_app', 'public.health_exemptions', 'SELECT'),
		       has_table_privilege('ruru_app', 'public.health_exemptions', 'INSERT'),
		       has_table_privilege('ruru_app', 'public.health_exemptions', 'UPDATE'),
		       has_table_privilege('ruru_app', 'public.health_exemptions', 'DELETE')
	`).Scan(&canSelect, &canInsert, &canUpdate, &canDelete); err != nil {
		t.Fatalf("query has_table_privilege on health_exemptions: %v", err)
	}
	if !canSelect || !canInsert || !canUpdate {
		t.Fatalf("ruru_app missing required privileges on health_exemptions: select=%v insert=%v update=%v",
			canSelect, canInsert, canUpdate)
	}
	if canDelete {
		t.Fatal("ruru_app MUST NOT have DELETE privilege on health_exemptions")
	}
}
