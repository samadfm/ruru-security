// SPDX-License-Identifier: AGPL-3.0-only

package serverdb

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

const (
	tenantA = "11111111-1111-1111-1111-111111111111"
	tenantB = "22222222-2222-2222-2222-222222222222"
)

func TestTenantList(t *testing.T) {
	cases := []struct {
		in   []string
		want string
		err  error
	}{
		{nil, "", ErrNoTenant},
		{[]string{}, "", ErrNoTenant},
		{[]string{tenantA}, tenantA, nil},
		{[]string{tenantA, tenantB, tenantA}, tenantA + "," + tenantB, nil},
		{[]string{"AAAAAAAA-1111-1111-1111-111111111111"}, "", ErrBadTenant},
		{[]string{tenantA + ",x"}, "", ErrBadTenant},
		{[]string{"1111111111111111111111111111111111-1"}, "", ErrBadTenant},
		{[]string{"00000000-0000-0000-0000-000000000000"}, "", ErrBadTenant},
		{[]string{"11111111-1111-1111-1111-11111111111g"}, "", ErrBadTenant},
		{[]string{"'; DROP TABLE devices; --"}, "", ErrBadTenant},
	}
	for _, c := range cases {
		got, err := tenantList(c.in)
		if !errors.Is(err, c.err) || got != c.want {
			t.Errorf("tenantList(%q) = %q, %v; want %q, %v", c.in, got, err, c.want, c.err)
		}
	}
	big := make([]string, MaxTenantsPerTx+1)
	for i := range big {
		big[i] = tenantA
	}
	if _, err := tenantList(big); !errors.Is(err, ErrTooManyTenants) {
		t.Errorf("oversized list: got %v", err)
	}
}

func FuzzTenantList(f *testing.F) {
	f.Add(tenantA)
	f.Add("x,y")
	f.Fuzz(func(t *testing.T, s string) {
		out, err := tenantList([]string{s})
		if err == nil {
			if out != s || !isCanonicalUUID(out) || strings.ContainsAny(out, ",' ") {
				t.Fatalf("accepted unsafe tenant %q", s)
			}
		}
	})
}

// Integration tests need a database prepared with server/migrations and
// tests/seed.sql, and 2 DSNs: RURU_TEST_APP_DSN (ruru_app) and
// RURU_TEST_SUPER_DSN (a superuser, to prove Open refuses it).
func appDB(t *testing.T) *DB {
	t.Helper()
	dsn := os.Getenv("RURU_TEST_APP_DSN")
	if dsn == "" {
		t.Skip("RURU_TEST_APP_DSN not set")
	}
	db, err := Open(context.Background(), dsn)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(db.Close)
	return db
}

func hostnames(t *testing.T, db *DB, tenants []string) []string {
	t.Helper()
	var names []string
	err := db.InTenants(context.Background(), tenants, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(context.Background(), "SELECT hostname FROM devices ORDER BY hostname")
		if err != nil {
			return err
		}
		names, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		t.Fatalf("InTenants: %v", err)
	}
	return names
}

func TestIsolation(t *testing.T) {
	db := appDB(t)
	if got := strings.Join(hostnames(t, db, []string{tenantA}), ","); got != "pc-a" {
		t.Errorf("tenant A sees %q", got)
	}
	if got := strings.Join(hostnames(t, db, []string{tenantB}), ","); got != "pc-b" {
		t.Errorf("tenant B sees %q", got)
	}
	if got := strings.Join(hostnames(t, db, []string{tenantA, tenantB}), ","); got != "pc-a,pc-b" {
		t.Errorf("MSP sees %q", got)
	}
}

func TestContextDoesNotLeakBetweenTransactions(t *testing.T) {
	db := appDB(t)
	// Use tenant A, then check that installation context on a reused
	// connection sees no tenant rows.
	_ = hostnames(t, db, []string{tenantA})
	for i := 0; i < 20; i++ {
		var n int
		err := db.InInstallation(context.Background(), false, false, func(tx pgx.Tx) error {
			return tx.QueryRow(context.Background(), "SELECT count(*) FROM devices").Scan(&n)
		})
		if err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("installation context saw %d tenant rows", n)
		}
	}
}

func TestCrossTenantWriteRejected(t *testing.T) {
	db := appDB(t)
	err := db.InTenants(context.Background(), []string{tenantA}, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(),
			"INSERT INTO devices (tenant_id, status) VALUES ($1, 'active')", tenantB)
		return err
	})
	if err == nil {
		t.Fatal("insert into another tenant succeeded")
	}
}

func TestErrorRollsBack(t *testing.T) {
	db := appDB(t)
	sentinel := errors.New("stop")
	err := db.InTenants(context.Background(), []string{tenantA}, false, func(tx pgx.Tx) error {
		if _, err := tx.Exec(context.Background(),
			"INSERT INTO devices (tenant_id, status, hostname) VALUES ($1, 'active', 'rollback-me')", tenantA); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("got %v", err)
	}
	for _, h := range hostnames(t, db, []string{tenantA}) {
		if h == "rollback-me" {
			t.Fatal("row survived rollback")
		}
	}
}

func TestOpenRefusesUnsafeRole(t *testing.T) {
	dsn := os.Getenv("RURU_TEST_SUPER_DSN")
	if dsn == "" {
		t.Skip("RURU_TEST_SUPER_DSN not set")
	}
	db, err := Open(context.Background(), dsn)
	if err == nil {
		db.Close()
		t.Fatal("Open accepted a superuser")
	}
	if !errors.Is(err, ErrUnsafeRole) {
		t.Fatalf("got %v", err)
	}
}
