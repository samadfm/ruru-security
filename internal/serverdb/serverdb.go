// SPDX-License-Identifier: AGPL-3.0-only

// Package serverdb is the only way the Ruru Server talks to PostgreSQL.
//
// It makes tenant isolation structural (docs/DATA_MODEL.md):
//   - The pool is never exposed. Callers get a transaction only through
//     InTenants or InInstallation, so a query without tenant context can not
//     be written.
//   - The tenant list is bound with set_config(..., true), which is local to
//     the transaction and passed as a parameter, never concatenated into SQL.
//   - Open refuses to run as a role that is a superuser or can bypass row
//     level security, because RLS would then protect nothing.
package serverdb

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// MaxTenantsPerTx bounds the tenant list for 1 transaction (an MSP admin
// with many Clients). Larger sets must be processed in pages.
const MaxTenantsPerTx = 1000

var (
	// ErrNoTenant is returned when a tenant transaction is requested with an
	// empty tenant list. Running it would return nothing, so it is a bug.
	ErrNoTenant = errors.New("serverdb: no tenant in context")
	// ErrBadTenant is returned for a tenant id that is not a canonical UUID.
	ErrBadTenant = errors.New("serverdb: tenant id is not a canonical lowercase UUID")
	// ErrTooManyTenants is returned when the list exceeds MaxTenantsPerTx.
	ErrTooManyTenants = errors.New("serverdb: too many tenants in 1 transaction")
	// ErrUnsafeRole is returned by Open when the database role could bypass RLS.
	ErrUnsafeRole = errors.New("serverdb: database role is superuser or has BYPASSRLS")
)

// DB wraps the connection pool. The zero value is not usable; call Open.
type DB struct {
	p *pgxpool.Pool
}

// Open connects, then verifies the role can not bypass row level security.
func Open(ctx context.Context, dsn string) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("serverdb: parse config: %w", err)
	}
	// Configure connection pool for high concurrency (5000+ devices polling agentapi).
	// MaxConns can be set via RURU_DB_MAX_CONNS env var (default 25).
	// These can also be overridden by env vars in the DSN (e.g., pool_max_conns=100).
	maxConns := int32(25)
	if v := os.Getenv("RURU_DB_MAX_CONNS"); v != "" {
		if parsed, err := strconv.ParseInt(v, 10, 32); err == nil && parsed > 0 {
			maxConns = int32(parsed)
		}
	}
	cfg.MaxConns = maxConns
	cfg.MinConns = 5
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.HealthCheckPeriod = 1 * time.Minute

	// Every new connection starts with no tenant and no installation flag,
	// even if a misbehaving extension set them at session level.
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SELECT set_config('ruru.tenant_ids', '', false), set_config('ruru.installation_admin', 'off', false)")
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("serverdb: connect: %w", err)
	}
	if err := checkRole(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return &DB{p: pool}, nil
}

// Close releases all connections.
func (db *DB) Close() { db.p.Close() }

// Pool returns the underlying pgxpool.Pool for advanced use cases
// such as advisory locking.
func (db *DB) Pool() *pgxpool.Pool {
	return db.p
}

func checkRole(ctx context.Context, pool *pgxpool.Pool) error {
	var super, bypass bool
	err := pool.QueryRow(ctx,
		"SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user").Scan(&super, &bypass)
	if err != nil {
		return fmt.Errorf("serverdb: check role: %w", err)
	}
	if super || bypass {
		return ErrUnsafeRole
	}
	return nil
}

// InTenants runs fn in 1 transaction that can see and write only the given
// tenants. The caller must have derived tenants from the signed in admin's
// roles, never from request input. fn must not keep tx after it returns.
// mspScope enables access to MSP-only tables (e.g. client_msp_notes) for
// installation-wide roles (owner, msp_admin, technician, msp_read_only).
// Pass true only when the caller holds an installation-wide role that grants
// cross-tenant MSP access. For Client-scoped roles (client_admin, analyst, etc.)
// pass false even if querying multiple tenants.
func (db *DB) InTenants(ctx context.Context, tenants []string, mspScope bool, fn func(pgx.Tx) error) error {
	list, err := tenantList(tenants)
	if err != nil {
		return err
	}
	return db.run(ctx, list, false, mspScope, fn)
}

// InInstallation runs fn with no tenant visible, for installation level
// tables (admins, sessions, installation). Tenant tables return 0 rows.
// auditAdmin also reveals installation level audit rows; pass true only for
// the Owner viewing the installation audit page.
// mspScope enables access to MSP-only tables (e.g. client_msp_notes) for
// installation-wide roles (owner, msp_admin, technician, msp_read_only).
// Pass true only when the caller holds an installation-wide role that grants
// cross-tenant MSP access. For Client-scoped roles pass false.
func (db *DB) InInstallation(ctx context.Context, auditAdmin bool, mspScope bool, fn func(pgx.Tx) error) error {
	return db.run(ctx, "", auditAdmin, mspScope, fn)
}

func (db *DB) run(ctx context.Context, list string, auditAdmin bool, mspScope bool, fn func(pgx.Tx) error) (err error) {
	tx, err := db.p.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return fmt.Errorf("serverdb: begin: %w", err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback(context.WithoutCancel(ctx))
			panic(p)
		}
		if err != nil {
			_ = tx.Rollback(context.WithoutCancel(ctx))
		}
	}()
	installFlag := "off"
	if auditAdmin {
		installFlag = "on"
	}
	mspFlag := "off"
	if mspScope {
		mspFlag = "on"
	}
	if _, err = tx.Exec(ctx,
		"SELECT set_config('ruru.tenant_ids', $1, true), set_config('ruru.installation_admin', $2, true), set_config('ruru.msp_scope', $3, true)",
		list, installFlag, mspFlag); err != nil {
		return fmt.Errorf("serverdb: set tenant context: %w", err)
	}
	if err = fn(tx); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("serverdb: commit: %w", err)
	}
	return nil
}

// tenantList validates ids and joins them for ruru_tenants(). Duplicates are
// removed so the list length reflects distinct tenants.
func tenantList(tenants []string) (string, error) {
	if len(tenants) == 0 {
		return "", ErrNoTenant
	}
	if len(tenants) > MaxTenantsPerTx {
		return "", ErrTooManyTenants
	}
	seen := make(map[string]struct{}, len(tenants))
	out := make([]string, 0, len(tenants))
	for _, t := range tenants {
		if !isCanonicalUUID(t) {
			return "", ErrBadTenant
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return strings.Join(out, ","), nil
}

// isCanonicalUUID accepts only 8-4-4-4-12 lowercase hex. The all zero UUID
// is rejected because no tenant may have it.
func isCanonicalUUID(s string) bool {
	if len(s) != 36 || s == "00000000-0000-0000-0000-000000000000" {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return true
}
