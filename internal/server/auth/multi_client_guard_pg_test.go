// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/serverdb"
)

// A user that belongs to more than one client must not be changed or disabled
// through a single client console. This needs the real database because the
// memberships are only visible under row level security.
func TestPgMultiClientUserGuard(t *testing.T) {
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
	store := NewPgStore(db)
	svc, err := NewService(Config{RP: rp, Store: store, Now: func() time.Time { return now }, BreachedChecker: NewDefaultBreachedChecker()})
	if err != nil {
		t.Fatal(err)
	}
	tenantA, _ := randomUUID()
	tenantB, _ := randomUUID()
	for _, p := range []struct{ id, name string }{{tenantA, "Guard A"}, {tenantB, "Guard B"}} {
		if err := db.InTenants(ctx, []string{p.id}, false, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1::uuid, $2)`, p.id, p.name)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	regID, regCh, err := svc.BeginPasskeyRegistration(ctx, "guard-owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	ownerKey := newTestPasskey(t, "pg-multi-guard-owner")
	owner, _, err := svc.CreateOwner(ctx, regID, "guard-owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, regCh, rp, 0x45))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = db.InInstallation(context.Background(), false, false, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `DELETE FROM admins WHERE id = $1::uuid`, owner.ID)
			return err
		})
	})
	user, err := svc.CreateClientUser(ctx, owner.ID, tenantA, "shared@guard.test", "Shared", RoleViewer, true, "PgGuardUserPass!1234")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO admin_roles (admin_id, tenant_id, role) VALUES ($1::uuid, $2::uuid, 'viewer')`, user.ID, tenantB)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.GetAdminByID(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.TenantRoles) != 2 {
		t.Fatalf("GetAdminByID loaded %d memberships, want 2", len(loaded.TenantRoles))
	}
	if err := svc.DisableClientUser(ctx, owner.ID, tenantA, user.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("DisableClientUser on a multi client user = %v, want ErrForbidden", err)
	}
	if err := svc.UpdateClientUserRole(ctx, owner.ID, tenantA, user.ID, RoleAnalyst); !errors.Is(err, ErrForbidden) {
		t.Fatalf("UpdateClientUserRole on a multi client user = %v, want ErrForbidden", err)
	}
}
