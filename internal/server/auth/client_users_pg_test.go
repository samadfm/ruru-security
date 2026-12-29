// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/serverdb"
)

func TestPgClientUsersRLSIsolation(t *testing.T) {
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
	svc, err := NewService(Config{
		RP:              rp,
		Store:           store,
		Now:             func() time.Time { return now },
		BreachedChecker: NewDefaultBreachedChecker(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Create two distinct tenants in PostgreSQL (tenants RLS requires id in ruru_tenants()).
	tenantA, err := randomUUID()
	if err != nil {
		t.Fatal(err)
	}
	tenantB, err := randomUUID()
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range []struct{ id, name string }{{tenantA, "RLS Client A"}, {tenantB, "RLS Client B"}} {
		if err := db.InTenants(ctx, []string{pair.id}, false, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1::uuid, $2)`, pair.id, pair.name)
			return err
		}); err != nil {
			t.Fatalf("insert tenant %s: %v", pair.name, err)
		}
	}

	// Create owner.
	regID, regCh, err := svc.BeginPasskeyRegistration(ctx, "pg-owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	ownerKey := newTestPasskey(t, "pg-client-users-owner")
	owner, _, err := svc.CreateOwner(ctx, regID, "pg-owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, regCh, rp, 0x45))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = db.InInstallation(context.Background(), false, false, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `DELETE FROM admins WHERE id = $1::uuid`, owner.ID)
			return err
		})
	})

	// Create one user in Tenant A (console_access=true) and one in Tenant B (console_access=false).
	userA, err := svc.CreateClientUser(ctx, owner.ID, tenantA, "usera@clienta.test", "User A", RoleClientAdmin, true, "PgClientUserPass!1234")
	if err != nil {
		t.Fatalf("CreateClientUser A: %v", err)
	}
	userB, err := svc.CreateClientUser(ctx, owner.ID, tenantB, "userb@clientb.test", "User B", RoleViewer, false, "")
	if err != nil {
		t.Fatalf("CreateClientUser B: %v", err)
	}
	if !userB.Disabled {
		t.Fatal("userB with console_access=false must be disabled")
	}

	// PostgreSQL RLS via ListClientUsers (InTenants) must isolate Tenant A from Tenant B.
	listA, err := store.ListClientUsers(ctx, tenantA)
	if err != nil {
		t.Fatalf("ListClientUsers A: %v", err)
	}
	if len(listA) != 1 || listA[0].ID != userA.ID {
		t.Fatalf("ListClientUsers A = %+v, want only %s", listA, userA.ID)
	}

	listB, err := store.ListClientUsers(ctx, tenantB)
	if err != nil {
		t.Fatalf("ListClientUsers B: %v", err)
	}
	if len(listB) != 1 || listB[0].ID != userB.ID {
		t.Fatalf("ListClientUsers B = %+v, want only %s", listB, userB.ID)
	}

	// Update role and disable User A, then verify via ListClientUsers.
	if err := svc.UpdateClientUserRole(ctx, owner.ID, tenantA, userA.ID, RoleViewer); err != nil {
		t.Fatalf("UpdateClientUserRole: %v", err)
	}
	if err := svc.DisableClientUser(ctx, owner.ID, tenantA, userA.ID); err != nil {
		t.Fatalf("DisableClientUser: %v", err)
	}
	listAAfter, err := store.ListClientUsers(ctx, tenantA)
	if err != nil || len(listAAfter) != 1 {
		t.Fatalf("ListClientUsers A after: %v len=%d", err, len(listAAfter))
	}
	if r, ok := listAAfter[0].TenantRoles[tenantA]; !ok || r != RoleViewer {
		t.Fatalf("role after update = %q ok=%v, want viewer", r, ok)
	}
	if !listAAfter[0].Disabled {
		t.Fatal("userA must be disabled after DisableClientUser")
	}
}
