// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
)

// newMultiClientOwnerAndUser creates an installation Owner (MSP admin) and a
// client-scoped user holding memberships in two Clients (clientA and clientB).
func newMultiClientOwnerAndUser(t *testing.T, ctx context.Context, svc *Service) (owner, user *Admin, clientA, clientB string) {
	t.Helper()

	rp := approval.RelyingParty{ID: "ruru.example.co.nz", Origin: "https://ruru.example.co.nz"}
	ownerKey := newTestPasskey(t, "multi-client-owner")
	var err error
	regID, regCh, err := svc.BeginPasskeyRegistration(ctx, "owner@multi.example.co.nz", "127.0.0.1:4000")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration owner: %v", err)
	}
	owner, _, err = svc.CreateOwner(ctx, regID, "owner@multi.example.co.nz", "Owner", "", ownerKey.register(t, regCh, rp, 0x45))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}

	clientA, err = randomUUID()
	if err != nil {
		t.Fatal(err)
	}
	clientB, err = randomUUID()
	if err != nil {
		t.Fatal(err)
	}

	user, err = svc.CreateClientUser(ctx, owner.ID, clientA, "user@multi.example.co.nz", "Multi Client User", RoleClientAdmin, true, "Southern-Alps-Kea-2026!")
	if err != nil {
		t.Fatalf("CreateClientUser: %v", err)
	}
	if len(user.TenantRoles) != 1 {
		t.Fatalf("new user must start with exactly 1 Client membership, got %d", len(user.TenantRoles))
	}

	// Grant the user a second Client membership so len(TenantRoles) > 1.
	if err := svc.store.UpdateAdminRole(ctx, user.ID, RoleClientAdmin, []string{clientA, clientB}); err != nil {
		t.Fatalf("store.UpdateAdminRole second membership: %v", err)
	}
	user, err = svc.store.GetAdminByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetAdminByID user: %v", err)
	}
	if len(user.TenantRoles) != 2 {
		t.Fatalf("user must hold 2 Client memberships, got %d: %v", len(user.TenantRoles), user.TenantRoles)
	}
	return owner, user, clientA, clientB
}

// membershipStillIntact fails the test when the user no longer holds both
// Client memberships or has an unexpected disabled state.
func membershipStillIntact(t *testing.T, ctx context.Context, svc *Service, userID, clientA, clientB string, wantDisabled bool) *Admin {
	t.Helper()
	user, err := svc.store.GetAdminByID(ctx, userID)
	if err != nil {
		t.Fatalf("GetAdminByID user after: %v", err)
	}
	if len(user.TenantRoles) != 2 {
		t.Fatalf("second Client membership lost: TenantRoles=%v, want both %s and %s", user.TenantRoles, clientA, clientB)
	}
	if _, ok := user.TenantRoles[clientA]; !ok {
		t.Fatalf("clientA membership missing after blocked change: %v", user.TenantRoles)
	}
	if _, ok := user.TenantRoles[clientB]; !ok {
		t.Fatalf("clientB membership missing after blocked change: %v", user.TenantRoles)
	}
	if user.Disabled != wantDisabled {
		t.Fatalf("disabled=%v, want %v after blocked change", user.Disabled, wantDisabled)
	}
	return user
}

func TestMSPAdminCannotChangeRoleOfMultiClientUser(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemStore()
	svc, err := NewService(Config{
		RP:              approval.RelyingParty{ID: "ruru.example.co.nz", Origin: "https://ruru.example.co.nz"},
		Store:           store,
		Now:             func() time.Time { return time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC) },
		BreachedChecker: NewDefaultBreachedChecker(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	owner, user, clientA, clientB := newMultiClientOwnerAndUser(t, ctx, svc)

	// MSP admin must be forbidden from changing the role of a user in 2 Clients.
	if err := svc.UpdateClientUserRole(ctx, owner.ID, clientA, user.ID, RoleViewer); !errors.Is(err, ErrForbidden) {
		t.Fatalf("UpdateClientUserRole multi-client user = %v, want ErrForbidden", err)
	}
	// The second Client membership must still be intact afterwards.
	membershipStillIntact(t, ctx, svc, user.ID, clientA, clientB, false)
}

func TestMSPAdminCannotDisableMultiClientUser(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemStore()
	svc, err := NewService(Config{
		RP:              approval.RelyingParty{ID: "ruru.example.co.nz", Origin: "https://ruru.example.co.nz"},
		Store:           store,
		Now:             func() time.Time { return time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC) },
		BreachedChecker: NewDefaultBreachedChecker(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	owner, user, clientA, clientB := newMultiClientOwnerAndUser(t, ctx, svc)

	// MSP admin must be forbidden from disabling a user in 2 Clients.
	if err := svc.DisableClientUser(ctx, owner.ID, clientA, user.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("DisableClientUser multi-client user = %v, want ErrForbidden", err)
	}
	// The second Client membership must still be intact afterwards.
	membershipStillIntact(t, ctx, svc, user.ID, clientA, clientB, false)
}

func TestMSPAdminCanChangeRoleAndDisableSingleClientUser(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemStore()
	svc, err := NewService(Config{
		RP:              approval.RelyingParty{ID: "ruru.example.co.nz", Origin: "https://ruru.example.co.nz"},
		Store:           store,
		Now:             func() time.Time { return time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC) },
		BreachedChecker: NewDefaultBreachedChecker(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	rp := approval.RelyingParty{ID: "ruru.example.co.nz", Origin: "https://ruru.example.co.nz"}
	ownerKey := newTestPasskey(t, "single-client-owner")
	regID, regCh, err := svc.BeginPasskeyRegistration(ctx, "owner@single.example.co.nz", "127.0.0.1:4000")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration owner: %v", err)
	}
	owner, _, err := svc.CreateOwner(ctx, regID, "owner@single.example.co.nz", "Owner", "", ownerKey.register(t, regCh, rp, 0x45))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}

	clientA, err := randomUUID()
	if err != nil {
		t.Fatal(err)
	}
	user, err := svc.CreateClientUser(ctx, owner.ID, clientA, "user@single.example.co.nz", "Single Client User", RoleClientAdmin, true, "Southern-Alps-Kea-2026!")
	if err != nil {
		t.Fatalf("CreateClientUser: %v", err)
	}

	// A user in exactly 1 Client can have their role changed by an MSP admin.
	if err := svc.UpdateClientUserRole(ctx, owner.ID, clientA, user.ID, RoleViewer); err != nil {
		t.Fatalf("UpdateClientUserRole single-client user = %v, want nil", err)
	}
	user, err = svc.store.GetAdminByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetAdminByID user: %v", err)
	}
	if user.TenantRoles[clientA] != RoleViewer {
		t.Fatalf("role = %q, want viewer", user.TenantRoles[clientA])
	}

	// ...and can be disabled.
	if err := svc.DisableClientUser(ctx, owner.ID, clientA, user.ID); err != nil {
		t.Fatalf("DisableClientUser single-client user = %v, want nil", err)
	}
	user, err = svc.store.GetAdminByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetAdminByID user: %v", err)
	}
	if !user.Disabled {
		t.Fatal("single-client user must be disabled after DisableClientUser")
	}
}
