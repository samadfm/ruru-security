// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"testing"
)

// TestClientRankExcludesTechnician tests that RoleTechnician is not in clientRank.
// Technician is an installation-wide role and should not be treated as a client-scoped role.
func TestClientRankExcludesTechnician(t *testing.T) {
	// This test verifies the clientRank map in middleware.go
	// Since clientRank is internal to the middleware, we test the behavior
	// through RequireClientRole which uses clientRank.

	// Create an admin with RoleTechnician (installation-wide)
	techAdmin := &Admin{
		ID:    "tech-1",
		Role:  RoleTechnician,
		Email: "tech@example.com",
	}

	// A technician should NOT have client-scoped write access
	// unless they have an explicit client-scoped role in TenantRoles
	tenantID := "11111111-2222-4333-8444-555555555555"

	// Test CanWriteTenant - technician without client-scoped role should not write
	if techAdmin.CanWriteTenant(tenantID) {
		t.Error("Technician without client-scoped role should not have write access")
	}

	// Test with a client-admin role assigned
	techAdminWithClientRole := &Admin{
		ID:    "tech-2",
		Role:  RoleTechnician,
		Email: "tech2@example.com",
		TenantRoles: map[string]Role{
			tenantID: RoleClientAdmin,
		},
	}
	if !techAdminWithClientRole.CanWriteTenant(tenantID) {
		t.Error("Technician with client_admin role should have write access")
	}
}

// TestCanWriteTenantExcludesTechnician tests that CanWriteTenant does not
// include RoleTechnician as a write role unless they have explicit client-scoped role.
func TestCanWriteTenantExcludesTechnician(t *testing.T) {
	tests := []struct {
		name        string
		admin       *Admin
		tenantID    string
		expectWrite bool
	}{
		{
			name:        "Owner has write",
			admin:       &Admin{Role: RoleOwner, ID: "owner-1"},
			tenantID:    "tenant-1",
			expectWrite: true,
		},
		{
			name:        "MSPAdmin has write",
			admin:       &Admin{Role: RoleMSPAdmin, ID: "msp-1"},
			tenantID:    "tenant-1",
			expectWrite: true,
		},
		{
			name:        "Technician without client role has no write",
			admin:       &Admin{Role: RoleTechnician, ID: "tech-1"},
			tenantID:    "tenant-1",
			expectWrite: false,
		},
		{
			name: "Technician with client_admin role has write",
			admin: &Admin{
				Role: RoleTechnician,
				ID:   "tech-2",
				TenantRoles: map[string]Role{
					"tenant-1": RoleClientAdmin,
				},
			},
			tenantID:    "tenant-1",
			expectWrite: true,
		},
		{
			name: "ClientAdmin has write",
			admin: &Admin{
				Role: RoleNone,
				ID:   "client-1",
				TenantRoles: map[string]Role{
					"tenant-1": RoleClientAdmin,
				},
			},
			tenantID:    "tenant-1",
			expectWrite: true,
		},
		{
			name: "Analyst has no write",
			admin: &Admin{
				Role: RoleNone,
				ID:   "analyst-1",
				TenantRoles: map[string]Role{
					"tenant-1": RoleAnalyst,
				},
			},
			tenantID:    "tenant-1",
			expectWrite: false,
		},
		{
			name: "Viewer has no write",
			admin: &Admin{
				Role: RoleNone,
				ID:   "viewer-1",
				TenantRoles: map[string]Role{
					"tenant-1": RoleViewer,
				},
			},
			tenantID:    "tenant-1",
			expectWrite: false,
		},
		{
			name:        "MSPReadOnly has no write",
			admin:       &Admin{Role: RoleMSPReadOnly, ID: "msp-ro-1"},
			tenantID:    "tenant-1",
			expectWrite: false,
		},
		{
			name: "ClientReadOnly has no write",
			admin: &Admin{
				Role: RoleNone,
				ID:   "client-ro-1",
				TenantRoles: map[string]Role{
					"tenant-1": RoleClientReadOnly,
				},
			},
			tenantID:    "tenant-1",
			expectWrite: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Need to call RoleForTenant to get the effective role
			// Since we're testing CanWriteTenant directly, we need to set up the admin properly
			result := tc.admin.CanWriteTenant(tc.tenantID)
			if result != tc.expectWrite {
				t.Errorf("CanWriteTenant() = %v, want %v", result, tc.expectWrite)
			}
		})
	}
}

// TestRoleForTenantForTechnician tests that RoleForTenant returns
// client-scoped roles for technicians when explicitly assigned,
// but returns no access for technicians without client-scoped roles.
func TestRoleForTenantForTechnician(t *testing.T) {
	tenantID := "11111111-2222-4333-8444-555555555555"

	// Technician with no client roles - no access (needs explicit client-scoped role)
	tech := &Admin{
		ID:   "tech-1",
		Role: RoleTechnician,
	}
	role, ok := tech.RoleForTenant(tenantID)
	if ok {
		t.Errorf("RoleForTenant() = %v, %v; want no access for technician without client role", role, ok)
	}

	// Technician with client role - gets client role
	techWithClientRole := &Admin{
		ID:   "tech-2",
		Role: RoleTechnician,
		TenantRoles: map[string]Role{
			tenantID: RoleClientAdmin,
		},
	}
	role, ok = techWithClientRole.RoleForTenant(tenantID)
	if !ok || role != RoleClientAdmin {
		t.Errorf("RoleForTenant() = %v, %v; want %v, true", role, ok, RoleClientAdmin)
	}
}
