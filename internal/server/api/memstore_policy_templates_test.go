// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"testing"
)

// TestMemStoreBuiltinPolicyTemplates tests MemStore semantics for built-in policy templates:
// - SeedBuiltinTemplatesForTenant stores built-in templates globally by bare ID (not tenantID:t.ID)
// - EnsureBuiltinPolicyTemplates is idempotent and does not duplicate
// - ListPolicyTemplates shows each built-in once
// - SetClientPolicyAssignment works with built-in templates (looks up by bare ID)
func TestMemStoreBuiltinPolicyTemplates(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	// Seed built-in templates for first tenant
	tenant1 := "11111111-1111-1111-1111-111111111111"
	err := store.SeedBuiltinTemplatesForTenant(ctx, tenant1)
	if err != nil {
		t.Fatalf("SeedBuiltinTemplatesForTenant failed: %v", err)
	}

	// Seed built-in templates for second tenant - should not duplicate
	tenant2 := "22222222-2222-2222-2222-222222222222"
	err = store.SeedBuiltinTemplatesForTenant(ctx, tenant2)
	if err != nil {
		t.Fatalf("SeedBuiltinTemplatesForTenant for second tenant failed: %v", err)
	}

	// ListPolicyTemplates should show each built-in once (5 total)
	templates, err := store.ListPolicyTemplates(ctx)
	if err != nil {
		t.Fatalf("ListPolicyTemplates failed: %v", err)
	}
	if len(templates) != 5 {
		t.Fatalf("expected 5 built-in templates, got %d", len(templates))
	}

	// Verify all are built-in
	for _, tmpl := range templates {
		if !tmpl.IsBuiltin {
			t.Errorf("template %s should be built-in", tmpl.ID)
		}
	}

	// Verify specific built-in template IDs exist
	builtinIDs := map[string]bool{
		"11111111-1111-4111-8111-111111111111": false, // Ruru Recommended
		"22222222-2222-4222-8222-222222222222": false, // Ruru Strict
		"33333333-3333-4333-8333-333333333333": false, // Monitor only
		"44444444-4444-4444-8444-444444444444": false, // Low
		"55555555-5555-4555-8555-555555555555": false, // Medium
	}
	for _, tmpl := range templates {
		if _, ok := builtinIDs[tmpl.ID]; ok {
			builtinIDs[tmpl.ID] = true
		}
	}
	for id, found := range builtinIDs {
		if !found {
			t.Errorf("missing built-in template %s", id)
		}
	}

	// GetPolicyTemplate should work with bare ID
	for id := range builtinIDs {
		tmpl, err := store.GetPolicyTemplate(ctx, id)
		if err != nil {
			t.Errorf("GetPolicyTemplate(%s) failed: %v", id, err)
		}
		if tmpl.ID != id {
			t.Errorf("GetPolicyTemplate returned wrong ID: got %s, want %s", tmpl.ID, id)
		}
		if !tmpl.IsBuiltin {
			t.Errorf("GetPolicyTemplate(%s) should return built-in template", id)
		}
	}

	// SetClientPolicyAssignment should work with built-in template ID
	clientID := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	builtinID := "11111111-1111-4111-8111-111111111111" // Ruru Recommended
	assignment, err := store.SetClientPolicyAssignment(ctx, clientID, builtinID, 1, "admin-1")
	if err != nil {
		t.Fatalf("SetClientPolicyAssignment with built-in template failed: %v", err)
	}
	if assignment.TemplateID != builtinID {
		t.Errorf("assignment.TemplateID = %s, want %s", assignment.TemplateID, builtinID)
	}
	if assignment.TemplateVersion != 1 {
		t.Errorf("assignment.TemplateVersion = %d, want 1", assignment.TemplateVersion)
	}

	// Verify assignment can be retrieved
	gotAssignment, err := store.GetClientPolicyAssignment(ctx, clientID)
	if err != nil {
		t.Fatalf("GetClientPolicyAssignment failed: %v", err)
	}
	if gotAssignment.TemplateID != builtinID {
		t.Errorf("gotAssignment.TemplateID = %s, want %s", gotAssignment.TemplateID, builtinID)
	}

	// EnsureBuiltinPolicyTemplates should be idempotent
	err = store.EnsureBuiltinPolicyTemplates(ctx)
	if err != nil {
		t.Fatalf("EnsureBuiltinPolicyTemplates failed: %v", err)
	}

	// List should still show 5
	templates, err = store.ListPolicyTemplates(ctx)
	if err != nil {
		t.Fatalf("ListPolicyTemplates after EnsureBuiltinPolicyTemplates failed: %v", err)
	}
	if len(templates) != 5 {
		t.Fatalf("expected 5 built-in templates after EnsureBuiltinPolicyTemplates, got %d", len(templates))
	}

	// Verify version count is still 5 (one per template)
	var totalVersions int
	for _, tmpl := range templates {
		versions, err := store.ListPolicyTemplateVersions(ctx, tmpl.ID)
		if err != nil {
			t.Errorf("ListPolicyTemplateVersions(%s) failed: %v", tmpl.ID, err)
		}
		totalVersions += len(versions)
	}
	if totalVersions != 5 {
		t.Errorf("expected 5 total template versions, got %d", totalVersions)
	}
}

// TestMemStoreEnsureBuiltinPolicyTemplatesNoTenants tests that EnsureBuiltinPolicyTemplates
// works when there are no tenants yet.
func TestMemStoreEnsureBuiltinPolicyTemplatesNoTenants(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	// No tenants created yet
	err := store.EnsureBuiltinPolicyTemplates(ctx)
	if err != nil {
		t.Fatalf("EnsureBuiltinPolicyTemplates with no tenants failed: %v", err)
	}

	// Should have seeded built-in templates globally
	templates, err := store.ListPolicyTemplates(ctx)
	if err != nil {
		t.Fatalf("ListPolicyTemplates failed: %v", err)
	}
	if len(templates) != 5 {
		t.Fatalf("expected 5 built-in templates, got %d", len(templates))
	}
}
