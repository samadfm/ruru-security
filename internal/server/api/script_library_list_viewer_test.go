// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestScriptLibraryListViewer200 verifies that a viewer (read-only role) gets
// HTTP 200 when listing the script library via GET /api/v1/script-library
// (router.go:1078), and sees only scripts from tenants they can access.
//
// handleListScriptLibrary authenticates the caller but does not require a write
// role. A client-scoped viewer sees only scripts in their own tenants via
// ListScriptLibraryForTenants.
//
// The test fails if the fix is removed: adding a role or scope gate (for
// example requireWriteRole or an MSP-admin check) to the list handler rejects
// the viewer with 403/401 instead of 200, and removing the tenant filter lets
// the viewer see another client's scripts.
func TestScriptLibraryListViewer200(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemStore()
	srv := &Server{deps: Dependencies{Store: store}}

	clientA, err := store.CreateClient(ctx, Client{ID: "script-lib-list-client-a", Name: "Client A"})
	if err != nil {
		t.Fatalf("create client A: %v", err)
	}
	clientB, err := store.CreateClient(ctx, Client{ID: "script-lib-list-client-b", Name: "Client B"})
	if err != nil {
		t.Fatalf("create client B: %v", err)
	}

	scriptA := "script-lib-list-viewer-a"
	if _, err := store.CreateScriptLibrary(ctx, ScriptLibraryRecord{
		ID:         scriptA,
		TenantID:   clientA.ID,
		Name:       "Client A script",
		ScriptType: "powershell",
		IsBuiltin:  false,
		CreatedBy:  "owner@ruru.local",
		CreatedAt:  time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatalf("create script A: %v", err)
	}

	// A script in Client B that viewer A must not see.
	scriptB := "script-lib-list-viewer-b"
	if _, err := store.CreateScriptLibrary(ctx, ScriptLibraryRecord{
		ID:         scriptB,
		TenantID:   clientB.ID,
		Name:       "Client B script",
		ScriptType: "bash",
		IsBuiltin:  false,
		CreatedBy:  "owner@ruru.local",
		CreatedAt:  time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatalf("create script B: %v", err)
	}

	viewerA := &auth.Admin{
		ID:          "script-lib-list-viewer-a",
		Role:        auth.RoleViewer,
		TenantIDs:   []string{clientA.ID},
		TenantRoles: map[string]auth.Role{clientA.ID: auth.RoleViewer},
	}

	type route struct {
		name        string
		adm         *auth.Admin
		wantScripts []string
	}

	routes := []route{
		{
			name:        "viewer A lists scripts and sees Client A only",
			adm:         viewerA,
			wantScripts: []string{scriptA},
		},
	}

	for _, rt := range routes {
		t.Run(rt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/script-library", nil)
			req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, rt.adm))
			rec := httptest.NewRecorder()
			srv.handleListScriptLibrary(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("viewer %s = %d, want 200: %s", rt.name, rec.Code, rec.Body.String())
			}
			var body struct {
				Scripts []struct {
					ID string `json:"id"`
				} `json:"scripts"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("viewer %s body not valid JSON: %v", rt.name, err)
			}
			seen := map[string]bool{}
			for _, s := range body.Scripts {
				seen[s.ID] = true
			}
			for _, wantID := range rt.wantScripts {
				if !seen[wantID] {
					t.Fatalf("viewer %s scripts = %v, want script %q present", rt.name, body.Scripts, wantID)
				}
			}
			if len(body.Scripts) != len(rt.wantScripts) {
				t.Fatalf("viewer %s scripts = %v, want exactly %v", rt.name, body.Scripts, rt.wantScripts)
			}
		})
	}
}
