// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestAppControlRuleCreateViewer403 verifies that a RoleViewer receives HTTP
// 403 on the application control rule create route
// POST /api/v1/policy-templates/{templateID}/app-control/allow-list
// (router.go:1011, handleAddAppControlAllowListEntry) before any store or
// step-up access. The handler calls requireWriteRole first, so the rejection
// is role-driven. The test fails if that gate is removed.
func TestAppControlRuleCreateViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "app-control-rule-client-a", Name: "Client A"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	templateID := "app-control-rule-template-a"
	if _, err := store.CreatePolicyTemplate(ctx, PolicyTemplate{
		ID:       templateID,
		TenantID: clientA.ID,
		Name:     "Application Control",
	}, nil, "owner"); err != nil {
		t.Fatalf("create policy template: %v", err)
	}

	viewer := makeTestAdmin("viewer", auth.RoleViewer, []string{clientA.ID})
	srv := &Server{deps: Dependencies{Store: store}}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/policy-templates/"+templateID+"/app-control/allow-list", jsonBody(AppControlAllowListEntry{
		Type:         "path",
		Value:        `C:\Windows\System32\notepad.exe`,
		FriendlyName: "Notepad",
	}))
	req.SetPathValue("templateID", templateID)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleAddAppControlAllowListEntry(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer: POST %s returned %d, want 403: %s", req.URL.Path, rec.Code, rec.Body.String())
	}
}
