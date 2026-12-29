// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestPolicyTemplateDeleteViewer403 verifies that a viewer (read-only role)
// receives HTTP 403 on the policy template delete route.
//
// Route: DELETE /api/v1/policy-templates/{templateID} (router.go:989), handled
// by handleDeletePolicyTemplate (policy_templates.go:287), which calls
// requireWriteRole before touching the store. The route carries no clientID
// path value, so requireWriteRole falls back to IsMSPAdmin, which a viewer
// does not satisfy.
//
// The test fails if requireWriteRole is removed from
// handleDeletePolicyTemplate: without it the viewer proceeds to
// GetPolicyTemplate with an existing template and the delete reaches the
// store, returning 200 instead of 403. The owner contrast (200) proves the
// route works and the viewer block is role driven. Only status codes are
// asserted, never message text.
func TestPolicyTemplateDeleteViewer403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemStore()

	template, err := store.CreatePolicyTemplate(ctx, PolicyTemplate{
		ID:        "tpl-delete-viewer",
		Name:      "Viewer delete target",
		IsBuiltin: false,
	}, json.RawMessage(`{}`), "owner@example.com")
	if err != nil {
		t.Fatalf("create policy template: %v", err)
	}

	viewer := makeTestAdmin("viewer-delete-policy-template", auth.RoleViewer, nil)
	owner := makeTestAdmin("owner-delete-policy-template", auth.RoleOwner, nil)
	srv := &Server{deps: Dependencies{Store: store}}

	deleteTemplate := func(adm *auth.Admin) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodDelete,
			"/api/v1/policy-templates/"+template.ID, nil)
		req.SetPathValue("templateID", template.ID)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, adm))
		rec := httptest.NewRecorder()
		srv.handleDeletePolicyTemplate(rec, req)
		return rec
	}

	// Viewer deleting a policy template is rejected by requireWriteRole: 403.
	if rec := deleteTemplate(viewer); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer DELETE /api/v1/policy-templates/%s = %d, want 403: %s",
			template.ID, rec.Code, rec.Body.String())
	}

	// Contrast: installation Owner passes the role gate and the delete
	// succeeds: 200.
	if rec := deleteTemplate(owner); rec.Code != http.StatusOK {
		t.Fatalf("owner DELETE /api/v1/policy-templates/%s = %d, want 200: %s",
			template.ID, rec.Code, rec.Body.String())
	}
}
