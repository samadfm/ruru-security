// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestEnrolmentTokenCreateViewer403 verifies that a viewer role is rejected
// with HTTP 403 on the enrolment token create route by requireWriteRole,
// before any step-up or store access. If the requireWriteRole guard is
// removed from handleCreateToken, a viewer can create an enrolment token
// and this test fails. The route is the real route registered in router.go:
// POST /api/v1/clients/{clientID}/tokens.
func TestEnrolmentTokenCreateViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	srv := &Server{deps: Dependencies{Store: store}}

	client, err := store.CreateClient(ctx, Client{Name: "Acme Ltd"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	viewer := makeTestAdmin("viewer-1", auth.RoleViewer, []string{client.ID})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+client.ID+"/tokens", jsonBody(map[string]any{
		"label":            "Viewer token",
		"max_uses":         1,
		"ttl_hours":        24,
		"require_approval": false,
	}))
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	req.SetPathValue("clientID", client.ID)
	rec := httptest.NewRecorder()
	srv.handleCreateToken(rec, req)
	if !roleForbidden(rec) {
		t.Fatalf("viewer create token = %d, want 403 write permission required: %s", rec.Code, rec.Body.String())
	}
}
