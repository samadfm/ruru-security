// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestEnrolmentTokenRevokeViewer403 verifies that a viewer role is rejected
// with HTTP 403 on the enrolment token revoke route by requireWriteRole,
// before any store access or audit write. If the requireWriteRole guard is
// removed from handleRevokeToken, a viewer can revoke the token and this
// test fails. The route is the real route registered in router.go:
// POST /api/v1/clients/{clientID}/tokens/{tokenID}/revoke.
func TestEnrolmentTokenRevokeViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	srv := &Server{deps: Dependencies{Store: store}}

	client, err := store.CreateClient(ctx, Client{Name: "Acme Ltd"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	_, tok, err := store.CreateToken(ctx, client.ID, "Viewer revoke target", 1, time.Hour, false)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}

	viewer := makeTestAdmin("viewer-1", auth.RoleViewer, []string{client.ID})
	owner := makeTestAdmin("owner-1", auth.RoleOwner, []string{client.ID})

	invoke := func(admin *auth.Admin) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+client.ID+"/tokens/"+tok.ID+"/revoke", nil)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, admin))
		req.SetPathValue("clientID", client.ID)
		req.SetPathValue("tokenID", tok.ID)
		rec := httptest.NewRecorder()
		srv.handleRevokeToken(rec, req)
		return rec
	}

	t.Run("viewer gets 403", func(t *testing.T) {
		rec := invoke(viewer)
		if !roleForbidden(rec) {
			t.Fatalf("viewer revoke = %d, want 403 write permission required: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("owner can still revoke", func(t *testing.T) {
		rec := invoke(owner)
		if rec.Code != http.StatusOK {
			t.Fatalf("owner revoke = %d, want 200: %s", rec.Code, rec.Body.String())
		}
	})
}
