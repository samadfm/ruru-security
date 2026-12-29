// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestMaintenanceWindowUpdateMalformedJSONBody400 verifies that an authenticated
// Owner sending a body that is not valid JSON to the maintenance window update
// route gets HTTP 400.
//
// handleUpdateMaintenanceWindow decodes the body with decodeJSONStrict before
// running step-up or touching the store. If the strict decode or its BadRequest
// mapping is removed, malformed bodies are no longer rejected with 400 and this
// test fails. Only the HTTP status code is asserted, never the message text.
func TestMaintenanceWindowUpdateMalformedJSONBody400(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	srv := &Server{deps: Dependencies{Store: store, Auth: authSvc}}

	client, err := store.CreateClient(ctx, Client{Name: "Maintenance Co Ltd"})
	if err != nil {
		t.Fatal(err)
	}

	owner := makeTestAdmin("owner-1", auth.RoleOwner, []string{client.ID})

	req := httptest.NewRequest(http.MethodPatch, "/api/v1/clients/"+client.ID+"/updates/windows/window-1", strings.NewReader("{not valid json"))
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-owner"}, owner))
	req.Header.Set("Origin", "https://test.ruru.local")
	req.Header.Set("X-Ruru-Request", "1")
	req.Header.Set("Content-Type", "application/json")
	req.SetPathValue("clientID", client.ID)
	req.SetPathValue("windowID", "window-1")

	rec := httptest.NewRecorder()
	srv.handleUpdateMaintenanceWindow(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed JSON body on maintenance window update = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
}
