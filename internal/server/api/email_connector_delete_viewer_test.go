// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestEmailConnectorDeleteViewer403 verifies that a viewer role receives HTTP
// 403 on the email connector delete route. handleDeleteEmailConnector begins
// with requireWriteRole, which rejects auth.RoleViewer before the store is
// touched. If the role gate is removed from the handler, the viewer's request
// proceeds to GetEmailConnector with a non-existent connector and returns 404
// instead of 403, so this test fails.
//
// Route covered:
//   - DELETE /api/v1/clients/{clientID}/email-connectors/{connectorID}
//     (router.go:972, handleDeleteEmailConnector)
func TestEmailConnectorDeleteViewer403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemStore()

	client, err := store.CreateClient(ctx, Client{Name: "EmailConnectorDeleteViewer Ltd"})
	if err != nil {
		t.Fatal(err)
	}

	srv := &Server{deps: Dependencies{Store: store}}

	viewer := makeTestAdmin("viewer-delete-email-connector", auth.RoleViewer, []string{client.ID})

	req := httptest.NewRequest(http.MethodDelete,
		"/api/v1/clients/"+client.ID+"/email-connectors/conn-1", nil)
	req.SetPathValue("clientID", client.ID)
	req.SetPathValue("connectorID", "conn-1")
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleDeleteEmailConnector(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer DELETE /api/v1/clients/%s/email-connectors/conn-1 = %d, want 403",
			client.ID, rec.Code)
	}
}
