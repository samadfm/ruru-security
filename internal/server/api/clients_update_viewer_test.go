// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestClientUpdateViewer403 verifies that a viewer (read-only role) receives
// HTTP 403 when updating a client via PATCH /api/v1/clients/{clientID}.
// Route: PATCH /api/v1/clients/{clientID} (router.go:824), handled by
// handleUpdateClient (router.go:3436), which calls requireWriteRole before
// touching the store. requireWriteRole rejects RoleViewer because
// CanWriteTenant is false for RoleViewer.
//
// The test fails if requireWriteRole is removed from handleUpdateClient:
// without it the viewer reaches MemStore.UpdateClient and the update returns
// 200 instead of 403. The owner contrast (200) proves the route works and the
// viewer block is role driven. Only status codes are asserted, never message
// text.
func TestClientUpdateViewer403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{
		ID:   "22222222-2222-4222-8222-222222222222",
		Name: "Viewer Client Ltd",
	})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	viewer := makeTestAdmin("viewer", auth.RoleViewer, []string{clientA.ID})
	owner := makeTestAdmin("owner", auth.RoleOwner, []string{clientA.ID})
	srv := &Server{deps: Dependencies{Store: store}}

	updateClient := func(adm *auth.Admin) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(map[string]string{"name": "Viewer Client Updated"})
		req := httptest.NewRequest(http.MethodPatch, "/api/v1/clients/"+clientA.ID, &buf)
		req.SetPathValue("clientID", clientA.ID)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, adm))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.handleUpdateClient(rec, req)
		return rec
	}

	// Viewer updating a client is rejected by requireWriteRole: 403.
	if rec := updateClient(viewer); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer PATCH /api/v1/clients/%s = %d, want 403: %s", clientA.ID, rec.Code, rec.Body.String())
	}

	// Contrast: installation Owner updating the same client succeeds: 200.
	if rec := updateClient(owner); rec.Code != http.StatusOK {
		t.Fatalf("owner PATCH /api/v1/clients/%s = %d, want 200: %s", clientA.ID, rec.Code, rec.Body.String())
	}
}
