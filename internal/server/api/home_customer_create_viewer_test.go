// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestCreateHomeCustomerViewer403 verifies that a RoleViewer receives HTTP
// 403 on POST /api/v1/home/customers before any store access.
// handleCreateHomeCustomer calls requireWriteRole first, which requires an
// installation Owner or MSP Admin role, so a viewer is rejected. The route
// exists in router.go at POST /api/v1/home/customers (router.go:723) behind
// withSession and withMSP, and needs no tenant or path values.
//
// Route: POST /api/v1/home/customers (router.go:723).
//
// The test fails if the requireWriteRole gate in handleCreateHomeCustomer is
// removed: without it the viewer's create request reaches CreateHomeCustomer
// on the MemStore, which performs no role check, and the create returns 201
// instead of 403. Only the status code is asserted, not the message text.
func TestCreateHomeCustomerViewer403(t *testing.T) {
	t.Parallel()
	store := NewMemStore()
	srv := &Server{deps: Dependencies{Store: store}}

	viewer := makeTestAdmin("viewer-home-customer", auth.RoleViewer, nil)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/home/customers", jsonBody(map[string]any{
		"name": "Viewer Family",
	}))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleCreateHomeCustomer(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer: POST %s returned %d, want 403: %s", req.URL.Path, rec.Code, rec.Body.String())
	}

	// Contrast: an installation Owner may create a home customer: 201. This
	// proves the route works and the viewer 403 comes from the role check,
	// not from a broken session or a missing route.
	owner := makeTestAdmin("owner-home-customer", auth.RoleOwner, nil)
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/home/customers", jsonBody(map[string]any{
		"name": "Owner Family",
	}))
	req2.Header.Set("Content-Type", "application/json")
	req2 = req2.WithContext(auth.WithPrincipal(req2.Context(), &auth.Session{}, owner))
	rec2 := httptest.NewRecorder()
	srv.handleCreateHomeCustomer(rec2, req2)
	if rec2.Code != http.StatusCreated {
		t.Fatalf("owner: POST %s returned %d, want 201: %s", req2.URL.Path, rec2.Code, rec2.Body.String())
	}
}
