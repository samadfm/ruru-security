// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestSoftwareCatalogueDeleteViewer403 verifies that a viewer role receives
// HTTP 403 on DELETE /api/v1/software-catalogue/{entryID} (router.go:1065).
//
// handleDeleteSoftwareCatalogueEntry rejects any principal whose role is not
// auth.RoleOwner before touching the store, so a viewer is rejected with 403
// on the delete route. The catalogue entry is created first so that without
// the role gate the viewer's delete would reach DeleteSoftwareCatalogueEntry
// and return 200: the test therefore fails if the gate is removed.
//
// Asserts the status code only, not the response message text.
func TestSoftwareCatalogueDeleteViewer403(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	memStore := NewMemStore()

	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           memStore,
		Auth:            authSvc,
		Now:             clock,
	})
	if err != nil {
		t.Fatal(err)
	}

	ownerKey := newAPITestKey(t, "sw-catalogue-delete-viewer-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Acme Ltd", Country: "NZ", ContactEmail: "it@acme.co.nz"})
	if err != nil {
		t.Fatal(err)
	}

	sha256 := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	catEntry := SoftwareCatalogueEntry{
		TenantID:        "", // installation-scoped
		PackageID:       "Test.DeleteViewerPackage",
		Source:          "winget",
		Version:         "1.0.0",
		InstallerSHA256: sha256,
		DisplayName:     "Test Delete Viewer Package",
		IsEnabled:       true,
		CreatedBy:       owner.ID,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	created, err := memStore.CreateSoftwareCatalogueEntry(ctx, catEntry, owner.ID)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("DELETE /api/v1/software-catalogue/{entryID}", srv.handleDeleteSoftwareCatalogueEntry)

	reqAs := func(adm *auth.Admin, method, path string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-sw-catalogue-delete-viewer", AdminID: adm.ID}, adm))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	viewer := &auth.Admin{ID: "viewer-sw-catalogue-delete", Role: auth.RoleViewer, TenantIDs: []string{clientA.ID}}
	deletePath := "/api/v1/software-catalogue/" + created.ID

	// Viewer deleting a catalogue entry is rejected with 403. Status code only.
	viewerRec := reqAs(viewer, http.MethodDelete, deletePath)
	if viewerRec.Code != http.StatusForbidden {
		t.Fatalf("viewer DELETE %s = %d, want 403", deletePath, viewerRec.Code)
	}

	// Contrast: the owner can delete the entry, proving the 403 is role
	// driven and the delete path itself works for a write role. Status code
	// only.
	ownerRec := reqAs(owner, http.MethodDelete, deletePath)
	if ownerRec.Code != http.StatusOK {
		t.Fatalf("owner DELETE %s = %d, want 200", deletePath, ownerRec.Code)
	}
}
