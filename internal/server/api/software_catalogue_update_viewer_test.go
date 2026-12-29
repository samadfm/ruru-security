// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestSoftwareCatalogueUpdateViewer403 verifies that a viewer role receives
// HTTP 403 on PATCH /api/v1/software-catalogue/{entryID} (router.go:1064,
// handleUpdateSoftwareCatalogueEntry) before any store access.
//
// handleUpdateSoftwareCatalogueEntry rejects any principal whose role is not
// auth.RoleOwner on the first line, so a viewer is refused with 403 on the
// update route. The catalogue entry is created first so that without the role
// gate the viewer's update would reach GetSoftwareCatalogueEntry and then
// UpdateSoftwareCatalogueEntry on the MemStore, which performs no role check,
// and return 200: the test therefore fails if the gate is removed.
//
// Asserts the status code only, not the response message text.
func TestSoftwareCatalogueUpdateViewer403(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "sw-catalogue-update-viewer-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Update Viewer Ltd", Country: "NZ", ContactEmail: "it@updateviewer.co.nz"})
	if err != nil {
		t.Fatal(err)
	}

	sha256 := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	catEntry := SoftwareCatalogueEntry{
		TenantID:        "", // installation-scoped
		PackageID:       "Test.UpdateViewerPackage",
		Source:          "winget",
		Version:         "1.0.0",
		InstallerSHA256: sha256,
		DisplayName:     "Test Update Viewer Package",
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
	mux.HandleFunc("PATCH /api/v1/software-catalogue/{entryID}", srv.handleUpdateSoftwareCatalogueEntry)

	reqAs := func(adm *auth.Admin, body any) *httptest.ResponseRecorder {
		t.Helper()
		payload, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPatch, "/api/v1/software-catalogue/"+created.ID, bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-sw-catalogue-update-viewer", AdminID: adm.ID}, adm))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	viewer := &auth.Admin{ID: "viewer-sw-catalogue-update", Role: auth.RoleViewer, TenantIDs: []string{clientA.ID}}

	// Viewer updating a catalogue entry is rejected with 403. Status code only.
	viewerRec := reqAs(viewer, map[string]any{"display_name": "Updated by viewer"})
	if viewerRec.Code != http.StatusForbidden {
		t.Fatalf("viewer PATCH %s = %d, want 403: %s", created.ID, viewerRec.Code, viewerRec.Body.String())
	}

	// Contrast: the owner can update the entry, proving the 403 is role
	// driven and the update path itself works for a write role. Status code
	// only.
	ownerRec := reqAs(owner, map[string]any{"display_name": "Updated by owner"})
	if ownerRec.Code != http.StatusOK {
		t.Fatalf("owner PATCH %s = %d, want 200: %s", created.ID, ownerRec.Code, ownerRec.Body.String())
	}
}
