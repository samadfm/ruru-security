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

// TestViewerCannotAddSoftwareCatalogueEntryWrite verifies that a viewer role is
// rejected with HTTP 403 when adding a software catalogue entry to a Client's
// allowed list via POST /api/v1/clients/{clientID}/software-catalogue.
//
// handleAddClientSoftwareCatalogueEntry rejects auth.RoleViewer with
// "viewer role cannot modify client catalogue" before touching the store.
// The test fails if that viewer gate is removed: without it the handler calls
// AddClientSoftwareCatalogueEntry on the MemStore, which performs no role
// check and returns 201.
func TestViewerCannotAddSoftwareCatalogueEntryWrite(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "sw-catalogue-write-viewer-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Write Viewer Ltd", Country: "NZ", ContactEmail: "it@writeviewer.co.nz"})
	if err != nil {
		t.Fatal(err)
	}

	sha256 := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	catEntry := SoftwareCatalogueEntry{
		TenantID:        "", // installation-scoped
		PackageID:       "Test.WriteViewerPackage",
		Source:          "winget",
		Version:         "1.0.0",
		InstallerSHA256: sha256,
		DisplayName:     "Test Write Viewer Package",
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
	mux.HandleFunc("POST /api/v1/clients/{clientID}/software-catalogue", srv.handleAddClientSoftwareCatalogueEntry)

	reqAs := func(adm *auth.Admin, body any) *httptest.ResponseRecorder {
		t.Helper()
		payload, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software-catalogue", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-sw-catalogue-write", AdminID: adm.ID}, adm))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	viewer := &auth.Admin{ID: "viewer-sw-catalogue-write", Role: auth.RoleViewer, TenantIDs: []string{clientA.ID}}
	viewerRec := reqAs(viewer, map[string]any{"catalogue_id": created.ID})
	if viewerRec.Code != http.StatusForbidden {
		t.Fatalf("viewer add software catalogue entry = %d, want 403: %s", viewerRec.Code, viewerRec.Body.String())
	}
	var errResp map[string]string
	if err := json.Unmarshal(viewerRec.Body.Bytes(), &errResp); err != nil {
		t.Fatal(err)
	}
	if errResp["error"] != "viewer role cannot modify client catalogue" {
		t.Fatalf("unexpected viewer error = %v, want viewer role cannot modify client catalogue", errResp)
	}

	// Contrast: the owner succeeds, proving the 403 is role driven and the add
	// path itself works for a write role.
	ownerRec := reqAs(owner, map[string]any{"catalogue_id": created.ID})
	if ownerRec.Code != http.StatusCreated {
		t.Fatalf("owner add software catalogue entry = %d, want 201: %s", ownerRec.Code, ownerRec.Body.String())
	}
}
