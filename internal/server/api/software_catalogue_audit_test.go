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

// TestSoftwareCatalogueAuditWritesActorAndClientID verifies that every software
// catalogue write handler records an audit row with the admin ID as Actor and
// the ClientID (for client-scoped operations) or no ClientID (installation
// scoped operations).
func TestSoftwareCatalogueAuditWritesActorAndClientID(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "sw-catalogue-audit-owner")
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

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/software-catalogue", srv.handleCreateSoftwareCatalogueEntry)
	mux.HandleFunc("PATCH /api/v1/software-catalogue/{entryID}", srv.handleUpdateSoftwareCatalogueEntry)
	mux.HandleFunc("DELETE /api/v1/software-catalogue/{entryID}", srv.handleDeleteSoftwareCatalogueEntry)
	mux.HandleFunc("POST /api/v1/clients/{clientID}/software-catalogue", srv.handleAddClientSoftwareCatalogueEntry)
	mux.HandleFunc("DELETE /api/v1/clients/{clientID}/software-catalogue/{entryID}", srv.handleRemoveClientSoftwareCatalogueEntry)

	reqAs := func(adm *auth.Admin, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var payload []byte
		if body != nil {
			payload, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(payload))
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-sw-catalogue-audit", AdminID: adm.ID}, adm))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	checkAudit := func(wantAction, wantClientID string) {
		t.Helper()
		audits, err := memStore.ListAudit(ctx, AuditQuery{Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, a := range audits {
			if a.Action == wantAction && a.Actor == owner.ID && a.ClientID == wantClientID {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing audit row: action=%q actor=%q clientID=%q", wantAction, owner.ID, wantClientID)
		}
	}

	// --- Create (installation-scoped, no ClientID) ---
	rec := reqAs(owner, http.MethodPost, "/api/v1/software-catalogue", map[string]any{
		"package_id":       "Test.CreatePackage",
		"source":           "winget",
		"version":          "1.0.0",
		"installer_sha256": sha256,
		"display_name":     "Test Create Package",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	checkAudit("software.catalogue.create", "")

	// --- Update (installation-scoped, no ClientID) ---
	catEntry := SoftwareCatalogueEntry{
		TenantID:        "",
		PackageID:       "Test.UpdatePackage",
		Source:          "winget",
		Version:         "1.0.0",
		InstallerSHA256: sha256,
		DisplayName:     "Test Update Package",
		IsEnabled:       true,
		CreatedBy:       owner.ID,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	created, err := memStore.CreateSoftwareCatalogueEntry(ctx, catEntry, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	rec = reqAs(owner, http.MethodPatch, "/api/v1/software-catalogue/"+created.ID, map[string]any{
		"display_name": "Updated Name",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	checkAudit("software.catalogue.update", "")

	// --- Delete (installation-scoped, no ClientID) ---
	catEntry2 := SoftwareCatalogueEntry{
		TenantID:        "",
		PackageID:       "Test.DeletePackage",
		Source:          "winget",
		Version:         "1.0.0",
		InstallerSHA256: sha256,
		DisplayName:     "Test Delete Package",
		IsEnabled:       true,
		CreatedBy:       owner.ID,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	created2, err := memStore.CreateSoftwareCatalogueEntry(ctx, catEntry2, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	rec = reqAs(owner, http.MethodDelete, "/api/v1/software-catalogue/"+created2.ID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	checkAudit("software.catalogue.delete", "")

	// --- Add to client (client-scoped, ClientID set) ---
	rec = reqAs(owner, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software-catalogue", map[string]any{
		"catalogue_id": created.ID,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("add to client = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var added struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &added); err != nil || added.ID == "" {
		t.Fatalf("add response missing id: %s", rec.Body.String())
	}
	checkAudit("software.catalogue.client_add", clientA.ID)

	// --- Remove from client (client-scoped, ClientID set) ---
	rec = reqAs(owner, http.MethodDelete, "/api/v1/clients/"+clientA.ID+"/software-catalogue/"+added.ID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("remove from client = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	checkAudit("software.catalogue.client_remove", clientA.ID)
}

// TestViewerCannotModifySoftwareCatalogueAudit verifies that a viewer role is
// refused with 403 on every software catalogue write handler, before any store
// or audit call happens. Removing the role gate lets the viewer reach the
// store, so the test fails if the gate is removed.
func TestViewerCannotModifySoftwareCatalogueAudit(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "sw-catalogue-audit-viewer-owner")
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
		TenantID:        "",
		PackageID:       "Test.ViewerPackage",
		Source:          "winget",
		Version:         "1.0.0",
		InstallerSHA256: sha256,
		DisplayName:     "Test Viewer Package",
		IsEnabled:       true,
		CreatedBy:       owner.ID,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	created, err := memStore.CreateSoftwareCatalogueEntry(ctx, catEntry, owner.ID)
	if err != nil {
		t.Fatal(err)
	}

	viewer := &auth.Admin{ID: "viewer-sw-catalogue-audit", Role: auth.RoleViewer, TenantIDs: []string{clientA.ID}}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/software-catalogue", srv.handleCreateSoftwareCatalogueEntry)
	mux.HandleFunc("PATCH /api/v1/software-catalogue/{entryID}", srv.handleUpdateSoftwareCatalogueEntry)
	mux.HandleFunc("DELETE /api/v1/software-catalogue/{entryID}", srv.handleDeleteSoftwareCatalogueEntry)
	mux.HandleFunc("POST /api/v1/clients/{clientID}/software-catalogue", srv.handleAddClientSoftwareCatalogueEntry)
	mux.HandleFunc("DELETE /api/v1/clients/{clientID}/software-catalogue/{entryID}", srv.handleRemoveClientSoftwareCatalogueEntry)

	reqAs := func(adm *auth.Admin, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var payload []byte
		if body != nil {
			payload, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(payload))
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-sw-catalogue-audit-viewer", AdminID: adm.ID}, adm))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// Viewer create is refused.
	if rec := reqAs(viewer, http.MethodPost, "/api/v1/software-catalogue", map[string]any{
		"package_id":       "Test.ViewerCreate",
		"source":           "winget",
		"version":          "1.0.0",
		"installer_sha256": sha256,
		"display_name":     "Test Viewer Create",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer create = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Viewer update is refused.
	if rec := reqAs(viewer, http.MethodPatch, "/api/v1/software-catalogue/"+created.ID, map[string]any{
		"display_name": "Tampered",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer update = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Viewer delete is refused.
	if rec := reqAs(viewer, http.MethodDelete, "/api/v1/software-catalogue/"+created.ID, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer delete = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Viewer add to client is refused.
	if rec := reqAs(viewer, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software-catalogue", map[string]any{
		"catalogue_id": created.ID,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer add to client = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Viewer remove from client is refused.
	if rec := reqAs(viewer, http.MethodDelete, "/api/v1/clients/"+clientA.ID+"/software-catalogue/"+created.ID, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer remove from client = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Contrast: owner succeeds on all paths, proving the 403 is role driven.
	if rec := reqAs(owner, http.MethodPost, "/api/v1/software-catalogue", map[string]any{
		"package_id":       "Test.OwnerContrast",
		"source":           "winget",
		"version":          "1.0.0",
		"installer_sha256": sha256,
		"display_name":     "Test Owner Contrast",
	}); rec.Code != http.StatusCreated {
		t.Fatalf("owner create = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	if rec := reqAs(owner, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software-catalogue", map[string]any{
		"catalogue_id": created.ID,
	}); rec.Code != http.StatusCreated {
		t.Fatalf("owner add to client = %d, want 201: %s", rec.Code, rec.Body.String())
	}
}
