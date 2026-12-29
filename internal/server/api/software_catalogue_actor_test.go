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

// TestSoftwareCatalogueAuditActorIsAdminIDNotEmail verifies that every software
// catalogue write handler records an audit row where Actor is the admin ID and
// never the admin email. The test fails if the actor equals the email, which
// catches any regression that restores adm.Email in the audit entries.
func TestSoftwareCatalogueAuditActorIsAdminIDNotEmail(t *testing.T) {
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

	ownerKey := newAPITestKey(t, "sw-catalogue-actor-owner")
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
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-sw-catalogue-actor", AdminID: adm.ID}, adm))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	assertActorIsNotEmail := func(wantAction string) {
		t.Helper()
		audits, err := memStore.ListAudit(ctx, AuditQuery{Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range audits {
			if a.Action != wantAction {
				continue
			}
			if a.Actor == owner.Email {
				t.Fatalf("audit actor = %q for %q, equals admin email; want admin id %q", a.Actor, wantAction, owner.ID)
			}
			if a.Actor != owner.ID {
				t.Fatalf("audit actor = %q for %q, want admin id %q", a.Actor, wantAction, owner.ID)
			}
			return
		}
		t.Fatalf("missing audit row: action=%q", wantAction)
	}

	// Create (installation-scoped).
	rec := reqAs(owner, http.MethodPost, "/api/v1/software-catalogue", map[string]any{
		"package_id":       "Test.ActorCreatePackage",
		"source":           "winget",
		"version":          "1.0.0",
		"installer_sha256": sha256,
		"display_name":     "Test Actor Create Package",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	assertActorIsNotEmail("software.catalogue.create")

	// Update (installation-scoped).
	catEntry := SoftwareCatalogueEntry{
		TenantID:        "",
		PackageID:       "Test.ActorUpdatePackage",
		Source:          "winget",
		Version:         "1.0.0",
		InstallerSHA256: sha256,
		DisplayName:     "Test Actor Update Package",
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
	assertActorIsNotEmail("software.catalogue.update")

	// Delete (installation-scoped).
	catEntry2 := SoftwareCatalogueEntry{
		TenantID:        "",
		PackageID:       "Test.ActorDeletePackage",
		Source:          "winget",
		Version:         "1.0.0",
		InstallerSHA256: sha256,
		DisplayName:     "Test Actor Delete Package",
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
	assertActorIsNotEmail("software.catalogue.delete")

	// Add to client (client-scoped).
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
	assertActorIsNotEmail("software.catalogue.client_add")

	// Remove from client (client-scoped).
	rec = reqAs(owner, http.MethodDelete, "/api/v1/clients/"+clientA.ID+"/software-catalogue/"+added.ID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("remove from client = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	assertActorIsNotEmail("software.catalogue.client_remove")
}
