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

// TestClientSitesViewerUpdateDelete403 verifies that a viewer (read-only role)
// cannot update or delete client sites on any client, including a client the
// viewer belongs to. The create and list viewer cases are covered in
// client_sites_test.go; this file adds the update and delete cases where no
// viewer test existed. If requireWriteRole is removed from the rename or delete
// handler, a viewer gets past the gate and the test fails.
func TestClientSitesViewerUpdateDelete403(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 8, 6, 0, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	memStore := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           memStore,
		Auth:            authSvc,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	ownerKey := newAPITestKey(t, "t2930-sites-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCookie, ownerSess, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	clientA, _ := memStore.CreateClient(ctx, Client{Name: "Client A", Country: "NZ"})
	clientB, _ := memStore.CreateClient(ctx, Client{Name: "Client B", Country: "NZ"})

	// Client B viewer: read only on Client B, and no write role on any client.
	invTok, _, _ := authSvc.CreateInvite(ctx, owner.ID, "viewer@clientb.nz", auth.RoleViewer, []string{clientB.ID})
	vKey := newAPITestKey(t, "t2930-sites-viewer")
	vRegID, vRegCh, _, _, _ := authSvc.BeginInviteAcceptance(ctx, invTok, "127.0.0.1:4201")
	viewer, err := authSvc.AcceptInvite(ctx, vRegID, invTok, "Viewer B", "ViewerStrongPass!1234", vKey.register(t, base64.RawURLEncoding.EncodeToString(vRegCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	viewerCookie, viewerSess, _ := authSvc.RotateSession(ctx, viewer.ID, "", "", "127.0.0.1:4201", false)
	viewerCSRF := auth.CSRFTokenForSession(viewerSess)

	doReqAs := func(ck, csrf, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(ck))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		if csrf != "" {
			req.Header.Set(auth.CSRFHeaderName, csrf)
		}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	doOwner := func(method, path string, body any) *httptest.ResponseRecorder {
		return doReqAs(ownerCookie, ownerCSRF, method, path, body)
	}
	doViewer := func(method, path string, body any) *httptest.ResponseRecorder {
		return doReqAs(viewerCookie, viewerCSRF, method, path, body)
	}

	// Owner creates a site in Client A.
	createRec := doOwner(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/sites", map[string]any{"name": "Auckland HQ"})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("owner create site = %d, want 201: %s", createRec.Code, createRec.Body.String())
	}
	var site struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &site); err != nil || site.ID == "" {
		t.Fatalf("parse site id: %v", err)
	}

	// Viewer cannot update (rename) a site on Client A.
	if r := doViewer(http.MethodPatch, "/api/v1/clients/"+clientA.ID+"/sites/"+site.ID, map[string]any{"name": "Hacked"}); r.Code != http.StatusForbidden {
		t.Fatalf("viewer rename site on Client A = %d, want 403", r.Code)
	}

	// Viewer cannot delete a site on Client A.
	if r := doViewer(http.MethodDelete, "/api/v1/clients/"+clientA.ID+"/sites/"+site.ID, nil); r.Code != http.StatusForbidden {
		t.Fatalf("viewer delete site on Client A = %d, want 403", r.Code)
	}

	// Owner creates a site in Client B, the viewer's own client.
	createB := doOwner(http.MethodPost, "/api/v1/clients/"+clientB.ID+"/sites", map[string]any{"name": "Branch"})
	if createB.Code != http.StatusCreated {
		t.Fatalf("owner create site Client B = %d, want 201: %s", createB.Code, createB.Body.String())
	}
	var siteB struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(createB.Body.Bytes(), &siteB); err != nil || siteB.ID == "" {
		t.Fatalf("parse site B id: %v", err)
	}

	// Viewer cannot update (rename) a site on Client B even though it is the
	// viewer's own client; a viewer has no write role on any tenant.
	if r := doViewer(http.MethodPatch, "/api/v1/clients/"+clientB.ID+"/sites/"+siteB.ID, map[string]any{"name": "Hacked"}); r.Code != http.StatusForbidden {
		t.Fatalf("viewer rename site on Client B = %d, want 403", r.Code)
	}

	// Viewer cannot delete a site on Client B even though it is the viewer's own
	// client; a viewer has no write role on any tenant.
	if r := doViewer(http.MethodDelete, "/api/v1/clients/"+clientB.ID+"/sites/"+siteB.ID, nil); r.Code != http.StatusForbidden {
		t.Fatalf("viewer delete site on Client B = %d, want 403", r.Code)
	}
}
