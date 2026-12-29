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

// TestClientSiteDeleteViewer403 verifies that a viewer (read-only role) receives
// HTTP 403 on DELETE /api/v1/clients/{clientID}/sites/{siteID}, both for a site
// on another client and for a site on the viewer's own client. The route is
// served through srv.Handler() so the router gate at router.go:930 is exercised.
// If requireWriteRole is removed from handleDeleteClientSite, a viewer gets past
// the gate and this test fails.
func TestClientSiteDeleteViewer403(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 8, 7, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "t6786-delete-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCookie, ownerSess, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	clientA, _ := memStore.CreateClient(ctx, Client{Name: "Client A", Country: "NZ"})
	clientB, _ := memStore.CreateClient(ctx, Client{Name: "Client B", Country: "NZ"})

	invTok, _, _ := authSvc.CreateInvite(ctx, owner.ID, "viewer@clientb.nz", auth.RoleViewer, []string{clientB.ID})
	vKey := newAPITestKey(t, "t6786-delete-viewer")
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

	siteID := ownerCreateSiteID(t, doOwner, clientA.ID)
	if siteID == "" {
		t.Fatal("owner did not create a site on Client A")
	}

	// Viewer cannot delete a site on Client A, a client the viewer does not belong to.
	if r := doViewer(http.MethodDelete, "/api/v1/clients/"+clientA.ID+"/sites/"+siteID, nil); r.Code != http.StatusForbidden {
		t.Fatalf("viewer delete site on Client A = %d, want 403", r.Code)
	}

	siteBID := ownerCreateSiteID(t, doOwner, clientB.ID)
	if siteBID == "" {
		t.Fatal("owner did not create a site on Client B")
	}

	// Viewer cannot delete a site on Client B, the viewer's own client; a viewer
	// has no write role on any tenant.
	if r := doViewer(http.MethodDelete, "/api/v1/clients/"+clientB.ID+"/sites/"+siteBID, nil); r.Code != http.StatusForbidden {
		t.Fatalf("viewer delete site on Client B = %d, want 403", r.Code)
	}
}

func ownerCreateSiteID(t *testing.T, doOwner func(string, string, any) *httptest.ResponseRecorder, clientID string) string {
	t.Helper()
	rec := doOwner(http.MethodPost, "/api/v1/clients/"+clientID+"/sites", map[string]any{"name": "Test Office"})
	if rec.Code != http.StatusCreated {
		return ""
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.ID == "" {
		return ""
	}
	return out.ID
}
