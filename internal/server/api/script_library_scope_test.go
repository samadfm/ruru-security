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

// TestScriptLibraryClientScopeAndViewerCreate verifies that a client-scoped
// admin of Client A receives 403 on Client B's script library routes, and that
// a viewer receives 403 on script library create.
//
// The test fails if the withClient scope guard on
// GET /api/v1/clients/{clientID}/script-library is removed: without it, a
// Client A admin would reach ListClientScriptLibrary for Client B and receive a
// 200 with Client B's scripts.
//
// The test also fails if requireWriteRole is removed from
// handleCreateScriptLibrary: without it, a viewer would bypass the role gate
// and proceed to CanWriteTenant, which returns a different 403 message, so the
// roleForbidden assertion below catches the missing gate.
func TestScriptLibraryClientScopeAndViewerCreate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	memStore := NewMemStore()
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{
		RP:              rp,
		Store:           authStore,
		Now:             func() time.Time { return now },
		BreachedChecker: auth.NewDefaultBreachedChecker(),
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Dependencies{
		Store:           memStore,
		Auth:            authSvc,
		Now:             func() time.Time { return now },
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Installation owner (MSP scope) creates Client A and Client B.
	ownerKey := newAPITestKey(t, "script-scope-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	clientA, err := memStore.CreateClient(ctx, Client{Name: "Client A", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}
	clientB, err := memStore.CreateClient(ctx, Client{Name: "Client B", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}

	// Mint a client-scoped admin session for Client A.
	mintClientAdmin := func(email, name, clientID string) (string, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, auth.RoleClientAdmin, []string{clientID})
		if err != nil {
			t.Fatalf("CreateInvite(%s): %v", email, err)
		}
		key := newAPITestKey(t, "key-"+email)
		rID, rCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
		if err != nil {
			t.Fatalf("BeginInviteAcceptance(%s): %v", email, err)
		}
		adm, err := authSvc.AcceptInvite(ctx, rID, tok, name, "AdminStrongPass!9876",
			key.register(t, base64.RawURLEncoding.EncodeToString(rCh), rp))
		if err != nil {
			t.Fatalf("AcceptInvite(%s): %v", email, err)
		}
		ck, sess, err := authSvc.RotateSession(ctx, adm.ID, "", "", "127.0.0.1:4210", false)
		if err != nil {
			t.Fatalf("RotateSession(%s): %v", email, err)
		}
		return ck, auth.CSRFTokenForSession(sess)
	}
	aCookie, aCSRF := mintClientAdmin("admin-a@clienta.test", "Admin A", clientA.ID)

	doReq := func(method, path string, ck, csrf string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode body: %v", err)
			}
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(ck))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set("Content-Type", "application/json")
		if csrf != "" {
			req.Header.Set(auth.CSRFHeaderName, csrf)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Positive control: Client A admin lists their own client script library (200).
	rec := doReq(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/script-library", aCookie, aCSRF, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET own client script library = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// Client A admin lists Client B's script library: 403 from the withClient
	// tenant scope guard on GET /api/v1/clients/{clientID}/script-library.
	rec = doReq(http.MethodGet, "/api/v1/clients/"+clientB.ID+"/script-library", aCookie, aCSRF, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET Client B script library as Client A admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Client A admin creates a script (MSP-scoped route): 403 from withMSP,
	// since a client-scoped admin is not an MSP admin.
	rec = doReq(http.MethodPost, "/api/v1/script-library", aCookie, aCSRF, map[string]any{
		"name":        "Cross client script",
		"script_type": "powershell",
		"tenant_id":   clientA.ID,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST script library as Client A admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// --- Viewer: create is rejected with 403 from requireWriteRole. ---
	// Call the handler directly so the viewer's session reaches the handler's
	// requireWriteRole gate (bypassing withMSP, which would also reject a
	// viewer but for a different reason).
	viewerStore := NewMemStore()
	viewerSrv := &Server{deps: Dependencies{Store: viewerStore}}
	if _, err := viewerStore.CreateClient(ctx, Client{ID: clientA.ID, Name: "Client A"}); err != nil {
		t.Fatalf("create client: %v", err)
	}

	viewer := &auth.Admin{
		ID:          "viewer-1",
		Role:        auth.RoleViewer,
		TenantIDs:   []string{clientA.ID},
		TenantRoles: map[string]auth.Role{clientA.ID: auth.RoleViewer},
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/script-library", jsonBody(map[string]any{
		"name":        "Viewer script",
		"script_type": "powershell",
		"tenant_id":   clientA.ID,
	}))
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec = httptest.NewRecorder()
	viewerSrv.handleCreateScriptLibrary(rec, req)
	if !roleForbidden(rec) {
		t.Fatalf("viewer create script library = %d, want 403 write permission required: %s", rec.Code, rec.Body.String())
	}
}
