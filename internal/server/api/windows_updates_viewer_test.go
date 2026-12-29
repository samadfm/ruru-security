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

// TestWindowsUpdateWriteRolesViewer403 verifies that every Windows update
// write route rejects a viewer with HTTP 403. requireWriteRole runs before
// any store access in each write handler, so the rejection is role-driven and
// happens before step-up or command creation. The test fails if a
// requireWriteRole gate is removed from any write route.
func TestWindowsUpdateWriteRolesViewer403(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "windows-update-viewer-owner")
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

	mintAdminSession := func(email string, role auth.Role, tenants []string) (string, string, *auth.Admin) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, role, tenants)
		if err != nil {
			t.Fatalf("CreateInvite(%s): %v", email, err)
		}
		key := newAPITestKey(t, "key-"+email)
		rID, rCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
		if err != nil {
			t.Fatalf("BeginInviteAcceptance(%s): %v", email, err)
		}
		adm, err := authSvc.AcceptInvite(ctx, rID, tok, email, "StrongInvitePass!1234", key.register(t, base64.RawURLEncoding.EncodeToString(rCh), rp))
		if err != nil {
			t.Fatalf("AcceptInvite(%s): %v", email, err)
		}
		ck, sess, err := authSvc.RotateSession(ctx, adm.ID, "", "", "127.0.0.1:4210", false)
		if err != nil {
			t.Fatalf("RotateSession(%s): %v", email, err)
		}
		return ck, auth.CSRFTokenForSession(sess), adm
	}

	viewerCk, viewerCSRF, _ := mintAdminSession("viewer@ruru.local", auth.RoleViewer, []string{clientA.ID})

	doReq := func(ck, csrf string, method, path string, body any) *httptest.ResponseRecorder {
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

	ringID, _ := newUUIDv4()
	windowID, _ := newUUIDv4()

	// Every Windows update write route. requireWriteRole gates each one before
	// any store access, so a viewer on clientA must receive 403 on all of them.
	viewerWrites := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPut, "/api/v1/clients/" + clientA.ID + "/updates/approvals", map[string]any{"kb": "KB5048685", "decision": "pending"}},
		{http.MethodPost, "/api/v1/clients/" + clientA.ID + "/updates/rings", map[string]any{"name": "Viewer ring"}},
		{http.MethodPatch, "/api/v1/clients/" + clientA.ID + "/updates/rings/" + ringID, map[string]any{"name": "Viewer ring"}},
		{http.MethodDelete, "/api/v1/clients/" + clientA.ID + "/updates/rings/" + ringID, map[string]any{}},
		{http.MethodPost, "/api/v1/clients/" + clientA.ID + "/updates/windows", map[string]any{"name": "Viewer window", "schedule_type": "weekly", "window_start_utc": "02:00", "window_end_utc": "06:00", "reboot_policy": "if_required", "enabled": false}},
		{http.MethodPatch, "/api/v1/clients/" + clientA.ID + "/updates/windows/" + windowID, map[string]any{"name": "Viewer window"}},
		{http.MethodDelete, "/api/v1/clients/" + clientA.ID + "/updates/windows/" + windowID, map[string]any{}},
		{http.MethodPost, "/api/v1/clients/" + clientA.ID + "/updates/install", map[string]any{"targets": []string{"device"}, "kb": "KB5048685"}},
		{http.MethodPost, "/api/v1/clients/" + clientA.ID + "/updates/ring-assignments/recalculate", map[string]any{}},
	}
	for _, w := range viewerWrites {
		rec := doReq(viewerCk, viewerCSRF, w.method, w.path, w.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer %s %s: expected 403, got %d: %s", w.method, w.path, rec.Code, rec.Body.String())
		}
	}
}
