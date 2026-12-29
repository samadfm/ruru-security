// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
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

// TestMeViewerReturnsViewerRole verifies that GET /api/v1/auth/me for a viewer
// scoped to a client returns HTTP 200 and the viewer role in the admin object.
// The test fails if handleMe stops returning the admin role (router.go) or if
// the withSession middleware is removed so a viewer can no longer read its own
// identity.
func TestMeViewerReturnsViewerRole(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	memStore := NewMemStore()
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{
		RP:              rp,
		Store:           authStore,
		Now:             clock,
		BreachedChecker: auth.NewDefaultBreachedChecker(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	srv, err := NewServer(Dependencies{
		Store:           memStore,
		Auth:            authSvc,
		Now:             clock,
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	h := srv.Handler()

	ownerKey := newAPITestKey(t, "me-viewer-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Viewer Client", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}

	// Invite a viewer to Client A and accept the invite to create the viewer admin.
	tok, _, err := authSvc.CreateInvite(ctx, owner.ID, "viewer@clienta.test", auth.RoleViewer, []string{clientA.ID})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	chID, ch, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4200")
	if err != nil {
		t.Fatalf("BeginInviteAcceptance: %v", err)
	}
	viewerKey := newAPITestKey(t, "me-viewer")
	viewer, err := authSvc.AcceptInvite(ctx, chID, tok, "Viewer", "ViewerStrongPass!9876",
		viewerKey.register(t, base64.RawURLEncoding.EncodeToString(ch), rp))
	if err != nil {
		t.Fatalf("AcceptInvite: %v", err)
	}
	if r, ok := viewer.RoleForTenant(clientA.ID); !ok || r != auth.RoleViewer {
		t.Fatalf("viewer role on Client A = %v, want %v", r, auth.RoleViewer)
	}

	// Rotate a session for the viewer and build the session cookie.
	sessionTok, _, err := authSvc.RotateSession(ctx, viewer.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
	cookie := auth.BuildSessionCookie(sessionTok)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(cookie)
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/me as viewer = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	var meOut struct {
		Admin auth.Admin `json:"admin"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &meOut); err != nil {
		t.Fatalf("decode /auth/me response: %v", err)
	}
	if meOut.Admin.ID != viewer.ID {
		t.Fatalf("/auth/me admin id = %q, want %q", meOut.Admin.ID, viewer.ID)
	}
	if r, ok := meOut.Admin.TenantRoles[clientA.ID]; !ok || r != auth.RoleViewer {
		t.Fatalf("/auth/me tenant role on Client A = %v, want %v", r, auth.RoleViewer)
	}
}
