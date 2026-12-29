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

// TestWebhookUpdateViewer403 verifies that a viewer (RoleViewer) receives
// HTTP 403 when updating a webhook notification channel via PATCH
// /api/v1/clients/{clientID}/notification-channels/{channelID} (router.go:963).
//
// handleUpdateNotificationChannel calls requireWriteRole before any store
// access (monitors.go:753). A viewer is never a write role, so CanWriteTenant
// is false and the handler returns 403. The viewer's session is a member of
// Client A, so it passes the withClient scope guard on the route; the 403
// comes from requireWriteRole only.
//
// If the requireWriteRole guard is removed from handleUpdateNotificationChannel,
// the viewer's request reaches the store and the channel update succeeds with
// 200 instead of 403: the test fails when the fix is removed.
//
// Asserts the status code only, not the response message text.
func TestWebhookUpdateViewer403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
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
		t.Fatal(err)
	}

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
	h := srv.Handler()

	// Owner of the installation.
	ownerKey := newAPITestKey(t, "webhook-update-viewer-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCk, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Client A", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}

	// Viewer on Client A.
	viewerKey := newAPITestKey(t, "webhook-update-viewer")
	tok, _, err := authSvc.CreateInvite(ctx, owner.ID, "viewer@ruru.local", auth.RoleViewer, []string{clientA.ID})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	chID, ch, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4200")
	if err != nil {
		t.Fatalf("BeginInviteAcceptance: %v", err)
	}
	viewer, err := authSvc.AcceptInvite(ctx, chID, tok, "viewer@ruru.local", "ViewerStrongPass!1234",
		viewerKey.register(t, base64.RawURLEncoding.EncodeToString(ch), rp))
	if err != nil {
		t.Fatalf("AcceptInvite: %v", err)
	}
	if r, ok := viewer.RoleForTenant(clientA.ID); !ok || r != auth.RoleViewer {
		t.Fatalf("viewer role on Client A = %v, want %v", r, auth.RoleViewer)
	}
	viewerCk, viewerSess, err := authSvc.RotateSession(ctx, viewer.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
	viewerCSRF := auth.CSRFTokenForSession(viewerSess)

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
		h.ServeHTTP(rec, req)
		return rec
	}

	// Owner creates a webhook channel on Client A: the route works and the
	// channel exists for the update attempt below.
	createRec := doReq(ownerCk, ownerCSRF, http.MethodPost,
		"/api/v1/clients/"+clientA.ID+"/notification-channels",
		map[string]any{
			"channel_type": "webhook",
			"name":         "Webhook channel",
			"webhook_url":  "https://example.com/webhook",
		})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("owner create webhook channel = %d, want 201: %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if created.ID == "" {
		t.Fatal("owner create webhook channel returned no id")
	}

	updatePath := "/api/v1/clients/" + clientA.ID + "/notification-channels/" + created.ID
	updateBody := map[string]any{"name": "Updated by viewer"}

	// Viewer updating a webhook channel is rejected with 403. Status code
	// only: the response message is not asserted.
	if rec := doReq(viewerCk, viewerCSRF, http.MethodPatch, updatePath, updateBody); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer PATCH %s = %d, want 403", updatePath, rec.Code)
	}

	// Contrast: an owner can update the channel, proving the route works and
	// that the viewer 403 is role driven. If requireWriteRole is removed from
	// handleUpdateNotificationChannel, the viewer's update reaches the store
	// and returns 200 instead of 403, so this test fails when the fix is
	// removed.
	if rec := doReq(ownerCk, ownerCSRF, http.MethodPatch, updatePath, updateBody); rec.Code != http.StatusOK {
		t.Fatalf("owner PATCH %s = %d, want 200", updatePath, rec.Code)
	}
}
