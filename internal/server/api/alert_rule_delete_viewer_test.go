// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestAlertRuleDeleteViewer403 verifies that a viewer role receives HTTP 403
// on DELETE /api/v1/clients/{clientID}/alert-rules/{ruleID} (router.go:978).
//
// The route is mounted behind withSession and withClient. A viewer who belongs
// to the client passes withClient, but handleDeleteAlertRule calls
// requireWriteRole before any store access, and a viewer is not a write role,
// so the request is rejected with 403.
//
// The owner creates a real alert rule first so the viewer's delete targets an
// existing rule rather than a not-found. This is also the positive control:
// the owner is a write role so the create succeeds and the route works.
//
// If requireWriteRole is removed from handleDeleteAlertRule, the viewer reaches
// the store and the existing rule is deleted with 200 instead of 403: the test
// fails when the fix is removed.
//
// Asserts the status code only, not the response message text.
func TestAlertRuleDeleteViewer403(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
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
	h := srv.Handler()

	// Owner (MSP scope) creates Client A and a viewer who belongs to Client A.
	ownerKey := newAPITestKey(t, "alert-rule-delete-viewer-owner")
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

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Client A"})
	if err != nil {
		t.Fatal(err)
	}

	viewerKey := newAPITestKey(t, "alert-rule-delete-viewer-viewer")
	tok, _, err := authSvc.CreateInvite(ctx, owner.ID, "viewer@ruru.local", auth.RoleViewer, []string{clientA.ID})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	rID, rCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
	if err != nil {
		t.Fatalf("BeginInviteAcceptance: %v", err)
	}
	viewer, err := authSvc.AcceptInvite(ctx, rID, tok, "Viewer", "ViewerStrongPass!1234",
		viewerKey.register(t, base64.RawURLEncoding.EncodeToString(rCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite: %v", err)
	}
	viewerCk, viewerSess, err := authSvc.RotateSession(ctx, viewer.ID, "", "", "127.0.0.1:4210", false)
	if err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
	viewerCSRF := auth.CSRFTokenForSession(viewerSess)

	// Owner creates a real alert rule so the viewer's delete targets an
	// existing rule (not a not-found). The owner is a write role so this
	// succeeds, proving the route and store work.
	templateID, _ := newUUIDv4()
	rule, err := memStore.CreateAlertRule(ctx, AlertRule{
		TenantID:          clientA.ID,
		MonitorTemplateID: templateID,
		TemplateVersion:   1,
		Name:              "Disk full",
		MonitorKinds:      []string{"disk"},
		ChannelIDs:        []string{},
		CreatedBy:         owner.ID,
		CreatedByID:       owner.ID,
		Enabled:           true,
	}, owner.ID, owner.ID)
	if err != nil {
		t.Fatal(err)
	}

	deletePath := "/api/v1/clients/" + clientA.ID + "/alert-rules/" + rule.ID

	doReq := func(ck, csrf string, method, path string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		req.AddCookie(auth.BuildSessionCookie(ck))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrf)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Viewer deleting an alert rule is rejected with 403. Status code only.
	rec := doReq(viewerCk, viewerCSRF, http.MethodDelete, deletePath)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer DELETE %s: expected 403, got %d", deletePath, rec.Code)
	}

	// Contrast: the owner can delete the rule, proving the route works and the
	// viewer 403 is role driven. Status code only.
	ownerRec := doReq(ownerCk, ownerCSRF, http.MethodDelete, deletePath)
	if ownerRec.Code != http.StatusOK {
		t.Fatalf("owner DELETE %s: expected 200, got %d", deletePath, ownerRec.Code)
	}
}
