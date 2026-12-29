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

// TestReportScheduleListViewer200 verifies that a viewer (read-only role) gets
// HTTP 200 listing report schedules of their own client, and HTTP 403 when
// listing another client's schedules.
//
// GET /api/v1/clients/{clientID}/reports/templates is mounted behind
// withSession and withClient only: there is no requireWriteRole gate on the
// list handler, so any authenticated member of the client, including
// RoleViewer, reaches the store and receives 200.
//
// The test fails if the fix is removed:
//   - adding requireWriteRole (or any write-role minimum) to the list handler
//     makes the viewer receive 403 instead of 200;
//   - removing or bypassing the withClient tenant scope makes cross-client
//     listing succeed instead of 403.
//
// The owner on the same client is the positive control: 200.
func TestReportScheduleListViewer200(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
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

	// Owner (MSP scope) creates Client A and Client B.
	ownerKey := newAPITestKey(t, "schedule-list-viewer-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Client A", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}
	clientB, err := memStore.CreateClient(ctx, Client{Name: "Client B", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}

	// Viewer belongs to Client A only.
	mintClientAdmin := func(email, name, clientID string, role auth.Role) (string, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, role, []string{clientID})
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
	viewerCookie, viewerCSRF := mintClientAdmin("viewer-a@clienta.test", "Viewer A", clientA.ID, auth.RoleViewer)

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
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	templateBody := map[string]any{
		"name":    "Client monthly security",
		"type":    "monthly_security",
		"config":  map[string]any{},
		"enabled": true,
	}

	listURL := func(clientID string) string {
		return "/api/v1/clients/" + clientID + "/reports/templates"
	}

	// Owner creates one report schedule in Client A.
	createOwn := doReq(ownerCookie, ownerCSRF, http.MethodPost, listURL(clientA.ID), templateBody)
	if createOwn.Code != http.StatusCreated {
		t.Fatalf("owner create schedule: expected 201, got %d: %s", createOwn.Code, createOwn.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(createOwn.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID == "" {
		t.Fatal("expected non-empty schedule id")
	}

	// Viewer gets 200 listing report schedules of their own client, and the
	// schedule the owner created is visible in the list.
	rec := doReq(viewerCookie, viewerCSRF, http.MethodGet, listURL(clientA.ID), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer list own schedules: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var listed struct {
		Templates []ReportTemplate `json:"templates"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tmpl := range listed.Templates {
		if tmpl.ID == created.ID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("viewer list own schedules: created schedule %q not present", created.ID)
	}

	// Viewer cannot list Client B schedules: the withClient tenant scope
	// returns 403 before the store is touched.
	if r := doReq(viewerCookie, viewerCSRF, http.MethodGet, listURL(clientB.ID), nil); r.Code != http.StatusForbidden {
		t.Fatalf("viewer list other client schedules: expected 403, got %d: %s", r.Code, r.Body.String())
	}

	// Owner success control: the same read is 200 for the owner.
	if r := doReq(ownerCookie, ownerCSRF, http.MethodGet, listURL(clientA.ID), nil); r.Code != http.StatusOK {
		t.Fatalf("owner list own schedules: expected 200, got %d: %s", r.Code, r.Body.String())
	}
}
