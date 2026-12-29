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

// TestReportsOtherClientScope403 verifies that a client-scoped admin of Client A
// receives HTTP 403 or 404 when listing the generated reports of Client B.
//
// Route:
//
//	GET /api/v1/clients/{clientID}/reports  (handleListGeneratedReports, router.go:902)
//
// The route is mounted behind withSession and withClient (RequireClientScope),
// which rejects a caller whose session does not include the path tenant before
// the handler runs. A Client A admin is therefore rejected for Client B before
// any store access.
//
// If the withClient gate on the route is removed, the mem store accepts the
// request and ListGeneratedReports returns Client B's report with HTTP 200,
// which makes this test fail.
//
// Asserts the status code only, not the message text.
func TestReportsOtherClientScope403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 11, 0, 0, 0, time.UTC)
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

	// Owner (MSP scope) creates Client A and Client B and one client admin
	// who belongs to Client A only.
	ownerKey := newAPITestKey(t, "reports-other-client-scope-owner")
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

	// One report in each client. Client B's report must not leak to Client A.
	repA, err := memStore.CreateGeneratedReport(ctx, GeneratedReport{
		ClientID:    clientA.ID,
		ReportType:  reportTypeMonthlySecurity,
		Status:      "completed",
		Format:      "pdf",
		GeneratedBy: owner.ID,
		GeneratedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := memStore.CreateGeneratedReport(ctx, GeneratedReport{
		ClientID:    clientB.ID,
		ReportType:  reportTypeMonthlySecurity,
		Status:      "completed",
		Format:      "pdf",
		GeneratedBy: owner.ID,
		GeneratedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	// Mint a client scoped admin session for Client A only.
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
	adminAck, adminAcsrf := mintClientAdmin("admin-a@clienta.test", "Admin A", clientA.ID)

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

	// Positive control: the Client A admin can list reports in their own client.
	rec := doReq(adminAck, adminAcsrf, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/reports", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list own reports: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var ownRes struct {
		Reports []struct {
			ID string `json:"id"`
		} `json:"reports"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &ownRes); err != nil {
		t.Fatalf("parse own report list: %v", err)
	}
	foundOwn := false
	for _, r := range ownRes.Reports {
		if r.ID == repA.ID {
			foundOwn = true
		}
	}
	if !foundOwn {
		t.Fatalf("Client A's report list does not contain its own report %s", repA.ID)
	}

	// Client B target: the Client A admin must receive 403 or 404 for the report
	// list of Client B. The withClient gate rejects before the store runs.
	// Assert the status code only, not the message text.
	rec = doReq(adminAck, adminAcsrf, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/reports", nil)
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Fatalf("GET client B reports: expected 403 or 404, got %d", rec.Code)
	}
}
