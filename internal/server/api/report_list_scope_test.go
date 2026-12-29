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

// TestClientReportListScopeIsolation verifies that the generated report list
// endpoint filters reports by the caller's client scope. Two clients and two
// client scoped admins are created; each admin may list only their own client's
// reports and receives 403 for the other client. The 403 comes from the
// withClient guard on GET /api/v1/clients/{clientID}/reports; removing that
// guard lets a client scoped admin list another client's reports, which this
// test rejects. ListGeneratedReports also filters by tenant_id, so a store
// bypass would surface as the wrong report count in the 200 response.
func TestClientReportListScopeIsolation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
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
	memStore := NewMemStore()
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

	// Installation owner (MSP scope) creates the two clients.
	ownerKey := newAPITestKey(t, "report-scope-owner")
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

	// Create one generated report per client. ListGeneratedReports filters by
	// tenant_id/clientID, so cross-tenant reports must never appear.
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
	repB, err := memStore.CreateGeneratedReport(ctx, GeneratedReport{
		ClientID:    clientB.ID,
		ReportType:  reportTypeMonthlySecurity,
		Status:      "completed",
		Format:      "pdf",
		GeneratedBy: owner.ID,
		GeneratedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Mint a client scoped admin session for the given client.
	mintClientAdmin := func(email, name, clientID string) (string, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, auth.RoleClientAdmin, []string{clientID})
		if err != nil {
			t.Fatal(err)
		}
		rID, rCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
		if err != nil {
			t.Fatal(err)
		}
		key := newAPITestKey(t, "key-"+email)
		adm, err := authSvc.AcceptInvite(ctx, rID, tok, name, "AdminStrongPass!9876",
			key.register(t, base64.RawURLEncoding.EncodeToString(rCh), rp))
		if err != nil {
			t.Fatal(err)
		}
		ck, sess, err := authSvc.RotateSession(ctx, adm.ID, "", "", "127.0.0.1:4210", false)
		if err != nil {
			t.Fatal(err)
		}
		return ck, auth.CSRFTokenForSession(sess)
	}
	aCookie, aCSRF := mintClientAdmin("admin-a@clienta.test", "Admin A", clientA.ID)
	bCookie, bCSRF := mintClientAdmin("admin-b@clientb.test", "Admin B", clientB.ID)

	// doList GETs the report list for clientID as the caller with the given session.
	doList := func(cookie, csrf, clientID string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+clientID+"/reports", nil)
		req.AddCookie(auth.BuildSessionCookie(cookie))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrf)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// reportIDs returns the report ids in a 200 report list response.
	reportIDs := func(rec *httptest.ResponseRecorder) []string {
		t.Helper()
		var body struct {
			Reports []struct {
				ID string `json:"id"`
			} `json:"reports"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("parse report list: %v", err)
		}
		ids := make([]string, 0, len(body.Reports))
		for _, r := range body.Reports {
			ids = append(ids, r.ID)
		}
		return ids
	}

	// Client A admin lists Client A reports: sees only A's report.
	rec := doList(aCookie, aCSRF, clientA.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("client A admin list own reports = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	got := reportIDs(rec)
	if len(got) != 1 || !reportIDInList(got, repA.ID) {
		t.Errorf("client A admin saw reports %v, want only %q", got, repA.ID)
	}

	// Client A admin lists Client B reports: 403 from the withClient scope guard.
	rec = doList(aCookie, aCSRF, clientB.ID)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("client A admin list client B reports = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Client B admin lists Client B reports: sees only B's report.
	rec = doList(bCookie, bCSRF, clientB.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("client B admin list own reports = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	got = reportIDs(rec)
	if len(got) != 1 || !reportIDInList(got, repB.ID) {
		t.Errorf("client B admin saw reports %v, want only %q", got, repB.ID)
	}

	// Client B admin lists Client A reports: 403 from the withClient scope guard.
	rec = doList(bCookie, bCSRF, clientA.ID)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("client B admin list client A reports = %d, want 403: %s", rec.Code, rec.Body.String())
	}
}

func reportIDInList(ids []string, want string) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}
