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

// TestClientDetectionsScopeIsolation verifies that GET
// /api/v1/clients/{clientID}/detections returns 403 for a client scoped admin
// of another client and 200 with only own rows for the right client. The 403
// comes from the withClient guard on the route; removing that guard lets a
// client scoped admin read another client's detections, which this test
// rejects. ListDevices filters by tenant_id, so a store bypass would surface as
// the wrong device rows in the 200 response.
func TestClientDetectionsScopeIsolation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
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
	ownerKey := newAPITestKey(t, "detections-scope-owner")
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

	devA1, _ := newUUIDv4()
	devA2, _ := newUUIDv4()
	devB1, _ := newUUIDv4()
	devB2, _ := newUUIDv4()
	ts := now.Add(-time.Hour).Format(time.RFC3339)
	for _, d := range []Device{
		{ID: devA1, TenantID: clientA.ID, Hostname: "A-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now,
			Detections: []DetectionSummary{{DetectedAt: ts, ThreatName: "Threat.A1", ResourcePath: `C:\A1.exe`, ActionTaken: "quarantined", Severity: "high"}}},
		{ID: devA2, TenantID: clientA.ID, Hostname: "A-PC-02", OSName: "Windows 11 Pro", Status: "active", LastSeen: now,
			Detections: []DetectionSummary{{DetectedAt: ts, ThreatName: "Threat.A2", ResourcePath: `C:\A2.exe`, ActionTaken: "cleaned", Severity: "medium"}}},
		{ID: devB1, TenantID: clientB.ID, Hostname: "B-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now,
			Detections: []DetectionSummary{{DetectedAt: ts, ThreatName: "Threat.B1", ResourcePath: `C:\B1.exe`, ActionTaken: "blocked", Severity: "critical"}}},
		{ID: devB2, TenantID: clientB.ID, Hostname: "B-PC-02", OSName: "Windows 11 Pro", Status: "active", LastSeen: now,
			Detections: []DetectionSummary{{DetectedAt: ts, ThreatName: "Threat.B2", ResourcePath: `C:\B2.exe`, ActionTaken: "allowed", Severity: "low"}}},
	} {
		if err := memStore.UpsertDevice(ctx, d); err != nil {
			t.Fatal(err)
		}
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

	// doGet GETs the detections list for clientID as the caller with the given session.
	doGet := func(cookie, csrf, clientID string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+clientID+"/detections", nil)
		req.AddCookie(auth.BuildSessionCookie(cookie))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrf)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// detectionItems returns the detection items in a 200 response.
	detectionItems := func(rec *httptest.ResponseRecorder) []DetectionReportItem {
		t.Helper()
		var body DetectionsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("parse detections: %v", err)
		}
		return body.Items
	}

	// Client A admin lists Client A detections: sees only A's rows, 200.
	rec := doGet(aCookie, aCSRF, clientA.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("client A admin list own detections = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	got := detectionItems(rec)
	if len(got) != 2 {
		t.Errorf("client A admin saw %d detection rows, want 2: %v", len(got), got)
	}
	seen := map[string]bool{}
	for _, item := range got {
		if item.ClientID != clientA.ID {
			t.Errorf("client A admin saw row for client %s, want only %s", item.ClientID, clientA.ID)
		}
		seen[item.DeviceID] = true
	}
	if !seen[devA1] || !seen[devA2] {
		t.Errorf("client A admin saw devices %v, want only %q and %q", seen, devA1, devA2)
	}

	// Client A admin lists Client B detections: 403 from the withClient scope guard.
	rec = doGet(aCookie, aCSRF, clientB.ID)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("client A admin list client B detections = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Client B admin lists Client B detections: sees only B's rows, 200.
	rec = doGet(bCookie, bCSRF, clientB.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("client B admin list own detections = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	got = detectionItems(rec)
	if len(got) != 2 {
		t.Errorf("client B admin saw %d detection rows, want 2: %v", len(got), got)
	}
	seen = map[string]bool{}
	for _, item := range got {
		if item.ClientID != clientB.ID {
			t.Errorf("client B admin saw row for client %s, want only %s", item.ClientID, clientB.ID)
		}
		seen[item.DeviceID] = true
	}
	if !seen[devB1] || !seen[devB2] {
		t.Errorf("client B admin saw devices %v, want only %q and %q", seen, devB1, devB2)
	}

	// Client B admin lists Client A detections: 403 from the withClient scope guard.
	rec = doGet(bCookie, bCSRF, clientA.ID)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("client B admin list client A detections = %d, want 403: %s", rec.Code, rec.Body.String())
	}
}
