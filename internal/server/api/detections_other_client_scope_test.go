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

// TestClientADetectionsOfClientBReturn403 verifies that a client scoped admin of
// Client A receives HTTP 403 or 404 when reading detections of Client B.
//
// Route:
//
//	GET /api/v1/clients/{clientID}/detections  (handleClientDetections, router.go:893)
//
// The route is mounted behind withSession and withClient, which rejects a
// caller whose session does not include the path tenant before the handler runs.
// A Client A admin is therefore rejected for Client B before any store access.
//
// If the withClient gate on the route is removed, handleClientDetections runs for
// Client B, ListDevices returns Client B's rows (keyed by tenant_id), and the
// handler returns 200 with Client B's detections, which this test rejects.
// ListDevices also filters by tenant_id, so a store bypass would surface as
// Client B's device rows inside the 200 response. Assert the status code only,
// not the message text.
func TestClientADetectionsOfClientBReturn403(t *testing.T) {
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

	// Installation owner (MSP scope) creates Client A and Client B.
	ownerKey := newAPITestKey(t, "detections-other-client-scope-owner")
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

	devA, _ := newUUIDv4()
	devB, _ := newUUIDv4()
	ts := now.Add(-time.Hour).Format(time.RFC3339)
	for _, d := range []Device{
		{ID: devA, TenantID: clientA.ID, Hostname: "A-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now,
			Detections: []DetectionSummary{{DetectedAt: ts, ThreatName: "Threat.A1", ResourcePath: `C:\A1.exe`, ActionTaken: "quarantined", Severity: "high"}}},
		{ID: devB, TenantID: clientB.ID, Hostname: "B-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now,
			Detections: []DetectionSummary{{DetectedAt: ts, ThreatName: "Threat.B1", ResourcePath: `C:\B1.exe`, ActionTaken: "blocked", Severity: "critical"}}},
	} {
		if err := memStore.UpsertDevice(ctx, d); err != nil {
			t.Fatal(err)
		}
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
	aCookie, aCSRF := mintClientAdmin("admin-a@clienta.test", "Admin A", clientA.ID)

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

	// Positive control: Client A admin lists Client A detections: 200.
	if rec := doGet(aCookie, aCSRF, clientA.ID); rec.Code != http.StatusOK {
		t.Fatalf("Client A admin list own detections = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// Client A admin lists Client B detections: 403 from the withClient scope
	// guard, or 404 if the client is resolved but no rows are visible. Assert the
	// status code only, not the message text.
	if rec := doGet(aCookie, aCSRF, clientB.ID); rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Fatalf("Client A admin list Client B detections = %d, want 403 or 404: %s", rec.Code, rec.Body.String())
	}
}
