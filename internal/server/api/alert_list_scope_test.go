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

// TestAlertListClientANeverContainsClientBAlerts verifies that GET
// /api/v1/clients/{clientID}/alerts for a Client A admin returns only Client A's
// alerts and never Client B's alerts.
//
// Route: GET /api/v1/clients/{clientID}/alerts (handleListAlerts, router.go:959),
// mounted behind withSession and withClient (RequireClientScope), which rejects
// a caller whose session is not scoped to the requested tenant before the store
// or the handler runs.
//
// handleListAlerts calls Store.ListAlerts(ctx, r.PathValue("clientID"))
// (router.go:4200). The test fails if that tenant scope is dropped: listing
// Client A would then reach every alert in the store and Client B's alert ids
// would appear in Client A's response. The cross-tenant 403 below proves the
// withClient gate is present.
func TestAlertListClientANeverContainsClientBAlerts(t *testing.T) {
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
		t.Fatal(err)
	}

	srv, err := NewServer(Dependencies{
		Store:           memStore,
		Auth:            authSvc,
		Now:             clock,
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Installation owner (MSP scope) creates Client A and Client B.
	ownerKey := newAPITestKey(t, "alert-list-scope-owner")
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

	// One alert per client, stamped with the correct tenant_id.
	alertA, err := memStore.AddAlert(ctx, Alert{
		TenantID:   clientA.ID,
		DeviceID:   "device-a-1",
		DeviceName: "A-PC-01",
		Severity:   "high",
		Category:   "threat",
		Title:      "Malware blocked on Client A",
		Detail:     "Defender blocked a trojan on a Client A device.",
		CreatedAt:  now,
	})
	if err != nil {
		t.Fatal(err)
	}
	alertB, err := memStore.AddAlert(ctx, Alert{
		TenantID:   clientB.ID,
		DeviceID:   "device-b-1",
		DeviceName: "B-PC-01",
		Severity:   "high",
		Category:   "threat",
		Title:      "Malware blocked on Client B",
		Detail:     "Defender blocked a trojan on a Client B device.",
		CreatedAt:  now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Client Admin invited to and accepting Client A only. Holds no role on
	// Client B.
	tok, _, err := authSvc.CreateInvite(ctx, owner.ID, "admina@clienta.test", auth.RoleClientAdmin, []string{clientA.ID})
	if err != nil {
		t.Fatal(err)
	}
	chID, ch, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
	if err != nil {
		t.Fatal(err)
	}
	adminAKey := newAPITestKey(t, "admina@clienta.test")
	admA, err := authSvc.AcceptInvite(ctx, chID, tok, "Admin A", "AdminStrongPass!9876",
		adminAKey.register(t, base64.RawURLEncoding.EncodeToString(ch), rp))
	if err != nil {
		t.Fatal(err)
	}
	ck, _, err := authSvc.RotateSession(ctx, admA.ID, "", "", "127.0.0.1:4210", false)
	if err != nil {
		t.Fatal(err)
	}
	cookieA := &http.Cookie{Name: auth.SessionCookieName, Value: ck}

	doReq := func(method, path string, ck *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		if ck != nil {
			req.AddCookie(ck)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	listAlerts := func(clientID string, ck *http.Cookie) []Alert {
		t.Helper()
		rec := doReq(http.MethodGet, "/api/v1/clients/"+clientID+"/alerts", ck)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET alerts for %s = %d, want 200: %s", clientID, rec.Code, rec.Body.String())
		}
		var res struct {
			Alerts []Alert `json:"alerts"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatalf("parse alert list for %s: %v", clientID, err)
		}
		return res.Alerts
	}

	// Client A admin listing Client A's alerts sees exactly Client A's alert.
	gotA := listAlerts(clientA.ID, cookieA)
	if len(gotA) != 1 || gotA[0].ID != alertA.ID {
		t.Fatalf("Client A alert list = %+v, want exactly alert %s", gotA, alertA.ID)
	}
	for _, a := range gotA {
		if a.ID == alertB.ID {
			t.Fatalf("Client A's alert list leaked Client B's alert %q", alertB.ID)
		}
	}

	// Same admin listing Client B's alerts is rejected: Client B's alerts must
	// never be readable from Client A's session. If withClient is removed from
	// GET /clients/{clientID}/alerts this returns 200 with Client B's alerts.
	rec := doReq(http.MethodGet, "/api/v1/clients/"+clientB.ID+"/alerts", cookieA)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant GET alerts Client B = %d, want 403: %s", rec.Code, rec.Body.String())
	}
}
