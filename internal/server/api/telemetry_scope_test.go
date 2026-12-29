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
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

// TestClientScopedAdminGets403OnOtherClientTelemetryAndEvents verifies that a
// client-scoped admin of Client A receives 403 on device telemetry and events
// routes of Client B, while the same calls on Client A succeed.
//
// GET /api/v1/clients/{clientID}/devices/{deviceID} returns device telemetry
// (posture score, defender state, health, detections). GET
// /api/v1/clients/{clientID}/alerts returns security events. Both routes are
// mounted behind withSession and withClient (RequireClientScope), which reject
// a caller whose session is not scoped to the requested tenant before the store
// or the handler runs.
//
// The test fails if the withClient guard on either route is removed: without it,
// GET /clients/{clientB}/devices/{deviceB} reaches handleGetDevice and returns
// 200 (device B exists in Client B's store), and GET /clients/{clientB}/alerts
// reaches handleListAlerts and returns 200 with Client B's alerts, instead of
// 403.
func TestClientScopedAdminGets403OnOtherClientTelemetryAndEvents(t *testing.T) {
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
		CanonicalOrigin: "https://localhost:9443",
		AllowedOrigins:  []string{"https://localhost:9443"},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Owner creates Client A and Client B.
	ownerKey := newAPITestKey(t, "telemetry-scope-owner")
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

	// Devices in both clients: device A for the positive control, device B so
	// that removing withClient from the device route returns 200 (not 404),
	// making the mutation failure unambiguous.
	if err := memStore.CreateDevice(ctx, serverenroll.NewDevice{
		TenantID: clientA.ID, DeviceID: "device-a-1", Status: "active", Hostname: "device-a",
	}); err != nil {
		t.Fatal(err)
	}
	if err := memStore.CreateDevice(ctx, serverenroll.NewDevice{
		TenantID: clientB.ID, DeviceID: "device-b-1", Status: "active", Hostname: "device-b",
	}); err != nil {
		t.Fatal(err)
	}

	// Client Admin invited to and accepting Client A only. The admin holds no
	// role on Client B, so every Client B request must be rejected.
	tok, _, err := authSvc.CreateInvite(ctx, owner.ID, "admina@clienta.test", auth.RoleClientAdmin, []string{clientA.ID})
	if err != nil {
		t.Fatal(err)
	}
	chID, ch, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	adminAKey := newAPITestKey(t, "admina@clienta.test")
	admA, err := authSvc.AcceptInvite(ctx, chID, tok, "Admin A", "AdminStrongPass!9876",
		adminAKey.register(t, base64.RawURLEncoding.EncodeToString(ch), rp))
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err = authSvc.RotateSession(ctx, admA.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	cookieA := &http.Cookie{Name: auth.SessionCookieName, Value: tok}

	doReq := func(method, path string, body any, ck *http.Cookie, csrf string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Origin", "https://localhost:9443")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set("Content-Type", "application/json")
		if ck != nil {
			req.AddCookie(ck)
		}
		if csrf != "" {
			req.Header.Set(auth.CSRFHeaderName, csrf)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Client A admin reading Client B's device telemetry gets 403.
	if rec := doReq(http.MethodGet, "/api/v1/clients/"+clientB.ID+"/devices/device-b-1", nil, cookieA, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant GET device telemetry Client B = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// 2. Same admin reading Client A's device telemetry gets 200. Contrast
	// proves the session and Client A work, so the 403 above comes from the
	// tenant check, not from a missing device or session.
	devRec := doReq(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/devices/device-a-1", nil, cookieA, "")
	if devRec.Code != http.StatusOK {
		t.Fatalf("GET own device telemetry Client A = %d, want 200: %s", devRec.Code, devRec.Body.String())
	}

	// 3. Client A admin reading Client B's security events gets 403.
	if rec := doReq(http.MethodGet, "/api/v1/clients/"+clientB.ID+"/alerts", nil, cookieA, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant GET alerts Client B = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// 4. Same admin reading Client A's security events gets 200. Contrast with
	// step 3 proves the rejection is tenant-driven.
	alertsRec := doReq(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/alerts", nil, cookieA, "")
	if alertsRec.Code != http.StatusOK {
		t.Fatalf("GET own alerts Client A = %d, want 200: %s", alertsRec.Code, alertsRec.Body.String())
	}
}
