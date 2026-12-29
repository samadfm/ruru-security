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

// TestAlertsOtherClientScope403 verifies that a client-scoped admin of Client A
// receives HTTP 403 or 404 when reading or acknowledging alerts of Client B.
//
// Routes:
//
//	GET /api/v1/clients/{clientID}/alerts  (handleListAlerts, router.go:959)
//	POST /api/v1/clients/{clientID}/alerts/{alertID}/ack  (handleAckAlert, router.go:1026)
//
// Both routes are mounted behind withSession and withClient, which rejects a
// caller whose session does not include the path tenant before the handler runs.
// A Client A admin is therefore rejected for Client B before any store access.
//
// If the withClient gate on either route is removed or bypassed, the mem store
// accepts the request and the handler returns 2xx, which makes this test fail.
func TestAlertsOtherClientScope403(t *testing.T) {
	t.Parallel()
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

	// Owner (MSP scope) creates Client A and Client B and one client admin
	// who belongs to Client A only.
	ownerKey := newAPITestKey(t, "alerts-other-client-scope-owner")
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

	// Positive control: the Client A admin can list alerts in their own client.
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
	listOwn := doReq(adminAck, adminAcsrf, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/alerts", nil)
	if listOwn.Code != http.StatusOK {
		t.Fatalf("list own alerts: expected 200, got %d: %s", listOwn.Code, listOwn.Body.String())
	}
	var ownRes struct {
		Alerts []Alert `json:"alerts"`
	}
	if err := json.Unmarshal(listOwn.Body.Bytes(), &ownRes); err != nil {
		t.Fatalf("parse own alert list: %v", err)
	}
	foundOwn := false
	for _, a := range ownRes.Alerts {
		if a.ID == alertA.ID {
			foundOwn = true
		}
	}
	if !foundOwn {
		t.Fatalf("Client A's alert list does not contain its own alert %s", alertA.ID)
	}

	// One alert in Client B.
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

	// Client B targets: the Client A admin must receive 403 or 404 for every
	// alert operation on Client B. The withClient gate rejects before the
	// store runs; if the alert is looked up under clientB it is not found
	// (ErrNotFound -> 404). Assert the status code only, not the message text.
	crossTenant := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/alerts", nil},
		{http.MethodPost, "/api/v1/clients/" + clientB.ID + "/alerts/" + alertB.ID + "/ack", nil},
	}
	for _, c := range crossTenant {
		rec := doReq(adminAck, adminAcsrf, c.method, c.path, c.body)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s: expected 403 or 404, got %d", c.method, c.path, rec.Code)
		}
	}
}
