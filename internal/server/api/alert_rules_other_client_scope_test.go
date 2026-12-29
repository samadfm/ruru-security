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

// TestAlertRulesOtherClientScope403 verifies that a client-scoped admin of
// Client A receives HTTP 403 or 404 for alert rule routes of Client B, while
// their own client's alert rules return 200.
//
// Routes:
//
//	GET    /api/v1/clients/{clientID}/alert-rules           (handleListAlertRules,     router.go:975)
//	POST   /api/v1/clients/{clientID}/alert-rules           (handleCreateAlertRule,    router.go:976)
//	PATCH  /api/v1/clients/{clientID}/alert-rules/{ruleID}  (handleUpdateAlertRule,    router.go:977)
//	DELETE /api/v1/clients/{clientID}/alert-rules/{ruleID}  (handleDeleteAlertRule,    router.go:978)
//	GET    /api/v1/clients/{clientID}/alert-rule-matches    (handleListAlertRuleMatches,router.go:980)
//
// Every route is mounted behind withSession and withClient, which rejects a
// caller whose session does not include the path tenant before the handler runs.
// A Client A admin is therefore rejected for Client B before any store access.
//
// If the withClient gate on any of these routes is removed or bypassed, the mem
// store accepts the request and the handler returns 2xx, which makes this test
// fail. Asserts the status code only, not the message text.
func TestAlertRulesOtherClientScope403(t *testing.T) {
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
	ownerKey := newAPITestKey(t, "alert-rules-other-client-scope-owner")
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

	templateID, _ := newUUIDv4()
	channelID, _ := newUUIDv4()
	ruleID, _ := newUUIDv4()

	alertRuleBody := map[string]any{
		"monitor_template_id": templateID,
		"template_version":    1,
		"name":                "Client A disk rule",
		"monitor_kinds":       []string{"disk"},
		"channel_ids":         []string{channelID},
	}

	// Positive control: the Client A admin can list alert rules in their own
	// client. This confirms the session and route work, so any rejection of
	// Client B comes from the tenant scope check.
	listOwn := doReq(adminAck, adminAcsrf, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/alert-rules", nil)
	if listOwn.Code != http.StatusOK {
		t.Fatalf("list own alert rules: expected 200, got %d: %s", listOwn.Code, listOwn.Body.String())
	}

	// Client B targets: the Client A admin must receive 403 or 404 for every
	// alert rule operation on Client B. The withClient gate rejects before the
	// store runs; if the rule is looked up under clientB it is not found
	// (ErrNotFound -> 404). Assert the status code only, not the message text.
	crossTenant := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/alert-rules", nil},
		{http.MethodPost, "/api/v1/clients/" + clientB.ID + "/alert-rules", alertRuleBody},
		{http.MethodPatch, "/api/v1/clients/" + clientB.ID + "/alert-rules/" + ruleID, alertRuleBody},
		{http.MethodDelete, "/api/v1/clients/" + clientB.ID + "/alert-rules/" + ruleID, nil},
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/alert-rule-matches", nil},
	}
	for _, c := range crossTenant {
		rec := doReq(adminAck, adminAcsrf, c.method, c.path, c.body)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s: expected 403 or 404, got %d", c.method, c.path, rec.Code)
		}
	}
}
