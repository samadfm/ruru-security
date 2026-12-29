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

// TestUpdateRingsOtherClientScope403 verifies that a client-scoped admin of
// Client A receives HTTP 403 or 404 when listing or changing update rings of
// Client B.
//
// Routes:
//
//	GET /api/v1/clients/{clientID}/updates/rings        (router.go:877)
//	POST /api/v1/clients/{clientID}/updates/rings       (router.go:878)
//	PATCH /api/v1/clients/{clientID}/updates/rings/{ringID}  (router.go:879)
//	DELETE /api/v1/clients/{clientID}/updates/rings/{ringID} (router.go:880)
//
// All four routes are mounted behind withSession and withClient, which reject
// a caller whose session does not include the path tenant before the handler
// runs. A Client A admin is therefore rejected for Client B before any store
// access.
//
// The mutating cases mint a valid step-up proof so the rejection is proven to
// come from the tenant scope check rather than from a missing step-up. If the
// withClient gate on any route is removed or bypassed, the mem store accepts
// the request and the handler returns 2xx, which makes this test fail.
//
// Assert the status code only, not the message text.
func TestUpdateRingsOtherClientScope403(t *testing.T) {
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
	ownerKey := newAPITestKey(t, "update-rings-other-client-scope-owner")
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

	mintClientAdmin := func(email, name, clientID string) (string, string, *apiTestKey) {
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
		return ck, auth.CSRFTokenForSession(sess), key
	}
	adminAck, adminAcsrf, adminAKey := mintClientAdmin("admin-a@clienta.test", "Admin A", clientA.ID)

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

	ringID, _ := newUUIDv4()

	// Mint a valid step-up proof for an update ring action. The payload is the
	// same canonical target the handler builds, so a valid proof passes
	// step-up; only the tenant scope gate should reject the call.
	mintStepUp := func(actionType string, payload map[string]any) *auth.ActionStepUpProof {
		t.Helper()
		rec := doReq(adminAck, adminAcsrf, http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": actionType,
			"payload":     payload,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin %s: %d %s", actionType, rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return &auth.ActionStepUpProof{StepUpID: out.StepUpID, Assertion: adminAKey.assert(t, out.Challenge, rp)}
	}

	// Positive control: the Client A admin can list rings in their own client.
	listOwn := doReq(adminAck, adminAcsrf, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/updates/rings", nil)
	if listOwn.Code != http.StatusOK {
		t.Fatalf("list own rings: expected 200, got %d: %s", listOwn.Code, listOwn.Body.String())
	}

	createAFields := map[string]any{
		"client_id":   clientA.ID,
		"name":        "Client A ring",
		"description": "Client A ring description",
		"order_index": 0,
		"site_id":     "",
		"tags":        []string{},
		"device_ids":  []string{},
	}
	createAProof := mintStepUp(StepUpActionUpdateRingCreate, createAFields)
	createABody := map[string]any{
		"name":        "Client A ring",
		"description": "Client A ring description",
		"order_index": 0,
		"site_id":     "",
		"tags":        []string{},
		"device_ids":  []string{},
		"stepup":      createAProof,
	}
	createOwn := doReq(adminAck, adminAcsrf, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/updates/rings", createABody)
	if createOwn.Code != http.StatusCreated {
		t.Fatalf("create own ring: expected 201, got %d: %s", createOwn.Code, createOwn.Body.String())
	}

	// Client B targets: the Client A admin must receive 403 or 404 for every
	// update ring operation on Client B. The withClient gate rejects before
	// the store runs; if the gate is removed the mem store accepts the request
	// and the handler returns 2xx. Assert the status code only, not the
	// message text.
	createBFields := map[string]any{
		"client_id":   clientB.ID,
		"name":        "Client B ring",
		"description": "Client B ring description",
		"order_index": 0,
		"site_id":     "",
		"tags":        []string{},
		"device_ids":  []string{},
	}
	updateBFields := map[string]any{
		"client_id":   clientB.ID,
		"ring_id":     ringID,
		"name":        "Client B ring renamed",
		"description": "Client B ring description",
		"order_index": 1,
		"site_id":     "",
		"tags":        []string{},
		"device_ids":  []string{},
	}
	deleteBFields := map[string]any{
		"client_id": clientB.ID,
		"ring_id":   ringID,
	}

	crossTenant := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/updates/rings", nil},
		{http.MethodPost, "/api/v1/clients/" + clientB.ID + "/updates/rings", map[string]any{
			"name":        "Client B ring",
			"description": "Client B ring description",
			"order_index": 0,
			"site_id":     "",
			"tags":        []string{},
			"device_ids":  []string{},
			"stepup":      mintStepUp(StepUpActionUpdateRingCreate, createBFields),
		}},
		{http.MethodPatch, "/api/v1/clients/" + clientB.ID + "/updates/rings/" + ringID, map[string]any{
			"name":        "Client B ring renamed",
			"description": "Client B ring description",
			"order_index": 1,
			"site_id":     "",
			"tags":        []string{},
			"device_ids":  []string{},
			"stepup":      mintStepUp(StepUpActionUpdateRingUpdate, updateBFields),
		}},
		{http.MethodDelete, "/api/v1/clients/" + clientB.ID + "/updates/rings/" + ringID, map[string]any{
			"stepup": mintStepUp(StepUpActionUpdateRingDelete, deleteBFields),
		}},
	}
	for _, c := range crossTenant {
		rec := doReq(adminAck, adminAcsrf, c.method, c.path, c.body)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s: expected 403 or 404, got %d", c.method, c.path, rec.Code)
		}
	}
}
