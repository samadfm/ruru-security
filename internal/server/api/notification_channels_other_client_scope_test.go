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

// TestNotificationChannelsOtherClientScope403 verifies that a client-scoped
// admin of Client A receives HTTP 403 or 404 for every notification channel
// operation on Client B, while their own client's channels work.
//
// Routes:
//
//	GET    /api/v1/clients/{clientID}/notification-channels  (router.go:961)
//	POST   /api/v1/clients/{clientID}/notification-channels  (router.go:962)
//	PATCH  /api/v1/clients/{clientID}/notification-channels/{channelID}  (router.go:963)
//	DELETE /api/v1/clients/{clientID}/notification-channels/{channelID}  (router.go:964)
//	POST   /api/v1/clients/{clientID}/notification-channels/{channelID}/test  (router.go:965)
//
// All routes are mounted behind withSession and withClient (RequireClientScope),
// which reject a caller whose session is not scoped to the path tenant before
// the handler or store runs. A Client A admin is therefore rejected for Client
// B before any store access.
//
// A real channel is created on Client B so the ID-based routes target an
// existing channel. If the withClient guard on any route is removed, the
// handler runs for Client B and returns 2xx (GET 200, POST 201, PATCH 200,
// DELETE 200), which makes this test fail. Asserts the status code only, not
// the message text.
func TestNotificationChannelsOtherClientScope403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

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
	ownerKey := newAPITestKey(t, "notification-channels-other-client-scope-owner")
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

	// Mint a client-scoped admin session for the given client.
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
	adminA, adminACsrf := mintClientAdmin("admin-a@clienta.test", "Admin A", clientA.ID)
	adminB, adminBCsrf := mintClientAdmin("admin-b@clientb.test", "Admin B", clientB.ID)

	doReq := func(ck, csrf string, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode body: %v", err)
			}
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

	createBody := func(name string) map[string]any {
		return map[string]any{
			"channel_type": "email",
			"name":         name,
		}
	}

	// Positive control: Client A admin can list and create on their own client.
	listOwn := doReq(adminA, adminACsrf, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/notification-channels", nil)
	if listOwn.Code != http.StatusOK {
		t.Fatalf("GET own client channels = %d, want 200: %s", listOwn.Code, listOwn.Body.String())
	}
	createOwn := doReq(adminA, adminACsrf, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/notification-channels", createBody("Client A alerts"))
	if createOwn.Code != http.StatusCreated {
		t.Fatalf("POST own client channel = %d, want 201: %s", createOwn.Code, createOwn.Body.String())
	}

	// Client B admin creates a real channel on Client B so the ID-based routes
	// target an existing channel owned by Client B.
	createB := doReq(adminB, adminBCsrf, http.MethodPost, "/api/v1/clients/"+clientB.ID+"/notification-channels", createBody("Client B alerts"))
	if createB.Code != http.StatusCreated {
		t.Fatalf("POST Client B channel = %d, want 201: %s", createB.Code, createB.Body.String())
	}
	var createdChannel struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(createB.Body.Bytes(), &createdChannel); err != nil {
		t.Fatalf("parse created Client B channel: %v", err)
	}
	if createdChannel.ID == "" {
		t.Fatal("created Client B channel has no id")
	}

	channelPath := "/api/v1/clients/" + clientB.ID + "/notification-channels/" + createdChannel.ID

	// Client B targets: the Client A admin must receive 403 or 404 for every
	// notification channel operation on Client B. The withClient gate rejects
	// before the store runs. Assert the status code only, not the message text.
	crossTenant := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/notification-channels", nil},
		{http.MethodPost, "/api/v1/clients/" + clientB.ID + "/notification-channels", createBody("Client B alerts")},
		{http.MethodPatch, channelPath, map[string]any{"name": "renamed"}},
		{http.MethodDelete, channelPath, nil},
		{http.MethodPost, channelPath + "/test", nil},
	}
	for _, c := range crossTenant {
		rec := doReq(adminA, adminACsrf, c.method, c.path, c.body)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s: expected 403 or 404, got %d", c.method, c.path, rec.Code)
		}
	}
}
