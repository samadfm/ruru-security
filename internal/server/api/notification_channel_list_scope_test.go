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

// TestNotificationChannelListClientANeverContainsClientBRows verifies that the
// notification channel list for Client A never contains Client B's channels.
//
// The list is served by GET /api/v1/clients/{clientID}/notification-channels
// (router.go:961), mounted behind withSession and withClient tenant-scoping
// middleware. handleListNotificationChannels (monitors.go:647) reads the
// channels through Store.ListNotificationChannels(clientID), keyed by tenant,
// so a Client A admin can only see Client A's channels.
//
// The test creates a distinct webhook channel on each client, then has Client
// A's admin read both lists. Client A's own list returns 200 and carries only
// Client A's channel id and tenant_id, never Client B's. Reading Client B's
// list returns 403, so Client B's channels are never returned to Client A.
// Client B's admin reading their own list returns 200 as a contrast, proving
// the session and Client B work and the Client A result comes from tenant
// scoping, not from an empty store.
//
// The test fails if the withClient scope guard on the route is removed:
// without it Client A could read Client B's channels (HTTP 200 with Client B's
// ids). It also fails if ListNotificationChannels stops scoping by clientID
// (Client A's list would contain Client B's channel id).
func TestNotificationChannelListClientANeverContainsClientBRows(t *testing.T) {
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
	ownerKey := newAPITestKey(t, "notification-channel-list-scope-owner")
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
	aCookie, aCSRF := mintClientAdmin("admin-a@clienta.test", "Admin A", clientA.ID)
	bCookie, bCSRF := mintClientAdmin("admin-b@clientb.test", "Admin B", clientB.ID)

	doReq := func(cookie, csrf string, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode body: %v", err)
			}
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(cookie))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		if csrf != "" {
			req.Header.Set(auth.CSRFHeaderName, csrf)
		}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	createBody := func(name string) map[string]any {
		return map[string]any{
			"channel_type": "webhook",
			"name":         name,
			"webhook_url":  "https://example.com/webhook",
		}
	}

	channelsOf := func(rec *httptest.ResponseRecorder) []NotificationChannel {
		t.Helper()
		var body struct {
			Channels []NotificationChannel `json:"channels"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("parse channels response: %v", err)
		}
		return body.Channels
	}

	hasID := func(channels []NotificationChannel, want string) bool {
		t.Helper()
		for _, c := range channels {
			if c.ID == want {
				return true
			}
		}
		return false
	}

	// Each client admin creates their own webhook channel.
	createA := doReq(aCookie, aCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/notification-channels", createBody("Client A alerts"))
	if createA.Code != http.StatusCreated {
		t.Fatalf("POST Client A own webhook channel = %d, want 201: %s", createA.Code, createA.Body.String())
	}
	var chanA NotificationChannel
	if err := json.Unmarshal(createA.Body.Bytes(), &chanA); err != nil {
		t.Fatalf("parse created Client A channel: %v", err)
	}
	if chanA.TenantID != clientA.ID {
		t.Fatalf("created Client A channel tenant_id = %q, want %q", chanA.TenantID, clientA.ID)
	}

	createB := doReq(bCookie, bCSRF, http.MethodPost, "/api/v1/clients/"+clientB.ID+"/notification-channels", createBody("Client B alerts"))
	if createB.Code != http.StatusCreated {
		t.Fatalf("POST Client B own webhook channel = %d, want 201: %s", createB.Code, createB.Body.String())
	}
	var chanB NotificationChannel
	if err := json.Unmarshal(createB.Body.Bytes(), &chanB); err != nil {
		t.Fatalf("parse created Client B channel: %v", err)
	}
	if chanB.TenantID != clientB.ID {
		t.Fatalf("created Client B channel tenant_id = %q, want %q", chanB.TenantID, clientB.ID)
	}

	// Client A admin reads its own webhook list: 200, and every channel carries
	// Client A's client id, never Client B's channel id or tenant_id.
	rec := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/notification-channels", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Client A own webhook list = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	aItems := channelsOf(rec)
	for _, it := range aItems {
		if it.TenantID != clientA.ID {
			t.Fatalf("channel tenant_id = %q, want %q: %+v", it.TenantID, clientA.ID, it)
		}
		if it.TenantID == clientB.ID || it.ID == chanB.ID {
			t.Fatalf("Client A webhook list = %v, must not contain Client B's channel", aItems)
		}
	}
	if !hasID(aItems, chanA.ID) {
		t.Fatalf("Client A webhook list = %v, want its own channel %q", aItems, chanA.ID)
	}

	// Client A admin reads Client B's webhook list: blocked at the withClient
	// tenant scope guard (HTTP 403), so Client B's channels are never returned
	// to Client A.
	rec = doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/notification-channels", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET Client B webhook list as Client A admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Contrast: Client B admin reads its own webhook list: 200 with Client B's
	// channel, proving the session and Client B work and the Client A result
	// comes from tenant scoping, not from an empty store.
	rec = doReq(bCookie, bCSRF, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/notification-channels", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Client B own webhook list = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	bItems := channelsOf(rec)
	for _, it := range bItems {
		if it.TenantID != clientB.ID {
			t.Fatalf("channel tenant_id = %q, want %q: %+v", it.TenantID, clientB.ID, it)
		}
		if it.TenantID == clientA.ID || it.ID == chanA.ID {
			t.Fatalf("Client B webhook list = %v, must not contain Client A's channel", bItems)
		}
	}
	if !hasID(bItems, chanB.ID) {
		t.Fatalf("Client B webhook list = %v, want its own channel %q", bItems, chanB.ID)
	}
}
