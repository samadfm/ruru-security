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

// TestBitLockerScopeClientA403OnClientB verifies that a client scoped admin of
// Client A receives 403 on every BitLocker route of Client B, while the read
// routes on Client A return 200. The test fails if the withClient tenant scope
// guard on the routes or the CanAccessTenant check in any BitLocker handler is
// removed: cross-tenant reads would then return 200 with Client B's rows, and
// the cross-tenant bitlocker.enable command would be accepted.
func TestBitLockerScopeClientA403OnClientB(t *testing.T) {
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

	// Owner creates Client A and Client B.
	ownerKey := newAPITestKey(t, "bitlocker-scope-owner")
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

	// Client Admin invited to and accepting Client A only. The admin holds no
	// role on Client B, so every Client B request must be rejected.
	mintClientAdmin := func(email, name, clientID string) (*http.Cookie, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, auth.RoleClientAdmin, []string{clientID})
		if err != nil {
			t.Fatal(err)
		}
		chID, ch, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
		if err != nil {
			t.Fatal(err)
		}
		key := newAPITestKey(t, "key-"+email)
		adm, err := authSvc.AcceptInvite(ctx, chID, tok, name, "AdminStrongPass!9876",
			key.register(t, base64.RawURLEncoding.EncodeToString(ch), rp))
		if err != nil {
			t.Fatal(err)
		}
		sessTok, sess, err := authSvc.RotateSession(ctx, adm.ID, "", "", "127.0.0.1:4210", false)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Cookie{Name: auth.SessionCookieName, Value: sessTok}, auth.CSRFTokenForSession(sess)
	}
	cookieA, csrfA := mintClientAdmin("admina@clienta.test", "Admin A", clientA.ID)

	deviceID := "dev-bitlocker-scope"
	keyID := "bitlocker-key-scope"

	doReq := func(method, path string, ck *http.Cookie, csrf string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Origin", rp.Origin)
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

	clientBRoutes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/devices/" + deviceID + "/bitlocker/drives"},
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/devices/" + deviceID + "/bitlocker/keys"},
		{http.MethodPost, "/api/v1/clients/" + clientB.ID + "/devices/" + deviceID + "/bitlocker/keys/" + keyID + "/reveal"},
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/devices/" + deviceID + "/bitlocker/keys/" + keyID + "/audit"},
		{http.MethodPost, "/api/v1/clients/" + clientB.ID + "/bitlocker/enable"},
	}

	// 1. Every BitLocker route of Client B returns 403 for the Client A admin.
	for _, rt := range clientBRoutes {
		t.Run("cross-tenant "+rt.method+" "+rt.path, func(t *testing.T) {
			rec := doReq(rt.method, rt.path, cookieA, csrfA)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("cross-tenant %s %s = %d, want 403: %s", rt.method, rt.path, rec.Code, rec.Body.String())
			}
		})
	}

	// 2. Same routes on Client A return 200. This contrast proves the session
	// and Client A work, so the 403 above comes from the tenant check.
	clientARoutes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/clients/" + clientA.ID + "/devices/" + deviceID + "/bitlocker/drives"},
		{http.MethodGet, "/api/v1/clients/" + clientA.ID + "/devices/" + deviceID + "/bitlocker/keys"},
		{http.MethodGet, "/api/v1/clients/" + clientA.ID + "/devices/" + deviceID + "/bitlocker/keys/" + keyID + "/audit"},
	}
	for _, rt := range clientARoutes {
		t.Run("own-client "+rt.method+" "+rt.path, func(t *testing.T) {
			rec := doReq(rt.method, rt.path, cookieA, csrfA)
			if rec.Code != http.StatusOK {
				t.Fatalf("own-client %s %s = %d, want 200: %s", rt.method, rt.path, rec.Code, rec.Body.String())
			}
		})
	}
}
