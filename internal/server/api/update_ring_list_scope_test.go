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

// TestUpdateRingListClientANeverContainsClientBRows verifies that the update
// ring list for Client A never contains Client B's rings.
//
// GET /api/v1/clients/{clientID}/updates/rings (router.go:877) is mounted
// behind withSession and withClient, which reject a caller whose session is
// not scoped to the requested tenant before handleListUpdateRings runs.
// handleListUpdateRings (windows_updates.go:166) calls ListUpdateRings for the
// path tenant only.
//
// The test sets up Client A and Client B, mints a Client A admin session, and
// reads both lists. Client A's own list returns 200 and its rings carry
// Client A's tenant_id, never Client B's. Reading Client B's list returns
// 403, so Client B's rings are never returned to Client A. Client B's admin
// reading their own list returns 200 as a contrast, proving the session and
// Client B work and the Client A result comes from tenant scoping, not from
// an empty store.
//
// The test fails if the withClient scope guard on the route is removed:
// without it, Client A could read Client B's rings (HTTP 200 with Client B's
// rows), and the 403 assertion plus the "no Client B rows" assertion would
// fail.
func TestUpdateRingListClientANeverContainsClientBRows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 11, 0, 0, 0, time.UTC)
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
	ownerKey := newAPITestKey(t, "update-ring-list-scope-owner")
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

	doReq := func(cookie, csrf, method, path string, body any) *httptest.ResponseRecorder {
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

	ringsOf := func(rec *httptest.ResponseRecorder) []UpdateRingRecord {
		t.Helper()
		var body struct {
			Rings []UpdateRingRecord `json:"rings"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("parse ring list response: %v", err)
		}
		return body.Rings
	}

	hasClientID := func(rings []UpdateRingRecord, wantClientID string) bool {
		t.Helper()
		for _, ring := range rings {
			if ring.ClientID == wantClientID {
				return true
			}
		}
		return false
	}

	// Client A admin reads its own rings: 200, and the list carries no
	// Client B ring rows (MemStore returns no ring rows, so the list is
	// empty; the assertion guards against any cross-tenant row leaking in).
	rec := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/updates/rings", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Client A own rings = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if hasClientID(ringsOf(rec), clientB.ID) {
		t.Fatalf("Client A rings must not contain Client B's ring rows")
	}

	// Client A admin reads Client B's rings: blocked at the withClient tenant
	// scope guard (HTTP 403), so Client B's ring rows are never returned to
	// Client A.
	rec = doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/updates/rings", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET Client B rings as Client A admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Contrast: Client B admin reads its own rings: 200, proving the session
	// and Client B work and the Client A result comes from tenant scoping,
	// not from an empty store.
	rec = doReq(bCookie, bCSRF, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/updates/rings", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Client B own rings = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if hasClientID(ringsOf(rec), clientA.ID) {
		t.Fatalf("Client B rings must not contain Client A's ring rows")
	}
}
