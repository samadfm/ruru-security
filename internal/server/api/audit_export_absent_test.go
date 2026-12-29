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

// TestOwnerAuditListReturnsOnlyOwnClient verifies that an owner calling
// GET /api/v1/clients/{clientID}/audit receives 200 and only that client's
// rows. Another client's rows and installation level rows are absent from the
// response. It fails if the client scoping in handleClientAudit
// (q.ClientID = cid) or the withClient router middleware is removed: without
// scoping the owner would see every row instead of only the path's client.
func TestOwnerAuditListReturnsOnlyOwnClient(t *testing.T) {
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

	mem := NewMemStore()
	srv, err := NewServer(Dependencies{
		Store:           mem,
		Auth:            authSvc,
		Now:             func() time.Time { return now },
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	ownerKey := newAPITestKey(t, "audit-absent-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCk, _, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)

	clientA, err := mem.CreateClient(ctx, Client{Name: "Client A", Country: "NZ"})
	if err != nil {
		t.Fatal(err)
	}
	clientB, err := mem.CreateClient(ctx, Client{Name: "Client B", Country: "NZ"})
	if err != nil {
		t.Fatal(err)
	}

	write := func(clientID, action string) {
		t.Helper()
		if err := mem.AppendAudit(ctx, AuditEntry{ClientID: clientID, Actor: owner.ID, Action: action, Target: "t"}); err != nil {
			t.Fatalf("AppendAudit: %v", err)
		}
	}
	write(clientA.ID, "client.a.one")
	write(clientA.ID, "client.a.two")
	write(clientB.ID, "client.b.one")
	write("", "install.one")

	doReq := func(ck, path string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(auth.BuildSessionCookie(ck))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	assertOnly := func(t *testing.T, rec *httptest.ResponseRecorder, wantClientID string, wantCount int) {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("GET client audit = %d, want 200: %s", rec.Code, rec.Body.String())
		}
		var list AuditListResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
			t.Fatalf("parse audit list: %v", err)
		}
		if len(list.Items) != wantCount {
			t.Fatalf("client %q audit = %d rows, want %d: %+v", wantClientID, len(list.Items), wantCount, list.Items)
		}
		for _, e := range list.Items {
			if e.ClientID != wantClientID {
				t.Fatalf("unexpected audit row for client %q in %q audit: %+v", e.ClientID, wantClientID, e)
			}
		}
	}

	// Owner reads Client A's audit: 200 with only Client A's rows. Client B's
	// row and the installation level row are absent.
	assertOnly(t, doReq(ownerCk, "/api/v1/clients/"+clientA.ID+"/audit"), clientA.ID, 2)

	// Owner reads Client B's audit: 200 with only Client B's row. The owner has
	// cross-tenant access by design, but each response is still scoped to the
	// path's client.
	assertOnly(t, doReq(ownerCk, "/api/v1/clients/"+clientB.ID+"/audit"), clientB.ID, 1)

	// A non UUID client id is rejected before the store is touched.
	if rec := doReq(ownerCk, "/api/v1/clients/not-a-uuid/audit"); rec.Code != http.StatusNotFound {
		t.Fatalf("GET audit with bad client id = %d, want 404: %s", rec.Code, rec.Body.String())
	}
}
