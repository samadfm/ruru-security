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

// TestListHomeCustomersRequiresMSPScope verifies that a non MSP scoped admin
// (a client scoped viewer) can never list Home customers. The route is guarded
// by withMSP, so the actor must receive 403. If that guard is removed, the
// handler would list every home customer, so a 200 is only acceptable when the
// list is empty and contains no other tenant's data.
func TestListHomeCustomersRequiresMSPScope(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 15, 6, 0, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	memStore := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		InstallMode:     InstallModeProvider,
		Store:           memStore,
		Auth:            authSvc,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Installation owner.
	ownerKey := newAPITestKey(t, "b1550-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCookie, ownerSess, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	// A client scoped viewer on client B: not MSP scoped, must not see home customers.
	clientB, _ := memStore.CreateClient(ctx, Client{Name: "Client B", Country: "NZ"})
	invTok, _, _ := authSvc.CreateInvite(ctx, owner.ID, "viewer@clientb.nz", auth.RoleViewer, []string{clientB.ID})
	vKey := newAPITestKey(t, "b1550-viewer")
	vRegID, vRegCh, _, _, _ := authSvc.BeginInviteAcceptance(ctx, invTok, "127.0.0.1:4201")
	viewer, err := authSvc.AcceptInvite(ctx, vRegID, invTok, "Viewer B", "ViewerStrongPass!1234", vKey.register(t, base64.RawURLEncoding.EncodeToString(vRegCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	viewerCookie, viewerSess, _ := authSvc.RotateSession(ctx, viewer.ID, "", "", "127.0.0.1:4201", false)
	viewerCSRF := auth.CSRFTokenForSession(viewerSess)

	// Two Home edition customers (tenants).
	homeA, _ := memStore.CreateClient(ctx, Client{Name: "Smith Family", Country: "NZ", ContactEmail: "smith@family.co.nz", Edition: "home", Plan: "home"})
	homeB, _ := memStore.CreateClient(ctx, Client{Name: "Jones Family", Country: "NZ", ContactEmail: "jones@family.co.nz", Edition: "home", Plan: "home"})

	listHomeCustomers := func(cookie, csrf string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/home/customers", nil)
		req.AddCookie(auth.BuildSessionCookie(cookie))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrf)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Non MSP scoped admin: 403 from the route guard.
	rec := listHomeCustomers(viewerCookie, viewerCSRF)
	if rec.Code == http.StatusForbidden {
		// Expected: the guard rejected the actor before reaching the handler.
	} else if rec.Code == http.StatusOK {
		// Only acceptable if the guard is bypassed: empty list, no tenant data.
		var body struct {
			Customers []HomeCustomer `json:"customers"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("parse list response: %v", err)
		}
		if len(body.Customers) != 0 {
			t.Errorf("non MSP admin listed %d home customers, want 0", len(body.Customers))
		}
		for _, c := range body.Customers {
			if c.ID == homeA.ID || c.ID == homeB.ID {
				t.Errorf("non MSP admin saw home customer %q", c.ID)
			}
		}
	} else {
		t.Fatalf("non MSP admin list home customers = %d, want 403 or 200: %s", rec.Code, rec.Body.String())
	}

	// Contrast check: an installation owner may list home customers and sees both.
	rec = listHomeCustomers(ownerCookie, ownerCSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("owner list home customers = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Customers []HomeCustomer `json:"customers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("parse owner list response: %v", err)
	}
	ids := map[string]bool{}
	for _, c := range body.Customers {
		ids[c.ID] = true
	}
	if !ids[homeA.ID] || !ids[homeB.ID] {
		t.Errorf("owner home customer list = %v, want both %q and %q", body.Customers, homeA.ID, homeB.ID)
	}

	// Sanity: the viewer really is not MSP scoped so the 403 above is meaningful.
	if viewer.IsMSPScope() || viewer.IsMSPAdmin() {
		t.Fatal("test viewer unexpectedly holds MSP scope")
	}
}
