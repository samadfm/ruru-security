// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

func TestPatchesAPIClientFleetTotalsAndTenantIsolation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	store := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Owner + 2 Clients + real pending updates on both clients.
	ownerKey := newAPITestKey(t, "patches-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4300")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	lID, lCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4300")
	ownerTok, _, err := authSvc.CompletePasskeyLogin(ctx, lID, owner.Email, "", ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), "127.0.0.1:4300")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin owner: %v", err)
	}

	clientA, _ := store.CreateClient(ctx, Client{Name: "Client A"})
	clientB, _ := store.CreateClient(ctx, Client{Name: "Client B"})

	_ = store.UpsertDevice(ctx, Device{
		ID:             "dev-a-1",
		TenantID:       clientA.ID,
		Hostname:       "A-PC-01",
		OSName:         "Windows 11",
		Online:         true,
		PendingUpdates: 2,
		PendingUpdateItems: []PendingUpdateSummary{
			{KB: "KB5048685", Title: "2026-12 Cumulative Security Update", Severity: "Critical", AgeDays: 12},
			{KB: "KB5048100", Title: ".NET Runtime Update", Severity: "Important", AgeDays: 5},
		},
	})
	_ = store.UpsertDevice(ctx, Device{
		ID:             "dev-b-1",
		TenantID:       clientB.ID,
		Hostname:       "B-PC-01",
		OSName:         "Windows 10",
		Online:         true,
		PendingUpdates: 1,
		PendingUpdateItems: []PendingUpdateSummary{
			{KB: "KB5049001", Title: "Windows Defender Platform Update", Severity: "Moderate", AgeDays: 20},
		},
	})

	// 1. Owner GET /api/v1/patches returns fleet totals across both clients sorted Critical first.
	fleetReq := httptest.NewRequest(http.MethodGet, "/api/v1/patches", nil)
	fleetReq.AddCookie(auth.BuildSessionCookie(ownerTok))
	fleetRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(fleetRec, fleetReq)
	if fleetRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/patches status = %d (%s)", fleetRec.Code, fleetRec.Body.String())
	}
	var fleet PatchesResponse
	if err := json.Unmarshal(fleetRec.Body.Bytes(), &fleet); err != nil {
		t.Fatalf("unmarshal fleet patches: %v", err)
	}
	if fleet.Totals.PendingUpdatesTotal != 3 || fleet.Totals.CriticalCount != 1 || fleet.Totals.ImportantCount != 1 || fleet.Totals.ModerateCount != 1 || fleet.Totals.OldestAgeDays != 20 {
		t.Fatalf("unexpected fleet totals: %+v", fleet.Totals)
	}
	if len(fleet.Items) != 3 || fleet.Items[0].KB != "KB5048685" || fleet.Items[0].Severity != "Critical" {
		t.Fatalf("expected Critical KB5048685 first, got %+v", fleet.Items)
	}

	// 2. Client B viewer calling GET /api/v1/patches sees ONLY Client B (never Client A)
	// and GET /api/v1/clients/{clientA}/patches returns 403.
	invTok, _, _ := authSvc.CreateInvite(ctx, owner.ID, "viewer@b.nz", auth.RoleViewer, []string{clientB.ID})
	vKey := newAPITestKey(t, "patches-viewer-b")
	vRegID, vRegCh, _, _, _ := authSvc.BeginInviteAcceptance(ctx, invTok, "127.0.0.1:4301")
	viewer, err := authSvc.AcceptInvite(ctx, vRegID, invTok, "Viewer B", "", vKey.register(t, base64.RawURLEncoding.EncodeToString(vRegCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite viewer: %v", err)
	}
	vLogID, vLogCh, _ := authSvc.BeginPasskeyLogin(ctx, viewer.Email, "127.0.0.1:4301")
	vTok, _, _ := authSvc.CompletePasskeyLogin(ctx, vLogID, viewer.Email, "", vKey.assert(t, base64.RawURLEncoding.EncodeToString(vLogCh), rp), "127.0.0.1:4301")

	vFleetReq := httptest.NewRequest(http.MethodGet, "/api/v1/patches", nil)
	vFleetReq.AddCookie(auth.BuildSessionCookie(vTok))
	vFleetRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(vFleetRec, vFleetReq)
	if vFleetRec.Code != http.StatusOK {
		t.Fatalf("viewer GET /api/v1/patches status = %d", vFleetRec.Code)
	}
	var vFleet PatchesResponse
	_ = json.Unmarshal(vFleetRec.Body.Bytes(), &vFleet)
	if vFleet.Totals.PendingUpdatesTotal != 1 || len(vFleet.Items) != 1 || vFleet.Items[0].ClientID != clientB.ID {
		t.Fatalf("ISOLATION FAILURE: Client B viewer saw %+v", vFleet)
	}

	crossReq := httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/patches", nil)
	crossReq.AddCookie(auth.BuildSessionCookie(vTok))
	crossRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(crossRec, crossReq)
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("ISOLATION FAILURE: Client B viewer got %d on Client A patches, want 403", crossRec.Code)
	}
}
