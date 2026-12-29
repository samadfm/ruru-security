// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

func TestClientSitesCRUDDeviceAssignmentNonEmptyDeleteAndIsolation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 8, 6, 0, 0, 0, time.UTC)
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
		Store:           memStore,
		Auth:            authSvc,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	ownerKey := newAPITestKey(t, "b056-sites-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCookie, ownerSess, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	clientA, _ := memStore.CreateClient(ctx, Client{Name: "Client A", Country: "NZ"})
	clientB, _ := memStore.CreateClient(ctx, Client{Name: "Client B", Country: "NZ"})
	devA, _ := newUUIDv4()
	if err := memStore.UpsertDevice(ctx, Device{
		ID:       devA,
		TenantID: clientA.ID,
		Hostname: "AKL-LAPTOP-01",
		OSName:   "Windows 11",
		Status:   "active",
		LastSeen: now,
	}); err != nil {
		t.Fatal(err)
	}

	// Create a Client B viewer to test role & tenant isolation.
	invTok, _, _ := authSvc.CreateInvite(ctx, owner.ID, "viewer@clientb.nz", auth.RoleViewer, []string{clientB.ID})
	vKey := newAPITestKey(t, "b056-sites-viewer")
	vRegID, vRegCh, _, _, _ := authSvc.BeginInviteAcceptance(ctx, invTok, "127.0.0.1:4201")
	viewer, err := authSvc.AcceptInvite(ctx, vRegID, invTok, "Viewer B", "ViewerStrongPass!1234", vKey.register(t, base64.RawURLEncoding.EncodeToString(vRegCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	viewerCookie, viewerSess, _ := authSvc.RotateSession(ctx, viewer.ID, "", "", "127.0.0.1:4201", false)
	viewerCSRF := auth.CSRFTokenForSession(viewerSess)

	doReqAs := func(ck, csrf, method, path string, body any) *httptest.ResponseRecorder {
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
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	doOwner := func(method, path string, body any) *httptest.ResponseRecorder {
		return doReqAs(ownerCookie, ownerCSRF, method, path, body)
	}

	// Validation: empty / overlong / control chars rejected.
	for _, badName := range []string{"   ", strings.Repeat("S", 129), "HQ\u0007"} {
		if r := doOwner(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/sites", map[string]any{"name": badName}); r.Code != http.StatusBadRequest {
			t.Fatalf("bad site name %q = %d, want 400", badName, r.Code)
		}
	}

	// Create 2 sites in Client A; duplicate name returns 409.
	hqRec := doOwner(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/sites", map[string]any{"name": "Auckland HQ"})
	if hqRec.Code != http.StatusCreated {
		t.Fatalf("create Auckland HQ = %d: %s", hqRec.Code, hqRec.Body.String())
	}
	var hq ClientSite
	_ = json.Unmarshal(hqRec.Body.Bytes(), &hq)

	whRec := doOwner(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/sites", map[string]any{"name": "Warehouse"})
	if whRec.Code != http.StatusCreated {
		t.Fatalf("create Warehouse = %d: %s", whRec.Code, whRec.Body.String())
	}
	if dup := doOwner(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/sites", map[string]any{"name": "  auckland hq "}); dup.Code != http.StatusConflict {
		t.Fatalf("duplicate site name = %d, want 409", dup.Code)
	}

	// Viewer cannot create sites (even in their own Client B) and cannot list Client A sites.
	if r := doReqAs(viewerCookie, viewerCSRF, http.MethodPost, "/api/v1/clients/"+clientB.ID+"/sites", map[string]any{"name": "Branch"}); r.Code != http.StatusForbidden {
		t.Fatalf("viewer create site = %d, want 403", r.Code)
	}
	if r := doReqAs(viewerCookie, "", http.MethodGet, "/api/v1/clients/"+clientA.ID+"/sites", nil); r.Code != http.StatusForbidden && r.Code != http.StatusNotFound {
		t.Fatalf("viewer list Client A sites = %d, want 403/404", r.Code)
	}

	// Assign device A to Auckland HQ and confirm agent heartbeat preserves site_id.
	assignRec := doOwner(http.MethodPatch, "/api/v1/clients/"+clientA.ID+"/devices/"+devA+"/site", map[string]any{"site_id": hq.ID})
	if assignRec.Code != http.StatusOK {
		t.Fatalf("assign site = %d: %s", assignRec.Code, assignRec.Body.String())
	}
	_ = memStore.UpsertDevice(ctx, Device{ID: devA, TenantID: clientA.ID, Hostname: "AKL-LAPTOP-01", OSName: "Windows 11", Status: "active", LastSeen: now.Add(time.Minute)})

	// Rename Auckland HQ -> Auckland Main Office; conflict with Warehouse -> 409.
	if clash := doOwner(http.MethodPatch, "/api/v1/clients/"+clientA.ID+"/sites/"+hq.ID, map[string]any{"name": "warehouse"}); clash.Code != http.StatusConflict {
		t.Fatalf("rename clash = %d, want 409", clash.Code)
	}
	renRec := doOwner(http.MethodPatch, "/api/v1/clients/"+clientA.ID+"/sites/"+hq.ID, map[string]any{"name": "Auckland Main Office"})
	if renRec.Code != http.StatusOK {
		t.Fatalf("rename site = %d: %s", renRec.Code, renRec.Body.String())
	}
	var renamed ClientSite
	_ = json.Unmarshal(renRec.Body.Bytes(), &renamed)
	if renamed.Name != "Auckland Main Office" || renamed.DeviceCount != 1 {
		t.Fatalf("renamed site mismatch: %+v", renamed)
	}

	mintDeleteStepUp := func(siteID string) *auth.ActionStepUpProof {
		t.Helper()
		rec := doOwner(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionSiteDelete,
			"payload": map[string]any{
				"client_id": clientA.ID,
				"site_id":   siteID,
			},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin = %d: %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode stepup begin: %v", err)
		}
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKey.assert(t, out.Challenge, rp),
		}
	}

	// Deleting a non-empty site MUST fail with 409 Conflict (after passkey step-up).
	if delBusy := doOwner(http.MethodDelete, "/api/v1/clients/"+clientA.ID+"/sites/"+hq.ID, map[string]any{"stepup": mintDeleteStepUp(hq.ID)}); delBusy.Code != http.StatusConflict {
		t.Fatalf("delete non-empty site = %d, want 409: %s", delBusy.Code, delBusy.Body.String())
	}

	// Unassign device (site_id = ""), then delete the now-empty site -> 200 OK.
	unassignRec := doOwner(http.MethodPatch, "/api/v1/clients/"+clientA.ID+"/devices/"+devA+"/site", map[string]any{"site_id": ""})
	if unassignRec.Code != http.StatusOK {
		t.Fatalf("unassign site = %d: %s", unassignRec.Code, unassignRec.Body.String())
	}
	if delEmpty := doOwner(http.MethodDelete, "/api/v1/clients/"+clientA.ID+"/sites/"+hq.ID, map[string]any{"stepup": mintDeleteStepUp(hq.ID)}); delEmpty.Code != http.StatusOK {
		t.Fatalf("delete empty site = %d: %s", delEmpty.Code, delEmpty.Body.String())
	}

	listRec := doOwner(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/sites", nil)
	var listed struct {
		Sites []ClientSite `json:"sites"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &listed)
	if len(listed.Sites) != 1 || listed.Sites[0].Name != "Warehouse" {
		t.Fatalf("remaining sites = %+v, want [Warehouse]", listed.Sites)
	}
}

func TestPgStoreClientSitesRLSAndCompositeFK(t *testing.T) {
	s := newPg(t)
	bg := context.Background()
	msp := asMSP(bg)

	a, err := s.CreateClient(msp, Client{Name: "Sites Tenant A", Country: "NZ"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateClient(msp, Client{Name: "Sites Tenant B", Country: "NZ"})
	if err != nil {
		t.Fatal(err)
	}
	defaultSiteA, err := s.CreateClientSite(asClient(bg, a.ID), a.ID, DefaultSiteName)
	if err != nil {
		t.Fatalf("CreateClientSite default A: %v", err)
	}
	devA, _ := newUUIDv4()
	if err := s.DB.InTenants(bg, []string{a.ID}, false, func(tx pgx.Tx) error {
		_, execErr := tx.Exec(bg, `INSERT INTO devices (id, tenant_id, site_id, hostname, status) VALUES ($1::uuid, $2::uuid, $3::uuid, 'SITE-A-PC', 'active')`, devA, a.ID, defaultSiteA.ID)
		return execErr
	}); err != nil {
		t.Fatal(err)
	}

	siteA, err := s.CreateClientSite(asClient(bg, a.ID), a.ID, "Auckland HQ")
	if err != nil {
		t.Fatalf("CreateClientSite A: %v", err)
	}
	siteB, err := s.CreateClientSite(asClient(bg, b.ID), b.ID, "Sydney Office")
	if err != nil {
		t.Fatalf("CreateClientSite B: %v", err)
	}

	// Duplicate name in same tenant -> ErrConflict; same name in Tenant B -> allowed.
	if _, err := s.CreateClientSite(asClient(bg, a.ID), a.ID, "auckland hq"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate site name in Tenant A = %v, want ErrConflict", err)
	}
	if _, err := s.CreateClientSite(asClient(bg, b.ID), b.ID, "Auckland HQ"); err != nil {
		t.Fatalf("same site name in Tenant B failed: %v", err)
	}

	// Cross-tenant RLS & composite FK: Tenant A device cannot be assigned to Tenant B site even under MSP scope!
	if _, err := s.AssignDeviceSite(msp, a.ID, devA, siteB.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant AssignDeviceSite = %v, want ErrNotFound", err)
	}
	// Direct SQL UPDATE attempting cross-tenant site_id under MSP context MUST fail devices_same_tenant_site_fk!
	if err := s.DB.InTenants(bg, []string{a.ID, b.ID}, true, func(tx pgx.Tx) error {
		_, fkErr := tx.Exec(bg, `UPDATE devices SET site_id = $3::uuid WHERE tenant_id = $1::uuid AND id = $2::uuid`, a.ID, devA, siteB.ID)
		return fkErr
	}); err == nil {
		t.Fatal("expected composite FK devices_same_tenant_site_fk to reject cross-tenant site_id")
	}

	// Assign to siteA, verify non-empty delete blocked, unassign, and delete empty site.
	assigned, err := s.AssignDeviceSite(asClient(bg, a.ID), a.ID, devA, siteA.ID)
	if err != nil || assigned.SiteID != siteA.ID || assigned.SiteName != "Auckland HQ" {
		t.Fatalf("AssignDeviceSite = (%+v, %v)", assigned, err)
	}
	if err := s.DeleteClientSite(asClient(bg, a.ID), a.ID, siteA.ID); !errors.Is(err, ErrSiteNotEmpty) {
		t.Fatalf("DeleteClientSite while assigned = %v, want ErrSiteNotEmpty", err)
	}
	if _, err := s.AssignDeviceSite(asClient(bg, a.ID), a.ID, devA, defaultSiteA.ID); err != nil {
		t.Fatalf("reassign to default site: %v", err)
	}
	if err := s.DeleteClientSite(asClient(bg, b.ID), a.ID, siteA.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Tenant B DeleteClientSite on Tenant A = %v, want ErrNotFound", err)
	}
	if err := s.DeleteClientSite(asClient(bg, a.ID), a.ID, siteA.ID); err != nil {
		t.Fatalf("DeleteClientSite empty: %v", err)
	}
}
