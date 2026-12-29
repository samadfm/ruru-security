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

// TestViewerGets403OnOtherClientDeviceUsageValues verifies that a RoleViewer of
// Client A cannot read the device usage values (cpu, memory, disk) of a device
// belonging to Client B through GET /api/v1/clients/{clientID}/devices/{deviceID}.
//
// The route is mounted at router.go:944 behind withSession and withClient
// (RequireClientScope), which rejects a caller whose session is not scoped to
// the path tenant before handleGetDevice runs. handleGetDevice
// (router.go:4084) returns the whole Device, including Hardware (cpu cores),
// Health (memory load pct) and Disks (size/free bytes/free percent), which are
// the values the agent heartbeat stores via /agent/v1/report
// (internal/server/agentapi/agentapi.go).
//
// A RoleViewer of Client A holds no role on Client B, so the cross-tenant
// request receives HTTP 403 "tenant access denied" from the withClient gate.
// Asserting 403 (not 403 or 404) locks in the real status of this route: the
// middleware rejects before the store is touched, so GetDevice is never called
// with the wrong tenant.
//
// The test fails if the withClient guard on the device route is removed:
// without it handleGetDevice reaches Store.GetDevice(clientA, deviceB). The
// MemStore keys devices by tenant_id, so device B is not found under Client A
// and the handler returns HTTP 404 instead of 403, and worse, any store that
// searches across tenants would return 200 with Client B's cpu, memory and disk
// values to Client A's viewer. The positive control on Client A proves the
// session works and the usage values are really present at 200.
func TestViewerGets403OnOtherClientDeviceUsageValues(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	memStore := NewMemStore()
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

	// Owner (MSP scope) creates Client A and Client B.
	ownerKey := newAPITestKey(t, "device-usage-owner")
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

	// One device per client, each carrying cpu, memory and disk usage values.
	devA, err := newUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	devB, err := newUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	usage := func() Device {
		return Device{
			Hardware: &HardwareSummary{CPUCores: 8, TotalRAMMB: 32768},
			Health:   &AgentHealthSummary{MemoryLoadPct: 65},
			Disks: []DiskSummary{
				{Mount: "C:", FileSystem: "NTFS", SizeGB: 512, FreeGB: 200, FreePercent: 39},
			},
		}
	}
	if err := memStore.UpsertDevice(ctx, Device{ID: devA, TenantID: clientA.ID, Hostname: "A-PC-01", OSName: "Windows 11", Status: "active", LastSeen: now,
		Hardware: usage().Hardware, Health: usage().Health, Disks: usage().Disks}); err != nil {
		t.Fatal(err)
	}
	if err := memStore.UpsertDevice(ctx, Device{ID: devB, TenantID: clientB.ID, Hostname: "B-PC-01", OSName: "Windows 11", Status: "active", LastSeen: now,
		Hardware: usage().Hardware, Health: usage().Health, Disks: usage().Disks}); err != nil {
		t.Fatal(err)
	}

	// Mint a viewer session scoped to one client only.
	mintViewer := func(email, name, clientID string) (string, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, auth.RoleViewer, []string{clientID})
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
	viewerA, viewerACSRF := mintViewer("viewer-a@clienta.test", "Viewer A", clientA.ID)
	viewerB, viewerBCSRF := mintViewer("viewer-b@clientb.test", "Viewer B", clientB.ID)

	doReq := func(method, path string, ck, csrf string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		req.AddCookie(auth.BuildSessionCookie(ck))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrf)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	usageOf := func(rec *httptest.ResponseRecorder) (int, uint32, int) {
		t.Helper()
		var d Device
		if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
			t.Fatalf("parse device response: %v", err)
		}
		if d.Hardware == nil || d.Health == nil {
			t.Fatalf("device response missing usage values: hardware=%v health=%v", d.Hardware, d.Health)
		}
		return d.Hardware.CPUCores, d.Health.MemoryLoadPct, len(d.Disks)
	}

	// Positive control: Viewer A reads their own device: HTTP 200 with the cpu,
	// memory and disk values really present. This proves the session and route
	// work, so the rejection of Client B below comes from tenant scoping.
	rec := doReq(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/devices/"+devA, viewerA, viewerACSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET own client's device usage as viewer = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	cpu, mem, disks := usageOf(rec)
	if cpu != 8 || mem != 65 || disks != 1 {
		t.Fatalf("own device usage values = cpu %d mem %d disks %d, want cpu 8 mem 65 disks 1", cpu, mem, disks)
	}

	// Contrast: Viewer B reads their own device: HTTP 200 with Client B's usage
	// values, proving Client B's device and viewer session work.
	rec = doReq(http.MethodGet, "/api/v1/clients/"+clientB.ID+"/devices/"+devB, viewerB, viewerBCSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Viewer B own client's device usage = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if cpu, mem, disks = usageOf(rec); cpu != 8 || mem != 65 || disks != 1 {
		t.Fatalf("Viewer B own device usage values = cpu %d mem %d disks %d, want cpu 8 mem 65 disks 1", cpu, mem, disks)
	}

	// Viewer A reads Client B's device through Client A's route: withClient
	// rejects because Viewer A holds no role on Client B. Real status: 403.
	rec = doReq(http.MethodGet, "/api/v1/clients/"+clientB.ID+"/devices/"+devB, viewerA, viewerACSRF)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET other client's device usage as viewer = %d, want 403: %s", rec.Code, rec.Body.String())
	}
}
