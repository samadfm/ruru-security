// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

func TestClientAIPostureControlsAndTenantIsolation(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	clientA, err := store.CreateClient(ctx, Client{ID: "ai-client-a", Name: "Client A"})
	if err != nil {
		t.Fatal(err)
	}
	clientB, err := store.CreateClient(ctx, Client{ID: "ai-client-b", Name: "Client B"})
	if err != nil {
		t.Fatal(err)
	}
	// Device in client A with a passing posture check for GOV-01.
	devA := Device{ID: "ai-device-a", TenantID: clientA.ID, Hostname: "device-a.example", OSName: "Windows 11",
		PostureChecks: []PostureCheckSummary{{ID: "GOV-01", State: "pass", Weight: 3, Title: "Local AI runtime inventory", Group: "governance", Reason: "no local AI runtimes detected"}}}
	// Device in client B with a failing posture check for ACC-06.
	devB := Device{ID: "ai-device-b", TenantID: clientB.ID, Hostname: "device-b.example", OSName: "Windows 11",
		PostureChecks: []PostureCheckSummary{{ID: "ACC-06", State: "fail", Weight: 3, Title: "Exposed AI services", Group: "access", Reason: "model API bound to 0.0.0.0"}}}
	for _, d := range []Device{devA, devB} {
		if err := store.UpsertDevice(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	srv := &Server{deps: Dependencies{Store: store}}
	viewer := &auth.Admin{ID: "viewer", Role: auth.RoleViewer, TenantIDs: []string{clientA.ID}}

	// Client A viewer can see their own device and gets 12 controls.
	allowedReq := httptest.NewRequest(http.MethodGet, "/api/v1/clients/ai-client-a/ai-posture", nil)
	allowedReq.SetPathValue("clientID", clientA.ID)
	allowedReq = allowedReq.WithContext(auth.WithPrincipal(allowedReq.Context(), &auth.Session{}, viewer))
	allowedRec := httptest.NewRecorder()
	srv.handleClientAIPosture(allowedRec, allowedReq)
	if allowedRec.Code != http.StatusOK {
		t.Fatalf("client A AI posture status = %d: %s", allowedRec.Code, allowedRec.Body.String())
	}
	var res aiPostureResponse
	if err := json.Unmarshal(allowedRec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Controls) != 12 {
		t.Fatalf("expected 12 AI posture controls, got %d", len(res.Controls))
	}
	if len(res.Devices) != 1 {
		t.Fatalf("expected 1 device for client A, got %d", len(res.Devices))
	}
	devResult := res.Devices[0]
	if devResult.DeviceID != "ai-device-a" {
		t.Fatalf("unexpected device id = %q", devResult.DeviceID)
	}
	// GOV-01 should be pass.
	gov01 := findControlResult(devResult.Results, "GOV-01")
	if gov01 == nil || gov01.State != "pass" {
		t.Fatalf("GOV-01 state = %q, want pass", gov01)
	}
	// ACC-06 should be unknown (not reported by device A).
	acc06 := findControlResult(devResult.Results, "ACC-06")
	if acc06 == nil || acc06.State != "unknown" {
		t.Fatalf("ACC-06 state = %q, want unknown", acc06)
	}

	// Cross-tenant access is denied.
	clientReq := httptest.NewRequest(http.MethodGet, "/api/v1/clients/ai-client-b/ai-posture", nil)
	clientReq.SetPathValue("clientID", clientB.ID)
	clientReq = clientReq.WithContext(auth.WithPrincipal(clientReq.Context(), &auth.Session{}, viewer))
	clientRec := httptest.NewRecorder()
	srv.handleClientAIPosture(clientRec, clientReq)
	if clientRec.Code != http.StatusForbidden && clientRec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant AI posture status = %d, want 403 or 404", clientRec.Code)
	}

	// Unauthenticated access is denied.
	unauthRec := httptest.NewRecorder()
	srv.handleClientAIPosture(unauthRec, httptest.NewRequest(http.MethodGet, "/api/v1/clients/ai-client-a/ai-posture", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated AI posture status = %d", unauthRec.Code)
	}
}

func TestClientAIPostureEmptyDevices(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	clientA, err := store.CreateClient(ctx, Client{ID: "ai-empty-client", Name: "Empty Client"})
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{deps: Dependencies{Store: store}}
	owner := &auth.Admin{ID: "owner", Role: auth.RoleOwner, TenantIDs: []string{clientA.ID}}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/ai-empty-client/ai-posture", nil)
	req.SetPathValue("clientID", clientA.ID)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, owner))
	rec := httptest.NewRecorder()
	srv.handleClientAIPosture(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("empty client AI posture status = %d: %s", rec.Code, rec.Body.String())
	}
	var res aiPostureResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Controls) != 12 {
		t.Fatalf("expected 12 controls, got %d", len(res.Controls))
	}
	if len(res.Devices) != 0 {
		t.Fatalf("expected 0 devices, got %d", len(res.Devices))
	}
}

func findControlResult(results []aiPostureControlResult, id string) *aiPostureControlResult {
	for i := range results {
		if results[i].ControlID == id {
			return &results[i]
		}
	}
	return nil
}
