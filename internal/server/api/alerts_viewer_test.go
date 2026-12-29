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

// TestAlertsViewerListAndAck403 verifies that a viewer can list alerts for
// their own Client but is rejected with HTTP 403 on acknowledge.
//
// GET /api/v1/clients/{clientID}/alerts (handleListAlerts, router.go:959) is
// mounted behind withSession + withClient, which grants any member of the
// tenant read access to the Client's alerts, so a viewer receives 200.
//
// POST /api/v1/clients/{clientID}/alerts/{alertID}/ack
// (handleAckAlert, router.go:4208) calls requireAlertTriageRole first
// (router.go:4209). That gate permits Owner, MSP Admin, Technician, Client
// Admin, Analyst and Escalation Partner on the tenant (internal/server/auth
// types.go:257) but not Viewer, so a viewer receives 403 before any store
// access.
//
// The owner success cases prove the 403 is role driven and that the
// acknowledge path reaches the store for a triage role. The test fails if
// requireAlertTriageRole is removed from handleAckAlert: the viewer would
// then reach the store and receive 200 instead of 403.
func TestAlertsViewerListAndAck403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	srv := &Server{deps: Dependencies{Store: store}}

	client, err := store.CreateClient(ctx, Client{Name: "AlertViewerCo Ltd"})
	if err != nil {
		t.Fatal(err)
	}

	viewer := makeTestAdmin("viewer-1", auth.RoleViewer, []string{client.ID})
	owner := makeTestAdmin("owner-1", auth.RoleOwner, []string{client.ID})

	alert, err := store.AddAlert(ctx, Alert{
		TenantID:   client.ID,
		DeviceID:   "device-1",
		DeviceName: "Laptop-1",
		Severity:   "high",
		Category:   "threat",
		Title:      "Malware blocked",
		Detail:     "Defender blocked a trojan on Laptop-1.",
	})
	if err != nil {
		t.Fatal(err)
	}

	clientID := client.ID
	alertID := alert.ID
	listPath := "/api/v1/clients/" + clientID + "/alerts"
	ackPath := "/api/v1/clients/" + clientID + "/alerts/" + alertID + "/ack"

	makeReq := func(admin *auth.Admin, method, path string) *http.Request {
		t.Helper()
		req := httptest.NewRequest(method, path, jsonBody(nil))
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-viewer"}, admin))
		req.Header.Set("Origin", "https://test.ruru.local")
		req.Header.Set("X-Ruru-Request", "1")
		req.SetPathValue("clientID", clientID)
		return req
	}

	t.Run("viewer can list alerts", func(t *testing.T) {
		req := makeReq(viewer, http.MethodGet, listPath)
		rec := httptest.NewRecorder()
		srv.handleListAlerts(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("viewer list alerts: %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
		}
		var res struct {
			Alerts []Alert `json:"alerts"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		if len(res.Alerts) != 1 || res.Alerts[0].ID != alertID {
			t.Fatalf("expected 1 alert with id %s, got %d alerts: %+v", alertID, len(res.Alerts), res.Alerts)
		}
	})

	t.Run("viewer gets 403 on acknowledge", func(t *testing.T) {
		req := makeReq(viewer, http.MethodPost, ackPath)
		req.SetPathValue("alertID", alertID)
		rec := httptest.NewRecorder()
		srv.handleAckAlert(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer ack alert: %d, want %d: %s", rec.Code, http.StatusForbidden, rec.Body.String())
		}
	})

	t.Run("owner can acknowledge alert", func(t *testing.T) {
		req := makeReq(owner, http.MethodPost, ackPath)
		req.SetPathValue("alertID", alertID)
		rec := httptest.NewRecorder()
		srv.handleAckAlert(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("owner ack alert: %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
		}
		alerts, err := store.ListAlerts(ctx, clientID)
		if err != nil {
			t.Fatal(err)
		}
		acked := false
		for _, a := range alerts {
			if a.ID == alertID {
				acked = a.Acknowledged
			}
		}
		if !acked {
			t.Fatalf("alert %s not acknowledged after owner ack", alertID)
		}
	})
}
