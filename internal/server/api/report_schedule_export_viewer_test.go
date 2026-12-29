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

// TestReportScheduleAndExportViewer403 verifies that report schedule and data
// export write handlers reject RoleViewer with HTTP 403.
//
// handleCreateReportTemplate, handleUpdateMonthlyReportSettings and
// handleCreateDataExportRequest are write operations on report schedules and
// data exports. Each must reject a viewer before touching the store.
// Without requireWriteRole the handler proceeds to the store and returns
// 201/200, so the test fails if the role gate is removed.
//
// The owner success cases prove the 403 is role driven and the write path
// itself works for a write role.
func TestReportScheduleAndExportViewer403(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	memStore := NewMemStore()

	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           memStore,
		Auth:            authSvc,
		Now:             clock,
	})
	if err != nil {
		t.Fatal(err)
	}

	ownerKey := newAPITestKey(t, "report-export-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Acme Ltd", Country: "NZ", ContactEmail: "it@acme.co.nz"})
	if err != nil {
		t.Fatal(err)
	}

	viewer := &auth.Admin{ID: "viewer-report-export", Role: auth.RoleViewer, TenantIDs: []string{clientA.ID}}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/clients/{clientID}/reports/templates", srv.handleCreateReportTemplate)
	mux.HandleFunc("PUT /api/v1/clients/{clientID}/reports/monthly/settings", srv.handleUpdateMonthlyReportSettings)
	mux.HandleFunc("POST /api/v1/clients/{clientID}/data-export", srv.handleCreateDataExportRequest)

	reqAs := func(adm *auth.Admin, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-report-export", AdminID: adm.ID}, adm))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	validTemplate := map[string]any{
		"name":    "Monthly security",
		"type":    "monthly_security",
		"config":  map[string]any{},
		"enabled": true,
	}
	validSettings := map[string]any{
		"enabled":       true,
		"cadence":       "monthly",
		"day_of_month":  1,
		"detail_level":  "executive",
		"recipient_ids": []string{},
	}

	// Viewer is rejected with 403 on every report schedule and export write handler.
	viewerWrites := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/api/v1/clients/" + clientA.ID + "/reports/templates", validTemplate},
		{http.MethodPut, "/api/v1/clients/" + clientA.ID + "/reports/monthly/settings", validSettings},
		{http.MethodPost, "/api/v1/clients/" + clientA.ID + "/data-export", nil},
	}
	for _, w := range viewerWrites {
		rec := reqAs(viewer, w.method, w.path, w.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer %s %s: expected 403, got %d: %s", w.method, w.path, rec.Code, rec.Body.String())
		}
	}

	// Contrast: the same requests from the owner succeed, proving the 403 is
	// role driven and the write path itself works for a write role.
	ownerWrites := []struct {
		method string
		path   string
		body   any
		want   int
	}{
		{http.MethodPost, "/api/v1/clients/" + clientA.ID + "/reports/templates", validTemplate, http.StatusCreated},
		{http.MethodPut, "/api/v1/clients/" + clientA.ID + "/reports/monthly/settings", validSettings, http.StatusOK},
		{http.MethodPost, "/api/v1/clients/" + clientA.ID + "/data-export", nil, http.StatusCreated},
	}
	for _, w := range ownerWrites {
		rec := reqAs(owner, w.method, w.path, w.body)
		if rec.Code != w.want {
			t.Fatalf("owner %s %s: expected %d, got %d: %s", w.method, w.path, w.want, rec.Code, rec.Body.String())
		}
	}
}
