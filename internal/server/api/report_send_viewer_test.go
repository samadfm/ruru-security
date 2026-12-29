// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestReportSendViewer403 verifies that a viewer can read report data but
// cannot create report schedules or send a report email.
//
// Read routes (viewer allowed, 200):
//   - GET /reports/templates        handleListReportTemplates
//   - GET /reports                  handleListGeneratedReports
//   - GET /reports/monthly/settings handleGetMonthlyReportSettings
//   - GET /reports/monthly/snapshots handleListMonthlyReportSnapshots
//
// Write routes (viewer rejected with 403 via requireWriteRole):
//   - POST /reports/templates          handleCreateReportTemplate  (create report schedule)
//   - POST /reports/generate           handleGenerateReport        (generate report; email send when email_delivery set)
//   - POST /reports/monthly/generate   handleGenerateMonthlyInterimReport
//   - PUT /reports/monthly/settings    handleUpdateMonthlyReportSettings
//
// The test fails if any requireWriteRole gate is removed from a write handler,
// because the viewer would then reach the store and get a success response.
func TestReportSendViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	srv := &Server{deps: Dependencies{Store: store, Auth: authSvc}}

	client, err := store.CreateClient(ctx, Client{Name: "ReportCo Ltd"})
	if err != nil {
		t.Fatal(err)
	}

	viewer := makeTestAdmin("viewer-report-send", auth.RoleViewer, []string{client.ID})
	owner := makeTestAdmin("owner-report-send", auth.RoleOwner, []string{client.ID})

	clientID := client.ID
	base := "/api/v1/clients/" + clientID + "/reports"

	reportTemplateBody := map[string]any{
		"name":    "Monthly security",
		"type":    "monthly_security",
		"config":  map[string]any{},
		"enabled": true,
	}
	reportGenerateBody := map[string]any{
		"report_type": "monthly_security",
		"format":      "pdf",
	}
	reportGenerateEmailBody := map[string]any{
		"report_type": "monthly_security",
		"format":      "pdf",
		"config": map[string]any{
			"email_delivery": true,
		},
	}
	reportSettingsBody := map[string]any{
		"enabled":       true,
		"cadence":       "monthly",
		"day_of_month":  1,
		"detail_level":  "executive",
		"recipient_ids": []string{},
	}

	newRequest := func(admin *auth.Admin, method, path string, pathValues map[string]string, body any) *http.Request {
		t.Helper()
		var buf *bytes.Buffer
		if body != nil {
			buf = &bytes.Buffer{}
			if err := json.NewEncoder(buf).Encode(body); err != nil {
				t.Fatal(err)
			}
		}
		var bodyReader io.Reader
		if buf != nil {
			bodyReader = buf
		}
		req := httptest.NewRequest(method, path, bodyReader)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-report-send"}, admin))
		req.Header.Set("Origin", "https://test.ruru.local")
		req.Header.Set("X-Ruru-Request", "1")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range pathValues {
			req.SetPathValue(k, v)
		}
		return req
	}

	call := func(admin *auth.Admin, method, path string, pathValues map[string]string, body any, handler func(http.ResponseWriter, *http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		req := newRequest(admin, method, path, pathValues, body)
		rec := httptest.NewRecorder()
		handler(rec, req)
		return rec
	}

	// Viewer can read report data.
	readTests := []struct {
		name    string
		path    string
		method  string
		body    any
		handler func(http.ResponseWriter, *http.Request)
		want    int
	}{
		{
			name:    "viewer can list report templates",
			method:  http.MethodGet,
			path:    base + "/templates",
			handler: srv.handleListReportTemplates,
			want:    http.StatusOK,
		},
		{
			name:    "viewer can list generated reports",
			method:  http.MethodGet,
			path:    base,
			handler: srv.handleListGeneratedReports,
			want:    http.StatusOK,
		},
		{
			name:    "viewer can get monthly report settings",
			method:  http.MethodGet,
			path:    base + "/monthly/settings",
			handler: srv.handleGetMonthlyReportSettings,
			want:    http.StatusOK,
		},
		{
			name:    "viewer can list monthly report snapshots",
			method:  http.MethodGet,
			path:    base + "/monthly/snapshots",
			handler: srv.handleListMonthlyReportSnapshots,
			want:    http.StatusOK,
		},
	}
	for _, tc := range readTests {
		t.Run(tc.name, func(t *testing.T) {
			rec := call(viewer, tc.method, tc.path, map[string]string{"clientID": clientID}, nil, tc.handler)
			if rec.Code != tc.want {
				t.Fatalf("%s: expected %d, got %d: %s", tc.name, tc.want, rec.Code, rec.Body.String())
			}
		})
	}

	// Viewer cannot create report schedules or send a report email.
	writeTests := []struct {
		name    string
		method  string
		path    string
		body    any
		handler func(http.ResponseWriter, *http.Request)
		want    int
	}{
		{
			name:    "viewer cannot create report template",
			method:  http.MethodPost,
			path:    base + "/templates",
			body:    reportTemplateBody,
			handler: srv.handleCreateReportTemplate,
			want:    http.StatusForbidden,
		},
		{
			name:    "viewer cannot generate report",
			method:  http.MethodPost,
			path:    base + "/generate",
			body:    reportGenerateBody,
			handler: srv.handleGenerateReport,
			want:    http.StatusForbidden,
		},
		{
			name:    "viewer cannot generate report with email delivery",
			method:  http.MethodPost,
			path:    base + "/generate",
			body:    reportGenerateEmailBody,
			handler: srv.handleGenerateReport,
			want:    http.StatusForbidden,
		},
		{
			name:    "viewer cannot generate monthly interim report",
			method:  http.MethodPost,
			path:    base + "/monthly/generate",
			handler: srv.handleGenerateMonthlyInterimReport,
			want:    http.StatusForbidden,
		},
		{
			name:    "viewer cannot update monthly report settings",
			method:  http.MethodPut,
			path:    base + "/monthly/settings",
			body:    reportSettingsBody,
			handler: srv.handleUpdateMonthlyReportSettings,
			want:    http.StatusForbidden,
		},
	}
	for _, tc := range writeTests {
		t.Run(tc.name, func(t *testing.T) {
			rec := call(viewer, tc.method, tc.path, map[string]string{"clientID": clientID}, tc.body, tc.handler)
			if rec.Code != tc.want {
				t.Fatalf("%s: expected %d, got %d: %s", tc.name, tc.want, rec.Code, rec.Body.String())
			}
		})
	}

	// Owner success cases prove the 403 is role driven and the write path works.
	ownerTests := []struct {
		name    string
		method  string
		path    string
		body    any
		handler func(http.ResponseWriter, *http.Request)
		want    int
	}{
		{
			name:    "owner can create report template",
			method:  http.MethodPost,
			path:    base + "/templates",
			body:    reportTemplateBody,
			handler: srv.handleCreateReportTemplate,
			want:    http.StatusCreated,
		},
		{
			name:    "owner can generate report",
			method:  http.MethodPost,
			path:    base + "/generate",
			body:    reportGenerateBody,
			handler: srv.handleGenerateReport,
			want:    http.StatusAccepted,
		},
		{
			name:    "owner can update monthly report settings",
			method:  http.MethodPut,
			path:    base + "/monthly/settings",
			body:    reportSettingsBody,
			handler: srv.handleUpdateMonthlyReportSettings,
			want:    http.StatusOK,
		},
	}
	for _, tc := range ownerTests {
		t.Run(tc.name, func(t *testing.T) {
			rec := call(owner, tc.method, tc.path, map[string]string{"clientID": clientID}, tc.body, tc.handler)
			if rec.Code != tc.want {
				t.Fatalf("%s: expected %d, got %d: %s", tc.name, tc.want, rec.Code, rec.Body.String())
			}
		})
	}
}
