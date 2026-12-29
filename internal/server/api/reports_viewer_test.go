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

// TestReportsViewerListAndGenerate403 verifies that a viewer role can list
// generated reports for a Client but is rejected with HTTP 403 on report
// generation, before any store access, via the requireWriteRole gate in
// handleGenerateReport.
//
// handleListGeneratedReports performs no role check, so a viewer receives 200
// with the report list. handleGenerateReport calls requireWriteRole, which a
// RoleViewer fails because CanWriteTenant is false for viewers. Without that
// gate the viewer reaches MemStore.CreateGeneratedReport, which stores the
// report without any role check and returns 202, so this test fails if the
// requireWriteRole gate is removed from handleGenerateReport.
//
// The owner success case proves the 403 is role driven and that the generate
// path itself works for a write role.
func TestReportsViewerListAndGenerate403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	srv := &Server{deps: Dependencies{Store: store, Auth: authSvc}}

	client, err := store.CreateClient(ctx, Client{Name: "ReportCo Ltd"})
	if err != nil {
		t.Fatal(err)
	}

	viewer := makeTestAdmin("viewer-reports", auth.RoleViewer, []string{client.ID})
	owner := makeTestAdmin("owner-reports", auth.RoleOwner, []string{client.ID})

	clientID := client.ID
	base := "/api/v1/clients/" + clientID + "/reports"

	generateBody := map[string]any{
		"report_type": "monthly_security",
		"format":      "pdf",
	}

	newRequest := func(admin *auth.Admin, method, path string, body any) *http.Request {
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
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-reports-viewer"}, admin))
		req.Header.Set("Origin", "https://test.ruru.local")
		req.Header.Set("X-Ruru-Request", "1")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.SetPathValue("clientID", clientID)
		return req
	}

	call := func(admin *auth.Admin, method, path string, body any, handler func(http.ResponseWriter, *http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		req := newRequest(admin, method, path, body)
		rec := httptest.NewRecorder()
		handler(rec, req)
		return rec
	}

	// Viewer can list reports.
	rec := call(viewer, http.MethodGet, base, nil, srv.handleListGeneratedReports)
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer list reports = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// Viewer cannot generate a report.
	rec = call(viewer, http.MethodPost, base+"/generate", generateBody, srv.handleGenerateReport)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer generate report = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Owner can generate a report: the 403 is role driven, the path works.
	rec = call(owner, http.MethodPost, base+"/generate", generateBody, srv.handleGenerateReport)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("owner generate report = %d, want 202: %s", rec.Code, rec.Body.String())
	}
}
