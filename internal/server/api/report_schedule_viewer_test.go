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

// TestReportScheduleViewer403 verifies that a viewer role is rejected with
// HTTP 403 on the report schedule write handlers before any store access,
// via the requireWriteRole gate.
//
// Report schedule:
//   - handleCreateReportTemplate (create)
//
// There is no DELETE route for report schedule templates in the current
// codebase, so delete is not separately testable here; if one is added it
// must call requireWriteRole and be added to this test.
//
// Every handler already calls requireWriteRole. Without it the viewer would
// reach the store and get a success response instead of 403, so this test
// fails if the requireWriteRole gate is removed.
//
// The owner success case proves the 403 is role driven and that the write
// path itself works for a write role.
func TestReportScheduleViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	srv := &Server{deps: Dependencies{Store: store, Auth: authSvc}}

	client, err := store.CreateClient(ctx, Client{Name: "ScheduleViewer Ltd"})
	if err != nil {
		t.Fatal(err)
	}

	viewer := makeTestAdmin("viewer-report-schedule", auth.RoleViewer, []string{client.ID})
	owner := makeTestAdmin("owner-report-schedule", auth.RoleOwner, []string{client.ID})

	clientID := client.ID
	base := "/api/v1/clients/" + clientID + "/reports"

	reportTemplateBody := map[string]any{
		"name":    "Monthly security",
		"type":    "monthly_security",
		"config":  map[string]any{},
		"enabled": true,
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
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-report-schedule"}, admin))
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

	// Viewer cannot create a report schedule.
	writeTests := []struct {
		name    string
		method  string
		path    string
		body    any
		handler func(http.ResponseWriter, *http.Request)
		want    int
	}{
		{
			name:    "viewer cannot create report schedule",
			method:  http.MethodPost,
			path:    base + "/templates",
			body:    reportTemplateBody,
			handler: srv.handleCreateReportTemplate,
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

	// Owner success case proves the 403 is role driven and the write path works.
	ownerTests := []struct {
		name    string
		method  string
		path    string
		body    any
		handler func(http.ResponseWriter, *http.Request)
		want    int
	}{
		{
			name:    "owner can create report schedule",
			method:  http.MethodPost,
			path:    base + "/templates",
			body:    reportTemplateBody,
			handler: srv.handleCreateReportTemplate,
			want:    http.StatusCreated,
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
