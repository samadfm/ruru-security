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

// TestReportAndAlertViewer403 verifies that a viewer role is rejected with
// HTTP 403 on the report schedule and alert rule write handlers before any
// store access, via the requireWriteRole gate.
//
// Report schedule:
//   - handleCreateReportTemplate (create)
//   - handleUpdateMonthlyReportSettings (update)
//
// Alert rules:
//   - handleCreateAlertRule (create)
//   - handleUpdateAlertRule (update)
//   - handleDeleteAlertRule (delete)
//
// Every handler already calls requireWriteRole. Without it the viewer would
// reach the store and get a success response instead of 403, so this test
// fails if any requireWriteRole gate is removed.
//
// The owner success cases prove the 403 is role driven and that the write
// path itself works for a write role.
func TestReportAndAlertViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	srv := &Server{deps: Dependencies{Store: store, Auth: authSvc}}

	client, err := store.CreateClient(ctx, Client{Name: "ViewerCo Ltd"})
	if err != nil {
		t.Fatal(err)
	}

	viewer := makeTestAdmin("viewer-1", auth.RoleViewer, []string{client.ID})
	owner := makeTestAdmin("owner-1", auth.RoleOwner, []string{client.ID})

	templateID := "00000000-0000-0000-0000-000000000001"
	channelID := "00000000-0000-0000-0000-000000000002"

	reportTemplateBody := map[string]any{
		"name":    "Monthly security",
		"type":    "monthly_security",
		"config":  map[string]any{},
		"enabled": true,
	}
	reportSettingsBody := map[string]any{
		"enabled":       true,
		"cadence":       "monthly",
		"day_of_month":  1,
		"detail_level":  "executive",
		"recipient_ids": []string{},
	}
	alertRuleBody := map[string]any{
		"monitor_template_id": templateID,
		"template_version":    1,
		"name":                "Disk full",
		"monitor_kinds":       []string{"disk"},
		"channel_ids":         []string{channelID},
	}
	patchBody := map[string]any{"name": "Updated name"}

	makeReq := func(admin *auth.Admin, method, path string, pathValues map[string]string, body any) *http.Request {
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
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-viewer"}, admin))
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

	clientID := client.ID
	baseReport := "/api/v1/clients/" + clientID + "/reports"
	baseAlert := "/api/v1/clients/" + clientID + "/alert-rules"

	// Owner creates an alert rule the viewer then tries to update and delete.
	ownerRuleReq := makeReq(owner, http.MethodPost, baseAlert, map[string]string{"clientID": clientID}, alertRuleBody)
	ownerRuleRec := httptest.NewRecorder()
	srv.handleCreateAlertRule(ownerRuleRec, ownerRuleReq)
	if ownerRuleRec.Code != http.StatusCreated {
		t.Fatalf("owner create alert rule: %d %s", ownerRuleRec.Code, ownerRuleRec.Body.String())
	}
	var ruleRes struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(ownerRuleRec.Body.Bytes(), &ruleRes); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		admin *auth.Admin
		do    func() *httptest.ResponseRecorder
		want  int
	}{
		{
			name:  "viewer cannot create report template",
			admin: viewer,
			do: func() *httptest.ResponseRecorder {
				req := makeReq(viewer, http.MethodPost, baseReport+"/templates", map[string]string{"clientID": clientID}, reportTemplateBody)
				rec := httptest.NewRecorder()
				srv.handleCreateReportTemplate(rec, req)
				return rec
			},
			want: http.StatusForbidden,
		},
		{
			name:  "viewer cannot update report settings",
			admin: viewer,
			do: func() *httptest.ResponseRecorder {
				req := makeReq(viewer, http.MethodPut, baseReport+"/monthly/settings", map[string]string{"clientID": clientID}, reportSettingsBody)
				rec := httptest.NewRecorder()
				srv.handleUpdateMonthlyReportSettings(rec, req)
				return rec
			},
			want: http.StatusForbidden,
		},
		{
			name:  "viewer cannot create alert rule",
			admin: viewer,
			do: func() *httptest.ResponseRecorder {
				req := makeReq(viewer, http.MethodPost, baseAlert, map[string]string{"clientID": clientID}, alertRuleBody)
				rec := httptest.NewRecorder()
				srv.handleCreateAlertRule(rec, req)
				return rec
			},
			want: http.StatusForbidden,
		},
		{
			name:  "viewer cannot update alert rule",
			admin: viewer,
			do: func() *httptest.ResponseRecorder {
				req := makeReq(viewer, http.MethodPatch, baseAlert+"/"+ruleRes.ID, map[string]string{"clientID": clientID, "ruleID": ruleRes.ID}, patchBody)
				rec := httptest.NewRecorder()
				srv.handleUpdateAlertRule(rec, req)
				return rec
			},
			want: http.StatusForbidden,
		},
		{
			name:  "viewer cannot delete alert rule",
			admin: viewer,
			do: func() *httptest.ResponseRecorder {
				req := makeReq(viewer, http.MethodDelete, baseAlert+"/"+ruleRes.ID, map[string]string{"clientID": clientID, "ruleID": ruleRes.ID}, nil)
				rec := httptest.NewRecorder()
				srv.handleDeleteAlertRule(rec, req)
				return rec
			},
			want: http.StatusForbidden,
		},
		// Owner success cases prove the 403 is role driven.
		{
			name:  "owner can create report template",
			admin: owner,
			do: func() *httptest.ResponseRecorder {
				req := makeReq(owner, http.MethodPost, baseReport+"/templates", map[string]string{"clientID": clientID}, reportTemplateBody)
				rec := httptest.NewRecorder()
				srv.handleCreateReportTemplate(rec, req)
				return rec
			},
			want: http.StatusCreated,
		},
		{
			name:  "owner can update report settings",
			admin: owner,
			do: func() *httptest.ResponseRecorder {
				req := makeReq(owner, http.MethodPut, baseReport+"/monthly/settings", map[string]string{"clientID": clientID}, reportSettingsBody)
				rec := httptest.NewRecorder()
				srv.handleUpdateMonthlyReportSettings(rec, req)
				return rec
			},
			want: http.StatusOK,
		},
		{
			name:  "owner can create alert rule",
			admin: owner,
			do: func() *httptest.ResponseRecorder {
				body := map[string]any{
					"monitor_template_id": templateID,
					"template_version":    1,
					"name":                "Disk full B",
					"monitor_kinds":       []string{"disk"},
					"channel_ids":         []string{channelID},
				}
				req := makeReq(owner, http.MethodPost, baseAlert, map[string]string{"clientID": clientID}, body)
				rec := httptest.NewRecorder()
				srv.handleCreateAlertRule(rec, req)
				return rec
			},
			want: http.StatusCreated,
		},
		{
			name:  "owner can update alert rule",
			admin: owner,
			do: func() *httptest.ResponseRecorder {
				req := makeReq(owner, http.MethodPatch, baseAlert+"/"+ruleRes.ID, map[string]string{"clientID": clientID, "ruleID": ruleRes.ID}, patchBody)
				rec := httptest.NewRecorder()
				srv.handleUpdateAlertRule(rec, req)
				return rec
			},
			want: http.StatusOK,
		},
		{
			name:  "owner can delete alert rule",
			admin: owner,
			do: func() *httptest.ResponseRecorder {
				req := makeReq(owner, http.MethodDelete, baseAlert+"/"+ruleRes.ID, map[string]string{"clientID": clientID, "ruleID": ruleRes.ID}, nil)
				rec := httptest.NewRecorder()
				srv.handleDeleteAlertRule(rec, req)
				return rec
			},
			want: http.StatusOK,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := tc.do()
			if rec.Code != tc.want {
				t.Fatalf("%s: %s = %d, want %d: %s", tc.name, tc.admin.Role, rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}
