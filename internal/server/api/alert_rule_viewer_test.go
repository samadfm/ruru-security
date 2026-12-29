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

// TestAlertRuleViewer403 verifies that a viewer role is rejected with HTTP 403
// on create and delete alert rule handlers before any store access, via the
// requireWriteRole gate. Both handlers call requireWriteRole first
// (monitors.go:958, monitors.go:1279). Without the gate the viewer would reach
// the store and get a success response instead of 403, so this test fails if
// either requireWriteRole call is removed.
//
// The owner success cases prove the 403 is role driven and that the write path
// itself works for a write role.
func TestAlertRuleViewer403(t *testing.T) {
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

	alertRuleBody := map[string]any{
		"monitor_template_id": templateID,
		"template_version":    1,
		"name":                "Disk full",
		"monitor_kinds":       []string{"disk"},
		"channel_ids":         []string{channelID},
	}

	clientID := client.ID
	baseAlert := "/api/v1/clients/" + clientID + "/alert-rules"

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

	// Owner creates an alert rule the viewer then tries to delete.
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
