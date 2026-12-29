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

// TestAlertRuleCreateViewer403 verifies that a viewer role is rejected with
// HTTP 403 on POST /api/v1/clients/{clientID}/alert-rules (router.go:976)
// before any store access, via the requireWriteRole gate in
// handleCreateAlertRule (monitors.go:958).
//
// A viewer belongs to the client so withClient passes, but
// requireWriteRole rejects non-write roles first. Without the gate the viewer
// would reach the store and the handler would return 201 instead of 403, so
// this test fails if requireWriteRole is removed.
//
// The owner success case proves the 403 is role driven and that the create
// path itself works for a write role.
//
// Asserts the status code only, not the response message text.
func TestAlertRuleCreateViewer403(t *testing.T) {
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
	path := "/api/v1/clients/" + clientID + "/alert-rules"

	makeReq := func(admin *auth.Admin, body any) *http.Request {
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
		req := httptest.NewRequest(http.MethodPost, path, bodyReader)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-viewer"}, admin))
		req.Header.Set("Origin", "https://test.ruru.local")
		req.Header.Set("X-Ruru-Request", "1")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.SetPathValue("clientID", clientID)
		return req
	}

	tests := []struct {
		name  string
		admin *auth.Admin
		body  any
		want  int
	}{
		{
			name:  "viewer cannot create alert rule",
			admin: viewer,
			body:  alertRuleBody,
			want:  http.StatusForbidden,
		},
		{
			name:  "owner can create alert rule",
			admin: owner,
			body:  alertRuleBody,
			want:  http.StatusCreated,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := makeReq(tc.admin, tc.body)
			rec := httptest.NewRecorder()
			srv.handleCreateAlertRule(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("%s: %s = %d, want %d: %s", tc.name, tc.admin.Role, rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}
