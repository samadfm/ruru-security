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

// TestNotificationChannelViewer403 verifies that a viewer role receives HTTP 403
// when creating or deleting a notification channel.
//
// handleCreateNotificationChannel and handleDeleteNotificationChannel both begin
// with requireWriteRole, which rejects adm.Role == auth.RoleViewer before the
// store is touched. If either role gate is removed, the viewer receives a success
// response instead of 403 and this test fails.
func TestNotificationChannelViewer403(t *testing.T) {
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

	channel, err := store.CreateNotificationChannel(ctx, NotificationChannel{
		TenantID:      client.ID,
		ChannelType:   NotificationChannelWebhook,
		Name:          "Webhook channel",
		WebhookURLEnc: "https://example.com/webhook",
		Enabled:       true,
	}, "owner@example.com", owner.ID)
	if err != nil {
		t.Fatal(err)
	}

	channelBody := map[string]any{
		"channel_type": "webhook",
		"name":         "Webhook channel",
		"webhook_url":  "https://example.com/webhook",
	}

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
	baseChannel := "/api/v1/clients/" + clientID + "/notification-channels"

	tests := []struct {
		name  string
		admin *auth.Admin
		do    func() *httptest.ResponseRecorder
		want  int
	}{
		{
			name:  "viewer cannot create notification channel",
			admin: viewer,
			do: func() *httptest.ResponseRecorder {
				req := makeReq(viewer, http.MethodPost, baseChannel, map[string]string{"clientID": clientID}, channelBody)
				rec := httptest.NewRecorder()
				srv.handleCreateNotificationChannel(rec, req)
				return rec
			},
			want: http.StatusForbidden,
		},
		{
			name:  "viewer cannot delete notification channel",
			admin: viewer,
			do: func() *httptest.ResponseRecorder {
				req := makeReq(viewer, http.MethodDelete, baseChannel+"/"+channel.ID, map[string]string{"clientID": clientID, "channelID": channel.ID}, nil)
				rec := httptest.NewRecorder()
				srv.handleDeleteNotificationChannel(rec, req)
				return rec
			},
			want: http.StatusForbidden,
		},
		{
			name:  "owner can still create notification channel",
			admin: owner,
			do: func() *httptest.ResponseRecorder {
				body := map[string]any{
					"channel_type": "webhook",
					"name":         "Webhook channel B",
					"webhook_url":  "https://example.com/webhook-b",
				}
				req := makeReq(owner, http.MethodPost, baseChannel, map[string]string{"clientID": clientID}, body)
				rec := httptest.NewRecorder()
				srv.handleCreateNotificationChannel(rec, req)
				return rec
			},
			want: http.StatusCreated,
		},
		{
			name:  "owner can still delete notification channel",
			admin: owner,
			do: func() *httptest.ResponseRecorder {
				req := makeReq(owner, http.MethodDelete, baseChannel+"/"+channel.ID, map[string]string{"clientID": clientID, "channelID": channel.ID}, nil)
				rec := httptest.NewRecorder()
				srv.handleDeleteNotificationChannel(rec, req)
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
