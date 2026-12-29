// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestWebhookViewer403 verifies that a viewer role receives 403 when creating,
// updating, deleting, or testing a webhook notification channel. Every mutating
// notification channel handler is guarded by requireWriteRole before any store
// access. If a guard is removed from any handler, the viewer receives a success
// response instead of 403 and this test fails.
//
// Routes covered:
//   - POST /api/v1/clients/{clientID}/notification-channels
//   - PATCH /api/v1/clients/{clientID}/notification-channels/{channelID}
//   - DELETE /api/v1/clients/{clientID}/notification-channels/{channelID}
//   - POST /api/v1/clients/{clientID}/notification-channels/{channelID}/test
func TestWebhookViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	client, err := store.CreateClient(ctx, Client{Name: "WebhookCo Ltd"})
	if err != nil {
		t.Fatal(err)
	}

	srv := &Server{deps: Dependencies{Store: store}}

	viewer := &auth.Admin{
		ID:          "viewer-1",
		Role:        auth.RoleViewer,
		TenantIDs:   []string{client.ID},
		TenantRoles: map[string]auth.Role{client.ID: auth.RoleViewer},
	}

	owner := &auth.Admin{
		ID:          "owner-1",
		Role:        auth.RoleOwner,
		TenantIDs:   []string{client.ID},
		TenantRoles: map[string]auth.Role{client.ID: auth.RoleOwner},
	}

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

	createBody := map[string]any{
		"channel_type": "webhook",
		"name":         "Webhook channel",
		"webhook_url":  "https://example.com/webhook",
	}
	patchBody := map[string]any{"name": "Updated by viewer"}

	type route struct {
		method string
		path   string
		body   any
		handle func(s *Server, w http.ResponseWriter, r *http.Request)
	}

	routes := []route{
		{
			method: http.MethodPost,
			path:   "/api/v1/clients/" + client.ID + "/notification-channels",
			body:   createBody,
			handle: (*Server).handleCreateNotificationChannel,
		},
		{
			method: http.MethodPatch,
			path:   "/api/v1/clients/" + client.ID + "/notification-channels/" + channel.ID,
			body:   patchBody,
			handle: (*Server).handleUpdateNotificationChannel,
		},
		{
			method: http.MethodDelete,
			path:   "/api/v1/clients/" + client.ID + "/notification-channels/" + channel.ID,
			body:   map[string]any{},
			handle: (*Server).handleDeleteNotificationChannel,
		},
		{
			method: http.MethodPost,
			path:   "/api/v1/clients/" + client.ID + "/notification-channels/" + channel.ID + "/test",
			body:   map[string]any{},
			handle: (*Server).handleTestNotificationChannel,
		},
	}

	for _, rt := range routes {
		t.Run(rt.method+" "+rt.path, func(t *testing.T) {
			req := httptest.NewRequest(rt.method, rt.path, jsonBody(rt.body))
			req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
			req.SetPathValue("clientID", client.ID)
			req.SetPathValue("channelID", channel.ID)
			rec := httptest.NewRecorder()
			rt.handle(srv, rec, req)
			if !roleForbidden(rec) {
				t.Fatalf("viewer %s %s = %d, want 403 write permission required: %s", rt.method, rt.path, rec.Code, rec.Body.String())
			}
		})
	}

	// Positive control: an owner can still create and update a webhook channel.
	ownerTests := []struct {
		name string
		do   func() *httptest.ResponseRecorder
		want int
	}{
		{
			name: "owner can create webhook channel",
			do: func() *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+client.ID+"/notification-channels", jsonBody(createBody))
				req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, owner))
				req.SetPathValue("clientID", client.ID)
				rec := httptest.NewRecorder()
				srv.handleCreateNotificationChannel(rec, req)
				return rec
			},
			want: http.StatusCreated,
		},
		{
			name: "owner can update webhook channel",
			do: func() *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodPatch, "/api/v1/clients/"+client.ID+"/notification-channels/"+channel.ID, jsonBody(patchBody))
				req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, owner))
				req.SetPathValue("clientID", client.ID)
				req.SetPathValue("channelID", channel.ID)
				rec := httptest.NewRecorder()
				srv.handleUpdateNotificationChannel(rec, req)
				return rec
			},
			want: http.StatusOK,
		},
	}

	for _, tc := range ownerTests {
		t.Run(tc.name, func(t *testing.T) {
			rec := tc.do()
			if rec.Code != tc.want {
				t.Fatalf("%s: owner = %d, want %d: %s", tc.name, rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}
