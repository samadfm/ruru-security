// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestWebhookDeleteViewer403 verifies that a viewer role receives HTTP 403 on
// the webhook delete route. handleDeleteNotificationChannel begins with
// requireWriteRole, which rejects auth.RoleViewer before the store is touched.
// If the role gate is removed from the handler, the viewer receives a success
// response instead of 403 and this test fails.
//
// Route covered:
//   - DELETE /api/v1/clients/{clientID}/notification-channels/{channelID}
func TestWebhookDeleteViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	client, err := store.CreateClient(ctx, Client{Name: "WebhookCo Ltd"})
	if err != nil {
		t.Fatal(err)
	}

	srv := &Server{deps: Dependencies{Store: store}}

	viewer := makeTestAdmin("viewer-1", auth.RoleViewer, []string{client.ID})

	channel, err := store.CreateNotificationChannel(ctx, NotificationChannel{
		TenantID:      client.ID,
		ChannelType:   NotificationChannelWebhook,
		Name:          "Webhook channel",
		WebhookURLEnc: "https://example.com/webhook",
		Enabled:       true,
	}, "owner@example.com", viewer.ID)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/clients/"+client.ID+"/notification-channels/"+channel.ID, nil)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	req.SetPathValue("clientID", client.ID)
	req.SetPathValue("channelID", channel.ID)
	rec := httptest.NewRecorder()
	srv.handleDeleteNotificationChannel(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer delete webhook = %d, want 403", rec.Code)
	}
}
