// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestNotificationChannelUpdateRouteRejectsMalformedJSONBody verifies that an
// authenticated Owner posting a body that is not valid JSON to the webhook
// channel update route gets HTTP 400.
// handleUpdateNotificationChannel decodes the body with decodeJSONStrict
// before validating or touching the store. If the strict decode or its
// BadRequest mapping is removed, malformed bodies are no longer rejected with
// 400 and this test fails. Only the HTTP status code is asserted, never the
// message text.
// Route: PATCH /api/v1/clients/{clientID}/notification-channels/{channelID}
// (router.go:963), withSession and withClient.
func TestNotificationChannelUpdateRouteRejectsMalformedJSONBody(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	srv := &Server{deps: Dependencies{Store: store, Auth: authSvc}}

	client, err := store.CreateClient(ctx, Client{Name: "Webhook Malformed Co"})
	if err != nil {
		t.Fatal(err)
	}

	channel, err := store.CreateNotificationChannel(ctx, NotificationChannel{
		TenantID:      client.ID,
		ChannelType:   NotificationChannelWebhook,
		Name:          "Webhook Channel",
		WebhookURLEnc: "https://example.com/webhook",
	}, "owner-1", "owner-1")
	if err != nil {
		t.Fatal(err)
	}

	owner := makeTestAdmin("owner-1", auth.RoleOwner, []string{client.ID})

	req := httptest.NewRequest(http.MethodPatch, "/api/v1/clients/"+client.ID+"/notification-channels/"+channel.ID, strings.NewReader("{not valid json"))
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-owner"}, owner))
	req.Header.Set("Origin", "https://test.ruru.local")
	req.Header.Set("X-Ruru-Request", "1")
	req.Header.Set("Content-Type", "application/json")
	req.SetPathValue("clientID", client.ID)
	req.SetPathValue("channelID", channel.ID)

	rec := httptest.NewRecorder()
	srv.handleUpdateNotificationChannel(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed JSON body = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
}
