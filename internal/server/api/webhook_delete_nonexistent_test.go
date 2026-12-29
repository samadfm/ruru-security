// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestWebhookDeleteNonExistentChannelReturns404 verifies that DELETE
// /api/v1/clients/{clientID}/notification-channels/{channelID} (router.go:964)
// on a webhook notification channel id that does not exist returns HTTP 404.
// handleDeleteNotificationChannel runs requireWriteRole first, then converts
// store.ErrNotFound from DeleteNotificationChannel into 404 "channel not
// found". If that mapping is removed the handler returns 500 instead and this
// test fails.
//
// Route covered:
//   - DELETE /api/v1/clients/{clientID}/notification-channels/{channelID}
//
// Asserts the status code only, not the response message text.
func TestWebhookDeleteNonExistentChannelReturns404(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemStore()
	client, err := store.CreateClient(ctx, Client{Name: "WebhookCo Ltd"})
	if err != nil {
		t.Fatal(err)
	}

	srv := &Server{deps: Dependencies{Store: store}}

	admin := makeTestAdmin("admin-1", auth.RoleClientAdmin, []string{client.ID})

	channelID, err := newUUIDv4()
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodDelete,
		"/api/v1/clients/"+client.ID+"/notification-channels/"+channelID, nil)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, admin))
	req.SetPathValue("clientID", client.ID)
	req.SetPathValue("channelID", channelID)
	rec := httptest.NewRecorder()
	srv.handleDeleteNotificationChannel(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("DELETE non-existent webhook channel = %d, want 404", rec.Code)
	}
}
