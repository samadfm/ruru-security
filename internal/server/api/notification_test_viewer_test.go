// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestNotificationChannelTestViewer403 verifies that a viewer role receives
// 403 when triggering a test notification on an email or webhook channel.
// handleTestNotificationChannel is guarded by requireWriteRole before any
// store access or test send. If the guard is removed, the viewer receives a
// different response instead of 403 and this test fails.
//
// Routes covered:
//   - POST /api/v1/clients/{clientID}/notification-channels/{channelID}/test (handleTestNotificationChannel)
func TestNotificationChannelTestViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)

	smtpCalled := false
	deps := Dependencies{
		Store: store,
		Auth:  authSvc,
		SMTPTester: func(ctx context.Context, cfg SMTPSettings, password, toAddress string) error {
			smtpCalled = true
			return nil
		},
	}
	srv := &Server{deps: deps}

	client, err := store.CreateClient(ctx, Client{Name: "ViewerCo Ltd"})
	if err != nil {
		t.Fatal(err)
	}

	viewer := makeTestAdmin("viewer-1", auth.RoleViewer, []string{client.ID})
	owner := makeTestAdmin("owner-1", auth.RoleOwner, []string{client.ID})

	emailChannel, err := store.CreateNotificationChannel(ctx, NotificationChannel{
		TenantID:    client.ID,
		ChannelType: NotificationChannelEmail,
		Name:        "Email channel",
	}, "owner@example.com", owner.ID)
	if err != nil {
		t.Fatal(err)
	}

	webhookChannel, err := store.CreateNotificationChannel(ctx, NotificationChannel{
		TenantID:      client.ID,
		ChannelType:   NotificationChannelWebhook,
		Name:          "Webhook channel",
		WebhookURLEnc: "https://example.com/webhook",
	}, "owner@example.com", owner.ID)
	if err != nil {
		t.Fatal(err)
	}

	_, err = store.SaveSMTPSettings(ctx, SMTPSettings{
		Preset:      "generic",
		Host:        "smtp.example.com",
		Port:        587,
		TLSMode:     "starttls",
		Username:    "alerts@example.com",
		Password:    "test-password",
		FromName:    "Ruru Test",
		FromAddress: "alerts@example.com",
		Configured:  true,
	})
	if err != nil {
		t.Fatal(err)
	}

	makeReq := func(admin *auth.Admin, channelID string) *http.Request {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+client.ID+"/notification-channels/"+channelID+"/test", nil)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-1"}, admin))
		req.Header.Set("Origin", "https://test.ruru.local")
		req.Header.Set("X-Ruru-Request", "1")
		req.SetPathValue("clientID", client.ID)
		req.SetPathValue("channelID", channelID)
		return req
	}

	// Viewer must be rejected before any store access or test send.
	for _, tc := range []struct {
		name      string
		channelID string
	}{
		{name: "viewer cannot trigger test email notification", channelID: emailChannel.ID},
		{name: "viewer cannot trigger test webhook notification", channelID: webhookChannel.ID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := makeReq(viewer, tc.channelID)
			rec := httptest.NewRecorder()
			srv.handleTestNotificationChannel(rec, req)
			if !roleForbidden(rec) {
				t.Fatalf("%s: viewer = %d, want 403 write permission required: %s", tc.name, rec.Code, rec.Body.String())
			}
		})
	}

	// Positive control: owner can still trigger a test notification.
	t.Run("owner can trigger test email notification", func(t *testing.T) {
		req := makeReq(owner, emailChannel.ID)
		rec := httptest.NewRecorder()
		srv.handleTestNotificationChannel(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("owner = %d, want 200: %s", rec.Code, rec.Body.String())
		}
	})

	if !smtpCalled {
		t.Fatal("SMTPTester was not called for owner test notification")
	}
}
