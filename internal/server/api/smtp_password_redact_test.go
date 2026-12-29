// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestSMTPTestErrorNeverContainsPassword verifies that when the SMTP test
// endpoint fails, the failure message returned to the client never contains
// the saved SMTP password, even when the raw delivery error embeds it.
// The test fails if the password redaction in handleTestSMTP is removed.
func TestSMTPTestErrorNeverContainsPassword(t *testing.T) {
	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	mem := NewMemStore()
	const pass = "super-secret-password"
	if _, err := mem.SaveSMTPSettings(ctx, SMTPSettings{
		Host:        "198.51.100.99", // bad host: unreachable, no SMTP service
		Port:        587,
		TLSMode:     "starttls",
		Username:    "alerts@example.com",
		Password:    pass,
		FromName:    "Ruru Security",
		FromAddress: "alerts@example.com",
		Configured:  true,
	}); err != nil {
		t.Fatal(err)
	}

	owner := &auth.Admin{ID: "owner-1", Email: "owner@example.com", DisplayName: "Owner", Role: auth.RoleOwner, SessionVersion: 1}
	if err := authStore.CreateOwner(ctx, owner); err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	rawTok, hash, _ := auth.RandomTokenAndHash(32)
	sess := &auth.Session{ID: "sess-owner", TokenHash: hash, AdminID: owner.ID, SessionVersion: 1, CSRFSecret: make([]byte, 32), CreatedAt: time.Now(), LastSeenAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	if err := authStore.CreateSession(ctx, sess, 1); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	ownerToken := rawTok
	ownerCSRF := auth.CSRFTokenForSession(sess)

	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           mem,
		Auth:            authSvc,
		SMTPTester: func(_ context.Context, cfg SMTPSettings, gotPass, to string) error {
			if gotPass != pass {
				t.Errorf("SMTPTester received wrong password: %q", gotPass)
			}
			// A raw SMTP error that embeds the password must be redacted.
			return fmt.Errorf("mail: 535 5.7.8 authentication failed for user=%s pass=%s", cfg.Username, gotPass)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	body, _ := json.Marshal(map[string]string{"to": "user@example.com"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/settings/smtp/test", bytes.NewReader(body))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: ownerToken, Path: "/"})
	req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code < http.StatusBadRequest || rec.Code >= 600 {
		t.Fatalf("expected 4xx or 5xx, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), pass) {
		t.Errorf("SMTP password leaked in response body: %s", rec.Body.String())
	}
	var got struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("response is not JSON: %v", err)
	}
	if strings.Contains(got.Error, pass) {
		t.Errorf("SMTP password leaked in error field: %q", got.Error)
	}
}
