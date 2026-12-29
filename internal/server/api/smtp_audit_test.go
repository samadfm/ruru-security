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

// TestSMTPTestWritesAuditEvent verifies that sending a test email writes an
// smtp.test audit entry recording the admin ID as actor, the recipient, the
// host and the sent outcome. If the AppendAudit call is removed from
// handleTestSMTP, or the actor is changed back to the admin email, this test
// fails because no matching audit row exists.
func TestSMTPTestWritesAuditEvent(t *testing.T) {
	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	mem := NewMemStore()
	var testerCalled bool
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           mem,
		Auth:            authSvc,
		SMTPTester: func(_ context.Context, cfg SMTPSettings, gotPass, to string) error {
			testerCalled = true
			if gotPass != "super-secret-password" {
				t.Errorf("SMTPTester received wrong password: %q", gotPass)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Create an owner admin and session.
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

	// Save installation SMTP settings so the test endpoint is configured.
	if _, err := mem.SaveSMTPSettings(ctx, SMTPSettings{
		Host:        "smtp.example.com",
		Port:        587,
		TLSMode:     "starttls",
		Username:    "alerts@example.com",
		Password:    "super-secret-password",
		FromName:    "Ruru Security",
		FromAddress: "alerts@example.com",
		Configured:  true,
	}); err != nil {
		t.Fatal(err)
	}

	const to = "sam@example.com"
	body, _ := json.Marshal(map[string]string{"to": to})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/settings/smtp/test", bytes.NewReader(body))
	req.Header.Set("Origin", "https://localhost:9443")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("X-Ruru-Request", "1")
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: ownerToken, Path: "/"})
	req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("test email returned %d: %s", rec.Code, rec.Body.String())
	}
	if !testerCalled {
		t.Fatal("SMTPTester was not called")
	}

	// Verify the audit entry was written.
	audits, err := mem.ListAudit(ctx, AuditQuery{})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	found := false
	for _, a := range audits {
		if a.Action == "smtp.test" && a.Target == to && a.ClientID == "" {
			if a.Actor != owner.ID {
				t.Fatalf("audit actor = %q, want admin ID %q", a.Actor, owner.ID)
			}
			if a.Details["host"] != "smtp.example.com" {
				t.Fatalf("audit host = %q, want %q", a.Details["host"], "smtp.example.com")
			}
			if a.Details["outcome"] != "sent" {
				t.Fatalf("audit outcome = %q, want %q", a.Details["outcome"], "sent")
			}
			if strings.Contains(a.Details["host"], "super-secret-password") || strings.Contains(a.Details["outcome"], "super-secret-password") {
				t.Fatal("SMTP password leaked into audit details")
			}
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no smtp.test audit entry found after sending test email")
	}
}

// TestSMTPTestFailedWritesAuditEvent verifies that when the SMTP test
// delivery fails, the handler still writes an smtp.test audit row with the
// admin ID as actor and outcome=failed, and never records the password. If
// the failure-path AppendAudit call is removed, this test fails because no
// matching audit row exists.
func TestSMTPTestFailedWritesAuditEvent(t *testing.T) {
	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	mem := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           mem,
		Auth:            authSvc,
		SMTPTester: func(_ context.Context, cfg SMTPSettings, gotPass, to string) error {
			if gotPass != "super-secret-password" {
				t.Errorf("SMTPTester received wrong password: %q", gotPass)
			}
			return fmt.Errorf("dial tcp 127.0.0.1:9: connect: connection refused")
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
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

	if _, err := mem.SaveSMTPSettings(ctx, SMTPSettings{
		Host:        "smtp.example.com",
		Port:        587,
		TLSMode:     "starttls",
		Username:    "alerts@example.com",
		Password:    "super-secret-password",
		FromName:    "Ruru Security",
		FromAddress: "alerts@example.com",
		Configured:  true,
	}); err != nil {
		t.Fatal(err)
	}

	const to = "sam@example.com"
	body, _ := json.Marshal(map[string]string{"to": to})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/settings/smtp/test", bytes.NewReader(body))
	req.Header.Set("Origin", "https://localhost:9443")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("X-Ruru-Request", "1")
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: ownerToken, Path: "/"})
	req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("test email returned %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "super-secret-password") {
		t.Fatal("SMTP password leaked in response body")
	}

	// Verify the audit entry was written for the failed attempt.
	audits, err := mem.ListAudit(ctx, AuditQuery{})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	found := false
	for _, a := range audits {
		if a.Action == "smtp.test" && a.Target == to && a.ClientID == "" {
			if a.Actor != owner.ID {
				t.Fatalf("audit actor = %q, want admin ID %q", a.Actor, owner.ID)
			}
			if a.Details["outcome"] != "failed" {
				t.Fatalf("audit outcome = %q, want %q", a.Details["outcome"], "failed")
			}
			if strings.Contains(a.Details["host"], "super-secret-password") || strings.Contains(a.Details["outcome"], "super-secret-password") {
				t.Fatal("SMTP password leaked into audit details")
			}
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no smtp.test audit entry found after failed test email")
	}
}
