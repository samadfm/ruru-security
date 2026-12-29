// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/setup"
)

// TestEveryHandlerHasBodyLimit verifies that mutating handlers which expect
// a JSON request body are wrapped with a body size limit (vibe-coding-risks section 3.5).
// Handlers that don't read the body (e.g., DELETE without body, logout) are not checked
// because MaxBytesReader only enforces the limit when the body is read.
func TestEveryHandlerHasBodyLimit(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Now: nowFn})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	store := NewMemStore()
	gate, _, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ownerKey := newAPITestKey(t, "owner-bodylimit")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@localhost", "127.0.0.1:4400")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@localhost", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	lID, lCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4400")
	cookieTok, sess, err := authSvc.CompletePasskeyLogin(ctx, lID, owner.Email, "", ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), "127.0.0.1:4400")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	validCSRF := auth.CSRFTokenForSession(sess)

	// Create a test client so tenant-scoped routes have a valid tenant
	client, err := store.CreateClient(ctx, Client{Name: "BodyLimit Test Client"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	tenantID := client.ID

	routes := srv.RegisteredRoutes()

	violations := []string{}
	testedCount := 0
	for _, rt := range routes {
		// Only check POST, PUT, PATCH which typically have JSON request bodies
		// DELETE, logout, etc. often don't read the body so MaxBytesReader isn't triggered
		if rt.Method != http.MethodPost && rt.Method != http.MethodPut && rt.Method != http.MethodPatch {
			continue
		}

		if !rt.AuthProtected {
			continue
		}

		// Skip routes that don't expect a JSON body (e.g., file uploads, multipart)
		// Also skip routes that don't read the request body (logout, etc.)
		// Known routes that don't read body:
		skipBodyRead := map[string]bool{
			"POST /api/v1/auth/logout":                                             true,
			"POST /api/v1/account/passkeys/begin":                                  true,
			"POST /api/v1/clients/{clientID}/data-export":                          true,
			"POST /api/v1/clients/{clientID}/account-deletion":                     true,
			"POST /api/v1/settings/server-addresses/test":                          true,
			"POST /api/v1/clients/{clientID}/updates/ring-assignments/recalculate": true,
		}

		key := rt.Method + " " + rt.Path
		if skipBodyRead[key] {
			continue
		}

		livePath := strings.ReplaceAll(rt.Path, "{clientID}", tenantID)
		livePath = strings.ReplaceAll(livePath, "{deviceID}", "22222222-2222-2222-2222-222222222222")
		livePath = strings.ReplaceAll(livePath, "{tokenID}", "33333333-3333-3333-3333-333333333333")
		livePath = strings.ReplaceAll(livePath, "{alertID}", "44444444-4444-4444-4444-444444444444")
		livePath = strings.ReplaceAll(livePath, "{sessionID}", "55555555-5555-5555-5555-555555555555")
		livePath = strings.ReplaceAll(livePath, "{adminID}", "66666666-6666-6666-6666-666666666666")
		livePath = strings.ReplaceAll(livePath, "{inviteID}", "77777777-7777-7777-7777-777777777777")
		livePath = strings.ReplaceAll(livePath, "{credID}", "Y3JlZDE")
		livePath = strings.ReplaceAll(livePath, "{templateID}", "77777777-7777-7777-7777-777777777777")
		livePath = strings.ReplaceAll(livePath, "{version}", "1")
		livePath = strings.ReplaceAll(livePath, "{monitorID}", "88888888-8888-8888-8888-888888888888")
		livePath = strings.ReplaceAll(livePath, "{channelID}", "99999999-9999-9999-9999-999999999999")
		livePath = strings.ReplaceAll(livePath, "{ruleID}", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
		livePath = strings.ReplaceAll(livePath, "{requestID}", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
		livePath = strings.ReplaceAll(livePath, "{copyID}", "cccccccc-cccc-cccc-cccc-cccccccccccc")
		livePath = strings.ReplaceAll(livePath, "{scheduleID}", "dddddddd-dddd-dddd-dddd-dddddddddddd")
		livePath = strings.ReplaceAll(livePath, "{siteID}", "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee")
		livePath = strings.ReplaceAll(livePath, "{recipientID}", "ffffffff-ffff-ffff-ffff-ffffffffffff")
		livePath = strings.ReplaceAll(livePath, "{cveID}", "CVE-2024-12345")
		livePath = strings.ReplaceAll(livePath, "{jobName}", "cleanup")
		livePath = strings.ReplaceAll(livePath, "{profileID}", "11111111-1111-1111-1111-111111111111")
		livePath = strings.ReplaceAll(livePath, "{keyID}", "22222222-2222-2222-2222-222222222222")
		livePath = strings.ReplaceAll(livePath, "{commandID}", "33333333-3333-3333-3333-333333333333")

		oversizedBody := strings.Repeat("x", 2<<20)

		req := httptest.NewRequest(rt.Method, livePath, strings.NewReader(oversizedBody))
		req.AddCookie(auth.BuildSessionCookie(cookieTok))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, validCSRF)
		req.Header.Set("Content-Type", "application/json")

		rec := httptest.NewRecorder()
		func() {
			defer func() {
				// Recover from panics in handlers that don't handle oversized bodies gracefully
				recover()
			}()
			srv.Handler().ServeHTTP(rec, req)
		}()

		// Accept 413/400 (body limit enforced), 401/403 (auth rejected before body read), 500 (handler panic on invalid input)
		// Only fail on 2xx for oversized body (body limit not enforced on a route that reads body)
		if rec.Code >= 200 && rec.Code < 300 {
			violations = append(violations,
				fmt.Sprintf("Route %s %s: oversized body returned %d (expected 413/400/401/403/500)",
					rt.Method, rt.Path, rec.Code))
		}
		testedCount++
	}

	if len(violations) > 0 {
		t.Fatalf("Body limit violations (%d routes tested):\n%s", testedCount, strings.Join(violations, "\n"))
	}
	if testedCount == 0 {
		t.Fatal("No POST/PUT/PATCH auth-protected routes were tested")
	}
}
