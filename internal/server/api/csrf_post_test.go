// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestCSRFMissingHeaderReturns403OnPOSTRoutes proves that an authenticated POST
// to a state-changing route is refused with HTTP 403 when the X-Ruru-CSRF
// header is omitted, on three different mutating routes.
//
// Each route is exercised twice: once without the CSRF header (want 403) and
// once with a valid per-session CSRF token (want success). The positive control
// proves the route itself works for an authenticated caller, so if the CSRF
// verification middleware is removed or weakened the without-header call would
// succeed instead of returning 403 and the test fails.
//
// All three routes are POST and authenticated. None require passkey step-up, so
// a valid session is sufficient for the positive control.
func TestCSRFMissingHeaderReturns403OnPOSTRoutes(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore, Now: clock})
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}
	store := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		InstallMode:     InstallModeProvider,
		Store:           store,
		Auth:            authSvc,
		Now:             clock,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ownerKey := newAPITestKey(t, "csrf-post-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	ownerCk, ownerSess, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	clientA, err := store.CreateClient(ctx, Client{Name: "Tui Manufacturing", Country: "NZ", ContactEmail: "ops@tui.co.nz"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}

	type routeCase struct {
		name string
		make func(csrf string) *http.Request
		want int // status when CSRF header is present (positive control)
	}

	cases := []routeCase{
		{
			name: "POST /api/v1/auth/stepup/begin",
			make: func(csrf string) *http.Request {
				payload, _ := json.Marshal(map[string]any{
					"action_type": "team.invite",
					"payload": map[string]any{
						"email":          "new-admin@tui.co.nz",
						"role":           "client_admin",
						"tenant_ids":     []string{clientA.ID},
						"console_access": true,
					},
				})
				req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/stepup/begin", bytes.NewReader(payload))
				req.Header.Set("Content-Type", "application/json")
				return req
			},
			want: http.StatusOK,
		},
		{
			name: "POST /api/v1/clients",
			make: func(csrf string) *http.Request {
				payload, _ := json.Marshal(map[string]any{
					"name":          "Acme Ltd",
					"country":       "NZ",
					"contact_email": "ops@acme.co.nz",
				})
				req := httptest.NewRequest(http.MethodPost, "/api/v1/clients", bytes.NewReader(payload))
				req.Header.Set("Content-Type", "application/json")
				return req
			},
			want: http.StatusCreated,
		},
		{
			// logout runs last because handleLogout revokes the session cookie.
			name: "POST /api/v1/auth/logout",
			make: func(csrf string) *http.Request {
				req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", bytes.NewReader([]byte("{}")))
				req.Header.Set("Content-Type", "application/json")
				return req
			},
			want: http.StatusOK,
		},
	}

	withHeaders := func(req *http.Request, csrf string) {
		req.AddCookie(auth.BuildSessionCookie(ownerCk))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		if csrf != "" {
			req.Header.Set(auth.CSRFHeaderName, csrf)
		}
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			// Without the CSRF header the request must be refused with 403.
			noCSRF := tc.make("")
			withHeaders(noCSRF, "")
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, noCSRF)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s without CSRF header = %d, want 403 (body=%s)", tc.name, rec.Code, rec.Body.String())
			}

			// Positive control: with a valid CSRF token the same request
			// succeeds, proving the 403 is caused by the missing CSRF header.
			withCSRF := tc.make(ownerCSRF)
			withHeaders(withCSRF, ownerCSRF)
			rec = httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, withCSRF)
			if rec.Code != tc.want {
				t.Fatalf("%s with valid CSRF = %d, want %d (body=%s)", tc.name, rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}
