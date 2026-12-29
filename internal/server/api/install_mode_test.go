// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

func mintOwnerSessionForInstallModeTest(t *testing.T, ctx context.Context, authSvc *auth.Service, rp approval.RelyingParty) (*auth.Admin, string, string) {
	t.Helper()
	ownerKey := newAPITestKey(t, "install-mode-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	cookieTok, sess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
	return owner, cookieTok, auth.CSRFTokenForSession(sess)
}

func TestParseInstallModeAndNewServerValidation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw     string
		want    string
		wantErr bool
	}{
		{raw: "", want: InstallModeSingleCompany},
		{raw: "single_company", want: InstallModeSingleCompany},
		{raw: "  SINGLE_COMPANY  ", want: InstallModeSingleCompany},
		{raw: "provider", want: InstallModeProvider},
		{raw: "Provider", want: InstallModeProvider},
		{raw: "msp", wantErr: true},
		{raw: "home", wantErr: true},
		{raw: "multi", wantErr: true},
	}
	for _, tc := range cases {
		got, err := ParseInstallMode(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseInstallMode(%q) = %q, nil; want error", tc.raw, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseInstallMode(%q) unexpected error: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Errorf("ParseInstallMode(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore()})
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}
	if _, err := NewServer(Dependencies{
		Store:       NewMemStore(),
		Auth:        authSvc,
		InstallMode: "invalid_mode",
	}); err == nil {
		t.Fatal("NewServer accepted invalid install_mode; want error")
	}
}

func TestInstallModeExposedInBootstrapAndSession(t *testing.T) {
	t.Parallel()

	for _, mode := range []string{InstallModeSingleCompany, InstallModeProvider} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
			authStore := auth.NewMemStore()
			authSvc, err := auth.NewService(auth.Config{
				RP:              rp,
				Store:           authStore,
				BreachedChecker: auth.NewDefaultBreachedChecker(),
			})
			if err != nil {
				t.Fatalf("auth.NewService: %v", err)
			}
			_, cookieTok, csrfTok := mintOwnerSessionForInstallModeTest(t, ctx, authSvc, rp)

			srv, err := NewServer(Dependencies{
				CanonicalOrigin: rp.Origin,
				Store:           NewMemStore(),
				Auth:            authSvc,
				InstallMode:     mode,
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}

			// 1. Bootstrap endpoint: GET /api/v1/setup/status
			statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/setup/status", nil)
			statusReq.Header.Set("Origin", rp.Origin)
			statusReq.Header.Set("Sec-Fetch-Site", "same-origin")
			statusReq.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
			statusRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(statusRec, statusReq)
			if statusRec.Code != http.StatusOK {
				t.Fatalf("GET /api/v1/setup/status = %d, want 200", statusRec.Code)
			}
			var statusBody map[string]any
			if err := json.Unmarshal(statusRec.Body.Bytes(), &statusBody); err != nil {
				t.Fatalf("decode setup/status: %v", err)
			}
			if got, _ := statusBody["install_mode"].(string); got != mode {
				t.Fatalf("setup/status install_mode = %q, want %q", got, mode)
			}

			// 2. Session endpoint: GET /api/v1/auth/me
			meReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
			meReq.AddCookie(auth.BuildSessionCookie(cookieTok))
			meReq.Header.Set("Origin", rp.Origin)
			meReq.Header.Set("Sec-Fetch-Site", "same-origin")
			meReq.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
			meReq.Header.Set(auth.CSRFHeaderName, csrfTok)
			meRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(meRec, meReq)
			if meRec.Code != http.StatusOK {
				t.Fatalf("GET /api/v1/auth/me = %d, want 200", meRec.Code)
			}
			var meBody map[string]any
			if err := json.Unmarshal(meRec.Body.Bytes(), &meBody); err != nil {
				t.Fatalf("decode auth/me: %v", err)
			}
			if got, _ := meBody["install_mode"].(string); got != mode {
				t.Fatalf("auth/me install_mode = %q, want %q", got, mode)
			}
		})
	}
}

func TestInstallModeProviderOnlyRoutesGated(t *testing.T) {
	t.Parallel()

	type gatedRoute struct {
		name     string
		method   string
		path     string
		body     string
		authKind string // "none", "admin", "home"
	}

	newEnv := func(t *testing.T, mode string) (*Server, string, string, string, string, string) {
		t.Helper()
		ctx := context.Background()
		now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
		clock := func() time.Time { return now }
		rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
		authStore := auth.NewMemStore()
		authSvc, err := auth.NewService(auth.Config{
			RP:              rp,
			Store:           authStore,
			Now:             clock,
			BreachedChecker: auth.NewDefaultBreachedChecker(),
		})
		if err != nil {
			t.Fatalf("auth.NewService: %v", err)
		}
		store := NewMemStore()
		owner, ownerCookie, ownerCSRF := mintOwnerSessionForInstallModeTest(t, ctx, authSvc, rp)

		client, err := store.CreateClient(ctx, Client{Name: "Acme Co", Plan: "Community"})
		if err != nil {
			t.Fatalf("CreateClient: %v", err)
		}
		if _, err := store.SetFeatureFlag(ctx, string(FeatureFlagHomeSignup), true, owner.ID); err != nil {
			t.Fatalf("SetFeatureFlag: %v", err)
		}

		homeToken, homeHash, err := auth.RandomTokenAndHash(32)
		if err != nil {
			t.Fatalf("RandomTokenAndHash: %v", err)
		}
		csrfSecret := make([]byte, 32)
		if _, err := rand.Read(csrfSecret); err != nil {
			t.Fatalf("rand.Read: %v", err)
		}
		homeSess := auth.HomeCustomerSession{
			ID:         "home-sess-1",
			TenantID:   client.ID,
			TokenHash:  homeHash,
			CSRFSecret: csrfSecret,
			CreatedAt:  now,
			LastSeenAt: now,
			ExpiresAt:  now.Add(time.Hour),
		}
		if err := authStore.CreateHomeCustomerSession(ctx, &homeSess); err != nil {
			t.Fatalf("CreateHomeCustomerSession: %v", err)
		}
		homeCSRF := auth.CSRFTokenForHomeCustomerSession(&homeSess)

		srv, err := NewServer(Dependencies{
			CanonicalOrigin: rp.Origin,
			AllowedOrigins:  []string{rp.Origin},
			Now:             clock,
			Store:           store,
			Auth:            authSvc,
			InstallMode:     mode,
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		return srv, client.ID, ownerCookie, ownerCSRF, homeToken, homeCSRF
	}

	singleSrv, singleCID, singleOwnerCookie, singleOwnerCSRF, singleHomeCookie, singleHomeCSRF := newEnv(t, InstallModeSingleCompany)
	provSrv, provCID, provOwnerCookie, provOwnerCSRF, provHomeCookie, provHomeCSRF := newEnv(t, InstallModeProvider)

	routes := []gatedRoute{
		// MSP overview
		{name: "installation dashboard", method: http.MethodGet, path: "/api/v1/dashboards/installation", authKind: "admin"},
		// Client creation
		{name: "create client", method: http.MethodPost, path: "/api/v1/clients", body: `{"name":"Second Co"}`, authKind: "admin"},
		// MSP notes
		{name: "get msp notes", method: http.MethodGet, path: "/api/v1/clients/{CID}/msp-notes", authKind: "admin"},
		{name: "put msp notes", method: http.MethodPut, path: "/api/v1/clients/{CID}/msp-notes", body: `{"notes":"hi"}`, authKind: "admin"},
		// MSP white-label branding
		{name: "get msp branding", method: http.MethodGet, path: "/api/v1/branding/msp", authKind: "admin"},
		{name: "put msp branding", method: http.MethodPut, path: "/api/v1/branding/msp", body: `{}`, authKind: "admin"},
		{name: "post msp logo", method: http.MethodPost, path: "/api/v1/branding/msp/logo", body: `{}`, authKind: "admin"},
		{name: "delete msp logo", method: http.MethodDelete, path: "/api/v1/branding/msp/logo", authKind: "admin"},
		{name: "get msp logo", method: http.MethodGet, path: "/api/v1/branding/msp/logo", authKind: "admin"},
		// MSP usage export
		{name: "compute usage export", method: http.MethodPost, path: "/api/v1/clients/{CID}/usage/compute", body: `{}`, authKind: "admin"},
		{name: "export usage csv", method: http.MethodGet, path: "/api/v1/usage/export", authKind: "admin"},
		// Home customers management
		{name: "list home customers", method: http.MethodGet, path: "/api/v1/home/customers", authKind: "admin"},
		{name: "get home customer", method: http.MethodGet, path: "/api/v1/home/customers/hc-missing", authKind: "admin"},
		{name: "patch home customer", method: http.MethodPatch, path: "/api/v1/home/customers/hc-missing", body: `{}`, authKind: "admin"},
		{name: "create home customer", method: http.MethodPost, path: "/api/v1/home/customers", body: `{}`, authKind: "admin"},
		// Home signup
		{name: "home signup begin", method: http.MethodPost, path: "/api/v1/home/signup/begin", body: `{}`, authKind: "none"},
		{name: "home signup verify", method: http.MethodPost, path: "/api/v1/home/signup/verify", body: `{}`, authKind: "none"},
		{name: "home signup oidc providers", method: http.MethodGet, path: "/api/v1/home/signup/oidc/providers", authKind: "admin"},
		{name: "home signup passkey begin", method: http.MethodPost, path: "/api/v1/home/signup/passkey/begin", body: `{}`, authKind: "none"},
		{name: "home signup totp begin", method: http.MethodPost, path: "/api/v1/home/signup/totp/begin", body: `{}`, authKind: "none"},
		{name: "home signup password", method: http.MethodPost, path: "/api/v1/home/signup/password", body: `{}`, authKind: "none"},
		// Home customer portal and auth
		{name: "home portal shortName", method: http.MethodGet, path: "/h/myfamily", authKind: "none"},
		{name: "home auth login begin", method: http.MethodPost, path: "/api/v1/home/auth/login/begin", body: `{}`, authKind: "none"},
		{name: "home auth login complete", method: http.MethodPost, path: "/api/v1/home/auth/login/complete", body: `{}`, authKind: "none"},
		{name: "home auth password totp", method: http.MethodPost, path: "/api/v1/home/auth/login/password-totp", body: `{}`, authKind: "none"},
		{name: "home auth logout", method: http.MethodPost, path: "/api/v1/home/auth/logout", body: `{}`, authKind: "home"},
		{name: "home auth me", method: http.MethodGet, path: "/api/v1/home/auth/me", authKind: "home"},
		{name: "home portal customer", method: http.MethodGet, path: "/api/v1/home/portal/customer", authKind: "home"},
		{name: "home portal devices", method: http.MethodGet, path: "/api/v1/home/portal/devices", authKind: "home"},
		{name: "home portal stepup begin", method: http.MethodPost, path: "/api/v1/home/portal/stepup/begin", body: `{}`, authKind: "home"},
		{name: "home portal update windows", method: http.MethodPost, path: "/api/v1/home/portal/devices/dev-1/update-windows", body: `{}`, authKind: "home"},
		{name: "home portal remove app", method: http.MethodPost, path: "/api/v1/home/portal/devices/dev-1/remove-app", body: `{}`, authKind: "home"},
		// Kids profiles
		{name: "list kids profiles", method: http.MethodGet, path: "/api/v1/clients/{CID}/kids-profiles", authKind: "admin"},
		{name: "create kids profile", method: http.MethodPost, path: "/api/v1/clients/{CID}/kids-profiles", body: `{}`, authKind: "admin"},
		{name: "get kids profile", method: http.MethodGet, path: "/api/v1/clients/{CID}/kids-profiles/kp-1", authKind: "admin"},
		{name: "patch kids profile", method: http.MethodPatch, path: "/api/v1/clients/{CID}/kids-profiles/kp-1", body: `{}`, authKind: "admin"},
		{name: "delete kids profile", method: http.MethodDelete, path: "/api/v1/clients/{CID}/kids-profiles/kp-1", authKind: "admin"},
	}

	doReq := func(srv *Server, tc gatedRoute, cid, ownerCookie, ownerCSRF, homeCookie, homeCSRF string) *httptest.ResponseRecorder {
		p := strings.ReplaceAll(tc.path, "{CID}", cid)
		req := httptest.NewRequest(tc.method, p, strings.NewReader(tc.body))
		req.Header.Set("Origin", "https://localhost:9443")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		switch tc.authKind {
		case "admin":
			req.AddCookie(auth.BuildSessionCookie(ownerCookie))
			req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
		case "home":
			req.AddCookie(&http.Cookie{Name: auth.HomeSessionCookieName, Value: homeCookie})
			req.Header.Set(auth.CSRFHeaderName, homeCSRF)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	for _, tc := range routes {
		t.Run(tc.name, func(t *testing.T) {
			// 1. In single_company mode: MUST return 403 with code PROVIDER_MODE_REQUIRED.
			recSingle := doReq(singleSrv, tc, singleCID, singleOwnerCookie, singleOwnerCSRF, singleHomeCookie, singleHomeCSRF)
			if recSingle.Code != http.StatusForbidden {
				t.Errorf("single_company %s %s = %d (body=%s), want 403", tc.method, tc.path, recSingle.Code, recSingle.Body.String())
			}
			var errBody map[string]string
			if err := json.Unmarshal(recSingle.Body.Bytes(), &errBody); err != nil {
				t.Errorf("single_company %s %s non-JSON body %q: %v", tc.method, tc.path, recSingle.Body.String(), err)
			} else if errBody["code"] != ErrCodeProviderModeRequired {
				t.Errorf("single_company %s %s code = %q, want %q", tc.method, tc.path, errBody["code"], ErrCodeProviderModeRequired)
			}

			// 2. In provider mode: MUST NOT return PROVIDER_MODE_REQUIRED (keeps old behaviour).
			recProv := doReq(provSrv, tc, provCID, provOwnerCookie, provOwnerCSRF, provHomeCookie, provHomeCSRF)
			var provBody map[string]string
			_ = json.Unmarshal(recProv.Body.Bytes(), &provBody)
			if recProv.Code == http.StatusForbidden && provBody["code"] == ErrCodeProviderModeRequired {
				t.Errorf("provider %s %s unexpectedly gated with PROVIDER_MODE_REQUIRED", tc.method, tc.path)
			}
		})
	}
}

func TestInstallModeTenantIsolationBothModes(t *testing.T) {
	t.Parallel()

	for _, mode := range []string{InstallModeSingleCompany, InstallModeProvider} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
			clock := func() time.Time { return now }
			rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
			authStore := auth.NewMemStore()
			authSvc, err := auth.NewService(auth.Config{
				RP:              rp,
				Store:           authStore,
				Now:             clock,
				BreachedChecker: auth.NewDefaultBreachedChecker(),
			})
			if err != nil {
				t.Fatalf("auth.NewService: %v", err)
			}
			store := NewMemStore()
			owner, _, _ := mintOwnerSessionForInstallModeTest(t, ctx, authSvc, rp)
			cA, err := store.CreateClient(ctx, Client{Name: "Tenant A", Plan: "Community"})
			if err != nil {
				t.Fatalf("CreateClient A: %v", err)
			}
			cB, err := store.CreateClient(ctx, Client{Name: "Tenant B", Plan: "Community"})
			if err != nil {
				t.Fatalf("CreateClient B: %v", err)
			}
			if err := store.UpsertDevice(ctx, Device{ID: "dev-a", TenantID: cA.ID, Hostname: "host-a", LastSeen: now}); err != nil {
				t.Fatalf("UpsertDevice A: %v", err)
			}
			if err := store.UpsertDevice(ctx, Device{ID: "dev-b", TenantID: cB.ID, Hostname: "host-b", LastSeen: now}); err != nil {
				t.Fatalf("UpsertDevice B: %v", err)
			}

			tok, _, err := authSvc.CreateInvite(ctx, owner.ID, "admin-a@example.nz", auth.RoleClientAdmin, []string{cA.ID})
			if err != nil {
				t.Fatalf("CreateInvite: %v", err)
			}
			keyA := newAPITestKey(t, "admin-a-key")
			rID, rCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
			if err != nil {
				t.Fatalf("BeginInviteAcceptance: %v", err)
			}
			adminA, err := authSvc.AcceptInvite(ctx, rID, tok, "Admin A", "AdminAStrongPass!1234",
				keyA.register(t, base64.RawURLEncoding.EncodeToString(rCh), rp))
			if err != nil {
				t.Fatalf("AcceptInvite: %v", err)
			}
			cookieA, sessA, err := authSvc.RotateSession(ctx, adminA.ID, "", "", "127.0.0.1:4210", false)
			if err != nil {
				t.Fatalf("RotateSession: %v", err)
			}
			csrfA := auth.CSRFTokenForSession(sessA)

			srv, err := NewServer(Dependencies{
				CanonicalOrigin: rp.Origin,
				AllowedOrigins:  []string{rp.Origin},
				Now:             clock,
				Store:           store,
				Auth:            authSvc,
				InstallMode:     mode,
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}

			// Tenant A admin can read Tenant A devices.
			reqOwn := httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+cA.ID+"/devices", nil)
			reqOwn.AddCookie(auth.BuildSessionCookie(cookieA))
			reqOwn.Header.Set("Origin", rp.Origin)
			reqOwn.Header.Set("Sec-Fetch-Site", "same-origin")
			reqOwn.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
			reqOwn.Header.Set(auth.CSRFHeaderName, csrfA)
			recOwn := httptest.NewRecorder()
			srv.Handler().ServeHTTP(recOwn, reqOwn)
			if recOwn.Code != http.StatusOK {
				t.Fatalf("%s: own tenant devices = %d, want 200", mode, recOwn.Code)
			}

			// Tenant A admin MUST be refused (403) when accessing Tenant B devices, sites, or dashboard.
			for _, crossPath := range []string{
				"/api/v1/clients/" + cB.ID + "/devices",
				"/api/v1/clients/" + cB.ID + "/sites",
				"/api/v1/clients/" + cB.ID + "/dashboard",
			} {
				reqCross := httptest.NewRequest(http.MethodGet, crossPath, nil)
				reqCross.AddCookie(auth.BuildSessionCookie(cookieA))
				reqCross.Header.Set("Origin", rp.Origin)
				reqCross.Header.Set("Sec-Fetch-Site", "same-origin")
				reqCross.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
				reqCross.Header.Set(auth.CSRFHeaderName, csrfA)
				recCross := httptest.NewRecorder()
				srv.Handler().ServeHTTP(recCross, reqCross)
				if recCross.Code != http.StatusForbidden {
					t.Errorf("%s: cross-tenant GET %s = %d, want 403", mode, crossPath, recCross.Code)
				}
			}
		})
	}
}
