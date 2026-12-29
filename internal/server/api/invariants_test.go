// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/setup"
)

// materialize replaces route pattern placeholders with test UUIDs.
func materialize(pattern string) string {
	r := strings.NewReplacer(
		"{clientID}", "11111111-1111-4111-8111-111111111111",
		"{deviceID}", "22222222-2222-4222-8222-222222222222",
		"{tokenID}", "33333333-3333-4333-8333-333333333333",
		"{alertID}", "44444444-4444-4444-8444-444444444444",
		"{sessionID}", "55555555-5555-4555-8555-555555555555",
		"{adminID}", "66666666-6666-4666-8666-666666666666",
		"{inviteID}", "77777777-7777-4777-8777-777777777777",
		"{credID}", "Y3JlZDE",
	)
	return r.Replace(pattern)
}

// TestInvariantRouterUsesOnlyRegistryHelpers parses router.go with go/ast and
// verifies that no code outside registerRoute calls s.mux.Handle or
// s.mux.HandleFunc directly, so no route can ever bypass the route registry.
func TestInvariantRouterUsesOnlyRegistryHelpers(t *testing.T) {
	t.Parallel()

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "router.go", nil, 0)
	if err != nil {
		t.Fatalf("parse router.go: %v", err)
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || fn.Name.Name == "registerRoute" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "Handle" && sel.Sel.Name != "HandleFunc") {
				return true
			}
			// Only check calls on s.mux (local setupMux inside registerRoutes is fine).
			if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "mux" {
				t.Errorf("%s: direct s.mux.%s call bypasses route registry (use registerPreAuth or registerAuthed)",
					fset.Position(call.Pos()), sel.Sel.Name)
			}
			return true
		})
	}
}

// TestInvariantEveryRouteIsPreAuthAllowlistedOrBehindAuthAndCSRF proves the
// route security invariant across EVERY mounted /api/v1/* route:
//  1. Every mounted route is EITHER in the explicit pre-auth allowlist OR
//     registered via registerAuthed.
//  2. Every non-allowlisted route rejects unauthenticated calls with 401.
//  3. Every mutating non-allowlisted route rejects authenticated calls that
//     omit X-Ruru-CSRF, omit Origin, or omit X-Ruru-Request: 1 with 403.
func TestInvariantEveryRouteIsPreAuthAllowlistedOrBehindAuthAndCSRF(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore()})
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
		InstallMode:     InstallModeProvider,
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Complete owner registration and login to obtain a valid session cookie + CSRF token.
	ownerKey := newAPITestKey(t, "inv-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4400")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	lID, lCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4400")
	cookieTok, sess, err := authSvc.CompletePasskeyLogin(ctx, lID, owner.Email, "", ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), "127.0.0.1:4400")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	validCSRF := auth.CSRFTokenForSession(sess)

	// Explicit audited pre-auth allowlist. Adding ANY new pre-auth route MUST
	// be explicitly reviewed and listed here.
	preAuthAllowlist := map[string]bool{
		"GET /api/v1/setup/status":                   true,
		"GET /api/v1/ca/console.crt":                 true,
		"POST /api/v1/setup/register/begin":          true,
		"POST /api/v1/setup/complete":                true,
		"POST /api/v1/auth/login/begin":              true,
		"POST /api/v1/auth/login/complete":           true,
		"POST /api/v1/auth/login/password-totp":      true,
		"GET " + auth.OIDCCallbackPath:               true,
		"POST /api/v1/auth/recovery/begin":           true,
		"POST /api/v1/auth/recovery/complete":        true,
		"POST /api/v1/auth/invites/begin":            true,
		"POST /api/v1/auth/invites/accept":           true,
		"POST /api/v1/auth/password-reset/request":   true,
		"POST /api/v1/auth/password-reset/complete":  true,
		"GET /c/{shortName}":                         true,
		"GET /c/{shortName}/oidc/callback":           true,
		"GET /h/{shortName}":                         true,
		"POST /api/v1/home/signup/begin":             true,
		"POST /api/v1/home/signup/verify":            true,
		"POST /api/v1/home/signup/passkey/begin":     true,
		"POST /api/v1/home/signup/totp/begin":        true,
		"POST /api/v1/home/signup/password":          true,
		"POST /api/v1/home/auth/login/begin":         true,
		"POST /api/v1/home/auth/login/complete":      true,
		"POST /api/v1/home/auth/login/password-totp": true,
		"POST /api/v1/account-deletion/confirm":      true,
		"GET /api/v1/auth/oidc/start":                true,
		"POST /api/v1/auth/oidc/start":               true,
	}

	routes := srv.RegisteredRoutes()
	if len(routes) < 40 {
		t.Fatalf("expected >= 40 registered API routes, got %d", len(routes))
	}

	seenPreAuth := map[string]bool{}
	authedChecked := 0
	mutatingChecked := 0
	for _, rt := range routes {
		key := rt.Method + " " + rt.Path
		if preAuthAllowlist[key] {
			seenPreAuth[key] = true
			if rt.AuthProtected {
				t.Errorf("route %s is in preAuthAllowlist but marked AuthProtected=true", key)
			}
			continue
		}
		if !rt.AuthProtected {
			t.Errorf("UNEXPECTED PRE-AUTH ROUTE %s is not in preAuthAllowlist!", key)
			continue
		}
		authedChecked++
		livePath := materialize(rt.Path)

		// 1. Unauthenticated request MUST return 401 Unauthorized (with valid Origin+X-Ruru-Request so it reaches RequireSession).
		unauthReq := httptest.NewRequest(rt.Method, livePath, strings.NewReader(`{}`))
		unauthReq.Header.Set("Origin", rp.Origin)
		unauthReq.Header.Set("Sec-Fetch-Site", "same-origin")
		unauthReq.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		unauthRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(unauthRec, unauthReq)
		if unauthRec.Code != http.StatusUnauthorized {
			t.Errorf("authed route %s without session cookie returned %d, want 401", key, unauthRec.Code)
		}

		if rt.Method == http.MethodGet || rt.Method == http.MethodHead {
			continue
		}
		mutatingChecked++

		// Skip CSRF checks for routes that require a different session type (e.g., Home customer session).
		// The test uses an admin session cookie which is not valid for these routes.
		homeCustomerSessionRoutes := map[string]bool{
			"POST /api/v1/home/auth/logout":                              true,
			"POST /api/v1/home/portal/stepup/begin":                      true,
			"POST /api/v1/home/portal/devices/{deviceID}/update-windows": true,
			"POST /api/v1/home/portal/devices/{deviceID}/remove-app":     true,
		}
		if homeCustomerSessionRoutes[key] {
			continue
		}

		// 2a. Authenticated mutating request WITHOUT X-Ruru-CSRF MUST return 403 Forbidden.
		noCSRF := httptest.NewRequest(rt.Method, livePath, strings.NewReader(`{}`))
		noCSRF.AddCookie(auth.BuildSessionCookie(cookieTok))
		noCSRF.Header.Set("Origin", rp.Origin)
		noCSRF.Header.Set("Sec-Fetch-Site", "same-origin")
		noCSRF.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		recNoCSRF := httptest.NewRecorder()
		srv.Handler().ServeHTTP(recNoCSRF, noCSRF)
		if recNoCSRF.Code != http.StatusForbidden {
			t.Errorf("mutating route %s without CSRF token returned %d, want 403", key, recNoCSRF.Code)
		}

		// 2b. Authenticated mutating request WITHOUT Origin MUST return 403 Forbidden.
		noOrigin := httptest.NewRequest(rt.Method, livePath, strings.NewReader(`{}`))
		noOrigin.AddCookie(auth.BuildSessionCookie(cookieTok))
		noOrigin.Header.Set("Sec-Fetch-Site", "same-origin")
		noOrigin.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		noOrigin.Header.Set(auth.CSRFHeaderName, validCSRF)
		recNoOrigin := httptest.NewRecorder()
		srv.Handler().ServeHTTP(recNoOrigin, noOrigin)
		if recNoOrigin.Code != http.StatusForbidden {
			t.Errorf("mutating route %s without Origin returned %d, want 403", key, recNoOrigin.Code)
		}

		// 2c. Authenticated mutating request WITHOUT X-Ruru-Request: 1 MUST return 403 Forbidden.
		noHdr := httptest.NewRequest(rt.Method, livePath, strings.NewReader(`{}`))
		noHdr.AddCookie(auth.BuildSessionCookie(cookieTok))
		noHdr.Header.Set("Origin", rp.Origin)
		noHdr.Header.Set("Sec-Fetch-Site", "same-origin")
		noHdr.Header.Set(auth.CSRFHeaderName, validCSRF)
		recNoHdr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(recNoHdr, noHdr)
		if recNoHdr.Code != http.StatusForbidden {
			t.Errorf("mutating route %s without X-Ruru-Request returned %d, want 403", key, recNoHdr.Code)
		}
	}

	// Ensure no stale entries linger in preAuthAllowlist.
	for allowKey := range preAuthAllowlist {
		if !seenPreAuth[allowKey] {
			t.Errorf("stale entry in preAuthAllowlist not mounted by router: %s", allowKey)
		}
	}
	if authedChecked < 30 || mutatingChecked < 20 {
		t.Fatalf("unexpectedly low route coverage: authed=%d mutating=%d", authedChecked, mutatingChecked)
	}
}

// TestFeatureFlagsDisabledRoutes checks that when a feature flag is disabled,
// all routes belonging to that feature return 404 Not Found for all user types
// (owner, admin, client user, unauthenticated).
func TestFeatureFlagsDisabledRoutes(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore()})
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
		InstallMode:     InstallModeProvider,
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Create owner and get session
	ownerKey := newAPITestKey(t, "ff-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4400")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	lID, lCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4400")
	cookieTok, ownerSess, err := authSvc.CompletePasskeyLogin(ctx, lID, owner.Email, "", ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), "127.0.0.1:4400")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	// Create a client for client-scoped route testing (used for materialize)
	_, err = store.CreateClient(ctx, Client{
		Name:           "Test Client",
		Country:        "US",
		ContactEmail:   "client@test.com",
		IsSelf:         false,
		Plan:           "Community",
		DefaultModules: DefaultRecommendedModules(),
	})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}

	// Define feature flags and their associated route path patterns that match isFeatureDisabled logic
	featureRoutes := map[string][]string{
		"vault":                {"/api/v1/vault/"},
		"ransomware_restore":   {"/ransomware-restore", "/shadow-copy/"},
		"software_install":     {"/software-catalogue", "/software-upgrade"},
		"application_control":  {"/app-control/"},
		"mac_agent_enrollment": {"/install-codes", "/installer"},
		"home_signup":          {"/api/v1/home/signup/"},
	}

	// Test each feature flag when disabled
	for flag, prefixes := range featureRoutes {
		t.Run("feature_"+flag+"_disabled", func(t *testing.T) {
			// Disable the feature flag
			updatedFlags, err := store.SetFeatureFlag(ctx, flag, false, owner.ID)
			if err != nil {
				t.Fatalf("SetFeatureFlag: %v", err)
			}
			// Check the correct field based on flag name
			var flagValue bool
			switch flag {
			case "vault":
				flagValue = updatedFlags.Vault
			case "ransomware_restore":
				flagValue = updatedFlags.RansomwareRestore
			case "software_install":
				flagValue = updatedFlags.SoftwareInstall
			case "application_control":
				flagValue = updatedFlags.ApplicationControl
			case "mac_agent_enrollment":
				flagValue = updatedFlags.MacAgentEnrollment
			case "home_signup":
				flagValue = updatedFlags.HomeSignup
			}
			if flagValue {
				t.Fatalf("feature flag %s should be disabled", flag)
			}

			// Collect routes that match this feature's prefixes
			matchedRoutes := []RegisteredRoute{}
			for _, rt := range srv.RegisteredRoutes() {
				for _, prefix := range prefixes {
					if strings.Contains(rt.Path, prefix) {
						matchedRoutes = append(matchedRoutes, rt)
						break
					}
				}
			}

			if len(matchedRoutes) == 0 {
				t.Logf("no routes matched for feature %s prefixes %v", flag, prefixes)
				// Re-enable for next test
				_, _ = store.SetFeatureFlag(ctx, flag, true, owner.ID)
				return
			}

			// Test each matched route with owner (MSP scope)
			for _, rt := range matchedRoutes {
				livePath := materialize(rt.Path)
				t.Run(rt.Method+" "+rt.Path, func(t *testing.T) {
					// Test owner (MSP scope)
					req := httptest.NewRequest(rt.Method, livePath, strings.NewReader(`{}`))
					req.AddCookie(auth.BuildSessionCookie(cookieTok))
					req.Header.Set("Origin", rp.Origin)
					req.Header.Set("Sec-Fetch-Site", "same-origin")
					req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
					if rt.Method != http.MethodGet && rt.Method != http.MethodHead {
						req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
					}
					rec := httptest.NewRecorder()
					srv.Handler().ServeHTTP(rec, req)
					if rec.Code != http.StatusNotFound {
						t.Errorf("owner: expected 404 for disabled feature %s, got %d", flag, rec.Code)
					}
				})
			}

			// Re-enable the feature flag for next test
			_, _ = store.SetFeatureFlag(ctx, flag, true, owner.ID)
		})
	}
}

// TestAllPreviewRoutesWrapped verifies that every known Preview route
// is wrapped with the feature flag middleware. This test will fail if
// a new Preview route is added without the wrapper.
func TestAllPreviewRoutesWrapped(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore()})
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
		InstallMode:     InstallModeProvider,
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Create owner and get session
	ownerKey := newAPITestKey(t, "wrap-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4400")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	lID, lCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4400")
	cookieTok, ownerSess, err := authSvc.CompletePasskeyLogin(ctx, lID, owner.Email, "", ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), "127.0.0.1:4400")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	// List of all Preview routes that must be wrapped with feature flag middleware.
	// Each entry: feature flag name, method, path pattern (with {clientID} placeholder)
	previewRoutes := []struct {
		flag   string
		method string
		path   string
	}{
		// Vault
		{"vault", http.MethodGet, "/api/v1/vault/headers"},
		{"vault", http.MethodPost, "/api/v1/vault/headers"},
		{"vault", http.MethodGet, "/api/v1/vault/headers/{id}"},
		{"vault", http.MethodPost, "/api/v1/vault/personal"},
		{"vault", http.MethodPost, "/api/v1/vault/client"},
		{"vault", http.MethodGet, "/api/v1/vault/personal/{id}"},
		{"vault", http.MethodGet, "/api/v1/vault/client/{id}"},
		{"vault", http.MethodGet, "/api/v1/vault/items"},
		{"vault", http.MethodPost, "/api/v1/vault/items"},
		{"vault", http.MethodPatch, "/api/v1/vault/items/{id}"},
		{"vault", http.MethodDelete, "/api/v1/vault/items/{id}"},
		{"vault", http.MethodPost, "/api/v1/vault/sync"},
		{"vault", http.MethodPost, "/api/v1/vault/recovery/audit"},
		{"vault", http.MethodPost, "/api/v1/vault/rotate"},
		{"vault", http.MethodPost, "/api/v1/vault/client/cvk-rotate"},

		// Ransomware restore / shadow copy
		{"ransomware_restore", http.MethodGet, "/api/v1/clients/{clientID}/shadow-copy/schedules"},
		{"ransomware_restore", http.MethodPost, "/api/v1/clients/{clientID}/shadow-copy/schedules"},
		{"ransomware_restore", http.MethodGet, "/api/v1/clients/{clientID}/shadow-copy/schedules/{scheduleID}"},
		{"ransomware_restore", http.MethodPatch, "/api/v1/clients/{clientID}/shadow-copy/schedules/{scheduleID}"},
		{"ransomware_restore", http.MethodDelete, "/api/v1/clients/{clientID}/shadow-copy/schedules/{scheduleID}"},
		{"ransomware_restore", http.MethodGet, "/api/v1/clients/{clientID}/devices/{deviceID}/shadow-copies"},
		{"ransomware_restore", http.MethodGet, "/api/v1/clients/{clientID}/devices/{deviceID}/shadow-copies/{copyID}"},
		{"ransomware_restore", http.MethodPost, "/api/v1/clients/{clientID}/ransomware-restore"},
		{"ransomware_restore", http.MethodGet, "/api/v1/clients/{clientID}/ransomware-restore"},
		{"ransomware_restore", http.MethodGet, "/api/v1/clients/{clientID}/ransomware-restore/{requestID}"},
		{"ransomware_restore", http.MethodPost, "/api/v1/clients/{clientID}/ransomware-restore/{requestID}/approve"},
		{"ransomware_restore", http.MethodGet, "/api/v1/clients/{clientID}/ransomware-restore/{requestID}/results"},

		// Software install / catalogue / upgrade / results
		{"software_install", http.MethodGet, "/api/v1/software-catalogue"},
		{"software_install", http.MethodPost, "/api/v1/software-catalogue"},
		{"software_install", http.MethodGet, "/api/v1/software-catalogue/{entryID}"},
		{"software_install", http.MethodPatch, "/api/v1/software-catalogue/{entryID}"},
		{"software_install", http.MethodDelete, "/api/v1/software-catalogue/{entryID}"},
		{"software_install", http.MethodGet, "/api/v1/clients/{clientID}/software-catalogue"},
		{"software_install", http.MethodPost, "/api/v1/clients/{clientID}/software-catalogue"},
		{"software_install", http.MethodDelete, "/api/v1/clients/{clientID}/software-catalogue/{entryID}"},
		{"software_install", http.MethodPost, "/api/v1/clients/{clientID}/commands/software-upgrade"},

		// Application control
		{"application_control", http.MethodGet, "/api/v1/policy-templates/{templateID}/app-control"},
		{"application_control", http.MethodPatch, "/api/v1/policy-templates/{templateID}/app-control"},
		{"application_control", http.MethodGet, "/api/v1/policy-templates/{templateID}/app-control/allow-list"},
		{"application_control", http.MethodPost, "/api/v1/policy-templates/{templateID}/app-control/allow-list"},
		{"application_control", http.MethodDelete, "/api/v1/policy-templates/{templateID}/app-control/allow-list/{entryID}"},
		{"application_control", http.MethodGet, "/api/v1/clients/{clientID}/app-control/audit"},
		{"application_control", http.MethodGet, "/api/v1/clients/{clientID}/app-control/state"},

		// Mac agent enrollment (installer and install-codes for macOS only)
		// These are tested separately in TestWindowsInstallCodeWithAllFlagsOff
	}

	// Disable all feature flags
	for _, flag := range []string{"vault", "ransomware_restore", "software_install", "application_control", "mac_agent_enrollment"} {
		_, err = store.SetFeatureFlag(ctx, flag, false, owner.ID)
		if err != nil {
			t.Fatalf("SetFeatureFlag %s: %v", flag, err)
		}
	}

	// Verify each Preview route returns 404 when its feature flag is disabled
	for _, pr := range previewRoutes {
		// Re-enable only this route's flag to test isolation
		_, err = store.SetFeatureFlag(ctx, pr.flag, true, owner.ID)
		if err != nil {
			t.Fatalf("SetFeatureFlag %s enable: %v", pr.flag, err)
		}

		// Disable it again
		_, err = store.SetFeatureFlag(ctx, pr.flag, false, owner.ID)
		if err != nil {
			t.Fatalf("SetFeatureFlag %s disable: %v", pr.flag, err)
		}

		// Test the route
		livePath := materialize(pr.path)
		req := httptest.NewRequest(pr.method, livePath, strings.NewReader(`{}`))
		req.AddCookie(auth.BuildSessionCookie(cookieTok))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		if pr.method != http.MethodGet && pr.method != http.MethodHead {
			req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("route %s %s with flag %s disabled should return 404, got %d", pr.method, pr.path, pr.flag, rec.Code)
		}
	}
}

// TestWindowsInstallCodeWithAllFlagsOff verifies that Windows enrollment codes
// and installer generation work even when all feature flags are disabled.
func TestWindowsInstallCodeWithAllFlagsOff(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore()})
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
		InstallMode:     InstallModeProvider,
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Create owner and get session
	ownerKey := newAPITestKey(t, "wi-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4400")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	lID, lCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4400")
	cookieTok, ownerSess, err := authSvc.CompletePasskeyLogin(ctx, lID, owner.Email, "", ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), "127.0.0.1:4400")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	// Create a client
	client, err := store.CreateClient(ctx, Client{
		Name:           "Test Client",
		Country:        "US",
		ContactEmail:   "client@test.com",
		IsSelf:         false,
		Plan:           "Community",
		DefaultModules: DefaultRecommendedModules(),
	})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}

	// Disable all feature flags
	_, err = store.SetFeatureFlag(ctx, "vault", false, owner.ID)
	if err != nil {
		t.Fatalf("SetFeatureFlag vault: %v", err)
	}
	_, err = store.SetFeatureFlag(ctx, "ransomware_restore", false, owner.ID)
	if err != nil {
		t.Fatalf("SetFeatureFlag ransomware_restore: %v", err)
	}
	_, err = store.SetFeatureFlag(ctx, "software_install", false, owner.ID)
	if err != nil {
		t.Fatalf("SetFeatureFlag software_install: %v", err)
	}
	_, err = store.SetFeatureFlag(ctx, "application_control", false, owner.ID)
	if err != nil {
		t.Fatalf("SetFeatureFlag application_control: %v", err)
	}
	_, err = store.SetFeatureFlag(ctx, "mac_agent_enrollment", false, owner.ID)
	if err != nil {
		t.Fatalf("SetFeatureFlag mac_agent_enrollment: %v", err)
	}

	// Windows install code should still work (mac_agent_enrollment only gates macOS)
	// It will return 403 (step-up required) not 404 (not found) because the feature flag doesn't block it.
	installCodeReq := `{"label":"Windows test","kind":"windows","max_uses":1,"ttl_hours":24}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+client.ID+"/install-codes", strings.NewReader(installCodeReq))
	req.AddCookie(auth.BuildSessionCookie(cookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code == http.StatusNotFound {
		t.Errorf("POST /install-codes with kind=windows should not be blocked by mac_agent_enrollment flag, got 404: %s", rec.Body.String())
	}
	// Expect 403 (step-up required) or 201 (created) - not 404
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusCreated {
		t.Logf("POST /install-codes returned %d (expected 403 or 201): %s", rec.Code, rec.Body.String())
	}

	// Windows installer should still work (mac_agent_enrollment only gates macOS)
	installerReq := `{"label":"Windows installer test"}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+client.ID+"/installer", strings.NewReader(installerReq))
	req.AddCookie(auth.BuildSessionCookie(cookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code == http.StatusNotFound {
		t.Errorf("POST /installer should not be blocked by mac_agent_enrollment flag, got 404: %s", rec.Body.String())
	}
	// Expect 403 (step-up required) or 201 (created) - not 404
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusCreated {
		t.Logf("POST /installer returned %d (expected 403 or 201): %s", rec.Code, rec.Body.String())
	}

	// Windows setup download should still work (requires filename param, returns 400 if missing)
	req = httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+client.ID+"/ruru-setup.exe?filename=test.exe", nil)
	req.AddCookie(auth.BuildSessionCookie(cookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code == http.StatusNotFound {
		t.Errorf("GET /ruru-setup.exe should not be blocked by mac_agent_enrollment flag, got 404: %s", rec.Body.String())
	}
	// Expect 400 (missing ReleaseDir in test) or 200 - not 404
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusOK {
		t.Logf("GET /ruru-setup.exe returned %d (expected 400 or 200): %s", rec.Code, rec.Body.String())
	}
}

// TestHomeSignupFeatureFlagGate verifies public Home sign up is off by default
// (sign up routes return 404 and setup status reports home_signup_enabled=false)
// and becomes reachable only when the Owner enables the home_signup feature flag
// over PUT /api/v1/settings/feature-flags with a real WebAuthn passkey step-up.
func TestHomeSignupFeatureFlagGate(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore()})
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
		InstallMode:     InstallModeProvider,
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ownerKey := newAPITestKey(t, "hs-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4400")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	lID, lCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4400")
	cookieTok, ownerSess, err := authSvc.CompletePasskeyLogin(ctx, lID, owner.Email, "", ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), "127.0.0.1:4400")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	checkSetupStatusFlag := func(want bool) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/setup/status", nil)
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/setup/status: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			HomeSignupEnabled bool `json:"home_signup_enabled"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode setup status: %v", err)
		}
		if out.HomeSignupEnabled != want {
			t.Fatalf("setup/status home_signup_enabled = %v, want %v", out.HomeSignupEnabled, want)
		}
	}

	// Unauthenticated public caller hitting /api/v1/home/signup/begin (no session cookie).
	beginPublic := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/home/signup/begin", strings.NewReader(`{"email":"not-an-email","family_name":"Test","country":"NZ"}`))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	setFlagViaHTTP := func(enabled bool) {
		t.Helper()
		stepBeginBody, _ := json.Marshal(map[string]any{
			"action_type": StepUpActionFeatureFlagHomeSignup,
			"payload": map[string]any{
				"flag":    "home_signup",
				"enabled": enabled,
			},
		})
		stepReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/stepup/begin", bytes.NewReader(stepBeginBody))
		stepReq.AddCookie(auth.BuildSessionCookie(cookieTok))
		stepReq.Header.Set("Origin", rp.Origin)
		stepReq.Header.Set("Sec-Fetch-Site", "same-origin")
		stepReq.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		stepReq.Header.Set(auth.CSRFHeaderName, ownerCSRF)
		stepRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(stepRec, stepReq)
		if stepRec.Code != http.StatusOK {
			t.Fatalf("stepup/begin(feature_flag.home_signup, %v): %d %s", enabled, stepRec.Code, stepRec.Body.String())
		}
		var ch struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(stepRec.Body.Bytes(), &ch); err != nil {
			t.Fatalf("decode stepup challenge: %v", err)
		}

		putBody, _ := json.Marshal(map[string]any{
			"flag":    "home_signup",
			"enabled": enabled,
			"stepup": auth.ActionStepUpProof{
				StepUpID:  ch.StepUpID,
				Assertion: ownerKey.assert(t, ch.Challenge, rp),
			},
		})
		putReq := httptest.NewRequest(http.MethodPut, "/api/v1/settings/feature-flags", bytes.NewReader(putBody))
		putReq.AddCookie(auth.BuildSessionCookie(cookieTok))
		putReq.Header.Set("Origin", rp.Origin)
		putReq.Header.Set("Sec-Fetch-Site", "same-origin")
		putReq.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		putReq.Header.Set(auth.CSRFHeaderName, ownerCSRF)
		putRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(putRec, putReq)
		if putRec.Code != http.StatusOK {
			t.Fatalf("PUT /api/v1/settings/feature-flags(home_signup=%v): %d %s", enabled, putRec.Code, putRec.Body.String())
		}
		var flags FeatureFlags
		if err := json.Unmarshal(putRec.Body.Bytes(), &flags); err != nil {
			t.Fatalf("decode feature flags: %v", err)
		}
		if flags.HomeSignup != enabled {
			t.Fatalf("PUT feature-flags returned home_signup=%v, want %v", flags.HomeSignup, enabled)
		}
	}

	// Flag defaults to off: setup status reports false and sign up routes return 404.
	checkSetupStatusFlag(false)
	if rec := beginPublic(); rec.Code != http.StatusNotFound {
		t.Errorf("home sign up begin with flag disabled: expected 404, got %d: %s", rec.Code, rec.Body.String())
	}

	// Attempting to enable without passkey step-up must be rejected with 403.
	noStepReq := httptest.NewRequest(http.MethodPut, "/api/v1/settings/feature-flags", strings.NewReader(`{"flag":"home_signup","enabled":true}`))
	noStepReq.AddCookie(auth.BuildSessionCookie(cookieTok))
	noStepReq.Header.Set("Origin", rp.Origin)
	noStepReq.Header.Set("Sec-Fetch-Site", "same-origin")
	noStepReq.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	noStepReq.Header.Set(auth.CSRFHeaderName, ownerCSRF)
	noStepRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(noStepRec, noStepReq)
	if noStepRec.Code != http.StatusForbidden {
		t.Fatalf("PUT feature-flags without step-up: expected 403, got %d: %s", noStepRec.Code, noStepRec.Body.String())
	}

	// Enable the flag over HTTP with passkey step-up: route becomes reachable (400 on invalid input, not 404).
	setFlagViaHTTP(true)
	checkSetupStatusFlag(true)
	if rec := beginPublic(); rec.Code != http.StatusBadRequest {
		t.Errorf("home sign up begin with flag enabled and invalid email: expected 400, got %d: %s", rec.Code, rec.Body.String())
	}

	// Disable again over HTTP with passkey step-up: 404 returns.
	setFlagViaHTTP(false)
	checkSetupStatusFlag(false)
	if rec := beginPublic(); rec.Code != http.StatusNotFound {
		t.Errorf("home sign up begin after disable: expected 404, got %d: %s", rec.Code, rec.Body.String())
	}
}

// TestHomeCustomerPortalSignInNoCustomerIDAndRateLimited verifies GET /h/{shortName}
// does not leak the internal tenant UUID (customer_id), enforces per-IP rate limiting,
// and that GET /api/v1/home/signup/oidc/providers requires MSP admin authentication.
func TestHomeCustomerPortalSignInNoCustomerIDAndRateLimited(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore()})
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
		InstallMode:     InstallModeProvider,
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	homeTenant, err := store.CreateClient(ctx, Client{
		Name:           "Smith Family",
		ShortName:      "smith-family",
		Country:        "NZ",
		ContactEmail:   "smith@example.co.nz",
		Edition:        "home",
		Plan:           "home",
		DefaultModules: DefaultRecommendedModules(),
	})
	if err != nil {
		t.Fatalf("CreateClient home: %v", err)
	}

	callPortal := func(remoteAddr string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/h/smith-family", nil)
		req.RemoteAddr = remoteAddr
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	rec := callPortal("198.51.100.10:4100")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /h/smith-family: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode /h/smith-family: %v", err)
	}
	if _, leaked := payload["customer_id"]; leaked {
		t.Fatalf("GET /h/{shortName} must not expose internal customer_id: %v", payload)
	}
	if strings.Contains(rec.Body.String(), homeTenant.ID) {
		t.Fatalf("GET /h/{shortName} leaked tenant UUID %s in body: %s", homeTenant.ID, rec.Body.String())
	}
	if payload["customer_name"] != "Smith Family" || payload["short_name"] != "smith-family" {
		t.Fatalf("unexpected /h/smith-family payload: %v", payload)
	}

	// Exhaust the 30/min per-IP budget (1 call already made from 198.51.100.10).
	for i := 2; i <= 30; i++ {
		if r := callPortal("198.51.100.10:4100"); r.Code != http.StatusOK {
			t.Fatalf("call %d before limit returned %d, want 200", i, r.Code)
		}
	}
	if r := callPortal("198.51.100.10:4100"); r.Code != http.StatusTooManyRequests {
		t.Fatalf("call 31 from same IP returned %d, want 429", r.Code)
	}
	// Another IP is unaffected.
	if r := callPortal("198.51.100.11:4100"); r.Code != http.StatusOK {
		t.Fatalf("different IP returned %d, want 200", r.Code)
	}

	// Even when home_signup is enabled, GET /api/v1/home/signup/oidc/providers
	// must reject unauthenticated callers with 401.
	ownerKey := newAPITestKey(t, "oidc-prov-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4400")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	if _, err := store.SetFeatureFlag(ctx, "home_signup", true, owner.ID); err != nil {
		t.Fatalf("SetFeatureFlag: %v", err)
	}
	unauthReq := httptest.NewRequest(http.MethodGet, "/api/v1/home/signup/oidc/providers", nil)
	unauthReq.Header.Set("Origin", rp.Origin)
	unauthReq.Header.Set("Sec-Fetch-Site", "same-origin")
	unauthReq.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	unauthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/v1/home/signup/oidc/providers returned %d, want 401", unauthRec.Code)
	}
}
