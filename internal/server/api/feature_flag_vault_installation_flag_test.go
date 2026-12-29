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

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestVaultRoutesInstallationFlagOnClientOverrideOff verifies that with the
// vault installation flag enabled the vault routes are reachable, and that no
// per-client vault override exists in the code to turn them off.
//
// The vault routes are wrapped with withFeatureFlag(FeatureFlagVault) at route
// registration time (router.go:589-592). The middleware reads only the
// installation-level feature flag (pgstore.go:392, store.go:1364); there is no
// per-client override column or table, so "client override off" is the only
// state and the installation flag alone decides.
//
// With the flag enabled and a valid owner session, GET /api/v1/vault/headers
// returns 200 (an empty vault list), not 404.
//
// Only status codes are asserted, never message text.
func TestVaultRoutesInstallationFlagOnClientOverrideOff(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	store := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	h := srv.Handler()

	ownerKey := newAPITestKey(t, "vault-install-on-owner")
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

	authHeaders := func(req *http.Request) {
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
		req.AddCookie(auth.BuildSessionCookie(cookieTok))
	}

	// setVault changes the vault flag with a passkey step-up and asserts 200.
	setVault := func(enabled bool) {
		t.Helper()
		stepBody, _ := json.Marshal(map[string]any{
			"action_type": StepUpActionFeatureFlagVault,
			"payload":     map[string]any{"flag": "vault", "enabled": enabled},
		})
		stepReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/stepup/begin", bytes.NewReader(stepBody))
		authHeaders(stepReq)
		stepReq.Header.Set("Content-Type", "application/json")
		stepRec := httptest.NewRecorder()
		h.ServeHTTP(stepRec, stepReq)
		if stepRec.Code != http.StatusOK {
			t.Fatalf("stepup/begin(feature_flag.vault, %v) = %d: %s", enabled, stepRec.Code, stepRec.Body.String())
		}
		var ch struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(stepRec.Body.Bytes(), &ch); err != nil {
			t.Fatalf("decode stepup challenge: %v", err)
		}
		putBody, _ := json.Marshal(map[string]any{
			"flag":    "vault",
			"enabled": enabled,
			"stepup": auth.ActionStepUpProof{
				StepUpID:  ch.StepUpID,
				Assertion: ownerKey.assert(t, ch.Challenge, rp),
			},
		})
		putReq := httptest.NewRequest(http.MethodPut, "/api/v1/settings/feature-flags", bytes.NewReader(putBody))
		authHeaders(putReq)
		putReq.Header.Set("Content-Type", "application/json")
		putRec := httptest.NewRecorder()
		h.ServeHTTP(putRec, putReq)
		if putRec.Code != http.StatusOK {
			t.Fatalf("PUT /api/v1/settings/feature-flags(vault=%v) = %d: %s", enabled, putRec.Code, putRec.Body.String())
		}
	}

	getVaultFlag := func() bool {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/settings/feature-flags", nil)
		authHeaders(req)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/settings/feature-flags = %d: %s", rec.Code, rec.Body.String())
		}
		var flags FeatureFlags
		if err := json.Unmarshal(rec.Body.Bytes(), &flags); err != nil {
			t.Fatalf("decode feature flags: %v", err)
		}
		return flags.Vault
	}

	vaultHeadersStatus := func() int {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/vault/headers", nil)
		authHeaders(req)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// Installation flag on, client override off: the vault route is reachable.
	setVault(true)
	if got := getVaultFlag(); !got {
		t.Fatalf("GET feature flags vault = %v, want true after Owner enabled it", got)
	}
	if code := vaultHeadersStatus(); code != http.StatusOK {
		t.Fatalf("GET /api/v1/vault/headers = %d with vault enabled and client override off, want 200", code)
	}
}

// TestVaultRoutesInstallationFlagOffClientOverrideOn verifies the reverse: with
// the vault installation flag disabled the vault routes stay 404 even though a
// client may want the vault.
//
// There is no per-client vault override in the codebase; withFeatureFlag reads
// only the installation flag (pgstore.go:392, store.go:1364), so a client-side
// override "on" cannot re-enable the routes while the installation flag is off.
// The installation flag is the master switch and fails closed.
//
// Only status codes are asserted, never message text.
func TestVaultRoutesInstallationFlagOffClientOverrideOn(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	store := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	h := srv.Handler()

	ownerKey := newAPITestKey(t, "vault-install-off-owner")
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

	authHeaders := func(req *http.Request) {
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
		req.AddCookie(auth.BuildSessionCookie(cookieTok))
	}

	// setVault changes the vault flag with a passkey step-up and asserts 200.
	setVault := func(enabled bool) {
		t.Helper()
		stepBody, _ := json.Marshal(map[string]any{
			"action_type": StepUpActionFeatureFlagVault,
			"payload":     map[string]any{"flag": "vault", "enabled": enabled},
		})
		stepReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/stepup/begin", bytes.NewReader(stepBody))
		authHeaders(stepReq)
		stepReq.Header.Set("Content-Type", "application/json")
		stepRec := httptest.NewRecorder()
		h.ServeHTTP(stepRec, stepReq)
		if stepRec.Code != http.StatusOK {
			t.Fatalf("stepup/begin(feature_flag.vault, %v) = %d: %s", enabled, stepRec.Code, stepRec.Body.String())
		}
		var ch struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(stepRec.Body.Bytes(), &ch); err != nil {
			t.Fatalf("decode stepup challenge: %v", err)
		}
		putBody, _ := json.Marshal(map[string]any{
			"flag":    "vault",
			"enabled": enabled,
			"stepup": auth.ActionStepUpProof{
				StepUpID:  ch.StepUpID,
				Assertion: ownerKey.assert(t, ch.Challenge, rp),
			},
		})
		putReq := httptest.NewRequest(http.MethodPut, "/api/v1/settings/feature-flags", bytes.NewReader(putBody))
		authHeaders(putReq)
		putReq.Header.Set("Content-Type", "application/json")
		putRec := httptest.NewRecorder()
		h.ServeHTTP(putRec, putReq)
		if putRec.Code != http.StatusOK {
			t.Fatalf("PUT /api/v1/settings/feature-flags(vault=%v) = %d: %s", enabled, putRec.Code, putRec.Body.String())
		}
	}

	getVaultFlag := func() bool {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/settings/feature-flags", nil)
		authHeaders(req)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/settings/feature-flags = %d: %s", rec.Code, rec.Body.String())
		}
		var flags FeatureFlags
		if err := json.Unmarshal(rec.Body.Bytes(), &flags); err != nil {
			t.Fatalf("decode feature flags: %v", err)
		}
		return flags.Vault
	}

	// The MemStore defaults the vault flag to on for testing, so the Owner
	// explicitly disables it with a passkey step-up (the production default is
	// off via the migration). With the flag off the vault route stays 404 even
	// for an authenticated owner. No client override exists that could turn it
	// on while the installation flag is off.
	setVault(false)
	if got := getVaultFlag(); got {
		t.Fatalf("GET feature flags vault = %v, want false after Owner disabled it", got)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/vault/headers", nil)
	authHeaders(req)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /api/v1/vault/headers = %d with vault disabled, want 404 even if a client override were on", rec.Code)
	}
}
