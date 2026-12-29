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

// TestFeatureFlagVaultReadPath verifies the feature flag read path: the Owner
// sets the vault flag over PUT /api/v1/settings/feature-flags (passkey step-up
// required), GET /api/v1/settings/feature-flags returns vault matching what the
// Owner set, and a vault route (GET /api/v1/vault/headers) is reachable (not 404)
// only while the flag is enabled.
//
// The vault routes are wrapped with withFeatureFlag(FeatureFlagVault) at route
// registration time (router.go:589), which returns 404 while the flag is disabled.
// If the flag is not persisted or not read by the middleware, the vault route
// stays 404 after the Owner enables it, or stays reachable after the Owner
// disables it — both are caught here.
//
// Only status codes and the vault flag value are asserted, never message text.
func TestFeatureFlagVaultReadPath(t *testing.T) {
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

	// Installation owner.
	ownerKey := newAPITestKey(t, "ff-vault-owner")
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

	// getVaultFlag returns the vault flag from GET /api/v1/settings/feature-flags.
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

	// vaultHeadersStatus returns the status of GET /api/v1/vault/headers.
	vaultHeadersStatus := func() int {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/vault/headers", nil)
		authHeaders(req)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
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

	// Disabled first: vault reads false and the vault route is 404.
	setVault(false)
	if got := getVaultFlag(); got {
		t.Fatalf("GET feature flags vault = %v, want false after Owner disabled it", got)
	}
	if code := vaultHeadersStatus(); code != http.StatusNotFound {
		t.Fatalf("GET /api/v1/vault/headers = %d with vault disabled, want 404", code)
	}

	// Enabled: vault reads true and the vault route is reachable (not 404).
	setVault(true)
	if got := getVaultFlag(); !got {
		t.Fatalf("GET feature flags vault = %v, want true after Owner enabled it", got)
	}
	if code := vaultHeadersStatus(); code == http.StatusNotFound {
		t.Fatalf("GET /api/v1/vault/headers = 404 with vault enabled, want not 404")
	}
}
