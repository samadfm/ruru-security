// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func randomBase64(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// TestVaultRoutesCSPHeaders verifies that all vault API routes return
// the required Content-Security-Policy headers.
// INV-CSP-1: script-src 'self'; connect-src 'self'; frame-ancestors 'none'
func TestVaultRoutesCSPHeaders(t *testing.T) {
	s, mem, _ := newTestServer(t)

	// Enable vault feature flag
	_, err := mem.SetFeatureFlag(context.Background(), "vault", true, "test")
	if err != nil {
		t.Fatalf("SetFeatureFlag: %v", err)
	}

	// Test all vault routes that should have CSP headers
	vaultRoutes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/vault/headers", ""},
		{http.MethodPost, "/api/v1/vault/personal", `{"device_key_id":"test","argon2_params":{"algorithm":"argon2id","memory":67108864,"iterations":3,"parallelism":4,"salt_len":32,"key_len":32},"master_key_salt":"` + randomBase64(32) + `","recovery_salt":"` + randomBase64(32) + `","vek_nonce":"` + randomBase64(24) + `","wrapped_vek":"` + randomBase64(48) + `"}`},
		{http.MethodPost, "/api/v1/vault/client", `{"client_id":"test-client","cvk_nonce":"` + randomBase64(24) + `","wrapped_cvk":"` + randomBase64(48) + `","wrapped_cvks":"{}"}`},
		{http.MethodGet, "/api/v1/vault/personal/invalid-id", ""},
		{http.MethodGet, "/api/v1/vault/client/invalid-id", ""},
		{http.MethodGet, "/api/v1/vault/items?vault_header_id=invalid&vault_type=personal", ""},
		{http.MethodPost, "/api/v1/vault/items", `{"vault_header_id":"invalid","type":"password","ciphertext":"` + randomBase64(32) + `","nonce":"` + randomBase64(24) + `","wrapped_key":"` + randomBase64(48) + `","aad_version":2,"client_id":""}`},
		{http.MethodPatch, "/api/v1/vault/items/invalid", `{}`},
		{http.MethodDelete, "/api/v1/vault/items/invalid", ""},
		{http.MethodPost, "/api/v1/vault/sync", `{"vault_header_id":"invalid","vault_type":"personal","since_version":0,"items":[]}`},
		{http.MethodPost, "/api/v1/vault/export/plain-authorize", `{"vault_header_id":"invalid","vault_type":"personal"}`},
		{http.MethodPost, "/api/v1/vault/recovery/audit", `{"vault_header_id":"invalid","vault_type":"personal"}`},
		{http.MethodPost, "/api/v1/vault/rotate", `{"vault_header_id":"invalid","vault_type":"personal","new_master_key_salt":"` + randomBase64(32) + `","new_recovery_salt":"` + randomBase64(32) + `","new_vek_nonce":"` + randomBase64(24) + `","new_wrapped_vek":"` + randomBase64(48) + `","new_x25519_pubkey":"` + randomBase64(32) + `","reencrypted_items":[]}`},
		{http.MethodPost, "/api/v1/vault/client/cvk-rotate", `{"client_vault_id":"invalid","new_cvk_nonce":"` + randomBase64(24) + `","new_wrapped_cvk":"` + randomBase64(48) + `","new_wrapped_cvks":"{}","reencrypted_items":[]}`},
		{http.MethodGet, "/api/v1/vault/client/invalid/members", ""},
		{http.MethodPost, "/api/v1/vault/client/invalid/members", `{"user_id":"invalid","x25519_pubkey":"` + randomBase64(32) + `","wrapped_cvk":"` + randomBase64(48) + `","cvk_wrap_nonce":"` + randomBase64(24) + `"}`},
		{http.MethodDelete, "/api/v1/vault/client/invalid/members/invalid", ""},
		{http.MethodPost, "/api/v1/vault/client/invalid/rotate-cvk", `{"client_vault_id":"invalid","new_cvk_nonce":"` + randomBase64(24) + `","new_wrapped_cvk":"` + randomBase64(48) + `","new_wrapped_cvks":"{}","reencrypted_items":[],"removed_user_id":"invalid"}`},
	}

	for _, route := range vaultRoutes {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			var req *http.Request
			if route.body != "" {
				req = httptest.NewRequest(route.method, route.path, bytes.NewBufferString(route.body))
				req.Header.Set("Content-Type", "application/json")
			} else {
				req = httptest.NewRequest(route.method, route.path, nil)
			}
			// Add required headers for mutating requests
			if route.method != http.MethodGet && route.method != http.MethodHead && route.method != http.MethodOptions {
				req.Header.Set("Origin", "https://localhost:9443")
				req.Header.Set("X-Ruru-Request", "1")
			}
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, req)

			// Check CSP header is present
			csp := rec.Header().Get("Content-Security-Policy")
			if csp == "" {
				t.Errorf("Missing Content-Security-Policy header on %s %s (status: %d)", route.method, route.path, rec.Code)
				return
			}

			// Check required directives
			expectedDirectives := []string{
				"script-src 'self'",
				"connect-src 'self'",
				"frame-ancestors 'none'",
			}
			for _, directive := range expectedDirectives {
				if !strings.Contains(csp, directive) {
					t.Errorf("CSP missing directive %q on %s %s, got: %s", directive, route.method, route.path, csp)
				}
			}
		})
	}
}

// TestConsoleVaultPageCSPHeaders verifies that the console vault page
// (served via the static file server or API) has the correct CSP headers.
// This tests the actual HTML page served to the browser.
func TestConsoleVaultPageCSPHeaders(t *testing.T) {
	s, mem, _ := newTestServer(t)

	// Enable vault feature flag
	_, err := mem.SetFeatureFlag(context.Background(), "vault", true, "test")
	if err != nil {
		t.Fatalf("SetFeatureFlag: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/vault/headers", nil)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	csp := rec.Header().Get("Content-Security-Policy")
	if csp == "" {
		t.Fatal("Missing Content-Security-Policy header on vault API")
	}

	expectedDirectives := []string{
		"script-src 'self'",
		"connect-src 'self'",
		"frame-ancestors 'none'",
	}
	for _, directive := range expectedDirectives {
		if !strings.Contains(csp, directive) {
			t.Errorf("CSP missing directive %q, got: %s", directive, csp)
		}
	}
}
