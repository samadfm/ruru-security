// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// newTestServer creates a test server with MemStore and a test auth service.
func newTestServer(t *testing.T) (*Server, *MemStore, *auth.MemStore) {
	t.Helper()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	mem := NewMemStore()
	s, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           mem,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return s, mem, authStore
}

// TestClientPortalSignInValidation tests that handleClientPortalSignIn
// validates shortName format before querying the database.
func TestClientPortalSignInValidation(t *testing.T) {
	t.Parallel()

	s, mem, _ := newTestServer(t)
	ctx := context.Background()

	// Create a test client with valid short_name
	client := &Client{
		ID:        "11111111-2222-4333-8444-555555555555",
		Name:      "Test Client",
		ShortName: "test-client",
	}
	mem.CreateClientForTest(ctx, client)

	tests := []struct {
		name           string
		shortName      string
		expectStatus   int
		expectClientID string
	}{
		{"valid short_name", "test-client", http.StatusOK, client.ID},
		{"uppercase input", "TEST-CLIENT", http.StatusOK, client.ID},
		{"empty string", "", http.StatusNotFound, ""},
		{"too long", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", http.StatusNotFound, ""}, // 64 chars
		{"starts with hyphen", "-test-client", http.StatusNotFound, ""},
		{"ends with hyphen", "test-client-", http.StatusNotFound, ""},
		{"double hyphen", "test--client", http.StatusNotFound, ""},
		{"special chars", "test@client", http.StatusNotFound, ""},
		{"underscore", "test_client", http.StatusNotFound, ""},
		{"single char", "a", http.StatusNotFound, ""}, // Not found, but valid format
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/c/"+tc.shortName, nil)
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, req)

			if w.Code != tc.expectStatus {
				t.Errorf("expected status %d, got %d: %s", tc.expectStatus, w.Code, w.Body.String())
			}

			if tc.expectStatus == http.StatusOK {
				var resp map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
					t.Fatalf("failed to parse response: %v", err)
				}
				if resp["client_id"] != tc.expectClientID {
					t.Errorf("expected client_id %s, got %v", tc.expectClientID, resp["client_id"])
				}
				if resp["short_name"] != "test-client" {
					t.Errorf("expected short_name in response, got %v", resp["short_name"])
				}
			}
		})
	}
}

// TestClientPortalOIDCCallbackValidation tests that handleClientOIDCCallback
// validates shortName format before querying the database.
func TestClientPortalOIDCCallbackValidation(t *testing.T) {
	t.Parallel()

	s, mem, _ := newTestServer(t)
	ctx := context.Background()

	// Create a test client with valid short_name
	client := &Client{
		ID:        "11111111-2222-4333-8444-555555555555",
		Name:      "Test Client",
		ShortName: "test-client",
	}
	mem.CreateClientForTest(ctx, client)

	tests := []struct {
		name         string
		shortName    string
		expectStatus int
	}{
		// Valid format but missing OIDC params returns 400 (bad request for missing code/state)
		{"valid short_name", "test-client", http.StatusBadRequest},
		// Empty string path is rejected by path middleware before handler (400)
		{"empty string", "", http.StatusBadRequest},
		// Invalid format returns 404 before OIDC param check
		{"too long", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", http.StatusNotFound},
		{"starts with hyphen", "-test-client", http.StatusNotFound},
		{"ends with hyphen", "test-client-", http.StatusNotFound},
		{"double hyphen", "test--client", http.StatusNotFound},
		{"special chars", "test@client", http.StatusNotFound},
		{"underscore", "test_client", http.StatusNotFound},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/c/"+tc.shortName+"/oidc/callback", nil)
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, req)

			if w.Code != tc.expectStatus {
				t.Errorf("expected status %d, got %d: %s", tc.expectStatus, w.Code, w.Body.String())
			}
		})
	}
}

// TestClientPortalSignInReturnsShortName tests that the response includes short_name.
func TestClientPortalSignInReturnsShortName(t *testing.T) {
	t.Parallel()

	s, mem, _ := newTestServer(t)
	ctx := context.Background()

	client := &Client{
		ID:        "11111111-2222-4333-8444-555555555555",
		Name:      "Test Client",
		ShortName: "my-client",
	}
	mem.CreateClientForTest(ctx, client)

	req := httptest.NewRequest(http.MethodGet, "/c/my-client", nil)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}

	if resp["short_name"] != "my-client" {
		t.Errorf("expected short_name 'my-client', got %v", resp["short_name"])
	}
	if resp["client_name"] != "Test Client" {
		t.Errorf("expected client_name 'Test Client', got %v", resp["client_name"])
	}
	if resp["client_id"] != client.ID {
		t.Errorf("expected client_id %s, got %v", client.ID, resp["client_id"])
	}
}

// TestClientPortalSignInWithProviders tests that OIDC providers are returned.
func TestClientPortalSignInWithProviders(t *testing.T) {
	t.Parallel()

	s, mem, _ := newTestServer(t)
	ctx := context.Background()

	client := &Client{
		ID:        "11111111-2222-4333-8444-555555555555",
		Name:      "Test Client",
		ShortName: "test-client",
	}
	mem.CreateClientForTest(ctx, client)

	// Add a client-scoped OIDC provider
	now := time.Now().UTC()
	mem.CreateOIDCProviderForTest(ctx, OIDCProviderSettings{
		ID:              "prov-1",
		Name:            "Test Provider",
		Issuer:          "https://oidc.example.com",
		ClientAppID:     "test-app-id",
		Scope:           "client",
		ClientID:        client.ID,
		Enabled:         true,
		HasClientSecret: true,
		UpdatedAt:       now,
	})

	req := httptest.NewRequest(http.MethodGet, "/c/test-client", nil)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}

	providers, ok := resp["providers"].([]any)
	if !ok {
		t.Fatalf("providers not in response")
	}
	if len(providers) != 1 {
		t.Errorf("expected 1 provider, got %d", len(providers))
	}
	provider := providers[0].(map[string]any)
	if provider["name"] != "Test Provider" {
		t.Errorf("expected provider name 'Test Provider', got %v", provider["name"])
	}
}
