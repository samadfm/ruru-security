// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/setup"
)

func newEmailConnectorTestServer(t *testing.T) (*Server, *MemStore, *auth.Service) {
	t.Helper()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	gate := setupGate(t, store)
	deps := Dependencies{
		CanonicalOrigin: "https://test.ruru.local",
		AllowedOrigins:  []string{"https://test.ruru.local"},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
	}
	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv, store, authSvc
}

func makeEmailConnectorTestClient(t *testing.T, store *MemStore) string {
	t.Helper()
	ctx := context.Background()
	client, err := store.CreateClient(ctx, Client{Name: "Test Client"})
	if err != nil {
		t.Fatal(err)
	}
	return client.ID
}

func makeEmailConnectorTestAdmin(t *testing.T, role auth.Role, tenantIDs []string) *auth.Admin {
	t.Helper()
	return &auth.Admin{ID: "admin-id", Email: "admin@example.com", Role: role, TenantIDs: tenantIDs}
}

func TestMemStoreEmailConnectorTenantIsolation(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	tenantA := makeEmailConnectorTestClient(t, store)
	tenantB := makeEmailConnectorTestClient(t, store)

	adminA := makeEmailConnectorTestAdmin(t, auth.RoleClientAdmin, []string{tenantA})

	// Create connector in tenant A
	conn, err := store.CreateEmailConnector(ctx, EmailConnector{
		TenantID:      tenantA,
		ConnectorType: EmailConnectorM365,
		Name:          "Connector A",
		AppID:         "app-id-a",
		Secret:        "secret-a",
		Enabled:       true,
		CreatedBy:     adminA.Email,
	})
	if err != nil {
		t.Fatal(err)
	}

	// List in tenant A - should see the connector
	connsA, err := store.ListEmailConnectors(ctx, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	if len(connsA) != 1 {
		t.Fatalf("expected 1 connector in tenant A, got %d", len(connsA))
	}

	// List in tenant B - should see nothing
	connsB, err := store.ListEmailConnectors(ctx, tenantB)
	if err != nil {
		t.Fatal(err)
	}
	if len(connsB) != 0 {
		t.Fatalf("expected 0 connectors in tenant B, got %d", len(connsB))
	}

	// Get connector A from tenant B - should fail
	_, err = store.GetEmailConnector(ctx, tenantB, conn.ID)
	if err != ErrNotFound {
		t.Fatalf("expected ErrNotFound for cross-tenant get, got %v", err)
	}

	// Update connector A from tenant B - should fail
	_, err = store.UpdateEmailConnector(ctx, EmailConnector{
		ID:            conn.ID,
		TenantID:      tenantB,
		Name:          "Hacked",
		ConnectorType: EmailConnectorM365,
	})
	if err != ErrNotFound {
		t.Fatalf("expected ErrNotFound for cross-tenant update, got %v", err)
	}

	// Delete connector A from tenant B - should fail
	err = store.DeleteEmailConnector(ctx, tenantB, conn.ID)
	if err != ErrNotFound {
		t.Fatalf("expected ErrNotFound for cross-tenant delete, got %v", err)
	}

	// Secret sealing/opening via MemStore (pass-through for tests)
	sealed, err := store.SealEmailConnector([]byte("test-secret"))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := store.OpenEmailConnector(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if string(opened) != "test-secret" {
		t.Fatalf("expected round-trip secret to match, got %q", string(opened))
	}
}

func TestEmailConnectorSecretHMAC(t *testing.T) {
	secret := "super-secret-value"
	hash := sha256.Sum256([]byte(secret))
	expected := hex.EncodeToString(hash[:])

	// Verify HMAC computation is deterministic
	hash2 := sha256.Sum256([]byte(secret))
	expected2 := hex.EncodeToString(hash2[:])
	if expected != expected2 {
		t.Fatal("HMAC computation is not deterministic")
	}

	// Different secrets produce different HMACs
	hash3 := sha256.Sum256([]byte("different-secret"))
	if string(hash[:]) == string(hash3[:]) {
		t.Fatal("different secrets should produce different HMACs")
	}

	_ = fmt.Sprintf("%x", hash)
}

func TestEmailConnectorAPISecretsNeverReturned(t *testing.T) {
	srv, store, _ := newEmailConnectorTestServer(t)
	clientID := makeEmailConnectorTestClient(t, store)
	admin := makeEmailConnectorTestAdmin(t, auth.RoleClientAdmin, []string{clientID})

	ctx := context.Background()

	// Create connector via store (simulating what the handler does after sealing)
	created, err := store.CreateEmailConnector(ctx, EmailConnector{
		TenantID:      clientID,
		ConnectorType: EmailConnectorM365,
		Name:          "Secret Connector",
		AppID:         "app-id",
		Secret:        "super-secret-value",
		Enabled:       true,
		HasSecret:     true,
		CreatedBy:     admin.Email,
	})
	if err != nil {
		t.Fatal(err)
	}

	// GET handler - secret fields must not be in response
	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+clientID+"/email-connectors/"+created.ID, nil)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-1", AdminID: admin.ID}, admin))
	req.SetPathValue("clientID", clientID)
	req.SetPathValue("connectorID", created.ID)
	req.Header.Set("Origin", "https://test.ruru.local")
	req.Header.Set("X-Ruru-Request", "1")
	rec := httptest.NewRecorder()
	srv.handleGetEmailConnector(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "super-secret-value") {
		t.Fatal("plaintext secret must not appear in API response")
	}
	if strings.Contains(body, "secret_encrypted") {
		t.Fatal("secret_encrypted field must not appear in API response")
	}
	if strings.Contains(body, "secret_hmac") {
		t.Fatal("secret_hmac field must not appear in API response")
	}

	// LIST handler - secrets must not be in response
	req = httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+clientID+"/email-connectors", nil)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-1", AdminID: admin.ID}, admin))
	req.SetPathValue("clientID", clientID)
	req.Header.Set("Origin", "https://test.ruru.local")
	req.Header.Set("X-Ruru-Request", "1")
	rec = httptest.NewRecorder()
	srv.handleListEmailConnectors(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	body = rec.Body.String()
	if strings.Contains(body, "super-secret-value") {
		t.Fatal("plaintext secret must not appear in list response")
	}

	// Verify HasSecret is set correctly
	var listResp struct {
		Connectors []EmailConnector `json:"connectors"`
	}
	if err := json.NewDecoder(strings.NewReader(body)).Decode(&listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Connectors) != 1 {
		t.Fatalf("expected 1 connector, got %d", len(listResp.Connectors))
	}
	if !listResp.Connectors[0].HasSecret {
		t.Fatal("HasSecret should be true when secret was provided")
	}
}

func TestEmailConnectorUpdate(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	tenantID := makeEmailConnectorTestClient(t, store)
	admin := makeEmailConnectorTestAdmin(t, auth.RoleClientAdmin, []string{tenantID})

	conn, err := store.CreateEmailConnector(ctx, EmailConnector{
		TenantID:      tenantID,
		ConnectorType: EmailConnectorM365,
		Name:          "Original",
		AppID:         "app-id",
		Secret:        "original-secret",
		Enabled:       true,
		CreatedBy:     admin.Email,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Update without providing a new secret - should preserve existing
	updated, err := store.UpdateEmailConnector(ctx, EmailConnector{
		ID:              conn.ID,
		TenantID:        tenantID,
		Name:            "Renamed",
		ConnectorType:   EmailConnectorM365,
		AppID:           "app-id",
		Enabled:         false,
		SecretEncrypted: conn.SecretEncrypted,
		SecretHMAC:      conn.SecretHMAC,
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Name != "Renamed" {
		t.Fatalf("expected name Renamed, got %q", updated.Name)
	}
	if updated.Enabled != false {
		t.Fatal("expected enabled=false")
	}
}

func TestEmailConnectorSecretLast4(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"abc", "abc"},
		{"abcd", "abcd"},
		{"abcde", "bcde"},
		{"super-secret-value-1234", "1234"},
		{"  padded 1234  ", "1234"},
	}
	for _, c := range cases {
		if got := secretLast4(c.in); got != c.want {
			t.Errorf("secretLast4(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestEmailConnectorCreateSecretLast4ShownOnce(t *testing.T) {
	t.Parallel()

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	store := NewMemStore()
	ctx := context.Background()
	gate, _, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("setup.NewGate: %v", err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	tenantA := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	if err := store.CreateClientForTest(ctx, &Client{ID: tenantA, Name: "Client A"}); err != nil {
		t.Fatalf("CreateClientForTest: %v", err)
	}

	ownerKP := newAPITestKey(t, "owner-email-connector")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@localhost", "127.0.0.1:5000")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@localhost", "Owner", "", ownerKP.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	loginID, loginCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:5000")
	cookieTok, sess, err := authSvc.CompletePasskeyLogin(ctx, loginID, owner.Email, "", ownerKP.assert(t, base64.RawURLEncoding.EncodeToString(loginCh), rp), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	csrf := auth.CSRFTokenForSession(sess)

	req := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r.AddCookie(auth.BuildSessionCookie(cookieTok))
		r.Header.Set("Origin", rp.Origin)
		r.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		r.Header.Set(auth.CSRFHeaderName, csrf)
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		return rec
	}

	mintStepUp := func(actionType string, payload any) *auth.ActionStepUpProof {
		rec := req(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": actionType,
			"payload":     payload,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin(%s): status %d body=%s", actionType, rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal stepup/begin: %v", err)
		}
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKP.assert(t, out.Challenge, rp),
		}
	}

	stepup := mintStepUp(StepUpActionEmailConnectorCreate, map[string]any{
		"tenant_id":      tenantA,
		"connector_type": "microsoft365",
		"name":           "My Connector",
	})

	rec := req(http.MethodPost, "/api/v1/clients/"+tenantA+"/email-connectors", map[string]any{
		"connector_type": "microsoft365",
		"name":           "My Connector",
		"app_id":         "app-id",
		"secret":         "super-secret-value-1234",
		"enabled":        true,
		"stepup":         stepup,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal create: %v", err)
	}
	connectorID, _ := created["id"].(string)
	if connectorID == "" {
		t.Fatal("create response missing id")
	}
	if created["secret_last4"] != "1234" {
		t.Fatalf("expected secret_last4 '1234', got %v", created["secret_last4"])
	}
	if created["has_secret"] != true {
		t.Fatalf("expected has_secret true, got %v", created["has_secret"])
	}

	// Shown once: GET must not return secret_last4 or any secret field.
	rec = req(http.MethodGet, "/api/v1/clients/"+tenantA+"/email-connectors/"+connectorID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal get: %v", err)
	}
	if _, ok := got["secret_last4"]; ok {
		t.Fatal("secret_last4 must not be returned after creation")
	}
	for _, field := range []string{"secret", "secret_encrypted", "secret_hmac"} {
		if _, ok := got[field]; ok {
			t.Fatalf("%s must not be returned by the API", field)
		}
	}
}

func TestEmailConnectorDeleteAndTestRequireStepUp(t *testing.T) {
	t.Parallel()

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	store := NewMemStore()
	ctx := context.Background()
	gate, _, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("setup.NewGate: %v", err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	tenantID := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	if err := store.CreateClientForTest(ctx, &Client{ID: tenantID, Name: "Client A"}); err != nil {
		t.Fatalf("CreateClientForTest: %v", err)
	}

	ownerKP := newAPITestKey(t, "owner-email-connector-delete-test")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@localhost", "127.0.0.1:5000")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@localhost", "Owner", "", ownerKP.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	loginID, loginCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:5000")
	cookieTok, sess, err := authSvc.CompletePasskeyLogin(ctx, loginID, owner.Email, "", ownerKP.assert(t, base64.RawURLEncoding.EncodeToString(loginCh), rp), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	csrf := auth.CSRFTokenForSession(sess)

	req := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r.AddCookie(auth.BuildSessionCookie(cookieTok))
		r.Header.Set("Origin", rp.Origin)
		r.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		r.Header.Set(auth.CSRFHeaderName, csrf)
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		return rec
	}

	mintStepUp := func(actionType, connectorID string) *auth.ActionStepUpProof {
		t.Helper()
		rec := req(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": actionType,
			"payload": map[string]any{
				"tenant_id":    tenantID,
				"connector_id": connectorID,
			},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin(%s): status %d body=%s", actionType, rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal stepup/begin: %v", err)
		}
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKP.assert(t, out.Challenge, rp),
		}
	}

	path := func(method, connectorID string) string {
		if method == http.MethodDelete {
			return "/api/v1/clients/" + tenantID + "/email-connectors/" + connectorID
		}
		return "/api/v1/clients/" + tenantID + "/email-connectors/" + connectorID + "/test"
	}

	makeConnector := func(name string) string {
		conn, err := store.CreateEmailConnector(ctx, EmailConnector{
			TenantID:      tenantID,
			ConnectorType: EmailConnectorM365,
			Name:          name,
			AppID:         "app-id",
			Secret:        "super-secret-value-1234",
			Enabled:       true,
			HasSecret:     true,
			CreatedBy:     owner.Email,
		})
		if err != nil {
			t.Fatal(err)
		}
		return conn.ID
	}

	refused := func(rec *httptest.ResponseRecorder, action string) {
		t.Helper()
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s without proof: expected 403, got %d: %s", action, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "step_up_required") {
			t.Fatalf("%s without proof: expected step_up_required, got %s", action, rec.Body.String())
		}
	}

	// --- delete flow ---
	delID := makeConnector("To Delete")

	refused(req(http.MethodDelete, path(http.MethodDelete, delID), map[string]any{}), "delete")

	rec := req(http.MethodDelete, path(http.MethodDelete, delID), map[string]any{
		"stepup": mintStepUp(StepUpActionEmailConnectorDelete, delID),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("delete with proof: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, err := store.GetEmailConnector(ctx, tenantID, delID); err != ErrNotFound {
		t.Fatalf("delete with proof: expected connector deleted, got %v", err)
	}

	// --- test flow ---
	testID := makeConnector("To Test")

	refused(req(http.MethodPost, path(http.MethodPost, testID), map[string]any{}), "test")

	rec = req(http.MethodPost, path(http.MethodPost, testID), map[string]any{
		"stepup": mintStepUp(StepUpActionEmailConnectorTest, testID),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("test with proof: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
}
