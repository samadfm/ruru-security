// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// newSettingsAuditSession builds a fresh server and MemStore with an owner
// session. The owner has a registered passkey so action step-up verifies.
// Each test owns its store and auth service so tests are isolated.
func newSettingsAuditSession(t *testing.T) (*Server, *MemStore, *http.Cookie, string, approval.RelyingParty, *apiTestKey) {
	t.Helper()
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
	key := newAPITestKey(t, "settings-audit-secret")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@example.com", "127.0.0.1:4100")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@example.com", "Owner", "", key.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	lID, lCh, err := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4101")
	if err != nil {
		t.Fatalf("BeginPasskeyLogin: %v", err)
	}
	tok, sess, err := authSvc.CompletePasskeyLogin(ctx, lID, owner.Email, "", key.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), "127.0.0.1:4101")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	ck := auth.BuildSessionCookie(tok)
	csrf := auth.CSRFTokenForSession(sess)
	_ = owner
	return srv, store, ck, csrf, rp, key
}

func settingsAuditDoReq(t *testing.T, srv *Server, ck *http.Cookie, csrf string, rp approval.RelyingParty, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-Ruru-Request", "1")
	req.Header.Set(auth.CSRFHeaderName, csrf)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(ck)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func settingsAuditMintStepUp(t *testing.T, srv *Server, ck *http.Cookie, csrf string, rp approval.RelyingParty, key *apiTestKey, action string, payload map[string]any) *auth.ActionStepUpProof {
	t.Helper()
	rec := settingsAuditDoReq(t, srv, ck, csrf, rp, http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
		"action_type": action,
		"payload":     payload,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("stepup begin %s: got %d (%s)", action, rec.Code, rec.Body.String())
	}
	var out struct {
		StepUpID  string `json:"stepup_id"`
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return &auth.ActionStepUpProof{
		StepUpID:  out.StepUpID,
		Assertion: key.assert(t, out.Challenge, rp),
	}
}

// assertSettingsAuditSecretRedacted lists every audit row and fails if the
// secret string appears in any detail value, and fails if none of the wanted
// actions were recorded. This is the regression guard: if a handler starts
// writing a secret (or its audit write is removed) the test fails.
func assertSettingsAuditSecretRedacted(t *testing.T, store *MemStore, secret string, wantActions ...string) {
	t.Helper()
	ctx := context.Background()
	audits, err := store.ListAudit(ctx, AuditQuery{})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	want := map[string]bool{}
	for _, a := range wantActions {
		want[a] = false
	}
	for _, a := range audits {
		for k, v := range a.Details {
			if strings.Contains(v, secret) {
				t.Fatalf("secret leaked into audit action=%s detail=%q: %q", a.Action, k, v)
			}
		}
		if _, ok := want[a.Action]; ok {
			want[a.Action] = true
		}
	}
	for _, a := range wantActions {
		if !want[a] {
			t.Fatalf("no %s audit entry found", a)
		}
	}
}

// TestOIDCSettingsSaveAuditNeverContainsSecret verifies that saving an
// installation OIDC provider with a client secret writes an oidc_provider.save
// audit row whose details never contain the plaintext secret. If the
// AppendAudit call is removed from handleSaveOIDCProvider, or the secret is
// added to audit details, this test fails.
func TestOIDCSettingsSaveAuditNeverContainsSecret(t *testing.T) {
	secret := "super-secret-oidc-client-value-must-not-leak"
	srv, store, ck, csrf, rp, key := newSettingsAuditSession(t)

	payload := map[string]any{
		"scope":                 "installation",
		"preset":                "entra",
		"issuer":                "https://login.microsoftonline.com/common/v2.0",
		"client_app_id":         "msp-client-app-id",
		"scopes":                "openid email profile",
		"allowed_entra_tenants": []string{"11111111-1111-1111-1111-111111111111"},
		"enabled":               true,
		"client_secret":         secret,
	}
	// The step-up target binds the SHA-256 of the secret, never the plaintext.
	stepUpPayload := make(map[string]any, len(payload))
	for k, v := range payload {
		stepUpPayload[k] = v
	}
	if sv, ok := stepUpPayload["client_secret"].(string); ok && strings.TrimSpace(sv) != "" {
		hash := sha256.Sum256([]byte(strings.TrimSpace(sv)))
		stepUpPayload["client_secret_sha256"] = hex.EncodeToString(hash[:])
	}
	delete(stepUpPayload, "client_secret")
	proof := settingsAuditMintStepUp(t, srv, ck, csrf, rp, key, StepUpActionOIDCConfig, stepUpPayload)

	reqBody := map[string]any{}
	for k, v := range payload {
		reqBody[k] = v
	}
	reqBody["stepup"] = proof
	rec := settingsAuditDoReq(t, srv, ck, csrf, rp, http.MethodPut, "/api/v1/settings/oidc", reqBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("save installation OIDC: got %d (%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("PUT response leaked plaintext client_secret")
	}

	assertSettingsAuditSecretRedacted(t, store, secret, "oidc_provider.save")
}

// TestSMTPChangeAuditNeverContainsSecret verifies that saving SMTP settings
// with a password writes an smtp.save audit row whose details never contain
// the plaintext password. If the AppendAudit call is removed from
// handleSaveSMTP, or the password is added to audit details, this test fails.
func TestSMTPChangeAuditNeverContainsSecret(t *testing.T) {
	password := "super-smtp-app-password-must-not-leak"
	srv, store, ck, csrf, rp, key := newSettingsAuditSession(t)

	stepUpPayload := map[string]any{
		"preset":       "microsoft365",
		"host":         "smtp.office365.com",
		"port":         587,
		"tls_mode":     "starttls",
		"username":     "alerts@example.com",
		"from_name":    "Ruru Security",
		"from_address": "alerts@example.com",
	}
	proof := settingsAuditMintStepUp(t, srv, ck, csrf, rp, key, StepUpActionSMTPConfig, stepUpPayload)

	reqBody := map[string]any{}
	for k, v := range stepUpPayload {
		reqBody[k] = v
	}
	reqBody["password"] = password
	reqBody["stepup"] = proof
	rec := settingsAuditDoReq(t, srv, ck, csrf, rp, http.MethodPut, "/api/v1/settings/smtp", reqBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("save SMTP: got %d (%s)", rec.Code, rec.Body.String())
	}

	assertSettingsAuditSecretRedacted(t, store, password, "smtp.save")
}

// TestEmailConnectorCreateAuditNeverContainsSecret verifies that creating an
// email connector with a secret writes an email_connector.create audit row
// whose details never contain the plaintext secret. If the AppendAudit call is
// removed from handleCreateEmailConnector, or the secret is added to audit
// details, this test fails.
func TestEmailConnectorCreateAuditNeverContainsSecret(t *testing.T) {
	secret := "super-connector-secret-must-not-leak"
	srv, store, ck, csrf, rp, key := newSettingsAuditSession(t)

	client, err := store.CreateClient(context.Background(), Client{Name: "Client Alpha"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}

	name := "M365 Alerts"
	stepUpPayload := map[string]any{
		"tenant_id":      client.ID,
		"connector_type": "microsoft365",
		"name":           name,
	}
	proof := settingsAuditMintStepUp(t, srv, ck, csrf, rp, key, StepUpActionEmailConnectorCreate, stepUpPayload)

	reqBody := map[string]any{
		"connector_type": "microsoft365",
		"name":           name,
		"app_id":         "app-123",
		"secret":         secret,
		"config":         map[string]any{},
		"enabled":        true,
		"stepup":         proof,
	}
	rec := settingsAuditDoReq(t, srv, ck, csrf, rp, http.MethodPost, "/api/v1/clients/"+client.ID+"/email-connectors", reqBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create email connector: got %d (%s)", rec.Code, rec.Body.String())
	}

	assertSettingsAuditSecretRedacted(t, store, secret, "email_connector.create")
}
