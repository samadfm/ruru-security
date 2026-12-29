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

// TestB016FetchMetadataExemptsOnlyExactOIDCCallback proves that ONLY exact
// GET /api/v1/auth/oidc/callback top-level document navigations pass Fetch
// Metadata cross-site checks, while subresource fetches, POSTs, and every
// other /api/v1/auth/* and /api/v1/settings/* route stay strictly blocked (403).
func TestB016FetchMetadataExemptsOnlyExactOIDCCallback(t *testing.T) {
	t.Parallel()

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           NewMemStore(),
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// 1. Exact GET /api/v1/auth/oidc/callback cross-site top-level navigation -> allowed through Fetch Metadata.
	cbReq := httptest.NewRequest(http.MethodGet, auth.OIDCCallbackPath+"?state=abc&code=def", nil)
	cbReq.Header.Set("Sec-Fetch-Site", "cross-site")
	cbReq.Header.Set("Sec-Fetch-Mode", "navigate")
	cbReq.Header.Set("Sec-Fetch-Dest", "document")
	cbRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cbRec, cbReq)
	if cbRec.Code == http.StatusForbidden {
		t.Fatalf("GET %s top-level cross-site nav was blocked with 403 (%s)", auth.OIDCCallbackPath, cbRec.Body.String())
	}
	if cbRec.Code != http.StatusBadRequest {
		t.Fatalf("GET %s expected 400 (reached callback handler), got %d (%s)", auth.OIDCCallbackPath, cbRec.Code, cbRec.Body.String())
	}

	// 2. Non-navigation cross-site fetch to callback MUST still be blocked (403).
	subReq := httptest.NewRequest(http.MethodGet, auth.OIDCCallbackPath+"?state=abc&code=def", nil)
	subReq.Header.Set("Sec-Fetch-Site", "cross-site")
	subReq.Header.Set("Sec-Fetch-Mode", "cors")
	subReq.Header.Set("Sec-Fetch-Dest", "empty")
	subRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(subRec, subReq)
	if subRec.Code != http.StatusForbidden {
		t.Fatalf("cross-site cors GET callback got %d, want 403", subRec.Code)
	}

	// 3. POST to callback and every other /api/v1/auth/* or /api/v1/settings/* route MUST stay blocked (403).
	blocked := []struct {
		name   string
		method string
		path   string
	}{
		{"POST oidc callback", http.MethodPost, auth.OIDCCallbackPath},
		{"GET oidc callback extra segment", http.MethodGet, auth.OIDCCallbackPath + "/extra"},
		{"GET auth/me cross-site nav", http.MethodGet, "/api/v1/auth/me"},
		{"POST auth/login/begin", http.MethodPost, "/api/v1/auth/login/begin"},
		{"POST auth/login/password-totp", http.MethodPost, "/api/v1/auth/login/password-totp"},
		{"POST auth/mfa/totp/confirm", http.MethodPost, "/api/v1/auth/mfa/totp/confirm"},
		{"GET settings/oidc cross-site nav", http.MethodGet, "/api/v1/settings/oidc"},
	}
	for _, tc := range blocked {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.Header.Set("Sec-Fetch-Mode", "navigate")
		req.Header.Set("Sec-Fetch-Dest", "document")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s (%s %s): got %d, want 403 (%s)", tc.name, tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

// TestB016OIDCSettingsPersistenceRBACAndIsolation proves B-016 end to end:
//   - Installation & per-Client OIDC settings persist via Store with step-up.
//   - Client secrets are write-only, never returned in GET/PUT responses, and
//     preserved when omitted on subsequent updates.
//   - Entra multi-tenant issuers without explicit allowed_entra_tenants fail.
//   - Client A admin sees/edits ONLY Client A (never installation or Client B).
//   - Client A viewer can read Client A config but cannot mutate or delete it.
func TestB016OIDCSettingsPersistenceRBACAndIsolation(t *testing.T) {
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

	clientA, err := store.CreateClient(ctx, Client{Name: "Client Alpha"})
	if err != nil {
		t.Fatalf("CreateClient A: %v", err)
	}
	clientB, err := store.CreateClient(ctx, Client{Name: "Client Beta"})
	if err != nil {
		t.Fatalf("CreateClient B: %v", err)
	}

	// Register Owner, Client A Admin, and Client A Viewer.
	ownerKey := newAPITestKey(t, "b016-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4100")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	loginAs := func(email string, key *apiTestKey) (*http.Cookie, string) {
		t.Helper()
		lID, lCh, err := authSvc.BeginPasskeyLogin(ctx, email, "127.0.0.1:4101")
		if err != nil {
			t.Fatalf("BeginPasskeyLogin(%s): %v", email, err)
		}
		tok, sess, err := authSvc.CompletePasskeyLogin(ctx, lID, email, "", key.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), "127.0.0.1:4101")
		if err != nil {
			t.Fatalf("CompletePasskeyLogin(%s): %v", email, err)
		}
		return auth.BuildSessionCookie(tok), auth.CSRFTokenForSession(sess)
	}
	ownerCookie, ownerCSRF := loginAs(owner.Email, ownerKey)

	inviteAndLogin := func(email, name string, role auth.Role, tenants []string, keyLabel string) (*apiTestKey, *http.Cookie, string) {
		t.Helper()
		invTok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, role, tenants)
		if err != nil {
			t.Fatalf("CreateInvite(%s): %v", email, err)
		}
		key := newAPITestKey(t, keyLabel)
		rID, rCh, _ := authSvc.BeginPasskeyRegistration(ctx, email, "127.0.0.1:4102")
		if _, err := authSvc.AcceptInvite(ctx, rID, invTok, name, "", key.register(t, base64.RawURLEncoding.EncodeToString(rCh), rp)); err != nil {
			t.Fatalf("AcceptInvite(%s): %v", email, err)
		}
		ck, csrf := loginAs(email, key)
		return key, ck, csrf
	}
	clientAdminKey, clientAdminCookie, clientAdminCSRF := inviteAndLogin("ca@alpha.nz", "Alpha Admin", auth.RoleClientAdmin, []string{clientA.ID}, "b016-ca")
	_, viewerCookie, viewerCSRF := inviteAndLogin("view@alpha.nz", "Alpha Viewer", auth.RoleViewer, []string{clientA.ID}, "b016-view")

	doReq := func(ck *http.Cookie, csrf, method, path string, body any) *httptest.ResponseRecorder {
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
	mintStepUp := func(ck *http.Cookie, csrf string, key *apiTestKey, action string, payload map[string]any) *auth.ActionStepUpProof {
		t.Helper()
		// For OIDCConfig action, add client_secret_sha256 to payload for step-up binding
		// and remove client_secret (not part of step-up target)
		stepUpPayload := make(map[string]any, len(payload))
		for k, v := range payload {
			stepUpPayload[k] = v
		}
		if action == StepUpActionOIDCConfig {
			if secret, ok := stepUpPayload["client_secret"].(string); ok && secret != "" {
				hash := sha256.Sum256([]byte(strings.TrimSpace(secret)))
				stepUpPayload["client_secret_sha256"] = hex.EncodeToString(hash[:])
			}
			// Remove client_secret from step-up payload (not part of step-up target)
			delete(stepUpPayload, "client_secret")
		}
		rec := doReq(ck, csrf, http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": action,
			"payload":     stepUpPayload,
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

	// 1. Entra multi-tenant issuer without allowed_entra_tenants MUST be rejected (400).
	badEntra := map[string]any{
		"scope":         "installation",
		"preset":        "entra",
		"name":          "Entra Multi",
		"issuer":        "https://login.microsoftonline.com/common/v2.0",
		"client_app_id": "app-123",
	}
	if rec := doReq(ownerCookie, ownerCSRF, http.MethodPut, "/api/v1/settings/oidc", badEntra); rec.Code != http.StatusBadRequest {
		t.Fatalf("multi-tenant Entra without allowed_entra_tenants: got %d, want 400", rec.Code)
	}

	// 2. Owner saves Installation OIDC with a secret -> secret is never echoed back, has_client_secret=true.
	secretVal := "super-secret-oidc-value-never-return"
	enabledTrue := true
	instPayload := map[string]any{
		"scope":                 "installation",
		"preset":                "entra",
		"name":                  "MSP Entra ID",
		"issuer":                "https://login.microsoftonline.com/common/v2.0",
		"client_app_id":         "msp-client-app-id",
		"scopes":                "openid email profile",
		"allowed_entra_tenants": []string{"11111111-1111-1111-1111-111111111111"},
		"enabled":               enabledTrue,
		"client_secret":         secretVal,
	}
	instProof := mintStepUp(ownerCookie, ownerCSRF, ownerKey, StepUpActionOIDCConfig, instPayload)
	instReq := map[string]any{}
	for k, v := range instPayload {
		instReq[k] = v
	}
	instReq["stepup"] = instProof

	saveRec := doReq(ownerCookie, ownerCSRF, http.MethodPut, "/api/v1/settings/oidc", instReq)
	if saveRec.Code != http.StatusOK {
		t.Fatalf("save installation OIDC: got %d (%s)", saveRec.Code, saveRec.Body.String())
	}
	if strings.Contains(saveRec.Body.String(), secretVal) {
		t.Fatalf("PUT response leaked plaintext client_secret!")
	}
	var savedInst OIDCProviderSettings
	_ = json.Unmarshal(saveRec.Body.Bytes(), &savedInst)
	if !savedInst.Configured || !savedInst.HasClientSecret || savedInst.Scope != "installation" {
		t.Fatalf("unexpected saved installation OIDC: %+v", savedInst)
	}

	// Re-saving without client_secret preserves has_client_secret=true.
	instPayload["name"] = "MSP Entra Updated"
	instProof2 := mintStepUp(ownerCookie, ownerCSRF, ownerKey, StepUpActionOIDCConfig, instPayload)
	instReq2 := map[string]any{}
	for k, v := range instPayload {
		instReq2[k] = v
	}
	instReq2["stepup"] = instProof2
	saveRec2 := doReq(ownerCookie, ownerCSRF, http.MethodPut, "/api/v1/settings/oidc", instReq2)
	if saveRec2.Code != http.StatusOK {
		t.Fatalf("update installation OIDC without secret: got %d (%s)", saveRec2.Code, saveRec2.Body.String())
	}
	var savedInst2 OIDCProviderSettings
	_ = json.Unmarshal(saveRec2.Body.Bytes(), &savedInst2)
	if !savedInst2.HasClientSecret || savedInst2.Name != "MSP Entra Updated" {
		t.Fatalf("expected preserved client secret after update: %+v", savedInst2)
	}

	// 3. Owner configures per-Client OIDC for Client A and Client B.
	saveClientOIDC := func(ck *http.Cookie, csrf string, key *apiTestKey, clientID, name, hd string) {
		t.Helper()
		payload := map[string]any{
			"scope":              "client",
			"client_id":          clientID,
			"preset":             "google",
			"name":               name,
			"issuer":             "https://accounts.google.com",
			"client_app_id":      "google-app-" + clientID[:8],
			"required_google_hd": hd,
			"enabled":            true,
		}
		proof := mintStepUp(ck, csrf, key, StepUpActionOIDCConfig, payload)
		body := map[string]any{"stepup": proof}
		for k, v := range payload {
			body[k] = v
		}
		rec := doReq(ck, csrf, http.MethodPut, "/api/v1/settings/oidc", body)
		if rec.Code != http.StatusOK {
			t.Fatalf("save client OIDC (%s): got %d (%s)", clientID, rec.Code, rec.Body.String())
		}
	}
	saveClientOIDC(ownerCookie, ownerCSRF, ownerKey, clientA.ID, "Alpha Google SSO", "alpha.nz")
	saveClientOIDC(ownerCookie, ownerCSRF, ownerKey, clientB.ID, "Beta Google SSO", "beta.nz")

	// 4. Owner GET sees callback_url, installation, and both Clients (never leaking secret).
	ownerGet := doReq(ownerCookie, ownerCSRF, http.MethodGet, "/api/v1/settings/oidc", nil)
	if ownerGet.Code != http.StatusOK {
		t.Fatalf("owner GET /api/v1/settings/oidc: got %d (%s)", ownerGet.Code, ownerGet.Body.String())
	}
	if strings.Contains(ownerGet.Body.String(), secretVal) {
		t.Fatalf("GET response leaked plaintext client_secret!")
	}
	var ownerView struct {
		CallbackURL           string                 `json:"callback_url"`
		CanManageInstallation bool                   `json:"can_manage_installation"`
		Installation          *OIDCProviderSettings  `json:"installation"`
		Clients               []OIDCProviderSettings `json:"clients"`
	}
	_ = json.Unmarshal(ownerGet.Body.Bytes(), &ownerView)
	if ownerView.CallbackURL != rp.Origin+auth.OIDCCallbackPath || !ownerView.CanManageInstallation || ownerView.Installation == nil || len(ownerView.Clients) != 2 {
		t.Fatalf("unexpected owner OIDC view: %+v", ownerView)
	}

	// 5. Client A Admin GET sees ONLY Client A (no installation, no Client B).
	caGet := doReq(clientAdminCookie, clientAdminCSRF, http.MethodGet, "/api/v1/settings/oidc", nil)
	if caGet.Code != http.StatusOK {
		t.Fatalf("client admin GET /api/v1/settings/oidc: got %d", caGet.Code)
	}
	var caView struct {
		CanManageInstallation bool                   `json:"can_manage_installation"`
		Installation          *OIDCProviderSettings  `json:"installation"`
		Clients               []OIDCProviderSettings `json:"clients"`
	}
	_ = json.Unmarshal(caGet.Body.Bytes(), &caView)
	if caView.CanManageInstallation || caView.Installation != nil || len(caView.Clients) != 1 || caView.Clients[0].ClientID != clientA.ID {
		t.Fatalf("tenant isolation breach for Client A admin: %+v", caView)
	}

	// 6. Client A Admin CANNOT modify installation or Client B OIDC (403).
	if rec := doReq(clientAdminCookie, clientAdminCSRF, http.MethodPut, "/api/v1/settings/oidc", map[string]any{
		"scope": "installation", "issuer": "https://accounts.google.com", "client_app_id": "evil",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("client admin PUT installation OIDC: got %d, want 403", rec.Code)
	}
	if rec := doReq(clientAdminCookie, clientAdminCSRF, http.MethodPut, "/api/v1/settings/oidc", map[string]any{
		"scope": "client", "client_id": clientB.ID, "issuer": "https://accounts.google.com", "client_app_id": "evil",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("client admin PUT Client B OIDC: got %d, want 403", rec.Code)
	}

	// 7. Client A Viewer CANNOT mutate Client A OIDC (403), but CAN read Client A OIDC (200).
	if rec := doReq(viewerCookie, viewerCSRF, http.MethodGet, "/api/v1/settings/oidc", nil); rec.Code != http.StatusOK {
		t.Fatalf("viewer GET OIDC: got %d, want 200", rec.Code)
	}
	if rec := doReq(viewerCookie, viewerCSRF, http.MethodPut, "/api/v1/settings/oidc", map[string]any{
		"scope": "client", "client_id": clientA.ID, "issuer": "https://accounts.google.com", "client_app_id": "viewer-edit",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT Client A OIDC: got %d, want 403", rec.Code)
	}

	// 8. Client A Admin CAN update and delete Client A OIDC with step-up.
	saveClientOIDC(clientAdminCookie, clientAdminCSRF, clientAdminKey, clientA.ID, "Alpha Google Updated", "alpha.co.nz")
	delPayload := map[string]any{"scope": "client", "client_id": clientA.ID}
	delProof := mintStepUp(clientAdminCookie, clientAdminCSRF, clientAdminKey, StepUpActionOIDCDelete, delPayload)
	delRec := doReq(clientAdminCookie, clientAdminCSRF, http.MethodDelete, "/api/v1/settings/oidc", map[string]any{
		"scope":     "client",
		"client_id": clientA.ID,
		"stepup":    delProof,
	})
	if delRec.Code != http.StatusOK {
		t.Fatalf("client admin DELETE Client A OIDC: got %d (%s)", delRec.Code, delRec.Body.String())
	}
	// Verify Client A is now removed while Client B remains untouched.
	ownerGetAfter := doReq(ownerCookie, ownerCSRF, http.MethodGet, "/api/v1/settings/oidc", nil)
	var ownerAfter struct {
		Clients []OIDCProviderSettings `json:"clients"`
	}
	_ = json.Unmarshal(ownerGetAfter.Body.Bytes(), &ownerAfter)
	if len(ownerAfter.Clients) != 1 || ownerAfter.Clients[0].ClientID != clientB.ID {
		t.Fatalf("expected only Client B to remain after Client A delete: %+v", ownerAfter.Clients)
	}
}
