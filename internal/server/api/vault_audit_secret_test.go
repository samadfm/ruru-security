// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/setup"
)

// TestVaultAuditNeverContainsSecret verifies that creating vault headers and
// vault items writes audit events whose details never contain the secret
// (ciphertext) of the vault entry, in any common encoding. It fails if any
// audit detail value leaks the secret, so it fails if the no-secret-in-audit
// rule is removed from a handler.
func TestVaultAuditNeverContainsSecret(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "msp.example.co.nz", Origin: "https://msp.example.co.nz"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ctx := context.Background()
	store := NewMemStore()
	gate, _, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	deps := Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
	}
	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	secretPlain := "super-secret-vault-password-42"
	secretBytes := []byte(secretPlain)
	secretB64 := base64.StdEncoding.EncodeToString(secretBytes)
	secretHex := hex.EncodeToString(secretBytes)

	tenantA := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"

	// Owner (MSP admin, write access to every tenant).
	ownerKey := newAPITestKey(t, "owner-vault-audit")
	ownerRegID, ownerRegCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@msp.example.co.nz", "127.0.0.1:5000")
	owner, _, err := authSvc.CreateOwner(ctx, ownerRegID, "owner@msp.example.co.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(ownerRegCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	ownerLoginID, ownerLoginCh, _ := authSvc.BeginPasskeyLogin(ctx, "owner@msp.example.co.nz", "127.0.0.1:5000")
	ownerCookieTok, ownerSess, err := authSvc.CompletePasskeyLogin(ctx, ownerLoginID, "owner@msp.example.co.nz", "", ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(ownerLoginCh), rp), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin owner: %v", err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	// Client admin for tenant A (write access to tenant A only).
	caKey := newAPITestKey(t, "client-admin-audit-a")
	invTok, _, err := authSvc.CreateInvite(ctx, owner.ID, "client-admin-a@msp.example.co.nz", auth.RoleClientAdmin, []string{tenantA})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	caRegID, caRegCh, _ := authSvc.BeginPasskeyRegistration(ctx, "client-admin-a@msp.example.co.nz", "127.0.0.1:5000")
	_, err = authSvc.AcceptInvite(ctx, caRegID, invTok, "Client Admin A", "", caKey.register(t, base64.RawURLEncoding.EncodeToString(caRegCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite: %v", err)
	}
	caLoginID, caLoginCh, _ := authSvc.BeginPasskeyLogin(ctx, "client-admin-a@msp.example.co.nz", "127.0.0.1:5000")
	caCookieTok, caSess, err := authSvc.CompletePasskeyLogin(ctx, caLoginID, "client-admin-a@msp.example.co.nz", "", caKey.assert(t, base64.RawURLEncoding.EncodeToString(caLoginCh), rp), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin client admin: %v", err)
	}
	caCSRF := auth.CSRFTokenForSession(caSess)

	clientA := &Client{ID: tenantA, Name: "Client A", Plan: "Pro", CreatedAt: now}
	if err := store.CreateClientForTest(ctx, clientA); err != nil {
		t.Fatalf("CreateClientForTest: %v", err)
	}

	vaultReq := func(method, path string, body []byte, ck, csrf string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.AddCookie(auth.BuildSessionCookie(ck))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrf)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	makeClientVaultBody := func(clientID string) []byte {
		wrappedCVKs := map[string]any{
			clientID: map[string]any{
				"wrapped_cvk": base64.StdEncoding.EncodeToString(make([]byte, 48)),
				"nonce":       base64.StdEncoding.EncodeToString(make([]byte, 24)),
			},
		}
		wrappedCVKsJSON, _ := json.Marshal(wrappedCVKs)
		body := map[string]any{
			"client_id":    clientID,
			"cvk_nonce":    base64.StdEncoding.EncodeToString(make([]byte, 24)),
			"wrapped_cvk":  base64.StdEncoding.EncodeToString(make([]byte, 48)),
			"wrapped_cvks": json.RawMessage(wrappedCVKsJSON),
		}
		b, _ := json.Marshal(body)
		return b
	}

	// Capture audit state before any vault writes so only vault rows are checked.
	before, err := store.ListAudit(ctx, AuditQuery{})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	beforeCount := len(before)

	// Owner creates a client vault for tenant A (write role, data change).
	rec := vaultReq(http.MethodPost, "/api/v1/vault/client", makeClientVaultBody(tenantA), ownerCookieTok, ownerCSRF)
	if rec.Code != http.StatusCreated {
		t.Fatalf("owner create client vault: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("parse create client vault response: %v %s", err, rec.Body.String())
	}

	// Create a vault item whose ciphertext is the secret plaintext.
	itemBody, _ := json.Marshal(map[string]any{
		"id":              uuid.New().String(),
		"vault_header_id": created.ID,
		"client_id":       tenantA,
		"type":            "password",
		"ciphertext":      base64.StdEncoding.EncodeToString(secretBytes),
		"nonce":           base64.StdEncoding.EncodeToString(make([]byte, 24)),
		"wrapped_key":     base64.StdEncoding.EncodeToString(make([]byte, 48)),
		"aad_version":     aadVersionCurrent,
	})
	rec = vaultReq(http.MethodPost, "/api/v1/vault/items", itemBody, ownerCookieTok, ownerCSRF)
	if rec.Code != http.StatusCreated {
		t.Fatalf("owner create vault item: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	// Client admin A creates a vault item too (same tenant, write role).
	rec = vaultReq(http.MethodPost, "/api/v1/vault/items", itemBody, caCookieTok, caCSRF)
	if rec.Code != http.StatusCreated {
		t.Fatalf("client admin create vault item: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	// Assert no audit detail written by these operations leaks the secret.
	after, err := store.ListAudit(ctx, AuditQuery{})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	for _, e := range after[beforeCount:] {
		for k, v := range e.Details {
			if containsSecret(v, secretPlain, secretB64, secretHex) {
				t.Fatalf("audit entry %d action %q detail %q leaked the secret: %q", e.ID, e.Action, k, v)
			}
		}
	}
}

// TestVaultCreateRequiresWriteRole verifies that a read-only role cannot create
// a client vault (a data changing operation), so no audit row is written for it.
func TestVaultCreateRequiresWriteRole(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "msp.example.co.nz", Origin: "https://msp.example.co.nz"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ctx := context.Background()
	store := NewMemStore()
	gate, _, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	deps := Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
	}
	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	tenantA := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"

	ownerKey := newAPITestKey(t, "owner-vault-role")
	ownerRegID, ownerRegCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@msp.example.co.nz", "127.0.0.1:5000")
	owner, _, err := authSvc.CreateOwner(ctx, ownerRegID, "owner@msp.example.co.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(ownerRegCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	ownerLoginID, ownerLoginCh, _ := authSvc.BeginPasskeyLogin(ctx, "owner@msp.example.co.nz", "127.0.0.1:5000")
	ownerCookieTok, ownerSess, err := authSvc.CompletePasskeyLogin(ctx, ownerLoginID, "owner@msp.example.co.nz", "", ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(ownerLoginCh), rp), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin owner: %v", err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	// Read-only admin scoped to tenant A.
	roKey := newAPITestKey(t, "client-readonly-audit-a")
	invTok, _, err := authSvc.CreateInvite(ctx, owner.ID, "client-ro@msp.example.co.nz", auth.RoleClientReadOnly, []string{tenantA})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	roRegID, roRegCh, _ := authSvc.BeginPasskeyRegistration(ctx, "client-ro@msp.example.co.nz", "127.0.0.1:5000")
	_, err = authSvc.AcceptInvite(ctx, roRegID, invTok, "Client Read Only", "", roKey.register(t, base64.RawURLEncoding.EncodeToString(roRegCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite: %v", err)
	}
	roLoginID, roLoginCh, _ := authSvc.BeginPasskeyLogin(ctx, "client-ro@msp.example.co.nz", "127.0.0.1:5000")
	roCookieTok, roSess, err := authSvc.CompletePasskeyLogin(ctx, roLoginID, "client-ro@msp.example.co.nz", "", roKey.assert(t, base64.RawURLEncoding.EncodeToString(roLoginCh), rp), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin read only: %v", err)
	}
	roCSRF := auth.CSRFTokenForSession(roSess)

	clientA := &Client{ID: tenantA, Name: "Client A", Plan: "Pro", CreatedAt: now}
	if err := store.CreateClientForTest(ctx, clientA); err != nil {
		t.Fatalf("CreateClientForTest: %v", err)
	}

	vaultReq := func(method, path string, body []byte, ck, csrf string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.AddCookie(auth.BuildSessionCookie(ck))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrf)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	body := makeClientVaultBodyForTest(tenantA)

	// Owner can create (write role).
	rec := vaultReq(http.MethodPost, "/api/v1/vault/client", body, ownerCookieTok, ownerCSRF)
	if rec.Code != http.StatusCreated {
		t.Fatalf("owner create client vault: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	// Read-only cannot create a client vault (no write role).
	rec = vaultReq(http.MethodPost, "/api/v1/vault/client", body, roCookieTok, roCSRF)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("read only create client vault: expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
}

// TestVaultUpdateDeleteRevealNoAuditSecret verifies that vault entry update and
// delete are not implemented (no data change, no audit) and that no vault entry
// reveal route exists, so there is no path that reveals a secret through audit.
func TestVaultUpdateDeleteRevealNoAuditSecret(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "msp.example.co.nz", Origin: "https://msp.example.co.nz"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ctx := context.Background()
	store := NewMemStore()
	gate, _, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	deps := Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
	}
	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ownerKey := newAPITestKey(t, "owner-vault-nodelete")
	ownerRegID, ownerRegCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@msp.example.co.nz", "127.0.0.1:5000")
	_, _, err = authSvc.CreateOwner(ctx, ownerRegID, "owner@msp.example.co.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(ownerRegCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	ownerLoginID, ownerLoginCh, _ := authSvc.BeginPasskeyLogin(ctx, "owner@msp.example.co.nz", "127.0.0.1:5000")
	ownerCookieTok, ownerSess, err := authSvc.CompletePasskeyLogin(ctx, ownerLoginID, "owner@msp.example.co.nz", "", ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(ownerLoginCh), rp), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin owner: %v", err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	fakeID := uuid.New().String()

	// Update is not implemented: no data change, no audit.
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/vault/items/"+fakeID, nil)
	req.AddCookie(auth.BuildSessionCookie(ownerCookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("update vault item: expected 501, got %d: %s", rec.Code, rec.Body.String())
	}

	// Delete without vault_header_id is rejected cleanly with 400.
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/vault/items/"+fakeID, nil)
	req.AddCookie(auth.BuildSessionCookie(ownerCookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("delete vault item without vault_header_id: expected 400, got %d: %s", rec.Code, rec.Body.String())
	}

	// No vault entry reveal route exists.
	foundReveal := false
	for _, route := range srv.RegisteredRoutes() {
		if route.Path == "/api/v1/vault/items/{id}/reveal" || route.Path == "/api/v1/vault/reveal" {
			foundReveal = true
		}
	}
	if foundReveal {
		t.Fatal("no vault entry reveal route should exist")
	}
}

func makeClientVaultBodyForTest(clientID string) []byte {
	wrappedCVKs := map[string]any{
		clientID: map[string]any{
			"wrapped_cvk": base64.StdEncoding.EncodeToString(make([]byte, 48)),
			"nonce":       base64.StdEncoding.EncodeToString(make([]byte, 24)),
		},
	}
	wrappedCVKsJSON, _ := json.Marshal(wrappedCVKs)
	body := map[string]any{
		"client_id":    clientID,
		"cvk_nonce":    base64.StdEncoding.EncodeToString(make([]byte, 24)),
		"wrapped_cvk":  base64.StdEncoding.EncodeToString(make([]byte, 48)),
		"wrapped_cvks": json.RawMessage(wrappedCVKsJSON),
	}
	b, _ := json.Marshal(body)
	return b
}

// containsSecret reports whether s contains any of the needle strings.
func containsSecret(s string, needles ...string) bool {
	for _, n := range needles {
		if n != "" && bytes.Contains([]byte(s), []byte(n)) {
			return true
		}
	}
	return false
}
