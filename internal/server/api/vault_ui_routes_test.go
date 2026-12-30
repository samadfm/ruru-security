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
	"time"

	"github.com/google/uuid"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

func setupVaultUITestEnv(t *testing.T) (*Server, *MemStore, *auth.Service, approval.RelyingParty, string, *auth.Admin, *apiTestKey, string, string) {
	t.Helper()
	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{
		RP:              rp,
		Store:           auth.NewMemStore(),
		BreachedChecker: auth.NewDefaultBreachedChecker(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	mem := NewMemStore()
	if _, err := mem.SetFeatureFlag(ctx, string(FeatureFlagVault), true, "test"); err != nil {
		t.Fatalf("SetFeatureFlag: %v", err)
	}
	client, err := mem.CreateClient(ctx, Client{
		Name:         "Acme Security",
		Country:      "NZ",
		ContactEmail: "sec@acme.test",
	})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		Store:           mem,
		Auth:            authSvc,
		InstallMode:     InstallModeProvider,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ownerKey := newAPITestKey(t, "vault-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@acme.test", "127.0.0.1:4201")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@acme.test", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	cookieVal, sess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4201", false)
	if err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
	csrf := auth.CSRFTokenForSession(sess)
	return srv, mem, authSvc, rp, client.ID, owner, ownerKey, cookieVal, csrf
}

func TestVaultTrashPermanentDeleteAndIncludeDeleted(t *testing.T) {
	srv, store, _, rp, tenantID, owner, _, cookieVal, csrfTok := setupVaultUITestEnv(t)
	ctx := context.Background()

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.AddCookie(auth.BuildSessionCookie(cookieVal))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrfTok)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Create personal vault header via API as Owner (even with empty TenantIDs).
	rec := doReq(http.MethodPost, "/api/v1/vault/headers", map[string]any{
		"vault_type":      "personal",
		"device_key_id":   "console-web-device-1",
		"argon2_params":   map[string]any{"algorithm": "argon2id", "memory": 67108864, "iterations": 3, "parallelism": 4, "salt_len": 32, "key_len": 32},
		"master_key_salt": bytes.Repeat([]byte{0x11}, 32),
		"recovery_salt":   bytes.Repeat([]byte{0x22}, 32),
		"vek_nonce":       bytes.Repeat([]byte{0x33}, 24),
		"wrapped_vek":     bytes.Repeat([]byte{0x44}, 72),
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create personal vault header status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var hdr PersonalVaultHeader
	if err := json.Unmarshal(rec.Body.Bytes(), &hdr); err != nil {
		t.Fatalf("unmarshal header: %v", err)
	}

	// Seed an encrypted item in the store.
	itemID := uuid.New().String()
	_, err := store.CreateVaultItem(ctx, tenantID, VaultItem{
		ID:            itemID,
		TenantID:      tenantID,
		VaultHeaderID: hdr.ID,
		UserID:        owner.ID,
		Type:          "password",
		Ciphertext:    []byte("encrypted-payload-bytes"),
		Nonce:         bytes.Repeat([]byte{0x55}, 24),
		WrappedKey:    bytes.Repeat([]byte{0x66}, 72),
		AADVersion:    2,
		SyncVersion:   1,
		CreatedAt:     time.Now().UTC(),
		UpdatedAt:     time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("CreateVaultItem: %v", err)
	}

	// Permanent delete of an active (non-trashed) item must fail with 404.
	rec = doReq(http.MethodDelete, "/api/v1/vault/items/"+itemID+"?vault_header_id="+hdr.ID+"&vault_type=personal&permanent=true", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("permanent delete of active item status = %d, want 404", rec.Code)
	}

	// Soft delete moves item to trash.
	rec = doReq(http.MethodDelete, "/api/v1/vault/items/"+itemID+"?vault_header_id="+hdr.ID+"&vault_type=personal", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("soft delete status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Default list hides trashed item.
	rec = doReq(http.MethodGet, "/api/v1/vault/items?vault_header_id="+hdr.ID+"&vault_type=personal", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list items status = %d", rec.Code)
	}
	var listResp struct {
		Items []ApiVaultItem `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal list: %v", err)
	}
	if len(listResp.Items) != 0 {
		t.Fatalf("default list returned %d items, want 0", len(listResp.Items))
	}

	// include_deleted=true returns trashed item.
	rec = doReq(http.MethodGet, "/api/v1/vault/items?vault_header_id="+hdr.ID+"&vault_type=personal&include_deleted=true", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list include_deleted status = %d", rec.Code)
	}
	listResp.Items = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal list include_deleted: %v", err)
	}
	if len(listResp.Items) != 1 || listResp.Items[0].DeletedAt == nil {
		t.Fatalf("include_deleted=true returned %+v, want 1 trashed item", listResp.Items)
	}

	// Permanent delete removes trashed item permanently.
	rec = doReq(http.MethodDelete, "/api/v1/vault/items/"+itemID+"?vault_header_id="+hdr.ID+"&vault_type=personal&permanent=true", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("permanent delete status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Verify item is gone even with include_deleted=true.
	rec = doReq(http.MethodGet, "/api/v1/vault/items?vault_header_id="+hdr.ID+"&vault_type=personal&include_deleted=true", nil)
	listResp.Items = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal after purge: %v", err)
	}
	if len(listResp.Items) != 0 {
		t.Fatalf("after permanent delete got %d items, want 0", len(listResp.Items))
	}
}

func TestVaultPlainExportRequiresPasskeyStepUp(t *testing.T) {
	srv, store, _, rp, tenantID, owner, ownerKey, cookieVal, csrfTok := setupVaultUITestEnv(t)
	ctx := context.Background()

	hdr, err := store.CreatePersonalVaultHeader(ctx, PersonalVaultHeader{
		ID:            uuid.New().String(),
		TenantID:      tenantID,
		UserID:        owner.ID,
		DeviceKeyID:   "dev-1",
		Argon2Params:  json.RawMessage(`{"algorithm":"argon2id","memory":67108864,"iterations":3,"parallelism":4,"salt_len":32,"key_len":32}`),
		MasterKeySalt: bytes.Repeat([]byte{0x01}, 32),
		RecoverySalt:  bytes.Repeat([]byte{0x02}, 32),
		VEKNonce:      bytes.Repeat([]byte{0x03}, 24),
		WrappedVEK:    bytes.Repeat([]byte{0x04}, 72),
		CreatedAt:     time.Now().UTC(),
		UpdatedAt:     time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("CreatePersonalVaultHeader: %v", err)
	}

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.AddCookie(auth.BuildSessionCookie(cookieVal))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrfTok)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Unauthenticated request with valid Origin/X-Ruru-Request returns 401.
	body, _ := json.Marshal(map[string]any{
		"vault_header_id": hdr.ID,
		"vault_type":      "personal",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/vault/export/plain-authorize", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth plain-authorize status = %d, want 401", rec.Code)
	}

	// Authenticated request without passkey step-up returns 403 step_up_required.
	rec = doReq(http.MethodPost, "/api/v1/vault/export/plain-authorize", map[string]any{
		"vault_header_id": hdr.ID,
		"vault_type":      "personal",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("plain-authorize without step-up status = %d, want 403, body = %s", rec.Code, rec.Body.String())
	}
	var errResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("unmarshal stepup error: %v", err)
	}
	if errResp["error"] != "step_up_required" || errResp["action_type"] != StepUpActionVaultPlainExport {
		t.Fatalf("unexpected step-up error payload: %+v", errResp)
	}

	// Begin passkey step-up for vault.plain_export and authorize.
	beginRec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
		"action_type": StepUpActionVaultPlainExport,
		"payload":     map[string]any{"vault_header_id": hdr.ID},
	})
	if beginRec.Code != http.StatusOK {
		t.Fatalf("stepup/begin status = %d, body = %s", beginRec.Code, beginRec.Body.String())
	}
	var beginOut struct {
		StepUpID  string `json:"stepup_id"`
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(beginRec.Body.Bytes(), &beginOut); err != nil {
		t.Fatalf("unmarshal stepup begin: %v", err)
	}
	assertion := ownerKey.assert(t, beginOut.Challenge, rp)
	rec = doReq(http.MethodPost, "/api/v1/vault/export/plain-authorize", map[string]any{
		"vault_header_id": hdr.ID,
		"vault_type":      "personal",
		"stepup": &auth.ActionStepUpProof{
			StepUpID:  beginOut.StepUpID,
			Assertion: assertion,
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("plain-authorize with valid step-up status = %d, body = %s", rec.Code, rec.Body.String())
	}
}
