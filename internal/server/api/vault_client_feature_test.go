// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

type perTenantFeatureStore struct {
	*MemStore
	overrides map[string]map[string]bool
}

func (s *perTenantFeatureStore) ListClientFeatureOverrides(_ context.Context, tenantID string) (map[string]bool, error) {
	if m, ok := s.overrides[tenantID]; ok {
		return m, nil
	}
	return map[string]bool{}, nil
}

func (s *perTenantFeatureStore) SetClientFeatureOverride(_ context.Context, tenantID, flag string, enabled bool, _ string) error {
	if s.overrides[tenantID] == nil {
		s.overrides[tenantID] = map[string]bool{}
	}
	s.overrides[tenantID][flag] = enabled
	return nil
}

func TestVaultRoutesEnforceClientFeatureOverride(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := &perTenantFeatureStore{
		MemStore:  NewMemStore(),
		overrides: map[string]map[string]bool{},
	}
	if _, err := store.SetFeatureFlag(ctx, string(FeatureFlagVault), true, "owner-1"); err != nil {
		t.Fatalf("enable installation vault flag: %v", err)
	}

	clientOff, err := store.CreateClient(ctx, Client{ID: "11111111-1111-4111-8111-111111111111", Name: "Client Off"})
	if err != nil {
		t.Fatalf("create clientOff: %v", err)
	}
	clientOn, err := store.CreateClient(ctx, Client{ID: "22222222-2222-4222-8222-222222222222", Name: "Client On"})
	if err != nil {
		t.Fatalf("create clientOn: %v", err)
	}

	// Disable vault for clientOff; leave clientOn enabled.
	if err := store.SetClientFeatureOverride(ctx, clientOff.ID, "vault", false, "owner-1"); err != nil {
		t.Fatalf("set override false: %v", err)
	}
	if err := store.SetClientFeatureOverride(ctx, clientOn.ID, "vault", true, "owner-1"); err != nil {
		t.Fatalf("set override true: %v", err)
	}

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		Store:           store,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	owner := &auth.Admin{
		ID:          "33333333-3333-4333-8333-333333333333",
		Role:        auth.RoleOwner,
		TenantIDs:   []string{clientOff.ID, clientOn.ID},
		TenantRoles: map[string]auth.Role{clientOff.ID: auth.RoleOwner, clientOn.ID: auth.RoleOwner},
	}

	// Seed a client vault header for both clients directly in store.
	now := time.Now().UTC()
	hdrOff, err := store.CreateClientVaultHeader(ctx, ClientVaultHeader{
		ID:          "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		TenantID:    clientOff.ID,
		ClientID:    clientOff.ID,
		CVKNonce:    bytes.Repeat([]byte{1}, 24),
		WrappedCVK:  bytes.Repeat([]byte{2}, 48),
		WrappedCVKs: json.RawMessage(`{}`),
		CreatedAt:   now,
		UpdatedAt:   now,
	})
	if err != nil {
		t.Fatalf("seed clientOff header: %v", err)
	}
	hdrOn, err := store.CreateClientVaultHeader(ctx, ClientVaultHeader{
		ID:          "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
		TenantID:    clientOn.ID,
		ClientID:    clientOn.ID,
		CVKNonce:    bytes.Repeat([]byte{1}, 24),
		WrappedCVK:  bytes.Repeat([]byte{2}, 48),
		WrappedCVKs: json.RawMessage(`{}`),
		CreatedAt:   now,
		UpdatedAt:   now,
	})
	if err != nil {
		t.Fatalf("seed clientOn header: %v", err)
	}

	// 1. listVaultHeaders hides clientOff's vault and shows clientOn's vault.
	reqList := httptest.NewRequest(http.MethodGet, "/api/v1/vault/headers", nil)
	reqList = reqList.WithContext(auth.WithPrincipal(reqList.Context(), &auth.Session{}, owner))
	recList := httptest.NewRecorder()
	srv.listVaultHeaders(recList, reqList)
	if recList.Code != http.StatusOK {
		t.Fatalf("listVaultHeaders = %d %s", recList.Code, recList.Body.String())
	}
	var listResp ApiVaultHeadersResponse
	if err := json.Unmarshal(recList.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal list: %v", err)
	}
	if len(listResp.Client) != 1 || listResp.Client[0].ID != hdrOn.ID {
		t.Fatalf("listVaultHeaders client = %+v, want only %s", listResp.Client, hdrOn.ID)
	}

	// 2. getClientVaultHeader returns 404 for clientOff and 200 for clientOn.
	reqGetOff := httptest.NewRequest(http.MethodGet, "/api/v1/vault/client/"+hdrOff.ID, nil)
	reqGetOff.SetPathValue("id", hdrOff.ID)
	reqGetOff = reqGetOff.WithContext(auth.WithPrincipal(reqGetOff.Context(), &auth.Session{}, owner))
	recGetOff := httptest.NewRecorder()
	srv.getClientVaultHeader(recGetOff, reqGetOff)
	if recGetOff.Code != http.StatusNotFound {
		t.Fatalf("getClientVaultHeader(clientOff) = %d, want 404", recGetOff.Code)
	}

	reqGetOn := httptest.NewRequest(http.MethodGet, "/api/v1/vault/client/"+hdrOn.ID, nil)
	reqGetOn.SetPathValue("id", hdrOn.ID)
	reqGetOn = reqGetOn.WithContext(auth.WithPrincipal(reqGetOn.Context(), &auth.Session{}, owner))
	recGetOn := httptest.NewRecorder()
	srv.getClientVaultHeader(recGetOn, reqGetOn)
	if recGetOn.Code != http.StatusOK {
		t.Fatalf("getClientVaultHeader(clientOn) = %d, want 200", recGetOn.Code)
	}

	// 3. createClientVaultHeader returns 404 for clientOff.
	createBody := ApiCreateClientVaultRequest{
		ClientID:    clientOff.ID,
		CVKNonce:    bytes.Repeat([]byte{3}, 24),
		WrappedCVK:  bytes.Repeat([]byte{4}, 48),
		WrappedCVKs: json.RawMessage(`{}`),
	}
	reqCreate := httptest.NewRequest(http.MethodPost, "/api/v1/vault/client", jsonBody(createBody))
	reqCreate = reqCreate.WithContext(auth.WithPrincipal(reqCreate.Context(), &auth.Session{}, owner))
	recCreate := httptest.NewRecorder()
	srv.createClientVaultHeader(recCreate, reqCreate)
	if recCreate.Code != http.StatusNotFound {
		t.Fatalf("createClientVaultHeader(clientOff) = %d, want 404: %s", recCreate.Code, recCreate.Body.String())
	}
}
