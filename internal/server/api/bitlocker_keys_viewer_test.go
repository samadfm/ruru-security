// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestBitLockerKeysListViewer403 verifies that a Viewer role receives HTTP 403
// on GET /api/v1/clients/{clientID}/devices/{deviceID}/bitlocker/keys (the
// recovery key list route), while an owner can read the same list (HTTP 200).
//
// Route:
//
//	GET /api/v1/clients/{clientID}/devices/{deviceID}/bitlocker/keys  (handleListBitLockerRecoveryKeys, router.go:1035)
//
// The handler rejects RoleViewer at bitlocker.go:101 before any store access,
// so the viewer never receives key metadata. The owner contrast proves the
// route itself works and the 403 is role driven, not a tenant or session issue.
//
// The test fails if the viewer role check at bitlocker.go:101 is removed:
// without it a viewer proceeds to ListBitLockerRecoveryKeys and receives 200
// with Client A's key rows.
func TestBitLockerKeysListViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "bitlocker-keys-client-a", Name: "Client A"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	deviceID := "dev-bitlocker-keys-a"
	keyID := "bitlocker-keys-key-a"
	if _, err := store.CreateBitLockerRecoveryKey(ctx, BitLockerRecoveryKey{
		ID:              "bitlocker-keys-rec-a",
		ClientID:        clientA.ID,
		DeviceID:        deviceID,
		Mount:           "C:",
		KeyID:           keyID,
		Ciphertext:      []byte("ciphertext"),
		Nonce:           []byte("nonce1234567"),
		ClientPublicKey: []byte("client-pub-key"),
		EscrowedAt:      time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatalf("create recovery key: %v", err)
	}

	srv := &Server{deps: Dependencies{Store: store}}

	viewer := &auth.Admin{ID: "viewer", Role: auth.RoleViewer, TenantIDs: []string{clientA.ID}}
	owner := &auth.Admin{
		ID:        "owner",
		Role:      auth.RoleOwner,
		TenantIDs: []string{clientA.ID},
	}

	path := fmt.Sprintf("/api/v1/clients/%s/devices/%s/bitlocker/keys", clientA.ID, deviceID)

	t.Run("viewer gets 403 on key list", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.SetPathValue("clientID", clientA.ID)
		req.SetPathValue("deviceID", deviceID)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
		rec := httptest.NewRecorder()
		srv.handleListBitLockerRecoveryKeys(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer: %s returned %d, want 403: %s", path, rec.Code, rec.Body.String())
		}
	})

	t.Run("owner can read key list", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.SetPathValue("clientID", clientA.ID)
		req.SetPathValue("deviceID", deviceID)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, owner))
		rec := httptest.NewRecorder()
		srv.handleListBitLockerRecoveryKeys(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("owner: %s returned %d, want 200: %s", path, rec.Code, rec.Body.String())
		}
		var out struct {
			Keys []BitLockerRecoveryKey `json:"keys"`
		}
		if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
			t.Fatalf("decode key list response: %v", err)
		}
		if len(out.Keys) != 1 || out.Keys[0].KeyID != keyID {
			t.Fatalf("owner: expected 1 key with key_id %s, got %+v", keyID, out.Keys)
		}
	})
}
