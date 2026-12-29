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

// TestBitLockerEnableViewer403 verifies that a viewer is rejected with 403 on
// the bitlocker.enable command route, and that a writer is not rejected for role.
func TestBitLockerEnableViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "bitlocker-client-a", Name: "Client A"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	srv := &Server{deps: Dependencies{Store: store}}

	viewer := &auth.Admin{ID: "viewer", Role: auth.RoleViewer, TenantIDs: []string{clientA.ID}}
	mspReadOnly := &auth.Admin{ID: "msp-readonly", Role: auth.RoleMSPReadOnly, TenantIDs: []string{clientA.ID}}
	writer := &auth.Admin{
		ID:        "writer",
		Role:      auth.RoleClientAdmin,
		TenantIDs: []string{clientA.ID},
		TenantRoles: map[string]auth.Role{
			clientA.ID: auth.RoleClientAdmin,
		},
	}

	path := fmt.Sprintf("/api/v1/clients/%s/bitlocker/enable", clientA.ID)
	body := jsonBody(map[string]any{
		"targets": []string{"device-1"},
		"params": map[string]any{
			"mount": "C:",
		},
	})

	t.Run("viewer gets 403", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, path, body)
		req.SetPathValue("clientID", clientA.ID)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
		rec := httptest.NewRecorder()
		srv.handleCreateBitLockerEnableCommand(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer: %s returned %d, want 403: %s", path, rec.Code, rec.Body.String())
		}
	})

	t.Run("msp read-only gets 403", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, path, body)
		req.SetPathValue("clientID", clientA.ID)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, mspReadOnly))
		rec := httptest.NewRecorder()
		srv.handleCreateBitLockerEnableCommand(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("msp read-only: %s returned %d, want 403: %s", path, rec.Code, rec.Body.String())
		}
	})

	t.Run("writer not rejected for role", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, path, body)
		req.SetPathValue("clientID", clientA.ID)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, writer))
		rec := httptest.NewRecorder()
		srv.handleCreateBitLockerEnableCommand(rec, req)
		if rec.Code == http.StatusForbidden {
			t.Fatalf("writer: %s rejected for role (%d): %s", path, rec.Code, rec.Body.String())
		}
	})
}

// TestBitLockerDriveStatusViewerCanReadEnableDenied verifies a viewer can read
// BitLocker drive status for a client they can access, but cannot start a
// bitlocker.enable command on that client. The test fails if the tenant read is
// gated to a write role, or if the write route stops rejecting viewers.
func TestBitLockerDriveStatusViewerCanReadEnableDenied(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "bitlocker-client-b", Name: "Client B"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	deviceID := "device-1"

	if err := store.UpsertBitLockerDriveStatus(ctx, BitLockerDriveStatus{
		ID:               "bl-status-1",
		ClientID:         clientA.ID,
		DeviceID:         deviceID,
		Mount:            "C:",
		DriveType:        "os",
		ProtectionStatus: "on",
		ReportedAt:       time.Now(),
	}); err != nil {
		t.Fatalf("upsert drive status: %v", err)
	}

	srv := &Server{deps: Dependencies{Store: store}}

	viewer := &auth.Admin{ID: "viewer", Role: auth.RoleViewer, TenantIDs: []string{clientA.ID}}

	statusPath := fmt.Sprintf("/api/v1/clients/%s/devices/%s/bitlocker/drives", clientA.ID, deviceID)
	enablePath := fmt.Sprintf("/api/v1/clients/%s/bitlocker/enable", clientA.ID)

	enableBody := jsonBody(map[string]any{
		"targets": []string{deviceID},
		"params": map[string]any{
			"mount": "C:",
		},
	})

	t.Run("viewer can read drive status", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, statusPath, nil)
		req.SetPathValue("clientID", clientA.ID)
		req.SetPathValue("deviceID", deviceID)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
		rec := httptest.NewRecorder()
		srv.handleListBitLockerDriveStatus(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("viewer: %s returned %d, want 200: %s", statusPath, rec.Code, rec.Body.String())
		}
		var out struct {
			Drives []BitLockerDriveStatus `json:"drives"`
		}
		if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
			t.Fatalf("decode drive status response: %v", err)
		}
		if len(out.Drives) != 1 || out.Drives[0].Mount != "C:" {
			t.Fatalf("viewer: expected 1 drive with mount C:, got %+v", out.Drives)
		}
	})

	t.Run("viewer cannot start bitlocker enable", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, enablePath, enableBody)
		req.SetPathValue("clientID", clientA.ID)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
		rec := httptest.NewRecorder()
		srv.handleCreateBitLockerEnableCommand(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer: %s returned %d, want 403: %s", enablePath, rec.Code, rec.Body.String())
		}
	})
}
