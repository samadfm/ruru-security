// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"testing"
	"time"
)

// TestHeartbeatCannotChangeOtherTenantDevice verifies that a heartbeat from
// an agent of client A never changes a device belonging to client B.
// MemStore keys devices by (tenantID, deviceID), so a device written under
// tenant A's key cannot touch tenant B's device even when the device ID is
// identical. The test fails if this tenant-scoped storage is removed or
// weakened so a write under one tenant's ID overwrites another tenant's device.
func TestHeartbeatCannotChangeOtherTenantDevice(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	// Create two clients/tenants.
	clientA, err := store.CreateClient(ctx, Client{Name: "Client A"})
	if err != nil {
		t.Fatalf("CreateClient clientA: %v", err)
	}
	clientB, err := store.CreateClient(ctx, Client{Name: "Client B"})
	if err != nil {
		t.Fatalf("CreateClient clientB: %v", err)
	}

	// Device B exists under tenant B.
	deviceB := Device{
		ID:       "device-b-1",
		TenantID: clientB.ID,
		Hostname: "DEVICE-B-ORIGINAL",
		OSName:   "Windows 11",
		Status:   "active",
		LastSeen: time.Now().UTC(),
	}
	if err := store.UpsertDevice(ctx, deviceB); err != nil {
		t.Fatalf("UpsertDevice deviceB: %v", err)
	}

	// Simulate a heartbeat from tenant A's agent that reports device B's ID.
	// A weakened handler might trust the body's device_id and overwrite
	// tenant B's device. The store keys by tenantID first, so this write
	// goes under tenant A only and leaves tenant B's device untouched.
	heartbeatFromA := Device{
		ID:       "device-b-1", // same ID as tenant B's device
		TenantID: clientA.ID,   // but from tenant A's agent
		Hostname: "DEVICE-B-MODIFIED-BY-A",
		OSName:   "Windows 11",
		Status:   "active",
		LastSeen: time.Now().UTC(),
	}
	if err := store.UpsertDevice(ctx, heartbeatFromA); err != nil {
		t.Fatalf("UpsertDevice heartbeatFromA: %v", err)
	}

	// Tenant B's device must be unchanged.
	gotB, err := store.GetDevice(ctx, clientB.ID, "device-b-1")
	if err != nil {
		t.Fatalf("GetDevice tenantB/device-b-1: %v", err)
	}
	if gotB.Hostname != "DEVICE-B-ORIGINAL" {
		t.Fatalf("tenant B's device hostname = %q, want %q: heartbeat from tenant A changed another tenant's device",
			gotB.Hostname, "DEVICE-B-ORIGINAL")
	}

	// Tenant A now has its own entry for device-b-1 (same ID, different tenant).
	gotA, err := store.GetDevice(ctx, clientA.ID, "device-b-1")
	if err != nil {
		t.Fatalf("GetDevice tenantA/device-b-1: %v", err)
	}
	if gotA.Hostname != "DEVICE-B-MODIFIED-BY-A" {
		t.Fatalf("tenant A's device-b-1 hostname = %q, want %q", gotA.Hostname, "DEVICE-B-MODIFIED-BY-A")
	}
}
