// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"testing"
)

func TestMemStoreEscrowBitLockerKeyRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := NewMemStore()
	c, err := m.CreateClient(ctx, Client{Name: "Escrow Round Trip"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	const device = "11111111-2222-4333-8444-555555555555"
	const pw = "111111-222222-333333-444444-555555-666666-777777-888888"
	if err := m.EscrowBitLockerKey(ctx, c.ID, device, "C:", "{3F2504E0-4F89-41D3-9A0C-0305E82C3301}", pw); err != nil {
		t.Fatalf("EscrowBitLockerKey: %v", err)
	}
	keys, err := m.ListBitLockerRecoveryKeys(ctx, c.ID, device)
	if err != nil || len(keys) != 1 {
		t.Fatalf("ListBitLockerRecoveryKeys = %d keys, err %v", len(keys), err)
	}
	if !IsServerSealedBitLockerKey(keys[0]) {
		t.Fatalf("stored key must carry the server sealed marker")
	}
	got, err := m.OpenBitLockerRecoveryKey(ctx, keys[0])
	if err != nil || got != pw {
		t.Fatalf("OpenBitLockerRecoveryKey did not return the stored password: %v", err)
	}
	other := keys[0]
	other.ClientPublicKey = make([]byte, 32)
	other.ClientPublicKey[0] = 1
	if _, err := m.OpenBitLockerRecoveryKey(ctx, other); err == nil {
		t.Fatalf("a key wrapped to a Client public key must not open on the server")
	}
}
