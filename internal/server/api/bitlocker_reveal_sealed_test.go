// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// A server sealed recovery key must never be returned without the passkey step up.
func TestBitLockerRevealSealedKeyNeedsStepUp(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	c, err := store.CreateClient(ctx, Client{Name: "Reveal Co"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	const device = "11111111-2222-4333-8444-555555555555"
	const pw = "111111-222222-333333-444444-555555-666666-777777-888888"
	if err := store.EscrowBitLockerKey(ctx, c.ID, device, "C:", "{3F2504E0-4F89-41D3-9A0C-0305E82C3301}", pw); err != nil {
		t.Fatalf("escrow: %v", err)
	}
	keys, err := store.ListBitLockerRecoveryKeys(ctx, c.ID, device)
	if err != nil || len(keys) != 1 {
		t.Fatalf("list keys: %d, %v", len(keys), err)
	}
	srv := &Server{deps: Dependencies{Store: store}}
	owner := &auth.Admin{ID: "owner", Role: auth.RoleOwner, TenantIDs: []string{c.ID}}
	body := `{"reason":"Disk is locked after a firmware update"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+c.ID+"/devices/"+device+"/bitlocker/keys/"+keys[0].ID+"/reveal", strings.NewReader(body))
	req.SetPathValue("clientID", c.ID)
	req.SetPathValue("keyID", keys[0].ID)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, owner))
	rec := httptest.NewRecorder()
	srv.handleRevealBitLockerRecoveryKey(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatalf("reveal without step up returned 200")
	}
	if strings.Contains(rec.Body.String(), pw) {
		t.Fatalf("response must not contain the recovery password")
	}
}
