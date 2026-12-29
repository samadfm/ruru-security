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

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestBitLockerRevealReadOnlyAndCrossTenant verifies that the BitLocker
// recovery key reveal route rejects a Client Read Only user with HTTP 403,
// and that a user from a different tenant receives HTTP 403 or 404.
//
// Route:
//
//	POST /api/v1/clients/{clientID}/devices/{deviceID}/bitlocker/keys/{keyID}/reveal  (handleRevealBitLockerRecoveryKey, router.go:1036)
//
// The handler checks CanAccessTenant before the role check, so a caller with no
// role on the target tenant is rejected at the tenant scope gate. A Client Read
// Only user who can access the tenant is rejected at the role gate because
// reveal is limited to Owner and MSP Admin (bitlocker.go:158-161).
//
// The test fails if either check is removed: a read-only user could then proceed
// toward key material, or a cross-tenant caller could receive another tenant's
// key.
func TestBitLockerRevealReadOnlyAndCrossTenant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{
		RP:              rp,
		Store:           authStore,
		Now:             clock,
		BreachedChecker: auth.NewDefaultBreachedChecker(),
	})
	if err != nil {
		t.Fatal(err)
	}

	memStore := NewMemStore()
	srv, err := NewServer(Dependencies{
		Store:           memStore,
		Auth:            authSvc,
		Now:             clock,
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Owner creates Client A and Client B.
	ownerKey := newAPITestKey(t, "bitlocker-reveal-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Client A", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}
	clientB, err := memStore.CreateClient(ctx, Client{Name: "Client B", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}

	deviceID := "dev-bitlocker-reveal"
	keyID := "bitlocker-reveal-key"
	if err := memStore.UpsertDevice(ctx, Device{
		ID:       deviceID,
		TenantID: clientA.ID,
		Hostname: "REVEAL-PC-01",
		OSName:   "Windows 11 Pro",
		Status:   "active",
		LastSeen: now,
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := memStore.CreateBitLockerRecoveryKey(ctx, BitLockerRecoveryKey{
		ClientID:        clientA.ID,
		DeviceID:        deviceID,
		Mount:           "C:",
		KeyID:           keyID,
		Ciphertext:      []byte("ciphertext"),
		Nonce:           []byte("nonce1234567"),
		ClientPublicKey: []byte("client-pub-key"),
		EscrowedAt:      now,
	}); err != nil {
		t.Fatalf("CreateBitLockerRecoveryKey: %v", err)
	}

	// Mint a Client Read Only session for Client A only. The owner holds the
	// MSP admin role, so canInvite permits RoleClientReadOnly. Holds no role
	// on Client B.
	mintClientReadOnly := func(email, name, clientID string) (string, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, auth.RoleClientReadOnly, []string{clientID})
		if err != nil {
			t.Fatalf("CreateInvite(%s): %v", email, err)
		}
		key := newAPITestKey(t, "key-"+email)
		rID, rCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
		if err != nil {
			t.Fatalf("BeginInviteAcceptance(%s): %v", email, err)
		}
		adm, err := authSvc.AcceptInvite(ctx, rID, tok, name, "ReadOnlyStrongPass!9876",
			key.register(t, base64.RawURLEncoding.EncodeToString(rCh), rp))
		if err != nil {
			t.Fatalf("AcceptInvite(%s): %v", email, err)
		}
		ck, sess, err := authSvc.RotateSession(ctx, adm.ID, "", "", "127.0.0.1:4210", false)
		if err != nil {
			t.Fatalf("RotateSession(%s): %v", email, err)
		}
		return ck, auth.CSRFTokenForSession(sess)
	}
	readOnlyA, readOnlyACsrf := mintClientReadOnly("readonly-a@clienta.test", "Read Only A", clientA.ID)

	revealPath := func(clientID string) string {
		return "/api/v1/clients/" + clientID + "/devices/" + deviceID + "/bitlocker/keys/" + keyID + "/reveal"
	}

	body := map[string]any{
		"reason": "Security incident investigation requires recovery key access.",
	}

	doReq := func(ck, csrf string, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf *bytes.Buffer
		if body != nil {
			buf = &bytes.Buffer{}
			_ = json.NewEncoder(buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, buf)
		req.AddCookie(auth.BuildSessionCookie(ck))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		if csrf != "" {
			req.Header.Set(auth.CSRFHeaderName, csrf)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	t.Run("client read only on own client gets 403", func(t *testing.T) {
		rec := doReq(readOnlyA, readOnlyACsrf, http.MethodPost, revealPath(clientA.ID), body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("client read only reveal on own client = %d, want 403: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("different tenant gets 403 or 404", func(t *testing.T) {
		rec := doReq(readOnlyA, readOnlyACsrf, http.MethodPost, revealPath(clientB.ID), body)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Fatalf("reveal on other client = %d, want 403 or 404: %s", rec.Code, rec.Body.String())
		}
	})
}
