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

// TestBitLockerOtherClientScope403 verifies that a client-scoped admin of
// Client A receives HTTP 403 or 404 for the BitLocker drive status of Client B,
// while their own client's BitLocker status returns 200.
//
// Route:
//
//	GET /api/v1/clients/{clientID}/devices/{deviceID}/bitlocker/drives  (handleListBitLockerDriveStatus, router.go:1034)
//
// The route is mounted behind withSession and withClient (RequireClientScope),
// which rejects a caller whose session does not include the path tenant before
// the handler runs. A Client A admin is therefore rejected for Client B before
// any store access.
//
// handleListBitLockerDriveStatus also checks adm.CanAccessTenant(clientID), so
// removing just the withClient gate still leaves a 403. The test only fails if
// both the withClient gate and the CanAccessTenant check are removed, in which
// case ListBitLockerDriveStatus returns Client B's drive status with HTTP 200.
//
// Asserts the status code only, not the message text.
func TestBitLockerOtherClientScope403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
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

	// Owner (MSP scope) creates Client A and Client B.
	ownerKey := newAPITestKey(t, "bitlocker-other-client-scope-owner")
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

	deviceA := "dev-bitlocker-other-client-a"
	deviceB := "dev-bitlocker-other-client-b"
	if err := memStore.UpsertDevice(ctx, Device{
		ID:       deviceA,
		TenantID: clientA.ID,
		Hostname: "A-PC-01",
		OSName:   "Windows 11 Pro",
		Status:   "active",
		LastSeen: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := memStore.UpsertDevice(ctx, Device{
		ID:       deviceB,
		TenantID: clientB.ID,
		Hostname: "B-PC-01",
		OSName:   "Windows 11 Pro",
		Status:   "active",
		LastSeen: now,
	}); err != nil {
		t.Fatal(err)
	}

	upsertDrive := func(clientID, deviceID, mount string) {
		t.Helper()
		rec := BitLockerDriveStatus{
			ID:                "bl-drive-" + mount,
			ClientID:          clientID,
			DeviceID:          deviceID,
			Mount:             mount,
			DriveType:         "fixed",
			ProtectionStatus:  "on",
			EncryptionMethod:  "XTS_AES_256",
			ConversionStatus:  "used",
			TPMProtector:      true,
			KeyProtectorTypes: []string{"tpm"},
			ReportedAt:        now,
		}
		if err := memStore.UpsertBitLockerDriveStatus(ctx, rec); err != nil {
			t.Fatalf("UpsertBitLockerDriveStatus(%s): %v", mount, err)
		}
	}
	upsertDrive(clientA.ID, deviceA, "C:")
	upsertDrive(clientB.ID, deviceB, "C:")

	// Mint a client-scoped admin session for Client A only. Holds no role on
	// Client B.
	mintClientAdmin := func(email, name, clientID string) (string, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, auth.RoleClientAdmin, []string{clientID})
		if err != nil {
			t.Fatalf("CreateInvite(%s): %v", email, err)
		}
		key := newAPITestKey(t, "key-"+email)
		rID, rCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
		if err != nil {
			t.Fatalf("BeginInviteAcceptance(%s): %v", email, err)
		}
		adm, err := authSvc.AcceptInvite(ctx, rID, tok, name, "AdminStrongPass!9876",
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
	adminA, adminACsrf := mintClientAdmin("admin-a@clienta.test", "Admin A", clientA.ID)

	doReq := func(ck, csrf string, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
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

	// Positive control: Client A admin reading their own BitLocker drive status
	// gets 200. This proves the session and the route work, so any rejection of
	// Client B comes from the tenant scope check.
	rec := doReq(adminA, adminACsrf, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/devices/"+deviceA+"/bitlocker/drives", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET own client BitLocker drive status = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// Client B target: the Client A admin must receive 403 or 404 for Client B's
	// BitLocker drive status. The withClient gate rejects before the handler
	// runs. Assert the status code only, not the message text.
	rec = doReq(adminA, adminACsrf, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/devices/"+deviceB+"/bitlocker/drives", nil)
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Fatalf("GET BitLocker drive status of other client = %d, want 403 or 404: %s", rec.Code, rec.Body.String())
	}
}
