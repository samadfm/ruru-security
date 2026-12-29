// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

func TestOwnerKeyApprovalStoreLifecycleAndIsolation(t *testing.T) {
	t.Parallel()

	store := NewOwnerKeyApprovalStore()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	req := store.Create("tenant-a", "dev-1", "owner-1", "owner@ruru.nz", now)
	if req.RequestID == "" {
		t.Fatal("expected non-empty request ID")
	}
	if !store.HasPending("tenant-a", "dev-1", now.Add(time.Minute)) {
		t.Fatal("expected pending approval for tenant-a/dev-1")
	}
	if store.HasPending("tenant-b", "dev-1", now.Add(time.Minute)) {
		t.Fatal("must not match wrong tenant")
	}
	if store.HasPending("tenant-a", "dev-2", now.Add(time.Minute)) {
		t.Fatal("must not match wrong device")
	}

	// Wrong request ID must not consume or release.
	if _, err := store.ConsumeOnTrayApprove("tenant-a", "dev-1", "00000000-0000-4000-8000-000000000000", now.Add(time.Minute)); err == nil {
		t.Fatal("expected error for wrong request ID")
	}
	// Wrong tenant must not consume.
	if _, err := store.ConsumeOnTrayApprove("tenant-b", "dev-1", req.RequestID, now.Add(time.Minute)); err == nil {
		t.Fatal("expected error for wrong tenant")
	}
	// Correct tenant, device, and request ID succeeds once.
	got, err := store.ConsumeOnTrayApprove("tenant-a", "dev-1", req.RequestID, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("ConsumeOnTrayApprove: %v", err)
	}
	if got.RequestID != req.RequestID || got.OwnerAdminID != "owner-1" {
		t.Fatalf("consumed = %+v, want request_id=%s owner=owner-1", got, req.RequestID)
	}
	// Replay must fail.
	if _, err := store.ConsumeOnTrayApprove("tenant-a", "dev-1", req.RequestID, now.Add(2*time.Minute)); err == nil {
		t.Fatal("expected replay to fail")
	}

	// Expired request must fail.
	expReq := store.Create("tenant-a", "dev-2", "owner-1", "owner@ruru.nz", now)
	if store.HasPending("tenant-a", "dev-2", now.Add(OwnerKeyApprovalTTL+time.Second)) {
		t.Fatal("expired request must not report pending")
	}
	if _, err := store.ConsumeOnTrayApprove("tenant-a", "dev-2", expReq.RequestID, now.Add(OwnerKeyApprovalTTL+time.Second)); err == nil {
		t.Fatal("expected expired request to fail")
	}
}

func TestOwnerKeyApprovalEndpointSecurityAndFlow(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	store := NewMemStore()
	approvals := NewOwnerKeyApprovalStore()
	ca, _ := serverenroll.NewCA("Ruru Test CA", now)
	srv, err := NewServer(Dependencies{
		Now:               func() time.Time { return now },
		CanonicalOrigin:   rp.Origin,
		Store:             store,
		Auth:              authSvc,
		CA:                ca,
		OwnerKeyApprovals: approvals,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx := context.Background()
	ownerKP := newAPITestKey(t, "owner-key-approval-test")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4000")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "", ownerKP.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	loginID, loginCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4000")
	cookieTok, sess, err := authSvc.CompletePasskeyLogin(ctx, loginID, owner.Email, "", ownerKP.assert(t, base64.RawURLEncoding.EncodeToString(loginCh), rp), "127.0.0.1:4000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	csrf := auth.CSRFTokenForSession(sess)

	clientA, err := store.CreateClient(ctx, Client{ID: "11111111-1111-4111-8111-111111111111", Name: "Client A"})
	if err != nil {
		t.Fatalf("CreateClient A: %v", err)
	}
	clientB, err := store.CreateClient(ctx, Client{ID: "22222222-2222-4222-8222-222222222222", Name: "Client B"})
	if err != nil {
		t.Fatalf("CreateClient B: %v", err)
	}
	devA := Device{
		ID:       "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		TenantID: clientA.ID,
		Hostname: "host-a",
		Status:   "active",
	}
	if err := store.UpsertDevice(ctx, devA); err != nil {
		t.Fatalf("UpsertDevice A: %v", err)
	}
	if err := store.RegisterRootAuthenticator(ctx, signedcmd.RootAuthenticator{
		KeyID:         "root-key-1",
		AdminID:       owner.ID,
		PublicKeySPKI: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtestkeymaterial",
	}); err != nil {
		t.Fatalf("RegisterRootAuthenticator: %v", err)
	}

	reqWithOwner := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r.AddCookie(auth.BuildSessionCookie(cookieTok))
		r.Header.Set("Origin", rp.Origin)
		r.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		r.Header.Set(auth.CSRFHeaderName, csrf)
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		return rec
	}

	pathA := "/api/v1/clients/" + clientA.ID + "/devices/" + devA.ID + "/owner-key-approval"

	// 1. Unauthenticated must fail with 401.
	unauthReq := httptest.NewRequest(http.MethodPost, pathA, bytes.NewBufferString(`{}`))
	unauthReq.Header.Set("Origin", rp.Origin)
	unauthReq.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	unauthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST = %d, want 401", unauthRec.Code)
	}

	// 2. Non-owner roles (MSP admin, Client admin, Viewer) must fail with 403.
	for _, role := range []auth.Role{auth.RoleMSPAdmin, auth.RoleClientAdmin, auth.RoleViewer} {
		nonOwner := &auth.Admin{
			ID:          "user-" + string(role),
			Role:        role,
			TenantIDs:   []string{clientA.ID},
			TenantRoles: map[string]auth.Role{clientA.ID: role},
		}
		r := httptest.NewRequest(http.MethodPost, pathA, jsonBody(map[string]any{}))
		r.SetPathValue("clientID", clientA.ID)
		r.SetPathValue("deviceID", devA.ID)
		r = r.WithContext(auth.WithPrincipal(r.Context(), &auth.Session{}, nonOwner))
		rec := httptest.NewRecorder()
		srv.handleRequestOwnerKeyApproval(rec, r)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("role %s: got %d, want 403: %s", role, rec.Code, rec.Body.String())
		}
	}

	// 3. Owner without step-up must be rejected with step_up_required.
	recNoStepUp := reqWithOwner(http.MethodPost, pathA, map[string]any{})
	if recNoStepUp.Code != http.StatusForbidden || !strings.Contains(recNoStepUp.Body.String(), "step_up_required") {
		t.Fatalf("owner without step-up = %d %s, want 403 step_up_required", recNoStepUp.Code, recNoStepUp.Body.String())
	}

	// Helper to mint a valid passkey step-up for device.owner_key_approve.
	mintStepUp := func(clientID, deviceID string) *auth.ActionStepUpProof {
		beginRec := reqWithOwner(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionOwnerKeyApprove,
			"payload": map[string]string{
				"client_id": clientID,
				"device_id": deviceID,
			},
		})
		if beginRec.Code != http.StatusOK {
			t.Fatalf("stepup/begin = %d %s", beginRec.Code, beginRec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(beginRec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal stepup: %v", err)
		}
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKP.assert(t, out.Challenge, rp),
		}
	}

	// 4. Cross-tenant: device A accessed under Client B must return 404.
	crossProof := mintStepUp(clientB.ID, devA.ID)
	crossPath := "/api/v1/clients/" + clientB.ID + "/devices/" + devA.ID + "/owner-key-approval"
	recCross := reqWithOwner(http.MethodPost, crossPath, map[string]any{"stepup": crossProof})
	if recCross.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant POST = %d %s, want 404", recCross.Code, recCross.Body.String())
	}

	// 5. Valid owner passkey step-up succeeds, records pending approval, never leaks key material.
	validProof := mintStepUp(clientA.ID, devA.ID)
	recOK := reqWithOwner(http.MethodPost, pathA, map[string]any{"stepup": validProof})
	if recOK.Code != http.StatusOK {
		t.Fatalf("valid POST = %d %s, want 200", recOK.Code, recOK.Body.String())
	}
	if strings.Contains(recOK.Body.String(), "MFkwEwYHKoZIzj0") || strings.Contains(recOK.Body.String(), "root-key-1") {
		t.Fatalf("response must never contain key material: %s", recOK.Body.String())
	}

	// 6. GET device now reports owner_key_approval_pending = true.
	recDev := reqWithOwner(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/devices/"+devA.ID, nil)
	if recDev.Code != http.StatusOK {
		t.Fatalf("GET device = %d %s", recDev.Code, recDev.Body.String())
	}
	var devResp Device
	if err := json.Unmarshal(recDev.Body.Bytes(), &devResp); err != nil {
		t.Fatalf("unmarshal device: %v", err)
	}
	if !devResp.OwnerKeyApprovalPending {
		t.Fatal("expected owner_key_approval_pending = true on device detail")
	}
}
