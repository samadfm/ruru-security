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

func TestBitLockerDisableRoleFeatureStepUpAndMountValidation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	store := &perTenantFeatureStore{
		MemStore:  NewMemStore(),
		overrides: map[string]map[string]bool{},
	}
	ca, _ := serverenroll.NewCA("Ruru Test CA", now)
	srv, err := NewServer(Dependencies{
		Now:             func() time.Time { return now },
		CanonicalOrigin: rp.Origin,
		Store:           store,
		Auth:            authSvc,
		CA:              ca,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx := context.Background()
	ownerKP := newAPITestKey(t, "bitlocker-disable-owner")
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
		t.Fatalf("CreateClient: %v", err)
	}
	devA := Device{
		ID:       "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		TenantID: clientA.ID,
		Hostname: "host-a",
		Status:   "active",
	}
	if err := store.UpsertDevice(ctx, devA); err != nil {
		t.Fatalf("UpsertDevice: %v", err)
	}
	_ = store.RegisterRootAuthenticator(ctx, signedcmd.RootAuthenticator{
		KeyID:         "root-bl-1",
		AdminID:       owner.ID,
		PublicKeySPKI: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEbitlockertest",
	})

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

	path := "/api/v1/clients/" + clientA.ID + "/bitlocker/disable"

	// 1. Client admin and viewer must be rejected with 403.
	for _, role := range []auth.Role{auth.RoleClientAdmin, auth.RoleViewer} {
		u := &auth.Admin{
			ID:          "u-" + string(role),
			Role:        role,
			TenantIDs:   []string{clientA.ID},
			TenantRoles: map[string]auth.Role{clientA.ID: role},
		}
		r := httptest.NewRequest(http.MethodPost, path, jsonBody(map[string]any{"device_id": devA.ID, "mount": "C:"}))
		r.SetPathValue("clientID", clientA.ID)
		r = r.WithContext(auth.WithPrincipal(r.Context(), &auth.Session{}, u))
		rec := httptest.NewRecorder()
		srv.handleCreateBitLockerDisableCommand(rec, r)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("role %s: got %d, want 403", role, rec.Code)
		}
	}

	// 2. Client feature override off -> 403.
	_ = store.SetClientFeatureOverride(ctx, clientA.ID, "bitlocker_control", false, owner.ID)
	recOff := reqWithOwner(http.MethodPost, path, map[string]any{"device_id": devA.ID, "mount": "C:"})
	if recOff.Code != http.StatusForbidden {
		t.Fatalf("feature off = %d, want 403", recOff.Code)
	}

	// Enable feature.
	_ = store.SetClientFeatureOverride(ctx, clientA.ID, "bitlocker_control", true, owner.ID)

	// 3. Invalid mount pattern -> 400.
	recBadMount := reqWithOwner(http.MethodPost, path, map[string]any{"device_id": devA.ID, "mount": "C:\\Windows"})
	if recBadMount.Code != http.StatusBadRequest {
		t.Fatalf("bad mount = %d, want 400", recBadMount.Code)
	}

	// 4. Missing passkey step-up -> 403 step_up_required.
	recNoStep := reqWithOwner(http.MethodPost, path, map[string]any{"device_id": devA.ID, "mount": "C:"})
	if recNoStep.Code != http.StatusForbidden || !strings.Contains(recNoStep.Body.String(), "step_up_required") {
		t.Fatalf("no step-up = %d %s, want 403 step_up_required", recNoStep.Code, recNoStep.Body.String())
	}

	// 5. Valid owner passkey step-up creates signed bitlocker.disable command.
	beginRec := reqWithOwner(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
		"action_type": StepUpActionBitLockerDisable,
		"payload": map[string]string{
			"client_id": clientA.ID,
			"device_id": devA.ID,
			"mount":     "C:",
		},
	})
	if beginRec.Code != http.StatusOK {
		t.Fatalf("stepup/begin = %d %s", beginRec.Code, beginRec.Body.String())
	}
	var out struct {
		StepUpID  string `json:"stepup_id"`
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(beginRec.Body.Bytes(), &out)
	proof := &auth.ActionStepUpProof{
		StepUpID:  out.StepUpID,
		Assertion: ownerKP.assert(t, out.Challenge, rp),
	}

	recOK := reqWithOwner(http.MethodPost, path, map[string]any{
		"device_id": devA.ID,
		"mount":     "C:",
		"stepup":    proof,
	})
	if recOK.Code != http.StatusCreated {
		t.Fatalf("valid bitlocker.disable = %d %s, want 201", recOK.Code, recOK.Body.String())
	}
}
