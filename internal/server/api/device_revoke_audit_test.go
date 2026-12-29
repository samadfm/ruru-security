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
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

// TestDeviceRevokeWritesAuditEvent verifies that retiring (revoking) a device
// writes a device.revoked audit entry. If the AppendAudit call is removed from
// handleRevokeDevice, this test fails because no matching audit row exists.
func TestDeviceRevokeWritesAuditEvent(t *testing.T) {
	t.Parallel()

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	mem := NewMemStore()
	ca, _ := serverenroll.NewCA("Ruru Test CA", time.Now())
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		Store:           mem,
		Auth:            authSvc,
		CA:              ca,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx := context.Background()
	ownerKP := newAPITestKey(t, "owner-stepup-device-revoke")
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

	req := func(method, path string, body any) *httptest.ResponseRecorder {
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

	mintStepUp := func(actionType string, payload any) *auth.ActionStepUpProof {
		rec := req(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": actionType,
			"payload":     payload,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin(%s): status %d body=%s", actionType, rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal stepup/begin: %v", err)
		}
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKP.assert(t, out.Challenge, rp),
		}
	}

	client, err := mem.CreateClient(ctx, Client{Name: "Acme Ltd"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	deviceID := "dev-retire-1"
	if err := mem.UpsertDevice(ctx, Device{ID: deviceID, TenantID: client.ID, Hostname: "RETIRE-PC", OSName: "Windows 11", Status: "active"}); err != nil {
		t.Fatalf("UpsertDevice: %v", err)
	}

	// Retire (revoke) the device with a valid step-up proof.
	revProof := mintStepUp(StepUpActionDeviceRevoke, map[string]any{"client_id": client.ID, "device_id": deviceID})
	rec := req(http.MethodPost, "/api/v1/clients/"+client.ID+"/devices/"+deviceID+"/revoke", map[string]any{"stepup": revProof})
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke returned %d: %s", rec.Code, rec.Body.String())
	}

	// Verify the device was retired.
	got, err := mem.GetDevice(ctx, client.ID, deviceID)
	if err != nil {
		t.Fatalf("GetDevice: %v", err)
	}
	if got.Status != "revoked" {
		t.Fatalf("device status = %q, want %q", got.Status, "revoked")
	}

	// Verify the audit entry was written.
	audits, err := mem.ListAudit(ctx, AuditQuery{ClientID: client.ID})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	found := false
	for _, a := range audits {
		if a.Action == "device.revoked" && a.Target == deviceID {
			if a.Details["new_status"] != "revoked" {
				t.Fatalf("audit new_status = %q, want %q", a.Details["new_status"], "revoked")
			}
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no device.revoked audit entry found after revoking device")
	}
}
