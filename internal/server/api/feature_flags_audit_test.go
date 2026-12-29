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

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestFeatureFlagChangeWritesAuditEvent verifies that changing a feature flag
// over PUT /api/v1/settings/feature-flags writes a feature_flag.changed audit
// entry carrying the admin id as Actor and the flag name as Target, and that
// the entry holds no secret.
//
// If the AppendAudit call is removed from handleSetFeatureFlag (router.go),
// this test fails because no matching audit row exists. The fix (writing the
// audit row in the handler) is intentionally not part of this test-only
// change, so the test fails until that production code is added.
func TestFeatureFlagChangeWritesAuditEvent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	mem := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           mem,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ownerKey := newAPITestKey(t, "ff-audit-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	lID, lCh, err := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4200")
	if err != nil {
		t.Fatalf("BeginPasskeyLogin: %v", err)
	}
	cookieTok, ownerSess, err := authSvc.CompletePasskeyLogin(ctx, lID, owner.Email, "OwnerStrongPass!1234",
		ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), "127.0.0.1:4200")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	authHeaders := func(req *http.Request) {
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
		req.AddCookie(auth.BuildSessionCookie(cookieTok))
	}

	// setFlag changes the vault flag with a passkey step-up and asserts 200.
	setFlag := func(enabled bool) {
		t.Helper()
		stepBody, _ := json.Marshal(map[string]any{
			"action_type": StepUpActionFeatureFlagVault,
			"payload":     map[string]any{"flag": "vault", "enabled": enabled},
		})
		stepReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/stepup/begin", bytes.NewReader(stepBody))
		authHeaders(stepReq)
		stepReq.Header.Set("Content-Type", "application/json")
		stepRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(stepRec, stepReq)
		if stepRec.Code != http.StatusOK {
			t.Fatalf("stepup/begin = %d: %s", stepRec.Code, stepRec.Body.String())
		}
		var ch struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(stepRec.Body.Bytes(), &ch); err != nil {
			t.Fatalf("decode stepup challenge: %v", err)
		}
		putBody, _ := json.Marshal(map[string]any{
			"flag":    "vault",
			"enabled": enabled,
			"stepup": auth.ActionStepUpProof{
				StepUpID:  ch.StepUpID,
				Assertion: ownerKey.assert(t, ch.Challenge, rp),
			},
		})
		putReq := httptest.NewRequest(http.MethodPut, "/api/v1/settings/feature-flags", bytes.NewReader(putBody))
		authHeaders(putReq)
		putReq.Header.Set("Content-Type", "application/json")
		putRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(putRec, putReq)
		if putRec.Code != http.StatusOK {
			t.Fatalf("PUT /api/v1/settings/feature-flags = %d: %s", putRec.Code, putRec.Body.String())
		}
	}

	setFlag(true)

	// The audit row must exist: installation level (ClientID empty), Actor is
	// the admin id (never the email), Target is the flag name.
	audits, err := mem.ListAudit(ctx, AuditQuery{})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	found := false
	for _, a := range audits {
		if a.Action != "feature_flag.changed" || a.Target != "vault" {
			continue
		}
		if a.Actor != owner.ID {
			t.Fatalf("audit actor = %q, want admin id %q", a.Actor, owner.ID)
		}
		if a.Actor == owner.Email {
			t.Fatal("audit actor is the admin email, want the admin id")
		}
		if a.Details["flag"] != "vault" {
			t.Fatalf("audit details flag = %q, want %q", a.Details["flag"], "vault")
		}
		if a.Details["enabled"] != "true" {
			t.Fatalf("audit details enabled = %q, want %q", a.Details["enabled"], "true")
		}
		// The entry must hold no secret: no secret detail key and no secret
		// material in any value.
		for k, v := range a.Details {
			if isSecretDetailKey(k) {
				t.Fatalf("audit detail key is secret: %q", k)
			}
			lv := strings.ToLower(v)
			if strings.Contains(lv, "password") || strings.Contains(lv, "secret") ||
				strings.Contains(lv, "token") || strings.Contains(lv, "recovery") {
				t.Fatalf("audit detail value holds secret material: %q = %q", k, v)
			}
		}
		found = true
		break
	}
	if !found {
		t.Fatal("no feature_flag.changed audit entry found after changing the vault feature flag")
	}
}
