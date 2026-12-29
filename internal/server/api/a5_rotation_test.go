// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/masterkey"
)

// TestA5SessionAndCSRFRotationOnEveryAuthStateChange proves A5:
// On every authentication state transition (mfa_setup_only -> mfa_verified,
// step-up verify, passkey add/remove, password change, TOTP disable, recovery
// code regeneration, and re-login), BOTH the __Host- session cookie AND the
// CSRF token rotate. After every transition:
//  1. Old cookie returns 401 Unauthorized.
//  2. New cookie paired with OLD CSRF token returns 403 Forbidden.
//  3. New cookie paired with NEW CSRF token succeeds.
func TestA5SessionAndCSRFRotationOnEveryAuthStateChange(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 2, 15, 45, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	mk, err := masterkey.Generate()
	if err != nil {
		t.Fatalf("masterkey.Generate: %v", err)
	}
	defer mk.Zero()

	authSvc, err := auth.NewService(auth.Config{
		RP:             rp,
		Store:          auth.NewMemStore(),
		SealTOTP:       mk.Seal,
		OpenTOTP:       mk.Open,
		PasswordPepper: mk.DeriveSubkey("ruru-password-pepper-v1"),
		RecoveryPepper: mk.DeriveSubkey("ruru-recovery-pepper-v1"),
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           NewMemStore(),
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	key1 := newAPITestKey(t, "a5-key-1")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "", key1.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}

	doReq := func(method, path string, body any, cookieVal, csrfVal string) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		if cookieVal != "" {
			r.AddCookie(auth.BuildSessionCookie(cookieVal))
		}
		r.Header.Set("Origin", rp.Origin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		if csrfVal != "" {
			r.Header.Set(auth.CSRFHeaderName, csrfVal)
		}
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		return rec
	}

	assertRotated := func(label string, rec *httptest.ResponseRecorder, oldCookie, oldCSRF string) (string, string) {
		t.Helper()
		var newCookie string
		for _, c := range rec.Result().Cookies() {
			if c.Name == auth.SessionCookieName {
				newCookie = c.Value
			}
		}
		if newCookie == "" || newCookie == oldCookie {
			t.Fatalf("%s: session cookie did not rotate (old=%q new=%q)", label, oldCookie, newCookie)
		}
		newCSRF := rec.Header().Get(auth.CSRFHeaderName)
		if newCSRF == "" {
			var bodyOut struct {
				CSRFToken string `json:"csrf_token"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &bodyOut)
			newCSRF = bodyOut.CSRFToken
		}
		if newCSRF == "" || newCSRF == oldCSRF {
			t.Fatalf("%s: CSRF token did not rotate (old=%q new=%q)", label, oldCSRF, newCSRF)
		}
		// 1. Old session cookie MUST fail with 401.
		if oldRec := doReq(http.MethodGet, "/api/v1/auth/me", nil, oldCookie, ""); oldRec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: old cookie still accepted on /auth/me (%d)", label, oldRec.Code)
		}
		// 2. New cookie + OLD CSRF token MUST fail with 403 on state-changing call.
		if staleRec := doReq(http.MethodPost, "/api/v1/account/passkeys/begin", map[string]any{}, newCookie, oldCSRF); staleRec.Code != http.StatusForbidden {
			t.Fatalf("%s: new cookie + old CSRF expected 403, got %d (%s)", label, staleRec.Code, staleRec.Body.String())
		}
		// 3. New cookie + NEW CSRF token succeeds.
		if okRec := doReq(http.MethodGet, "/api/v1/auth/me", nil, newCookie, newCSRF); okRec.Code != http.StatusOK {
			t.Fatalf("%s: new cookie on /auth/me got %d", label, okRec.Code)
		}
		return newCookie, newCSRF
	}

	mintStepUp := func(ck, csrf string, key *apiTestKey, action string, payload any) *auth.ActionStepUpProof {
		t.Helper()
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": action,
			"payload":     payload,
		}, ck, csrf)
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin(%s): %d %s", action, rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: key.assert(t, out.Challenge, rp),
		}
	}

	// Start from an mfa_setup_only session.
	curCookie, setupSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", true)
	if err != nil {
		t.Fatalf("RotateSession(mfa_setup_only): %v", err)
	}
	curCSRF := auth.CSRFTokenForSession(setupSess)

	// Transition 1: mfa_setup_only -> mfa_verified via TOTP confirm.
	tbRec := doReq(http.MethodPost, "/api/v1/auth/mfa/totp/begin", map[string]any{}, curCookie, curCSRF)
	var tbOut struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(tbRec.Body.Bytes(), &tbOut)
	rawSecret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(tbOut.Secret)
	tcRec := doReq(http.MethodPost, "/api/v1/auth/mfa/totp/confirm", map[string]string{
		"code": auth.ComputeTOTPCode(rawSecret, now.Unix()/auth.TOTPPeriodSeconds),
	}, curCookie, curCSRF)
	if tcRec.Code != http.StatusOK {
		t.Fatalf("totp/confirm: %d %s", tcRec.Code, tcRec.Body.String())
	}
	curCookie, curCSRF = assertRotated("mfa_setup_only -> totp_confirm", tcRec, curCookie, curCSRF)

	// Transition 2: POST /api/v1/auth/stepup/verify rotates cookie + CSRF.
	meRec := doReq(http.MethodGet, "/api/v1/auth/me", nil, curCookie, curCSRF)
	var meOut struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(meRec.Body.Bytes(), &meOut)
	suID, suCh, err := authSvc.BeginActionStepUp(ctx, owner.ID, meOut.SessionID, "settings.audit", "canonical:v1")
	if err != nil {
		t.Fatalf("BeginActionStepUp: %v", err)
	}
	suVerifyRec := doReq(http.MethodPost, "/api/v1/auth/stepup/verify", map[string]any{
		"stepup_id":        suID,
		"action_type":      "settings.audit",
		"canonical_target": "canonical:v1",
		"assertion":        key1.assert(t, base64.RawURLEncoding.EncodeToString(suCh), rp),
	}, curCookie, curCSRF)
	if suVerifyRec.Code != http.StatusOK {
		t.Fatalf("stepup/verify: %d %s", suVerifyRec.Code, suVerifyRec.Body.String())
	}
	curCookie, curCSRF = assertRotated("stepup/verify", suVerifyRec, curCookie, curCSRF)

	// Transition 3: Account set password rotates cookie + CSRF.
	pwProof := mintStepUp(curCookie, curCSRF, key1, StepUpActionSetPassword, map[string]any{"admin_id": owner.ID})
	pwRec := doReq(http.MethodPost, "/api/v1/account/password", map[string]any{
		"new_password": "StrongRotationPassword2026!",
		"stepup":       pwProof,
	}, curCookie, curCSRF)
	if pwRec.Code != http.StatusOK {
		t.Fatalf("account/password: %d %s", pwRec.Code, pwRec.Body.String())
	}
	curCookie, curCSRF = assertRotated("account/password", pwRec, curCookie, curCSRF)

	// Transition 4: Add second passkey rotates cookie + CSRF.
	pkBeg := doReq(http.MethodPost, "/api/v1/account/passkeys/begin", map[string]any{}, curCookie, curCSRF)
	var pkBegOut struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	_ = json.Unmarshal(pkBeg.Body.Bytes(), &pkBegOut)
	key2 := newAPITestKey(t, "a5-key-2")
	pkComp := doReq(http.MethodPost, "/api/v1/account/passkeys/complete", map[string]any{
		"challenge_id": pkBegOut.ChallengeID,
		"registration": key2.register(t, pkBegOut.Challenge, rp),
	}, curCookie, curCSRF)
	if pkComp.Code != http.StatusCreated {
		t.Fatalf("passkeys/complete: %d %s", pkComp.Code, pkComp.Body.String())
	}
	curCookie, curCSRF = assertRotated("account/passkeys/complete", pkComp, curCookie, curCSRF)

	// Transition 5: Remove first passkey rotates cookie + CSRF.
	cred1B64 := base64.RawURLEncoding.EncodeToString(key1.credID)
	remProof := mintStepUp(curCookie, curCSRF, key2, StepUpActionRemoveCredential, map[string]any{
		"admin_id": owner.ID, "kind": "passkey", "credential_id": cred1B64,
	})
	remRec := doReq(http.MethodDelete, "/api/v1/account/passkeys/"+cred1B64, map[string]any{"stepup": remProof}, curCookie, curCSRF)
	if remRec.Code != http.StatusOK {
		t.Fatalf("DELETE passkey: %d %s", remRec.Code, remRec.Body.String())
	}
	curCookie, curCSRF = assertRotated("account/passkeys/delete", remRec, curCookie, curCSRF)

	// Transition 6: Disable TOTP rotates cookie + CSRF.
	disTOTPProof := mintStepUp(curCookie, curCSRF, key2, StepUpActionRemoveCredential, map[string]any{
		"admin_id": owner.ID, "kind": "totp",
	})
	disTOTPRec := doReq(http.MethodDelete, "/api/v1/account/totp", map[string]any{"stepup": disTOTPProof}, curCookie, curCSRF)
	if disTOTPRec.Code != http.StatusOK {
		t.Fatalf("DELETE totp: %d %s", disTOTPRec.Code, disTOTPRec.Body.String())
	}
	curCookie, curCSRF = assertRotated("account/totp/delete", disTOTPRec, curCookie, curCSRF)

	// Transition 7: Regenerate recovery codes rotates cookie + CSRF.
	regenProof := mintStepUp(curCookie, curCSRF, key2, StepUpActionRegenRecovery, map[string]any{"admin_id": owner.ID})
	regenRec := doReq(http.MethodPost, "/api/v1/account/recovery-codes/regenerate", map[string]any{"stepup": regenProof}, curCookie, curCSRF)
	if regenRec.Code != http.StatusOK {
		t.Fatalf("recovery-codes/regenerate: %d %s", regenRec.Code, regenRec.Body.String())
	}
	curCookie, curCSRF = assertRotated("account/recovery-codes/regenerate", regenRec, curCookie, curCSRF)

	// Transition 8: Passkey re-login rotates cookie + CSRF.
	lBeg := doReq(http.MethodPost, "/api/v1/auth/login/begin", map[string]string{"email": owner.Email}, "", "")
	var lBegOut struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	_ = json.Unmarshal(lBeg.Body.Bytes(), &lBegOut)
	lComp := doReq(http.MethodPost, "/api/v1/auth/login/complete", map[string]any{
		"challenge_id": lBegOut.ChallengeID,
		"email":        owner.Email,
		"password":     "StrongRotationPassword2026!",
		"assertion":    key2.assert(t, lBegOut.Challenge, rp),
	}, curCookie, "")
	if lComp.Code != http.StatusOK {
		t.Fatalf("login/complete: %d %s", lComp.Code, lComp.Body.String())
	}
	assertRotated("auth/login/complete", lComp, curCookie, curCSRF)
}
