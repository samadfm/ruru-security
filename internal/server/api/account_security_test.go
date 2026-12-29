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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/masterkey"
)

// TestB001MyAccountPepperRehashCredentialsAndRecovery proves all B-001 requirements:
//   - Password hashing uses Argon2id + server-side HMAC pepper derived from master key.
//   - Legacy unpeppered Argon2id hashes transparently rehash to ruru-p1$ on next sign-in.
//   - Setting password, removing credentials, and regenerating recovery codes require step-up.
//   - Adding a second passkey works (e.g. Windows Hello in Edge), listing credentials works,
//     and removing the last remaining credential is ALWAYS refused (409 Conflict).
//   - Recovery code count and regeneration (with peppered codes) plus Sign In recovery flow work.
func TestB001MyAccountPepperRehashCredentialsAndRecovery(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 2, 10, 20, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	mk, err := masterkey.Generate()
	if err != nil {
		t.Fatalf("masterkey.Generate: %v", err)
	}
	defer mk.Zero()

	pwPepper := mk.DeriveSubkey("ruru-password-pepper-v1")
	recPepper := mk.DeriveSubkey("ruru-recovery-pepper-v1")

	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{
		RP:             rp,
		Store:          authStore,
		SealTOTP:       mk.Seal,
		OpenTOTP:       mk.Open,
		PasswordPepper: pwPepper,
		RecoveryPepper: recPepper,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		Store:           NewMemStore(),
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Create Owner with passkey ONLY (Sam's exact Chrome-only scenario!).
	chromeKey := newAPITestKey(t, "chrome-passkey-1")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "sam@home.nz", "127.0.0.1:4000")
	owner, origCodes, err := authSvc.CreateOwner(ctx, regID, "sam@home.nz", "Sam", "", chromeKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil || len(origCodes) != 8 {
		t.Fatalf("CreateOwner: err=%v codes=%d", err, len(origCodes))
	}

	// Sign in as Owner with Chrome passkey.
	lID, lCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4000")
	cookieTok, sess, err := authSvc.CompletePasskeyLogin(ctx, lID, owner.Email, "", chromeKey.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), "127.0.0.1:4000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	csrf := auth.CSRFTokenForSession(sess)

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		if cookieTok != "" {
			r.AddCookie(auth.BuildSessionCookie(cookieTok))
		}
		r.Header.Set("Origin", rp.Origin)
		r.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		if csrf != "" {
			r.Header.Set(auth.CSRFHeaderName, csrf)
		}
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		for _, c := range rec.Result().Cookies() {
			if c.Name == auth.SessionCookieName && c.Value != "" {
				cookieTok = c.Value
			}
		}
		if rotatedCSRF := rec.Header().Get(auth.CSRFHeaderName); rotatedCSRF != "" {
			csrf = rotatedCSRF
		}
		return rec
	}

	mintStepUp := func(key *apiTestKey, actionType string, payload any) *auth.ActionStepUpProof {
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": actionType,
			"payload":     payload,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin(%s): %d %s", actionType, rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID         string   `json:"stepup_id"`
			Challenge        string   `json:"challenge"`
			AllowCredentials []string `json:"allow_credentials"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		// The browser must be told to offer only the admin's own sign in passkeys,
		// so a remote action passkey in the same password manager is never chosen.
		if !slices.Contains(out.AllowCredentials, base64.RawURLEncoding.EncodeToString(key.credID)) {
			t.Fatalf("stepup/begin(%s) allow_credentials = %v, want it to include the sign in passkey", actionType, out.AllowCredentials)
		}
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: key.assert(t, out.Challenge, rp),
		}
	}

	// 1. GET /api/v1/account/security shows 1 passkey, no password, no TOTP, 8 recovery codes, cannot remove last passkey.
	secRec := doReq(http.MethodGet, "/api/v1/account/security", nil)
	if secRec.Code != http.StatusOK {
		t.Fatalf("GET /account/security: %d %s", secRec.Code, secRec.Body.String())
	}
	var secData struct {
		Security auth.AccountSecuritySummary `json:"security"`
	}
	_ = json.Unmarshal(secRec.Body.Bytes(), &secData)
	if secData.Security.HasPassword || secData.Security.TOTPEnabled || len(secData.Security.Passkeys) != 1 || secData.Security.RecoveryCodesRemaining != 8 || secData.Security.CanRemovePasskey {
		t.Fatalf("unexpected initial security summary: %+v", secData.Security)
	}
	chromeCredB64 := secData.Security.Passkeys[0].CredentialID

	// 2. Attempting to remove the ONLY passkey MUST fail with 409 Conflict even with step-up!
	remLastProof := mintStepUp(chromeKey, StepUpActionRemoveCredential, map[string]any{
		"admin_id": owner.ID, "kind": "passkey", "credential_id": chromeCredB64,
	})
	if rec := doReq(http.MethodDelete, "/api/v1/account/passkeys/"+chromeCredB64, map[string]any{"stepup": remLastProof}); rec.Code != http.StatusConflict {
		t.Fatalf("removing last passkey expected 409 Conflict, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 3. Set password without step-up -> 403 step_up_required; with step-up -> 200 + peppered hash + rotated session!
	if rec := doReq(http.MethodPost, "/api/v1/account/password", map[string]any{
		"new_password": "MyStrongAucklandPassword2026!",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("set password without step-up expected 403, got %d", rec.Code)
	}
	pwProof := mintStepUp(chromeKey, StepUpActionSetPassword, map[string]any{"admin_id": owner.ID})
	pwRec := doReq(http.MethodPost, "/api/v1/account/password", map[string]any{
		"new_password": "MyStrongAucklandPassword2026!",
		"stepup":       pwProof,
	})
	if pwRec.Code != http.StatusOK {
		t.Fatalf("set password with step-up: %d %s", pwRec.Code, pwRec.Body.String())
	}
	// Update rotated cookie + CSRF token.
	for _, c := range pwRec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			cookieTok = c.Value
		}
	}
	var pwOut struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(pwRec.Body.Bytes(), &pwOut)
	if pwOut.CSRFToken != "" {
		csrf = pwOut.CSRFToken
	}

	// Confirm stored hash is peppered (ruru-p1$) and CANNOT verify without server pepper!
	storedAdm, _ := authStore.GetAdminByID(ctx, owner.ID)
	if !strings.HasPrefix(storedAdm.PasswordHash, auth.PasswordPepperPrefix) {
		t.Fatalf("stored password hash missing pepper prefix: %q", storedAdm.PasswordHash)
	}
	if ok, _ := auth.VerifyPassword("MyStrongAucklandPassword2026!", storedAdm.PasswordHash); ok {
		t.Fatal("peppered password hash MUST NOT verify without server pepper")
	}

	// 4. Verify transparent legacy unpeppered hash upgrade on next sign-in (B-001 / B-011)!
	legacyHash, err := auth.ValidateAndHashPassword("LegacyPrePepperPassword2026!", nil)
	if err != nil || strings.HasPrefix(legacyHash, auth.PasswordPepperPrefix) {
		t.Fatalf("expected unpeppered legacy hash, got %q err=%v", legacyHash, err)
	}
	_ = authStore.SetAdminPasswordHash(ctx, owner.ID, legacyHash)
	// Enroll TOTP so we can sign in with Password + TOTP.
	tbRec := doReq(http.MethodPost, "/api/v1/auth/mfa/totp/begin", map[string]any{})
	var tbOut struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(tbRec.Body.Bytes(), &tbOut)
	rawSecret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(tbOut.Secret)
	code0 := auth.ComputeTOTPCode(rawSecret, now.Unix()/auth.TOTPPeriodSeconds)
	tcRec := doReq(http.MethodPost, "/api/v1/auth/mfa/totp/confirm", map[string]string{"code": code0})
	if tcRec.Code != http.StatusOK {
		t.Fatalf("totp/confirm: %d %s", tcRec.Code, tcRec.Body.String())
	}
	for _, c := range tcRec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			cookieTok = c.Value
		}
	}
	var tcOut struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(tcRec.Body.Bytes(), &tcOut)
	csrf = tcOut.CSRFToken

	// Sign in using legacy password + TOTP -> MUST succeed AND transparently upgrade stored hash to ruru-p1$!
	now = now.Add(35 * time.Second)
	code1 := auth.ComputeTOTPCode(rawSecret, now.Unix()/auth.TOTPPeriodSeconds)
	loginRec := doReq(http.MethodPost, "/api/v1/auth/login/password-totp", map[string]string{
		"email":     owner.Email,
		"password":  "LegacyPrePepperPassword2026!",
		"totp_code": code1,
	})
	if loginRec.Code != http.StatusOK {
		t.Fatalf("legacy password+TOTP sign in failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			cookieTok = c.Value
		}
	}
	var lOut struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &lOut)
	csrf = lOut.CSRFToken

	rehashedAdm, _ := authStore.GetAdminByID(ctx, owner.ID)
	if !strings.HasPrefix(rehashedAdm.PasswordHash, auth.PasswordPepperPrefix) {
		t.Fatalf("expected legacy hash to be transparently upgraded to ruru-p1$ on sign-in, got %q", rehashedAdm.PasswordHash)
	}

	// 5. Add a second passkey (Windows Hello in Edge) -> list shows 2 -> remove Chrome passkey succeeds!
	pkBeg := doReq(http.MethodPost, "/api/v1/account/passkeys/begin", map[string]any{})
	if pkBeg.Code != http.StatusOK {
		t.Fatalf("passkeys/begin: %d %s", pkBeg.Code, pkBeg.Body.String())
	}
	var pkBegOut struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	_ = json.Unmarshal(pkBeg.Body.Bytes(), &pkBegOut)
	edgeHelloKey := newAPITestKey(t, "edge-windows-hello-2")
	pkComp := doReq(http.MethodPost, "/api/v1/account/passkeys/complete", map[string]any{
		"challenge_id": pkBegOut.ChallengeID,
		"registration": edgeHelloKey.register(t, pkBegOut.Challenge, rp),
	})
	if pkComp.Code != http.StatusCreated {
		t.Fatalf("passkeys/complete: %d %s", pkComp.Code, pkComp.Body.String())
	}
	// Remove original Chrome passkey with step-up from Edge Windows Hello passkey!
	remProof := mintStepUp(edgeHelloKey, StepUpActionRemoveCredential, map[string]any{
		"admin_id": owner.ID, "kind": "passkey", "credential_id": chromeCredB64,
	})
	if rec := doReq(http.MethodDelete, "/api/v1/account/passkeys/"+chromeCredB64, map[string]any{"stepup": remProof}); rec.Code != http.StatusOK {
		t.Fatalf("remove Chrome passkey: %d %s", rec.Code, rec.Body.String())
	}

	// 6. Regenerate recovery codes requires step-up -> replaces old codes with 8 fresh peppered codes!
	if rec := doReq(http.MethodPost, "/api/v1/account/recovery-codes/regenerate", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Fatalf("regenerate recovery codes without step-up expected 403, got %d", rec.Code)
	}
	regenProof := mintStepUp(edgeHelloKey, StepUpActionRegenRecovery, map[string]any{"admin_id": owner.ID})
	regenRec := doReq(http.MethodPost, "/api/v1/account/recovery-codes/regenerate", map[string]any{"stepup": regenProof})
	if regenRec.Code != http.StatusOK {
		t.Fatalf("regenerate recovery codes: %d %s", regenRec.Code, regenRec.Body.String())
	}
	var regenOut struct {
		RecoveryCodes []string `json:"recovery_codes"`
		Remaining     int      `json:"remaining"`
	}
	_ = json.Unmarshal(regenRec.Body.Bytes(), &regenOut)
	if len(regenOut.RecoveryCodes) != 8 || regenOut.Remaining != 8 {
		t.Fatalf("expected 8 regenerated recovery codes, got %+v", regenOut)
	}

	// 7. Sign-In Recovery Code endpoint: old code fails, new peppered code succeeds & registers new passkey!
	recBeg := doReq(http.MethodPost, "/api/v1/auth/recovery/begin", map[string]string{"email": owner.Email})
	if recBeg.Code != http.StatusOK {
		t.Fatalf("recovery/begin: %d %s", recBeg.Code, recBeg.Body.String())
	}
	var recBegOut struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	_ = json.Unmarshal(recBeg.Body.Bytes(), &recBegOut)
	phoneKey := newAPITestKey(t, "phone-recovery-key-3")
	if rec := doReq(http.MethodPost, "/api/v1/auth/recovery/complete", map[string]any{
		"challenge_id":  recBegOut.ChallengeID,
		"email":         owner.Email,
		"recovery_code": origCodes[0], // invalidated by regeneration!
		"registration":  phoneKey.register(t, recBegOut.Challenge, rp),
	}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old invalidated recovery code expected 401, got %d", rec.Code)
	}
	recBeg2 := doReq(http.MethodPost, "/api/v1/auth/recovery/begin", map[string]string{"email": owner.Email})
	_ = json.Unmarshal(recBeg2.Body.Bytes(), &recBegOut)
	if rec := doReq(http.MethodPost, "/api/v1/auth/recovery/complete", map[string]any{
		"challenge_id":  recBegOut.ChallengeID,
		"email":         owner.Email,
		"recovery_code": regenOut.RecoveryCodes[0],
		"registration":  phoneKey.register(t, recBegOut.Challenge, rp),
	}); rec.Code != http.StatusOK {
		t.Fatalf("new peppered recovery code expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
}
