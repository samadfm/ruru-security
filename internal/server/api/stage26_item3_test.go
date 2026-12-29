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
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/masterkey"
)

// TestStage26Item3SessionRotationOnEveryElevation proves
//   - MFA enrollment completion deletes the old mfa_setup_only session row and
//     issues a brand-new __Host-ruru_session cookie; the old mfa_setup_only
//     cookie MUST return 401 immediately after enrollment.
//   - Password+TOTP login deletes any prior session row and issues a new cookie.
//   - OIDC login deletes any prior session row and issues a new cookie.
func TestStage26Item3SessionRotationOnEveryElevation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 2, 9, 10, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	mk, err := masterkey.Generate()
	if err != nil {
		t.Fatalf("masterkey.Generate: %v", err)
	}
	defer mk.Zero()

	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{
		RP:       rp,
		Store:    authStore,
		SealTOTP: mk.Seal,
		OpenTOTP: mk.Open,
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	apiStore := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		Store:           apiStore,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Create Owner with password + passkey.
	ownerKP := newAPITestKey(t, "owner-item3")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4000")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "CorrectHorseBatteryStaple99!", ownerKP.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}

	// Simulate an mfa_setup_only session (after ResetMFA or first-time forced MFA setup).
	if err := authSvc.ResetMFACLI(ctx, owner.Email, "Administrator"); err != nil {
		t.Fatalf("ResetMFACLI: %v", err)
	}
	setupCookieTok, setupSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4000", true)
	if err != nil {
		t.Fatalf("RotateSession(mfa_setup_only): %v", err)
	}
	setupCSRF := auth.CSRFTokenForSession(setupSess)

	doReq := func(method, path string, body any, cookieVal, csrf string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		if cookieVal != "" {
			r.AddCookie(auth.BuildSessionCookie(cookieVal))
		}
		r.Header.Set("Origin", rp.Origin)
		r.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		if csrf != "" {
			r.Header.Set(auth.CSRFHeaderName, csrf)
		}
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		return rec
	}

	// 1. mfa_setup_only cookie gets 403 on /api/v1/clients before MFA enrollment.
	if rec := doReq(http.MethodGet, "/api/v1/clients", nil, setupCookieTok, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("mfa_setup_only on /clients: got %d want 403", rec.Code)
	}

	// 2. Complete TOTP enrollment -> rotates session and deletes old mfa_setup_only row!
	begRec := doReq(http.MethodPost, "/api/v1/auth/mfa/totp/begin", map[string]any{}, setupCookieTok, setupCSRF)
	if begRec.Code != http.StatusOK {
		t.Fatalf("totp/begin got %d: %s", begRec.Code, begRec.Body.String())
	}
	var begOut struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(begRec.Body.Bytes(), &begOut)
	rawSecret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(begOut.Secret)
	if err != nil {
		t.Fatalf("decode TOTP secret: %v", err)
	}
	step0 := now.Unix() / auth.TOTPPeriodSeconds
	code0 := auth.ComputeTOTPCode(rawSecret, step0)

	confRec := doReq(http.MethodPost, "/api/v1/auth/mfa/totp/confirm", map[string]string{"code": code0}, setupCookieTok, setupCSRF)
	if confRec.Code != http.StatusOK {
		t.Fatalf("totp/confirm got %d: %s", confRec.Code, confRec.Body.String())
	}
	var rotatedCookie *http.Cookie
	for _, c := range confRec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			rotatedCookie = c
		}
	}
	if rotatedCookie == nil || !strings.HasPrefix(rotatedCookie.Name, "__Host-") || rotatedCookie.Value == "" || rotatedCookie.Value == setupCookieTok {
		t.Fatalf("expected brand-new __Host- cookie after TOTP enrollment, got %+v", rotatedCookie)
	}
	var confOut struct {
		SessionID string `json:"session_id"`
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(confRec.Body.Bytes(), &confOut)
	if confOut.SessionID == "" || confOut.SessionID == setupSess.ID {
		t.Fatalf("expected new session ID after TOTP enrollment, got %q (old %q)", confOut.SessionID, setupSess.ID)
	}

	// REQUIRED TEST: old mfa_setup_only cookie MUST return 401 immediately after enrollment!
	if rec := doReq(http.MethodGet, "/api/v1/auth/me", nil, setupCookieTok, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old mfa_setup_only cookie on /auth/me after enrollment: got %d want 401", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/api/v1/clients", nil, setupCookieTok, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old mfa_setup_only cookie on /clients after enrollment: got %d want 401", rec.Code)
	}
	// Brand-new rotated cookie has full access (200 OK on /clients).
	if rec := doReq(http.MethodGet, "/api/v1/clients", nil, rotatedCookie.Value, ""); rec.Code != http.StatusOK {
		t.Fatalf("rotated cookie on /clients: got %d want 200", rec.Code)
	}

	// 3. Password+TOTP login while carrying an old cookie MUST delete the old session row!
	now = now.Add(35 * time.Second)
	code1 := auth.ComputeTOTPCode(rawSecret, now.Unix()/auth.TOTPPeriodSeconds)
	pwRec := doReq(http.MethodPost, "/api/v1/auth/login/password-totp", map[string]string{
		"email":     owner.Email,
		"password":  "CorrectHorseBatteryStaple99!",
		"totp_code": code1,
	}, rotatedCookie.Value, "")
	if pwRec.Code != http.StatusOK {
		t.Fatalf("password-totp login got %d: %s", pwRec.Code, pwRec.Body.String())
	}
	var pwCookie *http.Cookie
	for _, c := range pwRec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			pwCookie = c
		}
	}
	if pwCookie == nil || pwCookie.Value == rotatedCookie.Value {
		t.Fatalf("password login must rotate session cookie")
	}
	if rec := doReq(http.MethodGet, "/api/v1/auth/me", nil, rotatedCookie.Value, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("prior cookie after password login: got %d want 401", rec.Code)
	}

	// 4. OIDC login callback MUST delete prior session row and issue brand-new session!
	oidcCookieTok, oidcSess, err := authSvc.CompleteOIDCLogin(ctx, owner.ID, pwCookie.Value, "127.0.0.1:4001")
	if err != nil || oidcCookieTok == pwCookie.Value || oidcSess.ID == "" {
		t.Fatalf("CompleteOIDCLogin failed: err=%v", err)
	}
	if rec := doReq(http.MethodGet, "/api/v1/auth/me", nil, pwCookie.Value, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("prior cookie after OIDC login: got %d want 401", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/api/v1/auth/me", nil, oidcCookieTok, ""); rec.Code != http.StatusOK {
		t.Fatalf("new OIDC cookie on /auth/me: got %d want 200", rec.Code)
	}
}
