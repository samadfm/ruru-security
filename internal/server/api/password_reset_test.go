// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

type failingAuditStore struct {
	Store
	mu         sync.Mutex
	failAction string
}

func (f *failingAuditStore) setFailAction(action string) {
	f.mu.Lock()
	f.failAction = action
	f.mu.Unlock()
}

func (f *failingAuditStore) AppendAudit(ctx context.Context, entry AuditEntry) error {
	f.mu.Lock()
	target := f.failAction
	f.mu.Unlock()
	if target != "" && entry.Action == target {
		return errors.New("simulated audit disk failure")
	}
	return f.Store.AppendAudit(ctx, entry)
}

func TestPasswordResetFlowRateLimitExpirySingleUseMFAAndAudit(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 7, 13, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemStore()
	if _, err := store.SaveSMTPSettings(ctx, SMTPSettings{
		Preset:      "microsoft365",
		Host:        "smtp.office365.com",
		Port:        587,
		TLSMode:     "starttls",
		FromAddress: "ruru@example.co.nz",
		Password:    "secret",
	}); err != nil {
		t.Fatal(err)
	}

	sentCh := make(chan string, 4)
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: "https://localhost:9443",
		AllowedOrigins:  []string{"https://localhost:9443"},
		Store:           store,
		Auth:            authSvc,
		PasswordResetEmailSender: func(_ context.Context, _ SMTPSettings, _, _, resetURL string, _ time.Time) error {
			sentCh <- resetURL
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ownerKey := newAPITestKey(t, "reset-owner-key")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "InitialStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

	postPreAuth := func(path string, body any, remoteIP string) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(body)
		req := httptest.NewRequest(http.MethodPost, path, &buf)
		req.RemoteAddr = remoteIP
		req.Header.Set("Origin", "https://localhost:9443")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("X-Ruru-Request", "1")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. Unknown email returns exact same 200 message as known email (no enumeration).
	recUnknown := postPreAuth("/api/v1/auth/password-reset/request", map[string]any{"email": "nobody@ruru.local"}, "10.0.0.1:1000")
	recKnown := postPreAuth("/api/v1/auth/password-reset/request", map[string]any{"email": "owner@ruru.local"}, "10.0.0.2:1000")
	if recUnknown.Code != http.StatusOK || recKnown.Code != http.StatusOK {
		t.Fatalf("status unknown=%d known=%d, want 200,200", recUnknown.Code, recKnown.Code)
	}
	if recUnknown.Body.String() != recKnown.Body.String() {
		t.Fatalf("responses differ:\nunknown=%s\nknown=%s", recUnknown.Body.String(), recKnown.Body.String())
	}
	var sentURL string
	select {
	case sentURL = <-sentCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async password reset email")
	}
	if !strings.Contains(sentURL, "/#reset=") {
		t.Fatalf("expected reset URL to be sent, got %q", sentURL)
	}
	tok, _ := url.QueryUnescape(strings.SplitN(sentURL, "/#reset=", 2)[1])

	// 2. Rate limit triggers 429 on 6th request from same IP within 15m.
	for i := 0; i < 5; i++ {
		r := postPreAuth("/api/v1/auth/password-reset/request", map[string]any{"email": "nobody@ruru.local"}, "10.0.0.9:1000")
		if r.Code != http.StatusOK {
			t.Fatalf("req %d status = %d, want 200", i+1, r.Code)
		}
	}
	recLimited := postPreAuth("/api/v1/auth/password-reset/request", map[string]any{"email": "nobody@ruru.local"}, "10.0.0.9:1000")
	if recLimited.Code != http.StatusTooManyRequests {
		t.Fatalf("6th req status = %d, want 429", recLimited.Code)
	}

	// 3. Complete reset succeeds once; second use of same token fails (single-use).
	recDone := postPreAuth("/api/v1/auth/password-reset/complete", map[string]any{
		"token":        tok,
		"new_password": "BrandNewStrongPassword!9876",
	}, "10.0.0.2:1000")
	if recDone.Code != http.StatusOK {
		t.Fatalf("complete reset = %d: %s", recDone.Code, recDone.Body.String())
	}
	recReuse := postPreAuth("/api/v1/auth/password-reset/complete", map[string]any{
		"token":        tok,
		"new_password": "AnotherStrongPassword!9876",
	}, "10.0.0.2:1000")
	if recReuse.Code != http.StatusBadRequest {
		t.Fatalf("reused token status = %d, want 400", recReuse.Code)
	}

	// 4. After reset, password alone without valid TOTP/passkey still cannot sign in.
	recNoMFA := postPreAuth("/api/v1/auth/login/password-totp", map[string]any{
		"email":     "owner@ruru.local",
		"password":  "BrandNewStrongPassword!9876",
		"totp_code": "000000",
	}, "10.0.0.2:1000")
	if recNoMFA.Code != http.StatusUnauthorized {
		t.Fatalf("login without valid 2nd factor = %d, want 401", recNoMFA.Code)
	}

	// 5. Expired token (>15m) is refused.
	rec2 := postPreAuth("/api/v1/auth/password-reset/request", map[string]any{"email": "owner@ruru.local"}, "10.0.0.3:1000")
	if rec2.Code != http.StatusOK {
		t.Fatalf("second reset request failed: %d", rec2.Code)
	}
	select {
	case sentURL = <-sentCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for second async password reset email")
	}
	if !strings.Contains(sentURL, "/#reset=") {
		t.Fatalf("second reset URL missing: %q", sentURL)
	}
	tok2, _ := url.QueryUnescape(strings.SplitN(sentURL, "/#reset=", 2)[1])
	now = now.Add(16 * time.Minute)
	recExp := postPreAuth("/api/v1/auth/password-reset/complete", map[string]any{
		"token":        tok2,
		"new_password": "ExpiredTryPassword!9876",
	}, "10.0.0.3:1000")
	if recExp.Code != http.StatusBadRequest {
		t.Fatalf("expired token status = %d, want 400", recExp.Code)
	}

	// 6. Audit rows written for requested + completed.
	audits, _ := store.ListAudit(ctx, AuditQuery{Limit: 20})
	seen := map[string]bool{}
	for _, a := range audits {
		if a.Target == owner.ID {
			seen[a.Action] = true
		}
	}
	if !seen["auth.password_reset_requested"] || !seen["auth.password_reset_completed"] {
		t.Fatalf("missing password reset audit entries: %+v", seen)
	}
}

func TestSMTPPresetsAndPlainErrorClassification(t *testing.T) {
	presets := BuiltinSMTPPresets()
	if len(presets) != 4 {
		t.Fatalf("got %d SMTP presets, want 4", len(presets))
	}
	wantIDs := map[string]bool{
		"microsoft365":       true,
		"google_workspace":   true,
		"gmail_app_password": true,
		"generic":            true,
	}
	for _, p := range presets {
		if !wantIDs[p.ID] {
			t.Errorf("unexpected preset id %q", p.ID)
		}
	}
	for _, tc := range []struct {
		errText  string
		wantCode string
	}{
		{"534-5.7.9 Application-specific password required", "needs_app_password"},
		{"535 5.7.8 Authentication unsuccessful", "wrong_password"},
		{"dial tcp 52.96.1.1:587: i/o timeout", "blocked_port"},
		{"x509: certificate signed by unknown authority", "tls_error"},
	} {
		code, plain := classifySMTPError(errors.New(tc.errText))
		if code != tc.wantCode || plain == "" {
			t.Errorf("classifySMTPError(%q) = (%q, %q), want %q", tc.errText, code, plain, tc.wantCode)
		}
	}
}

func TestPasswordResetMSG0214Items1To8(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 7, 14, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	memStore := NewMemStore()
	if _, err := memStore.SaveSMTPSettings(ctx, SMTPSettings{
		Preset:      "microsoft365",
		Host:        "smtp.office365.com",
		Port:        587,
		TLSMode:     "starttls",
		FromAddress: "ruru@example.co.nz",
		Password:    "secret",
	}); err != nil {
		t.Fatal(err)
	}
	wrapStore := &failingAuditStore{Store: memStore}

	type sentCapture struct {
		toEmail     string
		resetURL    string
		ctxErr      error
		hasDeadline bool
		ttl         time.Duration
	}
	var (
		senderMu  sync.Mutex
		blockNext bool
		enteredCh = make(chan struct{}, 1)
		releaseCh = make(chan struct{})
		sentCh    = make(chan sentCapture, 16)
	)

	srv, err := NewServer(Dependencies{
		CanonicalOrigin: "https://localhost:9443",
		AllowedOrigins:  []string{"https://localhost:9443"},
		TrustedProxies:  []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		Store:           wrapStore,
		Auth:            authSvc,
		PasswordResetEmailSender: func(sendCtx context.Context, _ SMTPSettings, _, toEmail, resetURL string, _ time.Time) error {
			senderMu.Lock()
			shouldBlock := blockNext
			blockNext = false
			senderMu.Unlock()
			if shouldBlock {
				enteredCh <- struct{}{}
				<-releaseCh
			}
			dl, hasDL := sendCtx.Deadline()
			var ttl time.Duration
			if hasDL {
				ttl = time.Until(dl)
			}
			sentCh <- sentCapture{
				toEmail:     toEmail,
				resetURL:    resetURL,
				ctxErr:      sendCtx.Err(),
				hasDeadline: hasDL,
				ttl:         ttl,
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Create owner, active MSP admin member, and a disabled admin.
	ownerKey := newAPITestKey(t, "msg0214-owner-key")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "InitialStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

	invTok, _, err := authSvc.CreateInvite(ctx, owner.ID, "member@ruru.local", auth.RoleMSPAdmin, nil)
	if err != nil {
		t.Fatalf("CreateInvite member: %v", err)
	}
	memberKey := newAPITestKey(t, "msg0214-member-key")
	mRegID, mRegCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, invTok, "127.0.0.1:4201")
	if err != nil {
		t.Fatalf("BeginInviteAcceptance member: %v", err)
	}
	member, err := authSvc.AcceptInvite(ctx, mRegID, invTok, "Member", "MemberInitialPass!1234", memberKey.register(t, base64.RawURLEncoding.EncodeToString(mRegCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite member: %v", err)
	}

	disTok, _, err := authSvc.CreateInvite(ctx, owner.ID, "disabled@ruru.local", auth.RoleMSPAdmin, nil)
	if err != nil {
		t.Fatalf("CreateInvite disabled: %v", err)
	}
	disKey := newAPITestKey(t, "msg0214-disabled-key")
	dRegID, dRegCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, disTok, "127.0.0.1:4202")
	if err != nil {
		t.Fatalf("BeginInviteAcceptance disabled: %v", err)
	}
	disabledAdmin, err := authSvc.AcceptInvite(ctx, dRegID, disTok, "Disabled", "DisabledInitPass!1234", disKey.register(t, base64.RawURLEncoding.EncodeToString(dRegCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite disabled: %v", err)
	}
	if err := authStore.DisableAdmin(ctx, disabledAdmin.ID, now); err != nil {
		t.Fatalf("DisableAdmin: %v", err)
	}

	postResetReq := func(reqCtx context.Context, path string, body any, remoteAddr, xff string) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(body)
		req := httptest.NewRequest(http.MethodPost, path, &buf).WithContext(reqCtx)
		req.RemoteAddr = remoteAddr
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Items 1, 2 & 9: Timing-independent proof that PasswordResetEmailSender is NOT called inline,
	// runs with a detached 30s context even after r.Context() is cancelled, and sends strictly to
	// stored adm.Email (never raw req.Email).
	senderMu.Lock()
	blockNext = true
	senderMu.Unlock()

	reqCtx, cancelReq := context.WithCancel(ctx)
	doneHTTP := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		doneHTTP <- postResetReq(reqCtx, "/api/v1/auth/password-reset/request", map[string]any{
			"email": "  OWNER@RURU.LOCAL  ",
		}, "198.51.100.1:4000", "")
	}()

	var recAsync *httptest.ResponseRecorder
	select {
	case recAsync = <-doneHTTP:
	case <-time.After(2 * time.Second):
		close(releaseCh)
		t.Fatal("handlePasswordResetRequest blocked on PasswordResetEmailSender inline instead of returning immediately")
	}
	if recAsync.Code != http.StatusOK {
		close(releaseCh)
		t.Fatalf("async reset request status = %d, want 200: %s", recAsync.Code, recAsync.Body.String())
	}

	// Wait until background goroutine enters sender, cancel HTTP request context, then release sender.
	select {
	case <-enteredCh:
	case <-time.After(2 * time.Second):
		close(releaseCh)
		t.Fatal("background sender goroutine did not start")
	}
	cancelReq()
	close(releaseCh)

	var firstSent sentCapture
	select {
	case firstSent = <-sentCh:
	case <-time.After(2 * time.Second):
		t.Fatal("background sender goroutine did not complete")
	}
	if firstSent.toEmail != "owner@ruru.local" {
		t.Fatalf("reset email sent to %q, want stored email %q", firstSent.toEmail, "owner@ruru.local")
	}
	if firstSent.ctxErr != nil {
		t.Fatalf("detached background context was cancelled when r.Context() cancelled: %v", firstSent.ctxErr)
	}
	if !firstSent.hasDeadline || firstSent.ttl <= 0 || firstSent.ttl > 31*time.Second {
		t.Fatalf("expected ~30s deadline on background email context, got hasDeadline=%v ttl=%v", firstSent.hasDeadline, firstSent.ttl)
	}

	// Item 3: Rate limit key uses RURU_TRUSTED_PROXIES clientIPForAudit, not raw r.RemoteAddr.
	// Behind trusted proxy 127.0.0.1, user A (198.51.100.10) gets 5 requests then 429, while
	// user B (198.51.100.20) on the exact same proxy peer still succeeds.
	for i := 0; i < 5; i++ {
		r := postResetReq(ctx, "/api/v1/auth/password-reset/request", map[string]any{"email": "nobody@ruru.local"}, "127.0.0.1:4430", "198.51.100.10")
		if r.Code != http.StatusOK {
			t.Fatalf("proxy user A req %d = %d, want 200", i+1, r.Code)
		}
	}
	if r := postResetReq(ctx, "/api/v1/auth/password-reset/request", map[string]any{"email": "nobody@ruru.local"}, "127.0.0.1:4430", "198.51.100.10"); r.Code != http.StatusTooManyRequests {
		t.Fatalf("proxy user A 6th req = %d, want 429", r.Code)
	}
	// Spoofed leftmost X-Forwarded-For hop from user A via trusted proxy still resolves right-to-left to 198.51.100.10 -> 429.
	if r := postResetReq(ctx, "/api/v1/auth/password-reset/request", map[string]any{"email": "nobody@ruru.local"}, "127.0.0.1:4430", "1.2.3.4, 198.51.100.10"); r.Code != http.StatusTooManyRequests {
		t.Fatalf("spoofed XFF from user A = %d, want 429", r.Code)
	}
	// User B behind the same reverse proxy 127.0.0.1 has a separate bucket -> 200.
	if r := postResetReq(ctx, "/api/v1/auth/password-reset/request", map[string]any{"email": "nobody@ruru.local"}, "127.0.0.1:4430", "198.51.100.20"); r.Code != http.StatusOK {
		t.Fatalf("proxy user B 1st req = %d, want 200", r.Code)
	}
	// Direct untrusted peer 203.0.113.77 cannot bypass rate limit by rotating X-Forwarded-For.
	for i := 0; i < 5; i++ {
		r := postResetReq(ctx, "/api/v1/auth/password-reset/request", map[string]any{"email": "nobody@ruru.local"}, "203.0.113.77:5000", "203.0.113.80")
		if r.Code != http.StatusOK {
			t.Fatalf("untrusted peer req %d = %d, want 200", i+1, r.Code)
		}
	}
	if r := postResetReq(ctx, "/api/v1/auth/password-reset/request", map[string]any{"email": "nobody@ruru.local"}, "203.0.113.77:5000", "203.0.113.99"); r.Code != http.StatusTooManyRequests {
		t.Fatalf("untrusted peer rotating XFF 6th req = %d, want 429", r.Code)
	}

	// Items 5 & 6: Requesting a 2nd token for member replaces the 1st live token; completing reset
	// revokes all existing sessions for member and records both audit events.
	memberCookie, _, err := authSvc.RotateSession(ctx, member.ID, "", "", "198.51.100.50:4000", false)
	if err != nil {
		t.Fatalf("RotateSession member: %v", err)
	}
	doAuthed := func(method, path string, body any, cookieVal, csrfVal string) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if cookieVal != "" {
			req.AddCookie(auth.BuildSessionCookie(cookieVal))
		}
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		if csrfVal != "" {
			req.Header.Set(auth.CSRFHeaderName, csrfVal)
		}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	if meBefore := doAuthed(http.MethodGet, "/api/v1/auth/me", nil, memberCookie, ""); meBefore.Code != http.StatusOK {
		t.Fatalf("member session before reset = %d, want 200", meBefore.Code)
	}

	if r := postResetReq(ctx, "/api/v1/auth/password-reset/request", map[string]any{"email": member.Email}, "198.51.100.51:4000", ""); r.Code != http.StatusOK {
		t.Fatalf("member 1st reset req = %d", r.Code)
	}
	mSent1 := <-sentCh
	mTok1, _ := url.QueryUnescape(strings.SplitN(mSent1.resetURL, "/#reset=", 2)[1])

	if r := postResetReq(ctx, "/api/v1/auth/password-reset/request", map[string]any{"email": member.Email}, "198.51.100.51:4000", ""); r.Code != http.StatusOK {
		t.Fatalf("member 2nd reset req = %d", r.Code)
	}
	mSent2 := <-sentCh
	mTok2, _ := url.QueryUnescape(strings.SplitN(mSent2.resetURL, "/#reset=", 2)[1])

	// First token was replaced by the second request -> 400.
	if r := postResetReq(ctx, "/api/v1/auth/password-reset/complete", map[string]any{
		"token":        mTok1,
		"new_password": "ReplacedTokenPassword!9876",
	}, "198.51.100.51:4000", ""); r.Code != http.StatusBadRequest {
		t.Fatalf("replaced 1st token status = %d, want 400", r.Code)
	}

	// Second token succeeds -> revokes memberCookie and writes both audit entries.
	if r := postResetReq(ctx, "/api/v1/auth/password-reset/complete", map[string]any{
		"token":        mTok2,
		"new_password": "MemberUpdatedStrongPass!9876",
	}, "198.51.100.51:4000", ""); r.Code != http.StatusOK {
		t.Fatalf("complete 2nd token = %d: %s", r.Code, r.Body.String())
	}
	if meAfter := doAuthed(http.MethodGet, "/api/v1/auth/me", nil, memberCookie, ""); meAfter.Code != http.StatusUnauthorized {
		t.Fatalf("member session after password reset = %d, want 401 (revoked)", meAfter.Code)
	}

	auditsAfterReset, _ := memStore.ListAudit(ctx, AuditQuery{Limit: 50})
	memberActions := map[string]bool{}
	for _, a := range auditsAfterReset {
		if a.Target == member.ID {
			memberActions[a.Action] = true
		}
	}
	if !memberActions["auth.password_reset_completed"] || !memberActions["auth.sessions_revoked_all"] {
		t.Fatalf("expected both auth.password_reset_completed and auth.sessions_revoked_all for member, got %+v", memberActions)
	}

	// Items 7 & 8: Owner password-reset link requires owner role, fresh passkey step-up
	// (team.password_reset), refuses disabled target, and returns 500 without exposing
	// reset_url (revoking the un-audited token) if AppendAudit fails.
	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatalf("RotateSession owner: %v", err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	nonOwnerCookie, nonOwnerSess, err := authSvc.RotateSession(ctx, member.ID, "", "", "127.0.0.1:4201", false)
	if err != nil {
		t.Fatalf("RotateSession non-owner: %v", err)
	}
	nonOwnerCSRF := auth.CSRFTokenForSession(nonOwnerSess)

	mintOwnerStepUp := func(targetID string) *auth.ActionStepUpProof {
		t.Helper()
		rec := doAuthed(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionOwnerPasswordReset,
			"payload":     map[string]any{"target_admin_id": targetID},
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin(%s): %d %s", targetID, rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKey.assert(t, out.Challenge, rp),
		}
	}

	// 8a. Non-owner is refused with 403.
	if rec := doAuthed(http.MethodPost, "/api/v1/team/"+owner.ID+"/password-reset", map[string]any{}, nonOwnerCookie, nonOwnerCSRF); rec.Code != http.StatusForbidden {
		t.Fatalf("non-owner password-reset status = %d, want 403", rec.Code)
	}

	// 8b. Owner without step-up proof is refused with 403.
	if rec := doAuthed(http.MethodPost, "/api/v1/team/"+member.ID+"/password-reset", map[string]any{}, ownerCookie, ownerCSRF); rec.Code != http.StatusForbidden {
		t.Fatalf("owner password-reset without step-up = %d, want 403", rec.Code)
	}

	// 8c. Step-up proof bound to a different target_admin_id is refused with 403.
	wrongTargetProof := mintOwnerStepUp(owner.ID)
	if rec := doAuthed(http.MethodPost, "/api/v1/team/"+member.ID+"/password-reset", map[string]any{
		"stepup": wrongTargetProof,
	}, ownerCookie, ownerCSRF); rec.Code != http.StatusForbidden {
		t.Fatalf("owner password-reset with mismatched step-up target = %d, want 403", rec.Code)
	}

	// 8d. Disabled target admin is refused with 403 even with valid fresh owner step-up.
	disabledProof := mintOwnerStepUp(disabledAdmin.ID)
	if rec := doAuthed(http.MethodPost, "/api/v1/team/"+disabledAdmin.ID+"/password-reset", map[string]any{
		"stepup": disabledProof,
	}, ownerCookie, ownerCSRF); rec.Code != http.StatusForbidden {
		t.Fatalf("owner password-reset for disabled target = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// 7. Simulated AppendAudit failure on team.password_reset_link -> 500, no reset_url in body.
	wrapStore.setFailAction("team.password_reset_link")
	auditFailProof := mintOwnerStepUp(member.ID)
	recAuditFail := doAuthed(http.MethodPost, "/api/v1/team/"+member.ID+"/password-reset", map[string]any{
		"stepup": auditFailProof,
	}, ownerCookie, ownerCSRF)
	if recAuditFail.Code != http.StatusInternalServerError {
		t.Fatalf("owner password-reset on audit failure = %d, want 500: %s", recAuditFail.Code, recAuditFail.Body.String())
	}
	if strings.Contains(recAuditFail.Body.String(), "reset_url") || strings.Contains(recAuditFail.Body.String(), "#reset=") {
		t.Fatalf("audit failure leaked reset link in response: %s", recAuditFail.Body.String())
	}

	// Replaying the consumed step-up proof fails with 403.
	wrapStore.setFailAction("")
	if recReplay := doAuthed(http.MethodPost, "/api/v1/team/"+member.ID+"/password-reset", map[string]any{
		"stepup": auditFailProof,
	}, ownerCookie, ownerCSRF); recReplay.Code != http.StatusForbidden {
		t.Fatalf("replayed step-up proof = %d, want 403", recReplay.Code)
	}

	// Healthy audit store + fresh step-up succeeds with 201, returns usable single-use link, and writes audit entry.
	okProof := mintOwnerStepUp(member.ID)
	recOwnerOK := doAuthed(http.MethodPost, "/api/v1/team/"+member.ID+"/password-reset", map[string]any{
		"stepup": okProof,
	}, ownerCookie, ownerCSRF)
	if recOwnerOK.Code != http.StatusCreated {
		t.Fatalf("owner password-reset with fresh step-up = %d, want 201: %s", recOwnerOK.Code, recOwnerOK.Body.String())
	}
	var ownerOut struct {
		ResetURL string `json:"reset_url"`
	}
	if err := json.Unmarshal(recOwnerOK.Body.Bytes(), &ownerOut); err != nil || !strings.Contains(ownerOut.ResetURL, "/#reset=") {
		t.Fatalf("unexpected owner reset response: %s", recOwnerOK.Body.String())
	}
	ownerTok, _ := url.QueryUnescape(strings.SplitN(ownerOut.ResetURL, "/#reset=", 2)[1])
	if r := postResetReq(ctx, "/api/v1/auth/password-reset/complete", map[string]any{
		"token":        ownerTok,
		"new_password": "OwnerLinkStrongPassword!9876",
	}, "198.51.100.60:4000", ""); r.Code != http.StatusOK {
		t.Fatalf("completing owner-issued reset link failed = %d: %s", r.Code, r.Body.String())
	}

	finalAudits, _ := memStore.ListAudit(ctx, AuditQuery{Limit: 100})
	foundOwnerAudit := false
	for _, a := range finalAudits {
		if a.Action == "team.password_reset_link" && a.Target == member.ID && a.Actor == owner.Email {
			foundOwnerAudit = true
			break
		}
	}
	if !foundOwnerAudit {
		t.Fatal("missing team.password_reset_link audit row")
	}
}
