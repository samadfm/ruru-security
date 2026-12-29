// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
)

type testPasskey struct {
	key  approval.Key
	priv ed25519.PrivateKey
	cnt  uint32
}

func newTestPasskey(t *testing.T, credID string) *testPasskey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return &testPasskey{
		key: approval.Key{
			CredentialID: []byte(credID),
			Alg:          approval.AlgEdDSA,
			PublicKey:    pub,
		},
		priv: priv,
	}
}

func (p *testPasskey) assert(t *testing.T, challenge []byte, rp approval.RelyingParty) approval.Assertion {
	t.Helper()
	cd, _ := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   base64.RawURLEncoding.EncodeToString(challenge),
		"origin":      rp.Origin,
		"crossOrigin": false,
	})
	rpHash := sha256.Sum256([]byte(rp.ID))
	p.cnt++
	ad := append(rpHash[:], 0x05, byte(p.cnt>>24), byte(p.cnt>>16), byte(p.cnt>>8), byte(p.cnt))
	cdHash := sha256.Sum256(cd)
	signed := append(append([]byte{}, ad...), cdHash[:]...)
	sig := ed25519.Sign(p.priv, signed)
	return approval.Assertion{
		CredentialID:      p.key.CredentialID,
		AuthenticatorData: ad,
		ClientDataJSON:    cd,
		Signature:         sig,
	}
}

func (p *testPasskey) register(t *testing.T, challenge []byte, rp approval.RelyingParty, flags byte) approval.Registration {
	t.Helper()
	cd, _ := json.Marshal(map[string]any{
		"type":        "webauthn.create",
		"challenge":   base64.RawURLEncoding.EncodeToString(challenge),
		"origin":      rp.Origin,
		"crossOrigin": false,
	})
	rpHash := sha256.Sum256([]byte(rp.ID))
	ad := append([]byte{}, rpHash[:]...)
	ad = append(ad, flags, 0, 0, 0, 0)
	ad = append(ad, make([]byte, 16)...)
	credID := p.key.CredentialID
	ad = append(ad, byte(len(credID)>>8), byte(len(credID)))
	ad = append(ad, credID...)
	// COSE OKP Ed25519 key: {1: 1, 3: -8, -1: 6, -2: pub}
	cose := cborMap([]cborKV{
		{1, 1},
		{3, -8},
		{-1, 6},
		{-2, p.key.PublicKey},
	})
	ad = append(ad, cose...)
	att := cborMap([]cborKV{
		{"fmt", "none"},
		{"attStmt", cborMap(nil)},
		{"authData", ad},
	})
	return approval.Registration{ClientDataJSON: cd, AttestationObject: att}
}

type cborKV struct{ k, v any }

func cborHdr(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	case n < 65536:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	default:
		b := []byte{major<<5 | 26, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(b[1:], uint32(n)) // #nosec G115 -- test helper bounded sizes.
		return b
	}
}

func cborVal(v any) []byte {
	switch x := v.(type) {
	case int:
		if x >= 0 {
			return cborHdr(0, uint64(x))
		}
		return cborHdr(1, uint64(-1-x))
	case []byte:
		return append(cborHdr(2, uint64(len(x))), x...)
	case string:
		return append(cborHdr(3, uint64(len(x))), x...)
	case byteRaw:
		return x
	}
	panic("unsupported test cbor value")
}

type byteRaw []byte

func cborMap(items []cborKV) byteRaw {
	out := cborHdr(5, uint64(len(items)))
	for _, kv := range items {
		out = append(out, cborVal(kv.k)...)
		out = append(out, cborVal(kv.v)...)
	}
	return byteRaw(out)
}

type recordingAudit struct {
	mu     sync.Mutex
	events []AuditEvent
}

func (a *recordingAudit) RecordAuthEvent(_ context.Context, ev AuditEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, ev)
}

func TestPasswordPolicyArgon2idAndBreachedList(t *testing.T) {
	t.Parallel()

	checker := NewDefaultBreachedChecker()
	if _, err := ValidateAndHashPassword("short123", checker); !errors.Is(err, ErrPasswordTooShort) {
		t.Fatalf("short password err=%v, want ErrPasswordTooShort", err)
	}
	if _, err := ValidateAndHashPassword("Password1234!", checker); !errors.Is(err, ErrPasswordBreached) {
		t.Fatalf("breached password err=%v, want ErrPasswordBreached", err)
	}
	if _, err := ValidateAndHashPassword(strings.Repeat("x", MaxPasswordBytes+1), checker); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("overlong password err=%v, want ErrPasswordTooLong", err)
	}

	goodPass := "Kauri-Tui-Weka-2026-Strong!"
	hash, err := ValidateAndHashPassword(goodPass, checker)
	if err != nil || !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("ValidateAndHashPassword failed: hash=%q err=%v", hash, err)
	}
	ok, err := VerifyPassword(goodPass, hash)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword valid failed: ok=%v err=%v", ok, err)
	}
	okBad, err := VerifyPassword("Wrong-Password-2026!", hash)
	if err != nil || okBad {
		t.Fatalf("VerifyPassword wrong matched: ok=%v err=%v", okBad, err)
	}
}

func TestInviteFlowPasskeyLoginSessionFixationCSRFAndRouteIsolation(t *testing.T) {
	t.Parallel()

	rp := approval.RelyingParty{ID: "ruru.example.co.nz", Origin: "https://ruru.example.co.nz"}
	now := time.Date(2026, 12, 1, 21, 0, 0, 0, time.UTC)
	audit := &recordingAudit{}

	svc, err := NewService(Config{
		RP:    rp,
		Audit: audit,
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ctx := context.Background()
	ownerKey := newTestPasskey(t, "owner-key-1")

	// Registration without UV flag MUST be refused (T-063 HIGH fix via T-092).
	badChID, badCh, err := svc.BeginPasskeyRegistration(ctx, "owner@msp.co.nz", "127.0.0.1:1000")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	if _, _, err := svc.CreateOwner(ctx, badChID, "owner@msp.co.nz", "Sam Owner", "", ownerKey.register(t, badCh, rp, 0x41)); !errors.Is(err, ErrPasskeyRequired) {
		t.Fatalf("registration without UV flag should fail: %v", err)
	}

	regChID, regCh, err := svc.BeginPasskeyRegistration(ctx, "owner@msp.co.nz", "127.0.0.1:1000")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	owner, recoveryCodes, err := svc.CreateOwner(ctx, regChID, "owner@msp.co.nz", "Sam Owner", "", ownerKey.register(t, regCh, rp, 0x45))
	if err != nil || len(recoveryCodes) != RecoveryCodeCount {
		t.Fatalf("CreateOwner: owner=%+v codes=%d err=%v", owner, len(recoveryCodes), err)
	}
	// Second owner creation refused.
	regChID2, regCh2, _ := svc.BeginPasskeyRegistration(ctx, "other@msp.co.nz", "127.0.0.1:1000")
	if _, _, err := svc.CreateOwner(ctx, regChID2, "other@msp.co.nz", "Evil", "", ownerKey.register(t, regCh2, rp, 0x45)); !errors.Is(err, ErrOwnerAlreadyExists) {
		t.Fatalf("second owner should fail: %v", err)
	}

	// Invite Client A admin (passkey-only, no password).
	tenantA := "11111111-1111-1111-1111-111111111111"
	tenantB := "22222222-2222-2222-2222-222222222222"
	invToken, _, err := svc.CreateInvite(ctx, owner.ID, "alice@clienta.co.nz", RoleClientAdmin, []string{tenantA})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	aliceKey := newTestPasskey(t, "alice-key-1")
	aliceRegID, aliceRegCh, err := svc.BeginPasskeyRegistration(ctx, "alice@clienta.co.nz", "127.0.0.1:1001")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration alice: %v", err)
	}
	alice, err := svc.AcceptInvite(ctx, aliceRegID, invToken, "Alice Admin", "", aliceKey.register(t, aliceRegCh, rp, 0x45))
	if err != nil {
		t.Fatalf("AcceptInvite: err=%v", err)
	}
	if r, ok := alice.RoleForTenant(tenantA); !ok || r != RoleClientAdmin || alice.Role != RoleNone {
		t.Fatalf("AcceptInvite per-tenant role mismatch: role=%q tenantRoles=%v", alice.Role, alice.TenantRoles)
	}

	// Invite reuse MUST be refused.
	repID, repCh, _ := svc.BeginPasskeyRegistration(ctx, "alice@clienta.co.nz", "127.0.0.1:1002")
	if _, err := svc.AcceptInvite(ctx, repID, invToken, "Replay", "", newTestPasskey(t, "replay").register(t, repCh, rp, 0x45)); !errors.Is(err, ErrInvalidInvite) {
		t.Fatalf("invite reuse should fail: %v", err)
	}

	// Expired invite MUST be refused.
	expToken, _, err := svc.CreateInvite(ctx, owner.ID, "expired@clienta.co.nz", RoleViewer, []string{tenantA})
	if err != nil {
		t.Fatalf("CreateInvite expired: %v", err)
	}
	now = now.Add(InviteTTL + time.Minute)
	lateID, lateCh, _ := svc.BeginPasskeyRegistration(ctx, "expired@clienta.co.nz", "127.0.0.1:1003")
	if _, err := svc.AcceptInvite(ctx, lateID, expToken, "Late User", "", newTestPasskey(t, "late").register(t, lateCh, rp, 0x45)); !errors.Is(err, ErrInvalidInvite) {
		t.Fatalf("expired invite should fail: %v", err)
	}

	// Client A admin cannot invite into Client B, as MSP admin, or as escalation_partner.
	if _, _, err := svc.CreateInvite(ctx, alice.ID, "evil@clientb.co.nz", RoleClientAdmin, []string{tenantB}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("cross-tenant invite should fail: %v", err)
	}
	if _, _, err := svc.CreateInvite(ctx, alice.ID, "evil@msp.co.nz", RoleMSPAdmin, nil); !errors.Is(err, ErrForbidden) {
		t.Fatalf("escalation to MSP admin should fail: %v", err)
	}
	if _, _, err := svc.CreateInvite(ctx, alice.ID, "evil@mdr.co.nz", RoleEscalationPartner, []string{tenantA}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("client_admin inviting escalation_partner should fail: %v", err)
	}

	// Passkey-only login succeeds and mints a fresh __Host- cookie (defeats session fixation).
	chID, ch, err := svc.BeginPasskeyLogin(ctx, "alice@clienta.co.nz", "203.0.113.10:4000")
	if err != nil {
		t.Fatalf("BeginPasskeyLogin: %v", err)
	}
	aliceCookieTok, aliceSess, err := svc.CompletePasskeyLogin(ctx, chID, "alice@clienta.co.nz", "", aliceKey.assert(t, ch, rp), "203.0.113.10:4000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	// Replaying the same challenge MUST fail.
	if _, _, err := svc.CompletePasskeyLogin(ctx, chID, "alice@clienta.co.nz", "", aliceKey.assert(t, ch, rp), "203.0.113.10:4000"); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("challenge replay should fail: %v", err)
	}

	cookie := BuildSessionCookie(aliceCookieTok)
	if cookie.Name != "__Host-ruru_session" || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" || cookie.Domain != "" {
		t.Fatalf("cookie violates __Host- security flags: %+v", cookie)
	}

	// Build separated /api/msp/v1 and /api/client/v1 routes.
	mux := http.NewServeMux()
	withSession := RequireSession(svc, rp.Origin)
	mux.Handle("/api/msp/v1/clients", withSession(RequireMSPScope()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))))
	mux.Handle("/api/client/v1/action", withSession(RequireClientScope(func(r *http.Request) string {
		return r.URL.Query().Get("tenant_id")
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))))

	// Session fixation: attacker-invented cookie MUST return 401.
	rFix := httptest.NewRequest(http.MethodGet, "/api/client/v1/action?tenant_id="+tenantA, nil)
	rFix.AddCookie(BuildSessionCookie("attacker-chosen-session-id"))
	wFix := httptest.NewRecorder()
	mux.ServeHTTP(wFix, rFix)
	if wFix.Code != http.StatusUnauthorized {
		t.Fatalf("session fixation token got %d, want 401", wFix.Code)
	}

	// mfa_setup_only (MustReenrolMFA) session MUST get 403 on operational routes (/api/v1/clients)
	// while still being allowed on /api/v1/auth/mfa/enroll and /api/v1/auth/logout.
	mfaStore := NewMemStore()
	mfaAdmin := &Admin{
		ID:             "11111111-1111-4111-8111-111111111111",
		Email:          "setup-only@msp.nz",
		DisplayName:    "Setup Only",
		Role:           RoleMSPAdmin,
		SessionVersion: 1,
		MustReenrolMFA: true,
		CreatedAt:      now,
	}
	mfaStore.adminsByID[mfaAdmin.ID] = mfaAdmin
	mfaStore.adminsByMail[mfaAdmin.Email] = mfaAdmin
	mfaRawTok, mfaHash, _ := randomTokenAndHash(32)
	_ = mfaStore.CreateSession(ctx, &Session{
		ID:             "22222222-2222-4222-8222-222222222222",
		TokenHash:      mfaHash,
		AdminID:        mfaAdmin.ID,
		SessionVersion: 1,
		CSRFSecret:     make([]byte, 32),
		CreatedAt:      now,
		LastSeenAt:     now,
		ExpiresAt:      now.Add(time.Hour),
		MFASetupOnly:   true,
	}, 1)
	mfaSvc, _ := NewService(Config{RP: rp, Store: mfaStore, Now: func() time.Time { return now }})
	mfaMux := http.NewServeMux()
	mfaWrap := RequireSession(mfaSvc, rp.Origin)
	mfaMux.Handle("/api/v1/clients", mfaWrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	mfaMux.Handle("/api/v1/auth/mfa/totp/begin", mfaWrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	rMFAClients := httptest.NewRequest(http.MethodGet, "/api/v1/clients", nil)
	rMFAClients.AddCookie(BuildSessionCookie(mfaRawTok))
	wMFAClients := httptest.NewRecorder()
	mfaMux.ServeHTTP(wMFAClients, rMFAClients)
	if wMFAClients.Code != http.StatusForbidden {
		t.Fatalf("mfa_setup_only GET /api/v1/clients got %d, want 403", wMFAClients.Code)
	}
	rMFASetup := httptest.NewRequest(http.MethodGet, "/api/v1/auth/mfa/totp/begin", nil)
	rMFASetup.AddCookie(BuildSessionCookie(mfaRawTok))
	wMFASetup := httptest.NewRecorder()
	mfaMux.ServeHTTP(wMFASetup, rMFASetup)
	if wMFASetup.Code != http.StatusOK {
		t.Fatalf("mfa_setup_only GET /api/v1/auth/mfa/totp/begin got %d, want 200", wMFASetup.Code)
	}

	// Client Admin calling /api/msp/v1 route MUST get 403 Forbidden.
	rMSP := httptest.NewRequest(http.MethodGet, "/api/msp/v1/clients", nil)
	rMSP.AddCookie(cookie)
	wMSP := httptest.NewRecorder()
	mux.ServeHTTP(wMSP, rMSP)
	if wMSP.Code != http.StatusForbidden {
		t.Fatalf("Client Admin on MSP route got %d, want 403", wMSP.Code)
	}

	// Client A admin calling /api/client/v1 for Client B MUST get 403 Forbidden.
	rCross := httptest.NewRequest(http.MethodGet, "/api/client/v1/action?tenant_id="+tenantB, nil)
	rCross.AddCookie(cookie)
	wCross := httptest.NewRecorder()
	mux.ServeHTTP(wCross, rCross)
	if wCross.Code != http.StatusForbidden {
		t.Fatalf("Client A on Client B route got %d, want 403", wCross.Code)
	}

	// CSRF missing token on POST MUST return 403.
	rNoCSRF := httptest.NewRequest(http.MethodPost, "/api/client/v1/action?tenant_id="+tenantA, nil)
	rNoCSRF.AddCookie(cookie)
	rNoCSRF.Header.Set("Origin", rp.Origin)
	wNoCSRF := httptest.NewRecorder()
	mux.ServeHTTP(wNoCSRF, rNoCSRF)
	if wNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF token got %d, want 403", wNoCSRF.Code)
	}

	// Cross-origin POST even WITH valid CSRF token MUST return 403.
	csrf := CSRFTokenForSession(aliceSess)
	rBadOrigin := httptest.NewRequest(http.MethodPost, "/api/client/v1/action?tenant_id="+tenantA, nil)
	rBadOrigin.AddCookie(cookie)
	rBadOrigin.Header.Set("Origin", "https://evil.example")
	rBadOrigin.Header.Set(CSRFHeaderName, csrf)
	wBadOrigin := httptest.NewRecorder()
	mux.ServeHTTP(wBadOrigin, rBadOrigin)
	if wBadOrigin.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST got %d, want 403", wBadOrigin.Code)
	}

	// Valid POST with __Host- cookie + canonical Origin + X-Ruru-Request: 1 + CSRF token succeeds (200).
	rGood := httptest.NewRequest(http.MethodPost, "/api/client/v1/action?tenant_id="+tenantA, nil)
	rGood.AddCookie(cookie)
	rGood.Header.Set("Origin", rp.Origin)
	rGood.Header.Set(RequestHeaderName, RequestHeaderValue)
	rGood.Header.Set(CSRFHeaderName, csrf)
	wGood := httptest.NewRecorder()
	mux.ServeHTTP(wGood, rGood)
	if wGood.Code != http.StatusOK {
		t.Fatalf("valid authenticated POST got %d, want 200", wGood.Code)
	}

	// Role change bumps session_version -> Alice's existing session dies immediately.
	if err := svc.UpdateAdminRole(ctx, owner.ID, alice.ID, RoleViewer, []string{tenantA}); err != nil {
		t.Fatalf("UpdateAdminRole: %v", err)
	}
	if _, _, err := svc.AuthenticateSession(ctx, aliceCookieTok); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("session survived session_version bump: err=%v", err)
	}
}

func TestBruteForceLockoutIdleAbsoluteExpiryAndOwnerRecovery(t *testing.T) {
	t.Parallel()

	rp := approval.RelyingParty{ID: "ruru.example.co.nz", Origin: "https://ruru.example.co.nz"}
	now := time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC)
	svc, err := NewService(Config{
		RP:  rp,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ctx := context.Background()
	ownerKey := newTestPasskey(t, "owner-main")
	ownerPass := "Southern-Alps-Kea-2026!"
	oRegID, oRegCh, err := svc.BeginPasskeyRegistration(ctx, "owner@ruru.co.nz", "127.0.0.1:4000")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration owner: %v", err)
	}
	owner, recoveryCodes, err := svc.CreateOwner(ctx, oRegID, "owner@ruru.co.nz", "Sam", ownerPass, ownerKey.register(t, oRegCh, rp, 0x45))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}

	// 1. Per-IP brute-force triggers ErrRateLimited; per-account failures grow
	// AccountBackoff but NEVER lock out the real Owner signing in with a valid
	// passkey from a clean IP.
	for i := 0; i < DefaultIPMaxFailures; i++ {
		chID, ch, err := svc.BeginPasskeyLogin(ctx, owner.Email, "198.51.100.20:5000")
		if err != nil {
			t.Fatalf("BeginPasskeyLogin %d: %v", i, err)
		}
		if _, _, err := svc.CompletePasskeyLogin(ctx, chID, owner.Email, "Wrong-Password-Attempt!", ownerKey.assert(t, ch, rp), "198.51.100.20:5000"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d err=%v, want ErrInvalidCredentials", i, err)
		}
	}
	if _, _, err := svc.BeginPasskeyLogin(ctx, owner.Email, "198.51.100.20:5001"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected per-IP ErrRateLimited after brute force, got %v", err)
	}
	if delay := svc.AccountBackoff(owner.Email); delay <= 0 {
		t.Fatalf("expected positive AccountBackoff after failed logins, got %v", delay)
	}

	// 2. Owner from a clean IP is NEVER locked out and signs in cleanly with valid passkey.
	chID, ch, err := svc.BeginPasskeyLogin(ctx, owner.Email, "192.168.1.20:6000")
	if err != nil {
		t.Fatalf("Owner from clean IP was wrongly locked out: %v", err)
	}
	tok, _, err := svc.CompletePasskeyLogin(ctx, chID, owner.Email, ownerPass, ownerKey.assert(t, ch, rp), "192.168.1.20:6000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin valid: %v", err)
	}
	if delay := svc.AccountBackoff(owner.Email); delay != 0 {
		t.Fatalf("expected AccountBackoff reset to 0 after valid login, got %v", delay)
	}
	now = now.Add(MaxSessionIdle + time.Second)
	if _, _, err := svc.AuthenticateSession(ctx, tok); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("session survived 30m idle timeout: err=%v", err)
	}

	// 3. Absolute 12h expiry enforced even when actively refreshed every 20m.
	chID2, ch2, _ := svc.BeginPasskeyLogin(ctx, owner.Email, "192.168.1.20:6001")
	tok2, _, err := svc.CompletePasskeyLogin(ctx, chID2, owner.Email, ownerPass, ownerKey.assert(t, ch2, rp), "192.168.1.20:6001")
	if err != nil {
		t.Fatalf("second login: %v", err)
	}
	for step := 0; step < 36; step++ {
		now = now.Add(20 * time.Minute)
		_, _, _ = svc.AuthenticateSession(ctx, tok2)
	}
	now = now.Add(5 * time.Minute) // > 12h absolute
	if _, _, err := svc.AuthenticateSession(ctx, tok2); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("session survived 12h absolute timeout: err=%v", err)
	}

	// 4. Owner single-use recovery code registers backup passkey once, fails on second use.
	backupKey := newTestPasskey(t, "owner-backup-key")
	recID, recCh, err := svc.BeginPasskeyRegistration(ctx, owner.Email, "127.0.0.1:7000")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration recovery: %v", err)
	}
	if _, err := svc.RecoverOwnerWithCode(ctx, recID, owner.Email, recoveryCodes[0], "127.0.0.1:7000", backupKey.register(t, recCh, rp, 0x45)); err != nil {
		t.Fatalf("RecoverOwnerWithCode: %v", err)
	}
	recID2, recCh2, _ := svc.BeginPasskeyRegistration(ctx, owner.Email, "127.0.0.1:7000")
	if _, err := svc.RecoverOwnerWithCode(ctx, recID2, owner.Email, recoveryCodes[0], "127.0.0.1:7000", newTestPasskey(t, "k3").register(t, recCh2, rp, 0x45)); !errors.Is(err, ErrRecoveryInvalid) {
		t.Fatalf("replayed recovery code should fail: %v", err)
	}
}
