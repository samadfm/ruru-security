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
	"sync"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestB005CSRFOriginCustomHeaderAndFetchMetadata proves every B-005 branch:
//  1. State-changing requests (POST, PUT, PATCH, DELETE) must carry BOTH an exact
//     allowlisted Origin AND X-Ruru-Request: 1 plus the session CSRF token.
//  2. Missing Origin AND missing Sec-Fetch-Site together is strictly rejected (403).
//  3. Fetch Metadata middleware allows same-origin and none; rejects cross-site and
//     same-site on all /api routes; allows ONLY top-level GET document navigations
//     on the console HTML handler while rejecting subresource/POST cross-site calls.
func TestB005CSRFOriginCustomHeaderAndFetchMetadata(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{
		RP:    rp,
		Store: auth.NewMemStore(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	store := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		InstallMode:     InstallModeProvider,
		Store:           store,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	key := newAPITestKey(t, "b005-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "sam@home.nz", "127.0.0.1:4000")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "sam@home.nz", "Sam", "", key.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	lID, lCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4000")
	tok, sess, err := authSvc.CompletePasskeyLogin(ctx, lID, owner.Email, "", key.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), "127.0.0.1:4000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	csrf := auth.CSRFTokenForSession(sess)

	// 1. State-changing API matrix across POST/PUT/PATCH/DELETE.
	cases := []struct {
		name      string
		method    string
		path      string
		origin    string
		fetchSite string
		reqHdr    string
		csrfTok   string
		want      int
	}{
		{
			name:    "missing Origin AND missing Sec-Fetch-Site rejected",
			method:  http.MethodPost,
			path:    "/api/v1/clients",
			reqHdr:  "1",
			csrfTok: csrf,
			want:    http.StatusForbidden,
		},
		{
			name:      "missing Origin even with Sec-Fetch-Site same-origin rejected",
			method:    http.MethodPost,
			path:      "/api/v1/clients",
			fetchSite: "same-origin",
			reqHdr:    "1",
			csrfTok:   csrf,
			want:      http.StatusForbidden,
		},
		{
			name:      "missing X-Ruru-Request header rejected",
			method:    http.MethodPost,
			path:      "/api/v1/clients",
			origin:    rp.Origin,
			fetchSite: "same-origin",
			csrfTok:   csrf,
			want:      http.StatusForbidden,
		},
		{
			name:      "wrong X-Ruru-Request header rejected",
			method:    http.MethodPost,
			path:      "/api/v1/clients",
			origin:    rp.Origin,
			fetchSite: "same-origin",
			reqHdr:    "0",
			csrfTok:   csrf,
			want:      http.StatusForbidden,
		},
		{
			name:      "missing session CSRF token rejected",
			method:    http.MethodPost,
			path:      "/api/v1/clients",
			origin:    rp.Origin,
			fetchSite: "same-origin",
			reqHdr:    "1",
			want:      http.StatusForbidden,
		},
		{
			name:      "wrong Origin rejected",
			method:    http.MethodPost,
			path:      "/api/v1/clients",
			origin:    "https://evil.example",
			fetchSite: "same-origin",
			reqHdr:    "1",
			csrfTok:   csrf,
			want:      http.StatusForbidden,
		},
		{
			name:      "cross-site Sec-Fetch-Site rejected even with valid Origin and CSRF",
			method:    http.MethodPost,
			path:      "/api/v1/clients",
			origin:    rp.Origin,
			fetchSite: "cross-site",
			reqHdr:    "1",
			csrfTok:   csrf,
			want:      http.StatusForbidden,
		},
		{
			name:      "same-site Sec-Fetch-Site rejected on /api",
			method:    http.MethodPost,
			path:      "/api/v1/clients",
			origin:    rp.Origin,
			fetchSite: "same-site",
			reqHdr:    "1",
			csrfTok:   csrf,
			want:      http.StatusForbidden,
		},
		{
			name:    "PUT without Origin rejected",
			method:  http.MethodPut,
			path:    "/api/v1/settings/smtp",
			reqHdr:  "1",
			csrfTok: csrf,
			want:    http.StatusForbidden,
		},
		{
			name:      "PATCH without X-Ruru-Request rejected",
			method:    http.MethodPatch,
			path:      "/api/v1/clients/unknown",
			origin:    rp.Origin,
			fetchSite: "same-origin",
			csrfTok:   csrf,
			want:      http.StatusForbidden,
		},
		{
			name:    "DELETE without Origin and Sec-Fetch-Site rejected",
			method:  http.MethodDelete,
			path:    "/api/v1/auth/sessions/unknown",
			reqHdr:  "1",
			csrfTok: csrf,
			want:    http.StatusForbidden,
		},
		{
			name:      "valid POST with exact Origin + X-Ruru-Request: 1 + CSRF + same-origin succeeds",
			method:    http.MethodPost,
			path:      "/api/v1/clients",
			origin:    rp.Origin,
			fetchSite: "same-origin",
			reqHdr:    "1",
			csrfTok:   csrf,
			want:      http.StatusCreated,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var body bytes.Buffer
			if tc.method == http.MethodPost && tc.path == "/api/v1/clients" {
				_ = json.NewEncoder(&body).Encode(map[string]any{
					"name":          "Test Co",
					"country":       "NZ",
					"contact_email": "ops@test.nz",
				})
			}
			r := httptest.NewRequest(tc.method, tc.path, &body)
			r.AddCookie(auth.BuildSessionCookie(tok))
			r.Header.Set("Content-Type", "application/json")
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.fetchSite != "" {
				r.Header.Set("Sec-Fetch-Site", tc.fetchSite)
			}
			if tc.reqHdr != "" {
				r.Header.Set(auth.RequestHeaderName, tc.reqHdr)
			}
			if tc.csrfTok != "" {
				r.Header.Set(auth.CSRFHeaderName, tc.csrfTok)
			}
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, r)
			if rec.Code != tc.want {
				t.Fatalf("got status %d, want %d (body=%s)", rec.Code, tc.want, rec.Body.String())
			}
		})
	}

	// 2. Fetch Metadata resource isolation policy tests (every branch on /api and console HTML).
	apiFM := auth.FetchMetadataMiddleware(false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	htmlFM := auth.FetchMetadataMiddleware(true)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	fmCases := []struct {
		name    string
		handler http.Handler
		method  string
		site    string
		mode    string
		dest    string
		want    int
	}{
		{"api same-origin GET allowed", apiFM, http.MethodGet, "same-origin", "cors", "empty", http.StatusOK},
		{"api none GET allowed", apiFM, http.MethodGet, "none", "navigate", "document", http.StatusOK},
		{"api cross-site GET rejected", apiFM, http.MethodGet, "cross-site", "navigate", "document", http.StatusForbidden},
		{"api same-site GET rejected", apiFM, http.MethodGet, "same-site", "navigate", "document", http.StatusForbidden},
		{"api cross-site POST rejected", apiFM, http.MethodPost, "cross-site", "cors", "empty", http.StatusForbidden},
		{"html same-origin GET allowed", htmlFM, http.MethodGet, "same-origin", "cors", "script", http.StatusOK},
		{"html none GET allowed", htmlFM, http.MethodGet, "none", "navigate", "document", http.StatusOK},
		{"html cross-site top-level GET document navigate allowed", htmlFM, http.MethodGet, "cross-site", "navigate", "document", http.StatusOK},
		{"html same-site top-level GET document navigate allowed", htmlFM, http.MethodGet, "same-site", "navigate", "document", http.StatusOK},
		{"html cross-site iframe navigate rejected", htmlFM, http.MethodGet, "cross-site", "navigate", "iframe", http.StatusForbidden},
		{"html cross-site script subresource rejected", htmlFM, http.MethodGet, "cross-site", "no-cors", "script", http.StatusForbidden},
		{"html same-site image subresource rejected", htmlFM, http.MethodGet, "same-site", "no-cors", "image", http.StatusForbidden},
		{"html cross-site POST navigate rejected", htmlFM, http.MethodPost, "cross-site", "navigate", "document", http.StatusForbidden},
	}
	for _, tc := range fmCases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "/", nil)
			if tc.site != "" {
				r.Header.Set("Sec-Fetch-Site", tc.site)
			}
			if tc.mode != "" {
				r.Header.Set("Sec-Fetch-Mode", tc.mode)
			}
			if tc.dest != "" {
				r.Header.Set("Sec-Fetch-Dest", tc.dest)
			}
			rec := httptest.NewRecorder()
			tc.handler.ServeHTTP(rec, r)
			if rec.Code != tc.want {
				t.Fatalf("got %d, want %d", rec.Code, tc.want)
			}
		})
	}
}

// spyWriteAPIStore wraps Store and records every write method invocation.
type spyWriteAPIStore struct {
	Store
	mu     sync.Mutex
	writes []string
}

func (s *spyWriteAPIStore) record(op string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes = append(s.writes, op)
}

func (s *spyWriteAPIStore) SetInstallationMeta(ctx context.Context, name string, addresses []string, chromeExtID string, edgeExtID string) error {
	s.record("SetInstallationMeta")
	return s.Store.SetInstallationMeta(ctx, name, addresses, chromeExtID, edgeExtID)
}
func (s *spyWriteAPIStore) CreateClient(ctx context.Context, c Client) (Client, error) {
	s.record("CreateClient")
	return s.Store.CreateClient(ctx, c)
}
func (s *spyWriteAPIStore) UpdateClient(ctx context.Context, c Client) (Client, error) {
	s.record("UpdateClient")
	return s.Store.UpdateClient(ctx, c)
}
func (s *spyWriteAPIStore) CreateToken(ctx context.Context, tenantID, label string, maxUses int, ttl time.Duration, requireApproval bool) (string, EnrollmentToken, error) {
	s.record("CreateToken")
	return s.Store.CreateToken(ctx, tenantID, label, maxUses, ttl, requireApproval)
}
func (s *spyWriteAPIStore) RevokeToken(ctx context.Context, tenantID, tokenID string) (EnrollmentToken, error) {
	s.record("RevokeToken")
	return s.Store.RevokeToken(ctx, tenantID, tokenID)
}
func (s *spyWriteAPIStore) UpsertDevice(ctx context.Context, d Device) error {
	s.record("UpsertDevice")
	return s.Store.UpsertDevice(ctx, d)
}
func (s *spyWriteAPIStore) UpdateDeviceModules(ctx context.Context, tenantID, deviceID string, modules map[string]bool) (Device, error) {
	s.record("UpdateDeviceModules")
	return s.Store.UpdateDeviceModules(ctx, tenantID, deviceID, modules)
}
func (s *spyWriteAPIStore) ApprovePendingDevice(ctx context.Context, tenantID, deviceID string) (Device, error) {
	s.record("ApprovePendingDevice")
	return s.Store.ApprovePendingDevice(ctx, tenantID, deviceID)
}
func (s *spyWriteAPIStore) CreateHealthExemption(ctx context.Context, rec HealthExemption) (HealthExemption, error) {
	s.record("CreateHealthExemption")
	return s.Store.CreateHealthExemption(ctx, rec)
}
func (s *spyWriteAPIStore) RevokeHealthExemption(ctx context.Context, clientID, exemptionID, revokedBy string, at time.Time) (HealthExemption, error) {
	s.record("RevokeHealthExemption")
	return s.Store.RevokeHealthExemption(ctx, clientID, exemptionID, revokedBy, at)
}
func (s *spyWriteAPIStore) CreateClientSite(ctx context.Context, clientID, name string) (ClientSite, error) {
	s.record("CreateClientSite")
	return s.Store.CreateClientSite(ctx, clientID, name)
}
func (s *spyWriteAPIStore) RenameClientSite(ctx context.Context, clientID, siteID, name string) (ClientSite, error) {
	s.record("RenameClientSite")
	return s.Store.RenameClientSite(ctx, clientID, siteID, name)
}
func (s *spyWriteAPIStore) DeleteClientSite(ctx context.Context, clientID, siteID string) error {
	s.record("DeleteClientSite")
	return s.Store.DeleteClientSite(ctx, clientID, siteID)
}
func (s *spyWriteAPIStore) AssignDeviceSite(ctx context.Context, clientID, deviceID, siteID string) (Device, error) {
	s.record("AssignDeviceSite")
	return s.Store.AssignDeviceSite(ctx, clientID, deviceID, siteID)
}
func (s *spyWriteAPIStore) SaveClientMSPNotes(ctx context.Context, clientID, notes, updatedBy string, at time.Time) (ClientMSPNotes, error) {
	s.record("SaveClientMSPNotes")
	return s.Store.SaveClientMSPNotes(ctx, clientID, notes, updatedBy, at)
}
func (s *spyWriteAPIStore) CreateClientRecipient(ctx context.Context, rec ClientRecipient) (ClientRecipient, error) {
	s.record("CreateClientRecipient")
	return s.Store.CreateClientRecipient(ctx, rec)
}
func (s *spyWriteAPIStore) UpdateClientRecipient(ctx context.Context, rec ClientRecipient) (ClientRecipient, error) {
	s.record("UpdateClientRecipient")
	return s.Store.UpdateClientRecipient(ctx, rec)
}
func (s *spyWriteAPIStore) DeleteClientRecipient(ctx context.Context, clientID, recipientID string) error {
	s.record("DeleteClientRecipient")
	return s.Store.DeleteClientRecipient(ctx, clientID, recipientID)
}
func (s *spyWriteAPIStore) SaveClientEmailSettings(ctx context.Context, clientID, displayName, replyTo string, at time.Time) (ClientEmailSettings, error) {
	s.record("SaveClientEmailSettings")
	return s.Store.SaveClientEmailSettings(ctx, clientID, displayName, replyTo, at)
}
func (s *spyWriteAPIStore) SetDeviceStatus(ctx context.Context, tenantID, deviceID, status string) (Device, error) {
	s.record("SetDeviceStatus")
	return s.Store.SetDeviceStatus(ctx, tenantID, deviceID, status)
}
func (s *spyWriteAPIStore) SavePolicy(ctx context.Context, p Policy) (Policy, error) {
	s.record("SavePolicy")
	return s.Store.SavePolicy(ctx, p)
}
func (s *spyWriteAPIStore) AddAlert(ctx context.Context, a Alert) (Alert, error) {
	s.record("AddAlert")
	return s.Store.AddAlert(ctx, a)
}
func (s *spyWriteAPIStore) AckAlert(ctx context.Context, tenantID, alertID string) (Alert, error) {
	s.record("AckAlert")
	return s.Store.AckAlert(ctx, tenantID, alertID)
}
func (s *spyWriteAPIStore) SaveSMTPSettings(ctx context.Context, cfg SMTPSettings) (SMTPSettings, error) {
	s.record("SaveSMTPSettings")
	return s.Store.SaveSMTPSettings(ctx, cfg)
}

// spyWriteAuthStore wraps auth.Store and records every state-mutating write
// (ignoring read-only session last-seen touch if any, or verifying zero writes).
type spyWriteAuthStore struct {
	auth.Store
	mu     sync.Mutex
	writes []string
}

func (s *spyWriteAuthStore) record(op string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes = append(s.writes, op)
}

func (s *spyWriteAuthStore) CreateOwner(ctx context.Context, owner *auth.Admin) error {
	s.record("CreateOwner")
	return s.Store.CreateOwner(ctx, owner)
}
func (s *spyWriteAuthStore) UpdateAdminRole(ctx context.Context, targetID string, newRole auth.Role, newTenantIDs []string) error {
	s.record("UpdateAdminRole")
	return s.Store.UpdateAdminRole(ctx, targetID, newRole, newTenantIDs)
}
func (s *spyWriteAuthStore) DisableAdmin(ctx context.Context, targetID string, disabledAt time.Time) error {
	s.record("DisableAdmin")
	return s.Store.DisableAdmin(ctx, targetID, disabledAt)
}
func (s *spyWriteAuthStore) ResetAdminMFA(ctx context.Context, targetID string) error {
	s.record("ResetAdminMFA")
	return s.Store.ResetAdminMFA(ctx, targetID)
}
func (s *spyWriteAuthStore) SetAdminTOTP(ctx context.Context, adminID string, sealedSecret []byte, initialStep int64) error {
	s.record("SetAdminTOTP")
	return s.Store.SetAdminTOTP(ctx, adminID, sealedSecret, initialStep)
}
func (s *spyWriteAuthStore) AdvanceTOTPStepAtomic(ctx context.Context, adminID string, newStep int64) error {
	s.record("AdvanceTOTPStepAtomic")
	return s.Store.AdvanceTOTPStepAtomic(ctx, adminID, newStep)
}
func (s *spyWriteAuthStore) SetAdminPasswordHash(ctx context.Context, adminID, passwordHash string) error {
	s.record("SetAdminPasswordHash")
	return s.Store.SetAdminPasswordHash(ctx, adminID, passwordHash)
}
func (s *spyWriteAuthStore) AddAdminPasskey(ctx context.Context, adminID string, key approval.Key, createdAt time.Time) error {
	s.record("AddAdminPasskey")
	return s.Store.AddAdminPasskey(ctx, adminID, key, createdAt)
}
func (s *spyWriteAuthStore) RemoveAdminPasskey(ctx context.Context, adminID string, credentialID []byte) error {
	s.record("RemoveAdminPasskey")
	return s.Store.RemoveAdminPasskey(ctx, adminID, credentialID)
}
func (s *spyWriteAuthStore) DisableAdminTOTP(ctx context.Context, adminID string) error {
	s.record("DisableAdminTOTP")
	return s.Store.DisableAdminTOTP(ctx, adminID)
}
func (s *spyWriteAuthStore) ReplaceRecoveryCodes(ctx context.Context, adminID string, codeHashes [][]byte, createdAt time.Time) error {
	s.record("ReplaceRecoveryCodes")
	return s.Store.ReplaceRecoveryCodes(ctx, adminID, codeHashes, createdAt)
}
func (s *spyWriteAuthStore) ConsumeRecoveryCodeAndAddPasskey(ctx context.Context, adminID string, codeHash []byte, newKey approval.Key, usedAt time.Time) (*auth.Admin, error) {
	s.record("ConsumeRecoveryCodeAndAddPasskey")
	return s.Store.ConsumeRecoveryCodeAndAddPasskey(ctx, adminID, codeHash, newKey, usedAt)
}
func (s *spyWriteAuthStore) BumpSessionVersion(ctx context.Context, adminID string) error {
	s.record("BumpSessionVersion")
	return s.Store.BumpSessionVersion(ctx, adminID)
}
func (s *spyWriteAuthStore) CreateInvite(ctx context.Context, inv *auth.Invite) error {
	s.record("CreateInvite")
	return s.Store.CreateInvite(ctx, inv)
}
func (s *spyWriteAuthStore) RevokeInvite(ctx context.Context, inviteID string) error {
	s.record("RevokeInvite")
	return s.Store.RevokeInvite(ctx, inviteID)
}
func (s *spyWriteAuthStore) AcceptInviteAtomic(ctx context.Context, tokenHash []byte, usedAt time.Time, adm *auth.Admin) error {
	s.record("AcceptInviteAtomic")
	return s.Store.AcceptInviteAtomic(ctx, tokenHash, usedAt, adm)
}
func (s *spyWriteAuthStore) AddTenantRolesFromInviteAtomic(ctx context.Context, tokenHash []byte, usedAt time.Time, adminID string, mspElevation auth.Role, tenantRoles map[string]auth.Role) (*auth.Admin, error) {
	s.record("AddTenantRolesFromInviteAtomic")
	return s.Store.AddTenantRolesFromInviteAtomic(ctx, tokenHash, usedAt, adminID, mspElevation, tenantRoles)
}
func (s *spyWriteAuthStore) CreateSession(ctx context.Context, sess *auth.Session, expectedVersion uint64) error {
	s.record("CreateSession")
	return s.Store.CreateSession(ctx, sess, expectedVersion)
}
func (s *spyWriteAuthStore) RevokeSessionByTokenHash(ctx context.Context, tokenHash []byte) error {
	s.record("RevokeSessionByTokenHash")
	return s.Store.RevokeSessionByTokenHash(ctx, tokenHash)
}
func (s *spyWriteAuthStore) RevokeSessionByID(ctx context.Context, adminID, sessionID string) error {
	s.record("RevokeSessionByID")
	return s.Store.RevokeSessionByID(ctx, adminID, sessionID)
}
func (s *spyWriteAuthStore) DeleteSessionByTokenHash(ctx context.Context, tokenHash []byte) error {
	s.record("DeleteSessionByTokenHash")
	return s.Store.DeleteSessionByTokenHash(ctx, tokenHash)
}
func (s *spyWriteAuthStore) DeleteSessionByID(ctx context.Context, adminID, sessionID string) error {
	s.record("DeleteSessionByID")
	return s.Store.DeleteSessionByID(ctx, adminID, sessionID)
}

// TestB005AllRegisteredGETRoutesPerformZeroWrites walks EVERY registered GET
// route on api.Server and proves zero mutating store calls occur (B-005 item 3).
func TestB005AllRegisteredGETRoutesPerformZeroWrites(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	baseAuth := auth.NewMemStore()
	baseAPI := NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: baseAuth})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Seed 1 owner, 1 client, 1 device before wrapping with spies.
	key := newAPITestKey(t, "spy-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "sam@home.nz", "127.0.0.1:4000")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "sam@home.nz", "Sam", "", key.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	lID, lCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4000")
	tok, _, err := authSvc.CompletePasskeyLogin(ctx, lID, owner.Email, "", key.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), "127.0.0.1:4000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	client, err := baseAPI.CreateClient(ctx, Client{Name: "Acme NZ", Country: "NZ", ContactEmail: "ops@acme.nz"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	if err := baseAPI.UpsertDevice(ctx, Device{ID: "dev-1", TenantID: client.ID, Hostname: "WIN-1", Status: "active"}); err != nil {
		t.Fatalf("UpsertDevice: %v", err)
	}

	apiSpy := &spyWriteAPIStore{Store: baseAPI}
	authSpy := &spyWriteAuthStore{Store: baseAuth}
	spyAuthSvc, err := auth.NewService(auth.Config{RP: rp, Store: authSpy})
	if err != nil {
		t.Fatalf("spy auth.NewService: %v", err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           apiSpy,
		Auth:            spyAuthSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	routes := srv.RegisteredGETRoutes()
	if len(routes) < 20 {
		t.Fatalf("expected >= 20 registered GET routes, got %d: %v", len(routes), routes)
	}

	for _, pattern := range routes {
		path := strings.ReplaceAll(pattern, "{clientID}", client.ID)
		path = strings.ReplaceAll(path, "{deviceID}", "dev-1")
		path = strings.ReplaceAll(path, "{sessionID}", "00000000-0000-0000-0000-000000000001")
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.AddCookie(auth.BuildSessionCookie(tok))
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		if rec.Code >= 500 {
			t.Errorf("GET %s returned 5xx (%d): %s", path, rec.Code, rec.Body.String())
		}
	}

	if len(apiSpy.writes) > 0 {
		t.Fatalf("GET routes performed API store writes: %v", apiSpy.writes)
	}
	if len(authSpy.writes) > 0 {
		t.Fatalf("GET routes performed auth store writes: %v", authSpy.writes)
	}
}
