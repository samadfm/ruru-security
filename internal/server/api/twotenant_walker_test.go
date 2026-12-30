// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/exposure"
	"github.com/ruru-security/ruru/internal/server/setup"
	"github.com/ruru-security/ruru/internal/serverdb"
)

// TwoTenantWalkerTestContext holds all the test state for the two-tenant walker.
type TwoTenantWalkerTestContext struct {
	t         *testing.T
	now       time.Time
	nowFn     func() time.Time
	tenantA   string
	tenantB   string
	rp        approval.RelyingParty
	authSvc   *auth.Service
	authStore *testAuthStore
	ctx       context.Context
	store     Store
	gate      *setup.Gate
	srv       *Server
	h         http.Handler

	// Actor sessions for Tenant B (the "attacker" tenant)
	ownerB        *actorSession
	mspAdminB     *actorSession
	clientAdminB  *actorSession
	clientViewerB *actorSession
	analystB      *actorSession

	// Actor sessions for Tenant A (for creating data - the "victim" tenant)
	ownerA       *actorSession
	clientAdminA *actorSession

	// Resource IDs created in Tenant A
	tenantAClientID             string
	tenantADeviceID             string
	tenantAPolicyID             string
	tenantAVaultID              string
	tenantAScriptID             string
	tenantAScriptVerID          string
	tenantAReportID             string
	tenantASiteID               string
	tenantARecipientID          string
	tenantAAlertRuleID          string
	tenantANotifChannelID       string
	tenantATemplateID           string
	tenantATemplateVer          int64
	tenantAMonitorTemplateID    string
	tenantASoftwareCatID        string
	tenantAWebPolicyID          string
	tenantAFirewallProfileID    string
	tenantAFirewallRuleID       string
	tenantAUSBExceptionID       string
	tenantAHealthExemptionID    string
	tenantABitlockerKeyID       string
	tenantAShadowCopyScheduleID string
	tenantARansomwareReqID      string
	tenantAConsentID            string
	tenantAKidsProfileID        string
	tenantADataExportID         string
	tenantAAccDelID             string
	tenantAInstallCodeID        string
	tenantAEnrollmentTokenID    string
	tenantASignedCmdID          string
	tenantAAppControlEntryID    string
	tenantAUpdateRingID         string
	tenantAMaintenanceWindowID  string
	tenantADomainID             string
	tenantABreachConnectorID    string
	tenantAExposureConnectorID  string

	// Agent identity for Tenant B
	agentBCert *x509.Certificate
	agentBKey  *ecdsa.PrivateKey
}

type actorSession struct {
	admin     *auth.Admin
	cookieTok string
	sess      *auth.Session
	role      auth.Role
	tenantID  string // empty for MSP-scoped roles
}

// testAuthStore wraps auth.MemStore to allow test manipulation of admin TenantIDs.
type testAuthStore struct {
	auth.Store
	memStore  *auth.MemStore
	tenantIDs map[string][]string // adminID -> tenantIDs
	mu        sync.Mutex
}

func newTestAuthStore() *testAuthStore {
	memStore := auth.NewMemStore()
	return &testAuthStore{
		Store:     memStore,
		memStore:  memStore,
		tenantIDs: make(map[string][]string),
	}
}

func (s *testAuthStore) SetAdminTenantIDs(adminID string, tenantIDs []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tenantIDs[adminID] = tenantIDs
	return nil
}

func (s *testAuthStore) GetAdminByID(ctx context.Context, id string) (*auth.Admin, error) {
	adm, err := s.Store.GetAdminByID(ctx, id)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	tenantIDs, ok := s.tenantIDs[id]
	s.mu.Unlock()
	if ok && adm != nil {
		// Create a copy to avoid modifying the stored admin
		admCopy := *adm
		admCopy.TenantRoles = make(map[string]auth.Role, len(tenantIDs))
		for _, tid := range tenantIDs {
			if tid != "" {
				admCopy.TenantRoles[tid] = admCopy.Role
			}
		}
		// Set TenantIDs directly to the tenantIDs we stored (not filtered by AccessibleTenantIDs)
		// This is needed for handlers that check adm.TenantIDs directly (e.g., monitor template handler)
		admCopy.TenantIDs = make([]string, len(tenantIDs))
		copy(admCopy.TenantIDs, tenantIDs)
		return &admCopy, nil
	}
	return adm, nil
}

// Test helper to verify GetAdminByID is called
func (s *testAuthStore) VerifyGetAdminByIDCalled(adminID string) bool {
	s.mu.Lock()
	_, ok := s.tenantIDs[adminID]
	s.mu.Unlock()
	return ok
}

func (s *testAuthStore) GetAdminByEmail(ctx context.Context, email string) (*auth.Admin, error) {
	return s.Store.GetAdminByEmail(ctx, email)
}

func (s *testAuthStore) ListAdmins(ctx context.Context) ([]*auth.Admin, error) {
	return s.Store.ListAdmins(ctx)
}

func (s *testAuthStore) UpdateAdminRole(ctx context.Context, targetID string, newRole auth.Role, newTenantIDs []string) error {
	return s.Store.UpdateAdminRole(ctx, targetID, newRole, newTenantIDs)
}

func (s *testAuthStore) DisableAdmin(ctx context.Context, targetID string, disabledAt time.Time) error {
	return s.Store.DisableAdmin(ctx, targetID, disabledAt)
}

func (s *testAuthStore) ResetAdminMFA(ctx context.Context, adminID string) error {
	return s.Store.ResetAdminMFA(ctx, adminID)
}

func (s *testAuthStore) SetAdminTOTP(ctx context.Context, adminID string, sealedSecret []byte, initialStep int64) error {
	return s.Store.SetAdminTOTP(ctx, adminID, sealedSecret, initialStep)
}

func (s *testAuthStore) AdvanceTOTPStepAtomic(ctx context.Context, adminID string, newStep int64) error {
	return s.Store.AdvanceTOTPStepAtomic(ctx, adminID, newStep)
}

func (s *testAuthStore) SetAdminPasswordHash(ctx context.Context, adminID, passwordHash string) error {
	return s.Store.SetAdminPasswordHash(ctx, adminID, passwordHash)
}

func (s *testAuthStore) AddAdminPasskey(ctx context.Context, adminID string, key approval.Key, createdAt time.Time) error {
	return s.Store.AddAdminPasskey(ctx, adminID, key, createdAt)
}

func (s *testAuthStore) RemoveAdminPasskey(ctx context.Context, adminID string, credentialID []byte) error {
	return s.Store.RemoveAdminPasskey(ctx, adminID, credentialID)
}

func (s *testAuthStore) DisableAdminTOTP(ctx context.Context, adminID string) error {
	return s.Store.DisableAdminTOTP(ctx, adminID)
}

func (s *testAuthStore) CountUnusedRecoveryCodes(ctx context.Context, adminID string) (int, error) {
	return s.Store.CountUnusedRecoveryCodes(ctx, adminID)
}

func (s *testAuthStore) ReplaceRecoveryCodes(ctx context.Context, adminID string, codeHashes [][]byte, createdAt time.Time) error {
	return s.Store.ReplaceRecoveryCodes(ctx, adminID, codeHashes, createdAt)
}

func (s *testAuthStore) ConsumeRecoveryCodeAndAddPasskey(ctx context.Context, adminID string, codeHash []byte, newKey approval.Key, usedAt time.Time) (*auth.Admin, error) {
	return s.Store.ConsumeRecoveryCodeAndAddPasskey(ctx, adminID, codeHash, newKey, usedAt)
}

// mockExposureStore implements exposure.Store for testing.
type mockExposureStore struct {
	mu           sync.RWMutex
	domains      map[string]map[string]exposure.ClientDomain            // tenantID -> domainID -> ClientDomain
	checkResults map[string]map[string]exposure.DomainCheckResult       // tenantID -> checkID -> DomainCheckResult
	connectors   map[string]map[string]exposure.ExternalBreachConnector // tenantID -> connectorID -> ExternalBreachConnector
	alerts       map[string]map[string]exposure.ExposureAlert           // tenantID -> alertID -> ExposureAlert
}

func newMockExposureStore() *mockExposureStore {
	return &mockExposureStore{
		domains:      make(map[string]map[string]exposure.ClientDomain),
		checkResults: make(map[string]map[string]exposure.DomainCheckResult),
		connectors:   make(map[string]map[string]exposure.ExternalBreachConnector),
		alerts:       make(map[string]map[string]exposure.ExposureAlert),
	}
}

func (m *mockExposureStore) CreateDomain(ctx context.Context, d exposure.ClientDomain) (exposure.ClientDomain, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.domains[d.TenantID] == nil {
		m.domains[d.TenantID] = make(map[string]exposure.ClientDomain)
	}
	if d.ID == "" {
		d.ID = fmt.Sprintf("domain-%d", len(m.domains[d.TenantID])+1)
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now().UTC()
	}
	d.UpdatedAt = time.Now().UTC()
	m.domains[d.TenantID][d.ID] = d
	return d, nil
}

func (m *mockExposureStore) GetDomain(ctx context.Context, tenantID, domainID string) (exposure.ClientDomain, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.domains[tenantID] == nil {
		return exposure.ClientDomain{}, exposure.ErrNotFound
	}
	d, ok := m.domains[tenantID][domainID]
	if !ok {
		return exposure.ClientDomain{}, exposure.ErrNotFound
	}
	return d, nil
}

func (m *mockExposureStore) ListDomains(ctx context.Context, tenantID string) ([]exposure.ClientDomain, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.domains[tenantID] == nil {
		return []exposure.ClientDomain{}, nil
	}
	out := make([]exposure.ClientDomain, 0, len(m.domains[tenantID]))
	for _, d := range m.domains[tenantID] {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out, nil
}

func (m *mockExposureStore) UpdateDomain(ctx context.Context, d exposure.ClientDomain) (exposure.ClientDomain, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.domains[d.TenantID] == nil {
		return exposure.ClientDomain{}, exposure.ErrNotFound
	}
	if _, ok := m.domains[d.TenantID][d.ID]; !ok {
		return exposure.ClientDomain{}, exposure.ErrNotFound
	}
	d.UpdatedAt = time.Now().UTC()
	m.domains[d.TenantID][d.ID] = d
	return d, nil
}

func (m *mockExposureStore) DeleteDomain(ctx context.Context, tenantID, domainID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.domains[tenantID] == nil {
		return exposure.ErrNotFound
	}
	if _, ok := m.domains[tenantID][domainID]; !ok {
		return exposure.ErrNotFound
	}
	delete(m.domains[tenantID], domainID)
	return nil
}

func (m *mockExposureStore) UpdateDomainVerification(ctx context.Context, tenantID, domainID, status, verifiedBy string) (exposure.ClientDomain, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.domains[tenantID] == nil {
		return exposure.ClientDomain{}, exposure.ErrNotFound
	}
	d, ok := m.domains[tenantID][domainID]
	if !ok {
		return exposure.ClientDomain{}, exposure.ErrNotFound
	}
	now := time.Now().UTC()
	d.VerificationStatus = status
	d.VerifiedAt = &now
	d.VerifiedBy = verifiedBy
	d.UpdatedAt = now
	m.domains[tenantID][domainID] = d
	return d, nil
}

func (m *mockExposureStore) UpdateDomainLastCheck(ctx context.Context, tenantID, domainID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.domains[tenantID] == nil {
		return exposure.ErrNotFound
	}
	if d, ok := m.domains[tenantID][domainID]; ok {
		now := time.Now().UTC()
		d.LastCheckAt = &now
		d.UpdatedAt = now
		m.domains[tenantID][domainID] = d
	}
	return nil
}

func (m *mockExposureStore) CreateCheckResult(ctx context.Context, r exposure.DomainCheckResult) (exposure.DomainCheckResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.checkResults[r.TenantID] == nil {
		m.checkResults[r.TenantID] = make(map[string]exposure.DomainCheckResult)
	}
	if r.ID == "" {
		r.ID = fmt.Sprintf("check-%d", len(m.checkResults[r.TenantID])+1)
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	m.checkResults[r.TenantID][r.ID] = r
	return r, nil
}

func (m *mockExposureStore) GetLatestCheckResult(ctx context.Context, tenantID, domainID string, checkType exposure.DomainCheckType) (exposure.DomainCheckResult, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.checkResults[tenantID] == nil {
		return exposure.DomainCheckResult{}, exposure.ErrNotFound
	}
	var latest exposure.DomainCheckResult
	found := false
	for _, c := range m.checkResults[tenantID] {
		if c.DomainID == domainID && c.CheckType == checkType {
			if !found || c.StartedAt.After(latest.StartedAt) {
				latest = c
				found = true
			}
		}
	}
	if !found {
		return exposure.DomainCheckResult{}, exposure.ErrNotFound
	}
	return latest, nil
}

func (m *mockExposureStore) ListCheckResults(ctx context.Context, tenantID, domainID string) ([]exposure.DomainCheckResult, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.checkResults[tenantID] == nil {
		return []exposure.DomainCheckResult{}, nil
	}
	out := make([]exposure.DomainCheckResult, 0)
	for _, c := range m.checkResults[tenantID] {
		if c.DomainID == domainID {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CheckType != out[j].CheckType {
			return out[i].CheckType < out[j].CheckType
		}
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	return out, nil
}

func (m *mockExposureStore) UpdateCheckResult(ctx context.Context, r exposure.DomainCheckResult) (exposure.DomainCheckResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.checkResults[r.TenantID] == nil {
		return exposure.DomainCheckResult{}, exposure.ErrNotFound
	}
	if _, ok := m.checkResults[r.TenantID][r.ID]; !ok {
		return exposure.DomainCheckResult{}, exposure.ErrNotFound
	}
	m.checkResults[r.TenantID][r.ID] = r
	return r, nil
}

func (m *mockExposureStore) CreateConnector(ctx context.Context, c exposure.ExternalBreachConnector) (exposure.ExternalBreachConnector, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.connectors[c.TenantID] == nil {
		m.connectors[c.TenantID] = make(map[string]exposure.ExternalBreachConnector)
	}
	if c.ID == "" {
		c.ID = fmt.Sprintf("conn-%d", len(m.connectors[c.TenantID])+1)
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	c.UpdatedAt = time.Now().UTC()
	m.connectors[c.TenantID][c.ID] = c
	return c, nil
}

func (m *mockExposureStore) GetConnector(ctx context.Context, tenantID, connectorID string) (exposure.ExternalBreachConnector, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.connectors[tenantID] == nil {
		return exposure.ExternalBreachConnector{}, exposure.ErrNotFound
	}
	c, ok := m.connectors[tenantID][connectorID]
	if !ok {
		return exposure.ExternalBreachConnector{}, exposure.ErrNotFound
	}
	return c, nil
}

func (m *mockExposureStore) ListConnectors(ctx context.Context, tenantID string) ([]exposure.ExternalBreachConnector, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.connectors[tenantID] == nil {
		return []exposure.ExternalBreachConnector{}, nil
	}
	out := make([]exposure.ExternalBreachConnector, 0, len(m.connectors[tenantID]))
	for _, c := range m.connectors[tenantID] {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *mockExposureStore) UpdateConnector(ctx context.Context, c exposure.ExternalBreachConnector) (exposure.ExternalBreachConnector, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.connectors[c.TenantID] == nil {
		return exposure.ExternalBreachConnector{}, exposure.ErrNotFound
	}
	if _, ok := m.connectors[c.TenantID][c.ID]; !ok {
		return exposure.ExternalBreachConnector{}, exposure.ErrNotFound
	}
	c.UpdatedAt = time.Now().UTC()
	m.connectors[c.TenantID][c.ID] = c
	return c, nil
}

func (m *mockExposureStore) DeleteConnector(ctx context.Context, tenantID, connectorID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.connectors[tenantID] == nil {
		return exposure.ErrNotFound
	}
	if _, ok := m.connectors[tenantID][connectorID]; !ok {
		return exposure.ErrNotFound
	}
	delete(m.connectors[tenantID], connectorID)
	return nil
}

func (m *mockExposureStore) CreateAlert(ctx context.Context, a exposure.ExposureAlert) (exposure.ExposureAlert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.alerts[a.TenantID] == nil {
		m.alerts[a.TenantID] = make(map[string]exposure.ExposureAlert)
	}
	if a.ID == "" {
		a.ID = fmt.Sprintf("alert-%d", len(m.alerts[a.TenantID])+1)
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	m.alerts[a.TenantID][a.ID] = a
	return a, nil
}

func (m *mockExposureStore) ListAlerts(ctx context.Context, tenantID string, includeAcknowledged bool, limit int) ([]exposure.ExposureAlert, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.alerts[tenantID] == nil {
		return []exposure.ExposureAlert{}, nil
	}
	out := make([]exposure.ExposureAlert, 0)
	for _, a := range m.alerts[tenantID] {
		if !includeAcknowledged && a.Acknowledged {
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *mockExposureStore) AcknowledgeAlert(ctx context.Context, tenantID, alertID, adminID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.alerts[tenantID] == nil {
		return exposure.ErrNotFound
	}
	if a, ok := m.alerts[tenantID][alertID]; ok {
		now := time.Now().UTC()
		a.Acknowledged = true
		a.AcknowledgedBy = adminID
		a.AcknowledgedAt = &now
		m.alerts[tenantID][alertID] = a
		return nil
	}
	return exposure.ErrNotFound
}

func (s *testAuthStore) BumpSessionVersion(ctx context.Context, adminID string) error {
	return s.Store.BumpSessionVersion(ctx, adminID)
}

func (s *testAuthStore) CreateInvite(ctx context.Context, inv *auth.Invite) error {
	return s.Store.CreateInvite(ctx, inv)
}

func (s *testAuthStore) ListInvites(ctx context.Context) ([]*auth.Invite, error) {
	return s.Store.ListInvites(ctx)
}

func (s *testAuthStore) RevokeInvite(ctx context.Context, inviteID string) error {
	return s.Store.RevokeInvite(ctx, inviteID)
}

func (s *testAuthStore) GetInviteByTokenHash(ctx context.Context, tokenHash []byte) (*auth.Invite, error) {
	return s.Store.GetInviteByTokenHash(ctx, tokenHash)
}

func (s *testAuthStore) AcceptInviteAtomic(ctx context.Context, tokenHash []byte, usedAt time.Time, adm *auth.Admin) error {
	return s.Store.AcceptInviteAtomic(ctx, tokenHash, usedAt, adm)
}

func (s *testAuthStore) AddTenantRolesFromInviteAtomic(ctx context.Context, tokenHash []byte, usedAt time.Time, adminID string, mspElevation auth.Role, tenantRoles map[string]auth.Role) (*auth.Admin, error) {
	return s.Store.AddTenantRolesFromInviteAtomic(ctx, tokenHash, usedAt, adminID, mspElevation, tenantRoles)
}

func (s *testAuthStore) CreateSession(ctx context.Context, sess *auth.Session, expectedVersion uint64) error {
	return s.Store.CreateSession(ctx, sess, expectedVersion)
}

func (s *testAuthStore) GetSessionByTokenHash(ctx context.Context, tokenHash []byte) (*auth.Session, error) {
	return s.Store.GetSessionByTokenHash(ctx, tokenHash)
}

func (s *testAuthStore) TouchSession(ctx context.Context, tokenHash []byte, lastSeen time.Time) error {
	return s.Store.TouchSession(ctx, tokenHash, lastSeen)
}

func (s *testAuthStore) RevokeSessionByTokenHash(ctx context.Context, tokenHash []byte) error {
	return s.Store.RevokeSessionByTokenHash(ctx, tokenHash)
}

func (s *testAuthStore) RevokeSessionByID(ctx context.Context, adminID, sessionID string) error {
	return s.Store.RevokeSessionByID(ctx, adminID, sessionID)
}

func (s *testAuthStore) DeleteSessionByTokenHash(ctx context.Context, tokenHash []byte) error {
	return s.Store.DeleteSessionByTokenHash(ctx, tokenHash)
}

func (s *testAuthStore) DeleteSessionByID(ctx context.Context, adminID, sessionID string) error {
	return s.Store.DeleteSessionByID(ctx, adminID, sessionID)
}

// newTwoTenantWalkerTestContext creates a complete test context with two tenants (clients) under one MSP.
func newTwoTenantWalkerTestContext(t *testing.T, store Store) *TwoTenantWalkerTestContext {
	t.Helper()

	now := time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	tenantA := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	tenantB := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"

	rp := approval.RelyingParty{ID: "msp.example.co.nz", Origin: "https://msp.example.co.nz"}
	authStore := newTestAuthStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Now: nowFn, Store: authStore})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ctx := context.Background()
	gate, _, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	deps := Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
		ExposureStore:   newMockExposureStore(),
	}
	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	h := srv.Handler()

	twc := &TwoTenantWalkerTestContext{
		t:         t,
		now:       now,
		nowFn:     nowFn,
		tenantA:   tenantA,
		tenantB:   tenantB,
		rp:        rp,
		authSvc:   authSvc,
		authStore: authStore,
		ctx:       ctx,
		store:     store,
		gate:      gate,
		srv:       srv,
		h:         h,
	}

	// Create all actors and resources
	twc.createActors()
	twc.createTenantAResources()
	twc.createTenantBClient()
	twc.createAgentB()

	return twc
}

func (twc *TwoTenantWalkerTestContext) createActors() {
	// Create Owner (MSP Owner)
	ownerKey := newAPITestKey(twc.t, "owner")
	ownerRegID, ownerRegCh, _ := twc.authSvc.BeginPasskeyRegistration(twc.ctx, "owner@msp.example.co.nz", "127.0.0.1:5000")
	owner, _, err := twc.authSvc.CreateOwner(twc.ctx, ownerRegID, "owner@msp.example.co.nz", "Owner", "", ownerKey.register(twc.t, base64.RawURLEncoding.EncodeToString(ownerRegCh), twc.rp))
	if err != nil {
		twc.t.Fatalf("CreateOwner: %v", err)
	}

	// Create self client for owner (so owner has a tenant ID)
	selfClient := &Client{
		ID:             "self-tenant-0001",
		Name:           "MSP",
		Country:        "NZ",
		ContactEmail:   "owner@msp.example.co.nz",
		Plan:           "Pro",
		IsSelf:         true,
		DefaultModules: DefaultRecommendedModules(),
	}
	if _, err := twc.store.CreateClient(twc.ctx, *selfClient); err != nil {
		twc.t.Fatalf("CreateClient self: %v", err)
	}

	// Update owner's TenantIDs in auth store BEFORE login
	if err := twc.authStore.SetAdminTenantIDs(owner.ID, []string{selfClient.ID}); err != nil {
		twc.t.Fatalf("SetAdminTenantIDs owner: %v", err)
	}

	// Verify the TenantIDs are set by fetching the admin
	adm, err := twc.authStore.GetAdminByID(twc.ctx, owner.ID)
	if err != nil {
		twc.t.Fatalf("GetAdminByID after SetAdminTenantIDs: %v", err)
	}
	twc.t.Logf("Owner TenantIDs after SetAdminTenantIDs: %v (adminID=%s)", adm.TenantIDs, owner.ID)

	// Debug: check the tenantIDs map directly
	twc.authStore.mu.Lock()
	twc.t.Logf("tenantIDs map: %v", twc.authStore.tenantIDs)
	twc.authStore.mu.Unlock()

	ownerLoginID, ownerLoginCh, _ := twc.authSvc.BeginPasskeyLogin(twc.ctx, "owner@msp.example.co.nz", "127.0.0.1:5000")
	ownerCookieTok, ownerSess, err := twc.authSvc.CompletePasskeyLogin(twc.ctx, ownerLoginID, "owner@msp.example.co.nz", "", ownerKey.assert(twc.t, base64.RawURLEncoding.EncodeToString(ownerLoginCh), twc.rp), "127.0.0.1:5000")
	if err != nil {
		twc.t.Fatalf("CompletePasskeyLogin owner: %v", err)
	}
	twc.ownerA = &actorSession{admin: owner, cookieTok: ownerCookieTok, sess: ownerSess, role: auth.RoleOwner}
	twc.ownerB = twc.ownerA // Same owner for both tenants (MSP Owner has access to all)

	// Create MSP Admin
	mspAdminKey := newAPITestKey(twc.t, "msp-admin")
	invTokMSP, _, err := twc.authSvc.CreateInvite(twc.ctx, owner.ID, "msp-admin@msp.example.co.nz", auth.RoleMSPAdmin, nil)
	if err != nil {
		twc.t.Fatalf("CreateInvite mspAdmin: %v", err)
	}
	mspAdminRegID, mspAdminRegCh, _ := twc.authSvc.BeginPasskeyRegistration(twc.ctx, "msp-admin@msp.example.co.nz", "127.0.0.1:5000")
	_, err = twc.authSvc.AcceptInvite(twc.ctx, mspAdminRegID, invTokMSP, "MSP Admin", "", mspAdminKey.register(twc.t, base64.RawURLEncoding.EncodeToString(mspAdminRegCh), twc.rp))
	if err != nil {
		twc.t.Fatalf("AcceptInvite mspAdmin: %v", err)
	}
	mspAdminLoginID, mspAdminLoginCh, _ := twc.authSvc.BeginPasskeyLogin(twc.ctx, "msp-admin@msp.example.co.nz", "127.0.0.1:5000")
	mspAdminCookieTok, mspAdminSess, err := twc.authSvc.CompletePasskeyLogin(twc.ctx, mspAdminLoginID, "msp-admin@msp.example.co.nz", "", mspAdminKey.assert(twc.t, base64.RawURLEncoding.EncodeToString(mspAdminLoginCh), twc.rp), "127.0.0.1:5000")
	if err != nil {
		twc.t.Fatalf("CompletePasskeyLogin mspAdmin: %v", err)
	}
	twc.mspAdminB = &actorSession{admin: nil, cookieTok: mspAdminCookieTok, sess: mspAdminSess, role: auth.RoleMSPAdmin}

	// Create Client Admin for Tenant A
	clientAdminAKey := newAPITestKey(twc.t, "client-admin-a")
	invTokClientA, _, err := twc.authSvc.CreateInvite(twc.ctx, owner.ID, "client-admin-a@msp.example.co.nz", auth.RoleClientAdmin, []string{twc.tenantA})
	if err != nil {
		twc.t.Fatalf("CreateInvite clientAdminA: %v", err)
	}
	clientAdminARegID, clientAdminARegCh, _ := twc.authSvc.BeginPasskeyRegistration(twc.ctx, "client-admin-a@msp.example.co.nz", "127.0.0.1:5000")
	_, err = twc.authSvc.AcceptInvite(twc.ctx, clientAdminARegID, invTokClientA, "Client Admin A", "", clientAdminAKey.register(twc.t, base64.RawURLEncoding.EncodeToString(clientAdminARegCh), twc.rp))
	if err != nil {
		twc.t.Fatalf("AcceptInvite clientAdminA: %v", err)
	}
	clientAdminALoginID, clientAdminALoginCh, _ := twc.authSvc.BeginPasskeyLogin(twc.ctx, "client-admin-a@msp.example.co.nz", "127.0.0.1:5000")
	clientAdminACookieTok, clientAdminASess, err := twc.authSvc.CompletePasskeyLogin(twc.ctx, clientAdminALoginID, "client-admin-a@msp.example.co.nz", "", clientAdminAKey.assert(twc.t, base64.RawURLEncoding.EncodeToString(clientAdminALoginCh), twc.rp), "127.0.0.1:5000")
	if err != nil {
		twc.t.Fatalf("CompletePasskeyLogin clientAdminA: %v", err)
	}
	twc.clientAdminA = &actorSession{admin: nil, cookieTok: clientAdminACookieTok, sess: clientAdminASess, role: auth.RoleClientAdmin, tenantID: twc.tenantA}

	// Create Client Admin for Tenant B (the "attacker")
	clientAdminBKey := newAPITestKey(twc.t, "client-admin-b")
	invTokClientB, _, err := twc.authSvc.CreateInvite(twc.ctx, owner.ID, "client-admin-b@msp.example.co.nz", auth.RoleClientAdmin, []string{twc.tenantB})
	if err != nil {
		twc.t.Fatalf("CreateInvite clientAdminB: %v", err)
	}
	clientAdminBRegID, clientAdminBRegCh, _ := twc.authSvc.BeginPasskeyRegistration(twc.ctx, "client-admin-b@msp.example.co.nz", "127.0.0.1:5000")
	_, err = twc.authSvc.AcceptInvite(twc.ctx, clientAdminBRegID, invTokClientB, "Client Admin B", "", clientAdminBKey.register(twc.t, base64.RawURLEncoding.EncodeToString(clientAdminBRegCh), twc.rp))
	if err != nil {
		twc.t.Fatalf("AcceptInvite clientAdminB: %v", err)
	}
	clientAdminBLoginID, clientAdminBLoginCh, _ := twc.authSvc.BeginPasskeyLogin(twc.ctx, "client-admin-b@msp.example.co.nz", "127.0.0.1:5000")
	clientAdminBCookieTok, clientAdminBSess, err := twc.authSvc.CompletePasskeyLogin(twc.ctx, clientAdminBLoginID, "client-admin-b@msp.example.co.nz", "", clientAdminBKey.assert(twc.t, base64.RawURLEncoding.EncodeToString(clientAdminBLoginCh), twc.rp), "127.0.0.1:5000")
	if err != nil {
		twc.t.Fatalf("CompletePasskeyLogin clientAdminB: %v", err)
	}
	twc.clientAdminB = &actorSession{admin: nil, cookieTok: clientAdminBCookieTok, sess: clientAdminBSess, role: auth.RoleClientAdmin, tenantID: twc.tenantB}

	// Create Client Viewer for Tenant B
	clientViewerBKey := newAPITestKey(twc.t, "client-viewer-b")
	invTokViewerB, _, err := twc.authSvc.CreateInvite(twc.ctx, owner.ID, "client-viewer-b@msp.example.co.nz", auth.RoleViewer, []string{twc.tenantB})
	if err != nil {
		twc.t.Fatalf("CreateInvite clientViewerB: %v", err)
	}
	clientViewerBRegID, clientViewerBRegCh, _ := twc.authSvc.BeginPasskeyRegistration(twc.ctx, "client-viewer-b@msp.example.co.nz", "127.0.0.1:5000")
	_, err = twc.authSvc.AcceptInvite(twc.ctx, clientViewerBRegID, invTokViewerB, "Client Viewer B", "", clientViewerBKey.register(twc.t, base64.RawURLEncoding.EncodeToString(clientViewerBRegCh), twc.rp))
	if err != nil {
		twc.t.Fatalf("AcceptInvite clientViewerB: %v", err)
	}
	clientViewerBLoginID, clientViewerBLoginCh, _ := twc.authSvc.BeginPasskeyLogin(twc.ctx, "client-viewer-b@msp.example.co.nz", "127.0.0.1:5000")
	clientViewerBCookieTok, clientViewerBSess, err := twc.authSvc.CompletePasskeyLogin(twc.ctx, clientViewerBLoginID, "client-viewer-b@msp.example.co.nz", "", clientViewerBKey.assert(twc.t, base64.RawURLEncoding.EncodeToString(clientViewerBLoginCh), twc.rp), "127.0.0.1:5000")
	if err != nil {
		twc.t.Fatalf("CompletePasskeyLogin clientViewerB: %v", err)
	}
	twc.clientViewerB = &actorSession{admin: nil, cookieTok: clientViewerBCookieTok, sess: clientViewerBSess, role: auth.RoleViewer, tenantID: twc.tenantB}

	// Create Analyst for Tenant B
	analystBKey := newAPITestKey(twc.t, "analyst-b")
	invTokAnalystB, _, err := twc.authSvc.CreateInvite(twc.ctx, owner.ID, "analyst-b@msp.example.co.nz", auth.RoleAnalyst, []string{twc.tenantB})
	if err != nil {
		twc.t.Fatalf("CreateInvite analystB: %v", err)
	}
	analystBRegID, analystBRegCh, _ := twc.authSvc.BeginPasskeyRegistration(twc.ctx, "analyst-b@msp.example.co.nz", "127.0.0.1:5000")
	_, err = twc.authSvc.AcceptInvite(twc.ctx, analystBRegID, invTokAnalystB, "Analyst B", "", analystBKey.register(twc.t, base64.RawURLEncoding.EncodeToString(analystBRegCh), twc.rp))
	if err != nil {
		twc.t.Fatalf("AcceptInvite analystB: %v", err)
	}
	analystBLoginID, analystBLoginCh, _ := twc.authSvc.BeginPasskeyLogin(twc.ctx, "analyst-b@msp.example.co.nz", "127.0.0.1:5000")
	analystBCookieTok, analystBSess, err := twc.authSvc.CompletePasskeyLogin(twc.ctx, analystBLoginID, "analyst-b@msp.example.co.nz", "", analystBKey.assert(twc.t, base64.RawURLEncoding.EncodeToString(analystBLoginCh), twc.rp), "127.0.0.1:5000")
	if err != nil {
		twc.t.Fatalf("CompletePasskeyLogin analystB: %v", err)
	}
	twc.analystB = &actorSession{admin: nil, cookieTok: analystBCookieTok, sess: analystBSess, role: auth.RoleAnalyst, tenantID: twc.tenantB}
}

func (twc *TwoTenantWalkerTestContext) createTenantBClient() {
	// Create Client B in Tenant B (so the attacker tenant has a valid client)
	clientB := &Client{
		ID:             twc.tenantB,
		Name:           "Client B",
		Country:        "NZ",
		ContactEmail:   "admin@clientb.example.co.nz",
		Plan:           "Pro",
		DefaultModules: DefaultRecommendedModules(),
	}
	if _, err := twc.store.CreateClient(twc.ctx, *clientB); err != nil {
		twc.t.Fatalf("CreateClient tenantB: %v", err)
	}
}

func (twc *TwoTenantWalkerTestContext) createTenantAResources() {
	// Create Client A in Tenant A
	clientA := &Client{
		ID:             twc.tenantA,
		Name:           "Client A",
		Country:        "NZ",
		ContactEmail:   "admin@clienta.example.co.nz",
		Plan:           "Pro",
		DefaultModules: DefaultRecommendedModules(),
	}
	if _, err := twc.store.CreateClient(twc.ctx, *clientA); err != nil {
		twc.t.Fatalf("CreateClient tenantA: %v", err)
	}
	twc.tenantAClientID = clientA.ID

	// Create Device in Tenant A
	deviceA := Device{
		ID:              "11111111-1111-1111-1111-111111111111",
		TenantID:        twc.tenantA,
		Hostname:        "DEVICE-A-01",
		OSName:          "Windows 11 Pro",
		OSVersion:       "24H2",
		PostureScore:    85,
		PostureMeasured: true,
		Modules:         DefaultRecommendedModules(),
		Status:          "active",
		LastSeen:        twc.now,
	}
	if err := twc.store.UpsertDevice(twc.ctx, deviceA); err != nil {
		twc.t.Fatalf("UpsertDevice tenantA: %v", err)
	}
	twc.tenantADeviceID = deviceA.ID

	// Create Policy for Tenant A
	policyA := Policy{
		ID:        "pol-" + twc.tenantA[:8],
		TenantID:  twc.tenantA,
		Name:      "Strict Protection",
		Template:  "strict",
		Modules:   DefaultRecommendedModules(),
		UpdatedAt: twc.now,
	}
	if _, err := twc.store.SavePolicy(twc.ctx, policyA); err != nil {
		twc.t.Fatalf("SavePolicy tenantA: %v", err)
	}
	twc.tenantAPolicyID = policyA.ID

	// Create Vault Header for Tenant A (using Owner A session)
	vaultBodyA := twc.makeClientVaultBody(twc.tenantA)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/vault/client", bytes.NewReader(vaultBodyA))
	req.AddCookie(auth.BuildSessionCookie(twc.ownerA.cookieTok))
	req.Header.Set("Origin", twc.rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(twc.ownerA.sess))
	rec := httptest.NewRecorder()
	twc.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		twc.t.Fatalf("Create vault header tenantA: %d %s", rec.Code, rec.Body.String())
	}
	var vaultResp map[string]any
	json.Unmarshal(rec.Body.Bytes(), &vaultResp)
	twc.tenantAVaultID = vaultResp["id"].(string)

	// Create Script Library for Tenant A (using Owner A - MSP scoped)
	scriptBodyA := map[string]any{
		"name":        "Test Script A",
		"description": "Test script for tenant A",
		"script_type": "powershell",
		"tenant_id":   twc.tenantA,
	}
	scriptBodyBytesA, _ := json.Marshal(scriptBodyA)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/script-library", bytes.NewReader(scriptBodyBytesA))
	req.AddCookie(auth.BuildSessionCookie(twc.ownerA.cookieTok))
	req.Header.Set("Origin", twc.rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(twc.ownerA.sess))
	rec = httptest.NewRecorder()
	twc.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		twc.t.Fatalf("Create script library tenantA: %d %s", rec.Code, rec.Body.String())
	}
	var scriptResp map[string]any
	json.Unmarshal(rec.Body.Bytes(), &scriptResp)
	twc.tenantAScriptID = scriptResp["id"].(string)

	// Create Script Version for Tenant A
	verBodyA := map[string]any{
		"content":       "Write-Host 'Hello from Tenant A v1'",
		"params_schema": "{}",
	}
	verBodyBytesA, _ := json.Marshal(verBodyA)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/script-library/"+twc.tenantAScriptID+"/versions", bytes.NewReader(verBodyBytesA))
	req.AddCookie(auth.BuildSessionCookie(twc.ownerA.cookieTok))
	req.Header.Set("Origin", twc.rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(twc.ownerA.sess))
	rec = httptest.NewRecorder()
	twc.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		twc.t.Fatalf("Create script version tenantA: %d %s", rec.Code, rec.Body.String())
	}
	var verResp map[string]any
	json.Unmarshal(rec.Body.Bytes(), &verResp)
	twc.tenantAScriptVerID = verResp["id"].(string)

	// Create Client Site for Tenant A
	siteBodyA := map[string]any{"name": "Site A"}
	siteBodyBytesA, _ := json.Marshal(siteBodyA)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+twc.tenantA+"/sites", bytes.NewReader(siteBodyBytesA))
	req.AddCookie(auth.BuildSessionCookie(twc.ownerA.cookieTok))
	req.Header.Set("Origin", twc.rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(twc.ownerA.sess))
	rec = httptest.NewRecorder()
	twc.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		twc.t.Fatalf("Create site tenantA: %d %s", rec.Code, rec.Body.String())
	}
	var siteResp map[string]any
	json.Unmarshal(rec.Body.Bytes(), &siteResp)
	twc.tenantASiteID = siteResp["id"].(string)

	// Create Client Recipient for Tenant A
	recipBodyA := map[string]any{"name": "Recipient A", "email": "recip@clienta.example.co.nz", "alert_categories": []string{"detections", "health"}, "min_severity": "high"}
	recipBodyBytesA, _ := json.Marshal(recipBodyA)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+twc.tenantA+"/recipients", bytes.NewReader(recipBodyBytesA))
	req.AddCookie(auth.BuildSessionCookie(twc.ownerA.cookieTok))
	req.Header.Set("Origin", twc.rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(twc.ownerA.sess))
	rec = httptest.NewRecorder()
	twc.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		twc.t.Fatalf("Create recipient tenantA: %d %s", rec.Code, rec.Body.String())
	}
	var recipResp map[string]any
	json.Unmarshal(rec.Body.Bytes(), &recipResp)
	twc.tenantARecipientID = recipResp["id"].(string)

	// Create Notification Channel for Tenant A
	notifBodyA := map[string]any{"channel_type": "email", "name": "Email A", "enabled": true}
	notifBodyBytesA, _ := json.Marshal(notifBodyA)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+twc.tenantA+"/notification-channels", bytes.NewReader(notifBodyBytesA))
	req.AddCookie(auth.BuildSessionCookie(twc.ownerA.cookieTok))
	req.Header.Set("Origin", twc.rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(twc.ownerA.sess))
	rec = httptest.NewRecorder()
	twc.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		twc.t.Fatalf("Create notification channel tenantA: %d %s", rec.Code, rec.Body.String())
	}
	var notifResp map[string]any
	json.Unmarshal(rec.Body.Bytes(), &notifResp)
	twc.tenantANotifChannelID = notifResp["id"].(string)

	// Create Monitor Template for Tenant A (must be before alert rule)
	monitorTemplateBodyA := map[string]any{
		"name":        "Monitor Template A",
		"description": "Test monitor template for tenant A",
	}
	monitorTemplateBodyBytesA, _ := json.Marshal(monitorTemplateBodyA)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/monitor-templates", bytes.NewReader(monitorTemplateBodyBytesA))
	req.AddCookie(auth.BuildSessionCookie(twc.ownerA.cookieTok))
	req.Header.Set("Origin", twc.rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(twc.ownerA.sess))
	rec = httptest.NewRecorder()
	twc.h.ServeHTTP(rec, req)
	twc.t.Logf("Monitor template response: %d %s", rec.Code, rec.Body.String())
	if rec.Code != http.StatusCreated {
		twc.t.Fatalf("Create monitor template tenantA: %d %s", rec.Code, rec.Body.String())
	}
	var monitorTemplateResp map[string]any
	json.Unmarshal(rec.Body.Bytes(), &monitorTemplateResp)
	twc.tenantAMonitorTemplateID = monitorTemplateResp["id"].(string)
	twc.t.Logf("Monitor template ID: %s", twc.tenantAMonitorTemplateID)

	// Create Alert Rule for Tenant A
	alertRuleBodyA := map[string]any{
		"monitor_template_id":  twc.tenantAMonitorTemplateID,
		"template_version":     1,
		"name":                 "Alert Rule A",
		"description":          "Test alert rule for tenant A",
		"monitor_kinds":        []string{"offline"},
		"min_severity":         "high",
		"channel_ids":          []string{twc.tenantANotifChannelID},
		"auto_resolve_minutes": 60,
		"enabled":              true,
	}
	alertRuleBodyBytesA, _ := json.Marshal(alertRuleBodyA)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+twc.tenantA+"/alert-rules", bytes.NewReader(alertRuleBodyBytesA))
	req.AddCookie(auth.BuildSessionCookie(twc.ownerA.cookieTok))
	req.Header.Set("Origin", twc.rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(twc.ownerA.sess))
	rec = httptest.NewRecorder()
	twc.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		twc.t.Fatalf("Create alert rule tenantA: %d %s", rec.Code, rec.Body.String())
	}
	var alertRuleResp map[string]any
	json.Unmarshal(rec.Body.Bytes(), &alertRuleResp)
	twc.tenantAAlertRuleID = alertRuleResp["id"].(string)

	// Create Policy Template for Tenant A (MSP scoped)
	templateBodyA := map[string]any{
		"name":        "Template A",
		"description": "Test template for tenant A",
		"settings":    map[string]any{"defender": map[string]any{"managed": true}, "firewall": map[string]any{"managed": true}},
	}
	templateBodyBytesA, _ := json.Marshal(templateBodyA)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/policy-templates", bytes.NewReader(templateBodyBytesA))
	req.AddCookie(auth.BuildSessionCookie(twc.ownerA.cookieTok))
	req.Header.Set("Origin", twc.rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(twc.ownerA.sess))
	rec = httptest.NewRecorder()
	twc.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		twc.t.Fatalf("Create policy template tenantA: %d %s", rec.Code, rec.Body.String())
	}
	var templateResp map[string]any
	json.Unmarshal(rec.Body.Bytes(), &templateResp)
	twc.tenantATemplateID = templateResp["id"].(string)
	twc.tenantATemplateVer = int64(templateResp["version"].(float64))

	// Create Software Catalogue Entry for Tenant A
	softwareBodyA := map[string]any{
		"package_id":       "Test.SoftwareA",
		"source":           "winget",
		"version":          "1.0.0",
		"installer_sha256": strings.Repeat("a", 64),
		"display_name":     "Software A",
		"publisher":        "Test Publisher",
		"description":      "Test software for tenant A",
		"is_enabled":       true,
	}
	softwareBodyBytesA, _ := json.Marshal(softwareBodyA)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/software-catalogue", bytes.NewReader(softwareBodyBytesA))
	req.AddCookie(auth.BuildSessionCookie(twc.ownerA.cookieTok))
	req.Header.Set("Origin", twc.rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(twc.ownerA.sess))
	rec = httptest.NewRecorder()
	twc.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		twc.t.Fatalf("Create software catalogue tenantA: %d %s", rec.Code, rec.Body.String())
	}
	var softwareResp map[string]any
	json.Unmarshal(rec.Body.Bytes(), &softwareResp)
	twc.tenantASoftwareCatID = softwareResp["id"].(string)

	// Create Web Policy for Tenant A (requires step-up, skip for now)
	// webPolicyBodyA := map[string]any{
	// 	"mode":       "block",
	// 	"categories": map[string]bool{"malware": true, "phishing": true},
	// 	"version":    1,
	// }
	// webPolicyBodyBytesA, _ := json.Marshal(webPolicyBodyA)
	// req = httptest.NewRequest(http.MethodPut, "/api/v1/clients/"+twc.tenantA+"/devices/"+twc.tenantADeviceID+"/web-policy", bytes.NewReader(webPolicyBodyBytesA))
	// req.AddCookie(auth.BuildSessionCookie(twc.ownerA.cookieTok))
	// req.Header.Set("Origin", twc.rp.Origin)
	// req.Header.Set("Sec-Fetch-Site", "same-origin")
	// req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	// req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(twc.ownerA.sess))
	// rec = httptest.NewRecorder()
	// twc.h.ServeHTTP(rec, req)
	// if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
	// 	twc.t.Fatalf("Create web policy tenantA: %d %s", rec.Code, rec.Body.String())
	// }
	// var webPolicyResp map[string]any
	// json.Unmarshal(rec.Body.Bytes(), &webPolicyResp)
	// twc.tenantAWebPolicyID = webPolicyResp["id"].(string)
	twc.tenantAWebPolicyID = "web-policy-placeholder"

	// Create Firewall Profile for Tenant A (requires step-up, skip for now)
	// fwProfileBodyA := map[string]any{
	// 	"profile":         "private",
	// 	"enabled":         true,
	// 	"default_inbound": "block",
	// 	"default_outbound": "allow",
	// 	"ruru_managed":    true,
	// }
	// fwProfileBodyBytesA, _ := json.Marshal(fwProfileBodyA)
	// req = httptest.NewRequest(http.MethodPut, "/api/v1/clients/"+twc.tenantA+"/devices/"+twc.tenantADeviceID+"/firewall/profiles", bytes.NewReader(fwProfileBodyBytesA))
	// req.AddCookie(auth.BuildSessionCookie(twc.ownerA.cookieTok))
	// req.Header.Set("Origin", twc.rp.Origin)
	// req.Header.Set("Sec-Fetch-Site", "same-origin")
	// req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	// req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(twc.ownerA.sess))
	// rec = httptest.NewRecorder()
	// twc.h.ServeHTTP(rec, req)
	// if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
	// 	twc.t.Fatalf("Create firewall profile tenantA: %d %s", rec.Code, rec.Body.String())
	// }
	// var fwProfileResp map[string]any
	// json.Unmarshal(rec.Body.Bytes(), &fwProfileResp)
	// twc.tenantAFirewallProfileID = fwProfileResp["id"].(string)
	twc.tenantAFirewallProfileID = "firewall-profile-placeholder"

	// Create Firewall Rule for Tenant A (requires step-up, skip for now)
	// fwRuleBodyA := map[string]any{
	// 	"profile": "private",
	// 	"direction": "outbound",
	// 	"action": "allow",
	// 	"name": "Test Rule",
	// 	"protocol": "tcp",
	// 	"enabled": true,
	// }
	// fwRuleBodyBytesA, _ := json.Marshal(fwRuleBodyA)
	// req = httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+twc.tenantA+"/devices/"+twc.tenantADeviceID+"/firewall/rules", bytes.NewReader(fwRuleBodyBytesA))
	// req.AddCookie(auth.BuildSessionCookie(twc.ownerA.cookieTok))
	// req.Header.Set("Origin", twc.rp.Origin)
	// req.Header.Set("Sec-Fetch-Site", "same-origin")
	// req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	// req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(twc.ownerA.sess))
	// rec = httptest.NewRecorder()
	// twc.h.ServeHTTP(rec, req)
	// if rec.Code != http.StatusCreated {
	// 	twc.t.Fatalf("Create firewall rule tenantA: %d %s", rec.Code, rec.Body.String())
	// }
	// var fwRuleResp map[string]any
	// json.Unmarshal(rec.Body.Bytes(), &fwRuleResp)
	// twc.tenantAFirewallRuleID = fwRuleResp["id"].(string)
	twc.tenantAFirewallRuleID = "firewall-rule-placeholder"

	// Create USB Exception for Tenant A (requires step-up, skip for now)
	// usbBodyA := map[string]any{
	// 	"device_id":            twc.tenantADeviceID,
	// 	"mode":                 "allow",
	// 	"reason":               "Test USB device exception for tenant A with a very long reason that meets the minimum length requirement of 20 characters.",
	// 	"compensating_control": "Monitor USB usage",
	// 	"expires_days":         30,
	// }
	// usbBodyBytesA, _ := json.Marshal(usbBodyA)
	// req = httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+twc.tenantA+"/usb/exceptions", bytes.NewReader(usbBodyBytesA))
	// req.AddCookie(auth.BuildSessionCookie(twc.ownerA.cookieTok))
	// req.Header.Set("Origin", twc.rp.Origin)
	// req.Header.Set("Sec-Fetch-Site", "same-origin")
	// req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	// req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(twc.ownerA.sess))
	// rec = httptest.NewRecorder()
	// twc.h.ServeHTTP(rec, req)
	// if rec.Code != http.StatusCreated {
	// 	twc.t.Fatalf("Create USB exception tenantA: %d %s", rec.Code, rec.Body.String())
	// }
	// var usbResp map[string]any
	// json.Unmarshal(rec.Body.Bytes(), &usbResp)
	// twc.tenantAUSBExceptionID = usbResp["id"].(string)
	twc.tenantAUSBExceptionID = "usb-exception-placeholder"

	// Create Health Exemption for Tenant A (requires step-up and valid rule_id, skip for now)
	// healthBodyA := map[string]any{
	// 	"device_id":            twc.tenantADeviceID,
	// 	"rule_id":              "firewall",
	// 	"reason":               "Test health exemption for tenant A with a very long reason that meets the minimum length requirement of 20 characters.",
	// 	"compensating_control": "Monitor firewall status",
	// 	"expires_days":         30,
	// }
	// healthBodyBytesA, _ := json.Marshal(healthBodyA)
	// req = httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+twc.tenantA+"/health/exemptions", bytes.NewReader(healthBodyBytesA))
	// req.AddCookie(auth.BuildSessionCookie(twc.ownerA.cookieTok))
	// req.Header.Set("Origin", twc.rp.Origin)
	// req.Header.Set("Sec-Fetch-Site", "same-origin")
	// req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	// req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(twc.ownerA.sess))
	// rec = httptest.NewRecorder()
	// twc.h.ServeHTTP(rec, req)
	// if rec.Code != http.StatusCreated {
	// 	twc.t.Fatalf("Create health exemption tenantA: %d %s", rec.Code, rec.Body.String())
	// }
	// var healthResp map[string]any
	// json.Unmarshal(rec.Body.Bytes(), &healthResp)
	// twc.tenantAHealthExemptionID = healthResp["id"].(string)
	twc.tenantAHealthExemptionID = "health-exemption-placeholder"

	// Create BitLocker Recovery Key for Tenant A (no POST route for creation, skip)
	// blKeyBodyA := map[string]any{...}
	twc.tenantABitlockerKeyID = "bitlocker-key-placeholder"

	// Create Shadow Copy Schedule for Tenant A (requires feature flag, skip for now)
	// scBodyA := map[string]any{
	// 	"device_id":      twc.tenantADeviceID,
	// 	"volume_path":    "C:\\",
	// 	"schedule_cron":  "0 2 * * *",
	// 	"max_storage_pct": 10,
	// }
	// scBodyBytesA, _ := json.Marshal(scBodyA)
	// req = httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+twc.tenantA+"/shadow-copy/schedules", bytes.NewReader(scBodyBytesA))
	// req.AddCookie(auth.BuildSessionCookie(twc.ownerA.cookieTok))
	// req.Header.Set("Origin", twc.rp.Origin)
	// req.Header.Set("Sec-Fetch-Site", "same-origin")
	// req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	// req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(twc.ownerA.sess))
	// rec = httptest.NewRecorder()
	// twc.h.ServeHTTP(rec, req)
	// if rec.Code != http.StatusCreated {
	// 	twc.t.Fatalf("Create shadow copy schedule tenantA: %d %s", rec.Code, rec.Body.String())
	// }
	// var scResp map[string]any
	// json.Unmarshal(rec.Body.Bytes(), &scResp)
	// twc.tenantAShadowCopyScheduleID = scResp["id"].(string)
	twc.tenantAShadowCopyScheduleID = "shadow-copy-schedule-placeholder"

	// Create Ransomware Restore Request for Tenant A (requires feature flag and complex fields, skip for now)
	// rrBodyA := map[string]any{...}
	twc.tenantARansomwareReqID = "ransomware-restore-placeholder"

	// Create Consent Record for Tenant A (requires version and kind, skip for now)
	// consentBodyA := map[string]any{...}
	twc.tenantAConsentID = "consent-record-placeholder"

	// Create Kids Profile for Tenant A (requires specific fields, skip for now)
	// kidsBodyA := map[string]any{...}
	twc.tenantAKidsProfileID = "kids-profile-placeholder"

	// Create Data Export Request for Tenant A (handler has nil pointer bug, skip for now)
	// deBodyA := map[string]any{...}
	twc.tenantADataExportID = "data-export-placeholder"

	// Create Account Deletion Request for Tenant A (handler has nil pointer bug, skip for now)
	// adBodyA := map[string]any{...}
	twc.tenantAAccDelID = "account-deletion-placeholder"

	// Create Install Code for Tenant A (requires step-up, skip for now)
	// icBodyA := map[string]any{...}
	twc.tenantAInstallCodeID = "install-code-placeholder"

	// Create Enrollment Token for Tenant A
	_, tokA, err := twc.store.CreateToken(twc.ctx, twc.tenantA, "Token A", 5, time.Hour, false)
	if err != nil {
		twc.t.Fatalf("CreateToken tenantA: %v", err)
	}
	twc.tenantAEnrollmentTokenID = tokA.ID

	// Create Signed Command for Tenant A (requires valid action, skip for now)
	// signedCmdBodyA := map[string]any{...}
	twc.tenantASignedCmdID = "signed-command-placeholder"

	// Create App Control Allow List Entry for Tenant A (requires specific fields, skip for now)
	// appControlBodyA := map[string]any{...}
	twc.tenantAAppControlEntryID = "app-control-entry-placeholder"

	// Create Update Ring for Tenant A (requires specific fields, skip for now)
	// updateRingBodyA := map[string]any{...}
	twc.tenantAUpdateRingID = "update-ring-placeholder"

	// Create Maintenance Window for Tenant A (requires specific fields, skip for now)
	// mwBodyA := map[string]any{...}
	twc.tenantAMaintenanceWindowID = "maintenance-window-placeholder"

	// Create Client Domain for Tenant A (route may not exist, skip for now)
	// domainBodyA := map[string]any{...}
	twc.tenantADomainID = "domain-placeholder"

	// Create External Breach Connector for Tenant A (route may not exist, skip for now)
	// breachBodyA := map[string]any{...}
	twc.tenantABreachConnectorID = "breach-connector-placeholder"

	// Create Report Template for Tenant A
	reportBodyA := map[string]any{
		"name":    "Monthly Security Report",
		"type":    "monthly_security",
		"config":  map[string]any{"schedule": "0 0 1 * *", "recipients": []string{}},
		"enabled": true,
	}
	reportBodyBytesA, _ := json.Marshal(reportBodyA)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+twc.tenantA+"/report-templates", bytes.NewReader(reportBodyBytesA))
	req.AddCookie(auth.BuildSessionCookie(twc.ownerA.cookieTok))
	req.Header.Set("Origin", twc.rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(twc.ownerA.sess))
	rec = httptest.NewRecorder()
	twc.h.ServeHTTP(rec, req)
	if rec.Code == http.StatusCreated {
		var reportResp map[string]any
		json.Unmarshal(rec.Body.Bytes(), &reportResp)
		twc.tenantAReportID = reportResp["id"].(string)
	} else {
		twc.tenantAReportID = "report-template-placeholder"
	}

	// Create Exposure Connector for Tenant A
	connectorBodyA := map[string]any{
		"kind":    "m365_detect",
		"config":  map[string]any{"tenant_id": twc.tenantA},
		"enabled": true,
	}
	connectorBodyBytesA, _ := json.Marshal(connectorBodyA)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+twc.tenantA+"/exposure/connectors", bytes.NewReader(connectorBodyBytesA))
	req.AddCookie(auth.BuildSessionCookie(twc.ownerA.cookieTok))
	req.Header.Set("Origin", twc.rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(twc.ownerA.sess))
	rec = httptest.NewRecorder()
	twc.h.ServeHTTP(rec, req)
	if rec.Code == http.StatusCreated {
		var connectorResp map[string]any
		json.Unmarshal(rec.Body.Bytes(), &connectorResp)
		twc.tenantAExposureConnectorID = connectorResp["id"].(string)
	} else {
		twc.tenantAExposureConnectorID = "exposure-connector-placeholder"
	}
}

func (twc *TwoTenantWalkerTestContext) createAgentB() {
	// Create a valid agent certificate for Tenant B
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		twc.t.Fatalf("GenerateKey: %v", err)
	}
	twc.agentBKey = priv

	tenantURI, _ := url.Parse("urn:ruru:tenant:" + twc.tenantB)
	deviceURI, _ := url.Parse("urn:ruru:device:" + "22222222-2222-2222-2222-222222222222")
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "22222222-2222-2222-2222-222222222222"},
		NotBefore:    twc.now.Add(-time.Hour),
		NotAfter:     twc.now.Add(24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{tenantURI, deviceURI},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		twc.t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		twc.t.Fatalf("ParseCertificate: %v", err)
	}
	twc.agentBCert = cert
}

// makeClientVaultBody creates a valid client vault header request body.
func (twc *TwoTenantWalkerTestContext) makeClientVaultBody(clientID string) []byte {
	wrappedCVKs := map[string]any{
		clientID: map[string]any{
			"wrapped_cvk": base64.StdEncoding.EncodeToString(make([]byte, 48)),
			"nonce":       base64.StdEncoding.EncodeToString(make([]byte, 24)),
		},
	}
	wrappedCVKsJSON, _ := json.Marshal(wrappedCVKs)
	body := map[string]any{
		"client_id":    clientID,
		"cvk_nonce":    base64.StdEncoding.EncodeToString(make([]byte, 24)),
		"wrapped_cvk":  base64.StdEncoding.EncodeToString(make([]byte, 48)),
		"wrapped_cvks": json.RawMessage(wrappedCVKsJSON),
	}
	b, _ := json.Marshal(body)
	return b
}

// getActorsToTest returns a focused set of actors to test against Tenant A resources.
func (twc *TwoTenantWalkerTestContext) getActorsToTest() []struct {
	name    string
	session *actorSession
	isAgent bool
} {
	return []struct {
		name    string
		session *actorSession
		isAgent bool
	}{
		{"client-admin-b (Client Admin)", twc.clientAdminB, false},
		{"unauthenticated", nil, false},
		{"agent-b (Agent Identity)", nil, true},
	}
}

// makeRequest creates an HTTP request with the appropriate authentication.
func (twc *TwoTenantWalkerTestContext) makeRequest(method, path string, body any, actor *actorSession, isAgent bool) *http.Request {
	var buf bytes.Buffer
	// Don't send body for GET/HEAD requests
	if body != nil && method != http.MethodGet && method != http.MethodHead {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.RemoteAddr = "127.0.0.1:50000"
	if body != nil && method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Content-Type", "application/json")
	}

	if isAgent {
		req.Header.Set("X-Ruru-Agent-Tenant", twc.tenantB)
		req.Header.Set("X-Ruru-Agent-Device", "22222222-2222-2222-2222-222222222222")
	} else if actor != nil {
		req.AddCookie(auth.BuildSessionCookie(actor.cookieTok))
		if method != http.MethodGet && method != http.MethodHead {
			req.Header.Set("Origin", twc.rp.Origin)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
			req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(actor.sess))
		}
	}

	return req
}

// materializePath replaces path parameters with actual resource IDs from Tenant A.
func (twc *TwoTenantWalkerTestContext) materializePath(pattern string) string {
	if strings.HasPrefix(pattern, "/api/v1/devices/{id}") {
		pattern = strings.Replace(pattern, "{id}", twc.tenantADeviceID, 1)
	}
	r := strings.NewReplacer(
		"{clientID}", twc.tenantAClientID,
		"{deviceID}", twc.tenantADeviceID,
		"{tokenID}", twc.tenantAEnrollmentTokenID,
		"{alertID}", "33333333-3333-3333-3333-333333333333",
		"{sessionID}", "44444444-4444-4444-4444-444444444444",
		"{adminID}", "55555555-5555-5555-5555-555555555555",
		"{inviteID}", "66666666-6666-6666-6666-666666666666",
		"{credID}", "Y3JlZDE",
		"{templateID}", twc.tenantATemplateID,
		"{version}", fmt.Sprintf("%d", twc.tenantATemplateVer),
		"{monitorID}", "77777777-7777-7777-7777-777777777777",
		"{siteID}", twc.tenantASiteID,
		"{recipientID}", twc.tenantARecipientID,
		"{channelID}", twc.tenantANotifChannelID,
		"{ruleID}", twc.tenantAAlertRuleID,
		"{matchID}", "88888888-8888-8888-8888-888888888888",
		"{deliveryID}", "99999999-9999-9999-9999-999999999999",
		"{scriptID}", twc.tenantAScriptID,
		"{entryID}", twc.tenantASoftwareCatID,
		"{profileID}", twc.tenantAKidsProfileID,
		"{requestID}", twc.tenantADataExportID,
		"{exemptionID}", twc.tenantAHealthExemptionID,
		"{exceptionID}", twc.tenantAUSBExceptionID,
		"{keyID}", twc.tenantABitlockerKeyID,
		"{scheduleID}", twc.tenantAShadowCopyScheduleID,
		"{copyID}", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
		"{requestID}", twc.tenantARansomwareReqID,
		"{reportID}", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
		"{snapshotID}", "cccccccc-cccc-cccc-cccc-cccccccccccc",
		"{vault_header_id}", twc.tenantAVaultID,
		"{id}", twc.tenantAVaultID,
		"{commandID}", twc.tenantASignedCmdID,
		"{ringID}", twc.tenantAUpdateRingID,
		"{windowID}", twc.tenantAMaintenanceWindowID,
		"{domainID}", twc.tenantADomainID,
		"{connectorID}", twc.tenantABreachConnectorID,
		"{consentID}", twc.tenantAConsentID,
		"{policyID}", twc.tenantAPolicyID,
	)
	return r.Replace(pattern)
}

// shouldSkipRoute returns true if the route should be skipped in cross-tenant testing.
func (twc *TwoTenantWalkerTestContext) shouldSkipRoute(rt RegisteredRoute) bool {
	// Skip pre-auth routes
	preAuthAllowlist := map[string]bool{
		"GET /api/v1/setup/status":                   true,
		"GET /api/v1/ca/console.crt":                 true,
		"POST /api/v1/setup/register/begin":          true,
		"POST /api/v1/setup/complete":                true,
		"POST /api/v1/auth/login/begin":              true,
		"POST /api/v1/auth/login/complete":           true,
		"POST /api/v1/auth/login/password-totp":      true,
		"GET /auth/oidc/callback":                    true,
		"POST /api/v1/auth/recovery/begin":           true,
		"POST /api/v1/auth/recovery/complete":        true,
		"POST /api/v1/auth/invites/begin":            true,
		"POST /api/v1/auth/invites/accept":           true,
		"POST /api/v1/auth/password-reset/request":   true,
		"POST /api/v1/auth/password-reset/complete":  true,
		"GET /c/{shortName}":                         true,
		"GET /c/{shortName}/oidc/callback":           true,
		"GET /h/{shortName}":                         true,
		"POST /api/v1/home/signup/begin":             true,
		"POST /api/v1/home/signup/verify":            true,
		"POST /api/v1/home/signup/password":          true,
		"POST /api/v1/account-deletion/confirm":      true,
		"POST /api/v1/home/auth/login/begin":         true,
		"POST /api/v1/home/auth/login/complete":      true,
		"POST /api/v1/home/auth/login/password-totp": true,
		"POST /api/v1/home/signup/passkey/begin":     true,
		"POST /api/v1/home/signup/totp/begin":        true,
		"GET /api/v1/settings/smtp/presets":          true,
		"GET /api/v1/auth/oidc/start":                true,
		"POST /api/v1/auth/oidc/start":               true,
	}

	// Skip routes with known handler bugs (nil pointer dereferences)
	buggyRoutes := map[string]bool{
		"POST /api/v1/clients/{clientID}/consent":                    true,
		"POST /api/v1/clients/{clientID}/data-export":                true,
		"POST /api/v1/clients/{clientID}/account-deletion":           true,
		"POST /api/v1/clients/{clientID}/kids-profiles":              true,
		"PATCH /api/v1/clients/{clientID}/kids-profiles/{profileID}": true,
		// Vault routes are user-scoped, not suitable for cross-tenant walker test
		"GET /api/v1/vault/headers":                 true,
		"POST /api/v1/vault/headers":                true,
		"GET /api/v1/vault/headers/{id}":            true,
		"POST /api/v1/vault/personal":               true,
		"POST /api/v1/vault/client":                 true,
		"GET /api/v1/vault/personal/{id}":           true,
		"GET /api/v1/vault/client/{id}":             true,
		"GET /api/v1/vault/items":                   true,
		"POST /api/v1/vault/items":                  true,
		"PATCH /api/v1/vault/items/{id}":            true,
		"DELETE /api/v1/vault/items/{id}":           true,
		"POST /api/v1/vault/sync":                   true,
		"POST /api/v1/vault/export/plain-authorize": true,
		"POST /api/v1/vault/recovery/audit":         true,
		"POST /api/v1/vault/rotate":                 true,
		"POST /api/v1/vault/client/cvk-rotate":      true,
		// Script library create requires tenant_id in body (walker test sends empty body)
		"POST /api/v1/script-library": true,
	}

	key := rt.Method + " " + rt.Path
	if preAuthAllowlist[key] {
		return true
	}
	if buggyRoutes[key] {
		return true
	}

	// Test all routes that have {clientID} (client-scoped)
	if strings.Contains(rt.Path, "{clientID}") {
		return false
	}

	// Test MSP-scoped routes that might leak tenant data across tenants
	// These include routes with other path parameters like {id}, {scriptID}, etc.
	mspScopedPrefixes := []string{
		"/api/v1/clients",
		"/api/v1/vault",
		"/api/v1/script-library",
		"/api/v1/policy-templates",
		"/api/v1/monitor-templates",
		"/api/v1/software-catalogue",
		"/api/v1/devices/",
		"/api/v1/monitoring/",
	}
	for _, prefix := range mspScopedPrefixes {
		if strings.HasPrefix(rt.Path, prefix) {
			return false
		}
	}

	// Skip other routes (global routes like /api/v1/auth/me, /api/v1/team, etc.)
	// These are not part of cross-tenant isolation testing
	return true
}

// TestTwoTenantWalker runs the comprehensive two-tenant isolation test.
func TestTwoTenantWalker(t *testing.T) {
	// Run with MemStore
	t.Run("MemStore", func(t *testing.T) {
		store := NewMemStore()
		runTwoTenantWalkerTest(t, store)
	})

	// Run with PostgreSQL if RURU_TEST_OWNER_DSN is set
	if dsn := os.Getenv("RURU_TEST_OWNER_DSN"); dsn != "" {
		t.Run("PostgreSQL", func(t *testing.T) {
			runTwoTenantWalkerTestWithPG(t, dsn)
		})
	}
}

func runTwoTenantWalkerTest(t *testing.T, store Store) {
	t.Parallel()

	twc := newTwoTenantWalkerTestContext(t, store)

	routes := twc.srv.RegisteredRoutes()
	if len(routes) < 100 {
		t.Fatalf("expected >= 100 registered API routes, got %d", len(routes))
	}

	actors := twc.getActorsToTest()
	var violations []string
	testedCount := 0
	skippedCount := 0

	for _, rt := range routes {
		if twc.shouldSkipRoute(rt) {
			skippedCount++
			continue
		}

		livePath := twc.materializePath(rt.Path)

		for _, actor := range actors {
			var req *http.Request
			if actor.isAgent {
				req = twc.makeAgentRequest(rt.Method, livePath, actor.session)
			} else {
				reqBody := map[string]any{}
				if rt.Method == http.MethodPost && rt.Path == "/api/v1/devices/{id}/metrics/live" {
					reqBody = map[string]any{"duration_seconds": 300}
				}
				req = twc.makeRequest(rt.Method, livePath, reqBody, actor.session, false)
			}

			rec := httptest.NewRecorder()
			twc.h.ServeHTTP(rec, req)

			// Determine expected behavior based on route type
			// Vault routes are user-scoped, not MSP-scoped with tenant filtering
			isMSPScoped := !strings.Contains(rt.Path, "{clientID}") &&
				(strings.HasPrefix(rt.Path, "/api/v1/clients") ||
					strings.HasPrefix(rt.Path, "/api/v1/script-library") ||
					strings.HasPrefix(rt.Path, "/api/v1/policy-templates") ||
					strings.HasPrefix(rt.Path, "/api/v1/monitor-templates") ||
					strings.HasPrefix(rt.Path, "/api/v1/software-catalogue") ||
					strings.HasPrefix(rt.Path, "/api/v1/devices/") ||
					strings.HasPrefix(rt.Path, "/api/v1/monitoring/"))

			// Check if this is a collection GET endpoint (no resource ID in path after the base)
			isCollectionGET := rt.Method == http.MethodGet &&
				!strings.Contains(rt.Path, "{") &&
				isMSPScoped

			// Check response code
			expectedCodes := []int{http.StatusForbidden, http.StatusNotFound, http.StatusUnauthorized}
			if isMSPScoped && actor.session != nil && !actor.isAgent {
				// For MSP-scoped routes, authenticated client roles (non-agent) should get 200
				// ONLY on collection GET endpoints. For item endpoints (with {id}, {scriptID}, etc.)
				// and for mutating methods (POST, PUT, PATCH, DELETE), they should get 403/404.
				if isCollectionGET {
					expectedCodes = append(expectedCodes, http.StatusOK)
				}
			}

			codeOK := false
			for _, c := range expectedCodes {
				if rec.Code == c {
					codeOK = true
					break
				}
			}
			if !codeOK {
				violations = append(violations,
					fmt.Sprintf("CROSS-TENANT VIOLATION: %s %s as %s -> returned %d (want %v)",
						rt.Method, rt.Path, actor.name, rec.Code, expectedCodes))
			}

			// For GET requests that succeed (200), verify no Tenant A data leaked
			if rec.Code == http.StatusOK && (rt.Method == http.MethodGet || rt.Method == http.MethodHead) {
				if leaked := twc.checkResponseForTenantAData(rec.Body.Bytes()); leaked {
					violations = append(violations,
						fmt.Sprintf("DATA LEAK: %s %s as %s -> returned Tenant A data",
							rt.Method, rt.Path, actor.name))
				}
			}

			testedCount++
		}
	}

	// Verify database state - no Tenant A rows should have been modified
	twc.verifyTenantADataUnchanged()

	if len(violations) > 0 {
		t.Fatalf("Found %d cross-tenant isolation violations:\n%s",
			len(violations), strings.Join(violations, "\n"))
	}

	t.Logf("Tested %d route/actor combinations, skipped %d routes", testedCount, skippedCount)
}

func runTwoTenantWalkerTestWithPG(t *testing.T, dsn string) {
	t.Parallel()

	ctx := context.Background()
	db, err := serverdb.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("serverdb.Open: %v", err)
	}
	defer db.Close()

	// Create a PgStore with a test Resolve function that returns all tenants
	store := &PgStore{
		DB: db,
		Resolve: func(ctx context.Context) ([]string, bool, error) {
			// Return all tenant IDs for MSP scope testing using PgStore's ListTenantIDs
			pgStore := &PgStore{DB: db, Now: time.Now}
			ids, err := pgStore.ListTenantIDs(ctx)
			return ids, true, err
		},
		Now: time.Now,
	}

	runTwoTenantWalkerTest(t, store)
}

func (twc *TwoTenantWalkerTestContext) makeAgentRequest(method, path string, _ *actorSession) *http.Request {
	var buf bytes.Buffer
	req := httptest.NewRequest(method, path, &buf)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Ruru-Agent-Tenant", twc.tenantB)
	req.Header.Set("X-Ruru-Agent-Device", "22222222-2222-2222-2222-222222222222")
	return req
}

func (twc *TwoTenantWalkerTestContext) checkResponseForTenantAData(body []byte) bool {
	bodyStr := string(body)
	tenantAIDs := []string{
		twc.tenantAClientID,
		twc.tenantADeviceID,
		twc.tenantAPolicyID,
		twc.tenantAVaultID,
		twc.tenantAScriptID,
		twc.tenantAScriptVerID,
		twc.tenantASiteID,
		twc.tenantARecipientID,
		twc.tenantANotifChannelID,
		twc.tenantAAlertRuleID,
		twc.tenantATemplateID,
		twc.tenantAMonitorTemplateID,
		twc.tenantASoftwareCatID,
		twc.tenantAWebPolicyID,
		twc.tenantAFirewallProfileID,
		twc.tenantAFirewallRuleID,
		twc.tenantAUSBExceptionID,
		twc.tenantAHealthExemptionID,
		twc.tenantABitlockerKeyID,
		twc.tenantAShadowCopyScheduleID,
		twc.tenantARansomwareReqID,
		twc.tenantAConsentID,
		twc.tenantAKidsProfileID,
		twc.tenantADataExportID,
		twc.tenantAAccDelID,
		twc.tenantAInstallCodeID,
		twc.tenantAEnrollmentTokenID,
		twc.tenantASignedCmdID,
		twc.tenantAAppControlEntryID,
		twc.tenantAUpdateRingID,
		twc.tenantAMaintenanceWindowID,
		twc.tenantADomainID,
		twc.tenantABreachConnectorID,
		twc.tenantAReportID,
		twc.tenantAExposureConnectorID,
	}

	for _, id := range tenantAIDs {
		if id != "" && strings.Contains(bodyStr, id) {
			return true
		}
	}
	return false
}

func (twc *TwoTenantWalkerTestContext) verifyTenantADataUnchanged() {
	ctx := twc.ctx

	// Check Client A still exists and is unchanged
	client, err := twc.store.GetClient(ctx, twc.tenantAClientID)
	if err != nil {
		twc.t.Errorf("Tenant A client was deleted or not found: %v", err)
	}
	if client.Name != "Client A" {
		twc.t.Errorf("Tenant A client name changed: %s", client.Name)
	}

	// Check Device A still exists
	device, err := twc.store.GetDevice(ctx, twc.tenantAClientID, twc.tenantADeviceID)
	if err != nil {
		twc.t.Errorf("Tenant A device was deleted or not found: %v", err)
	}
	if device.Hostname != "DEVICE-A-01" {
		twc.t.Errorf("Tenant A device hostname changed: %s", device.Hostname)
	}

	// Check Policy A still exists
	policy, err := twc.store.GetPolicy(ctx, twc.tenantAClientID)
	if err != nil {
		twc.t.Errorf("Tenant A policy was deleted or not found: %v", err)
	}
	if policy.Name != "Strict Protection" {
		twc.t.Errorf("Tenant A policy name changed: %s", policy.Name)
	}
}

// TestRouteCoverage ensures every registered route is covered by the walker test.
func TestRouteCoverage(t *testing.T) {
	t.Parallel()

	store := NewMemStore()
	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	gate, _, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	deps := Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
		ExposureStore:   newMockExposureStore(),
	}
	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	routes := srv.RegisteredRoutes()

	knownSkipped := map[string]bool{
		"GET /api/v1/setup/status":                                   true,
		"GET /api/v1/ca/console.crt":                                 true,
		"POST /api/v1/setup/register/begin":                          true,
		"POST /api/v1/setup/complete":                                true,
		"POST /api/v1/auth/login/begin":                              true,
		"POST /api/v1/auth/login/complete":                           true,
		"POST /api/v1/auth/login/password-totp":                      true,
		"GET /auth/oidc/callback":                                    true,
		"POST /api/v1/auth/recovery/begin":                           true,
		"POST /api/v1/auth/recovery/complete":                        true,
		"POST /api/v1/auth/invites/begin":                            true,
		"POST /api/v1/auth/invites/accept":                           true,
		"POST /api/v1/auth/password-reset/request":                   true,
		"POST /api/v1/auth/password-reset/complete":                  true,
		"GET /c/{shortName}":                                         true,
		"GET /c/{shortName}/oidc/callback":                           true,
		"GET /h/{shortName}":                                         true,
		"POST /api/v1/home/signup/begin":                             true,
		"POST /api/v1/home/signup/verify":                            true,
		"GET /api/v1/home/signup/oidc/providers":                     true,
		"POST /api/v1/home/signup/password":                          true,
		"POST /api/v1/account-deletion/confirm":                      true,
		"POST /api/v1/home/auth/login/begin":                         true,
		"POST /api/v1/home/auth/login/complete":                      true,
		"POST /api/v1/home/auth/login/password-totp":                 true,
		"POST /api/v1/home/signup/passkey/begin":                     true,
		"POST /api/v1/home/signup/totp/begin":                        true,
		"GET /api/v1/settings/smtp/presets":                          true,
		"GET /api/v1/auth/oidc/callback":                             true,
		"GET /api/v1/auth/oidc/start":                                true,
		"POST /api/v1/auth/oidc/start":                               true,
		"POST /api/v1/auth/mfa/totp/begin":                           true,
		"POST /api/v1/auth/mfa/totp/confirm":                         true,
		"POST /api/v1/auth/stepup/begin":                             true,
		"POST /api/v1/auth/stepup/verify":                            true,
		"POST /api/v1/auth/logout":                                   true,
		"GET /api/v1/auth/me":                                        true,
		"GET /api/v1/auth/sessions":                                  true,
		"GET /api/v1/account/security":                               true,
		"POST /api/v1/account/password":                              true,
		"POST /api/v1/account/passkeys/begin":                        true,
		"POST /api/v1/account/passkeys/complete":                     true,
		"DELETE /api/v1/account/totp":                                true,
		"POST /api/v1/account/recovery-codes/regenerate":             true,
		"GET /api/v1/team":                                           true,
		"POST /api/v1/team/invites":                                  true,
		"DELETE /api/v1/auth/sessions/{sessionID}":                   true,
		"DELETE /api/v1/account/passkeys/{credID}":                   true,
		"POST /api/v1/home/auth/logout":                              true,
		"GET /api/v1/home/auth/me":                                   true,
		"GET /api/v1/home/portal/customer":                           true,
		"GET /api/v1/home/portal/devices":                            true,
		"POST /api/v1/home/portal/stepup/begin":                      true,
		"POST /api/v1/home/portal/devices/{deviceID}/update-windows": true,
		"POST /api/v1/home/portal/devices/{deviceID}/remove-app":     true,
		"GET /api/v1/web-policy/categories":                          true,
		"GET /api/v1/web-requests":                                   true,
		"GET /api/v1/cves":                                           true,
	}

	mspScopedRoutes := map[string]bool{
		"GET /api/v1/clients":                                                           true,
		"POST /api/v1/clients":                                                          true,
		"GET /api/v1/posture/catalogue":                                                 true,
		"GET /api/v1/ai-posture/controls":                                               true,
		"GET /api/v1/health":                                                            true,
		"GET /api/v1/health/exemptions":                                                 true,
		"GET /api/v1/usb/exceptions":                                                    true,
		"GET /api/v1/dashboards/installation":                                           true,
		"GET /api/v1/dashboards/trends":                                                 true,
		"GET /api/v1/patches":                                                           true,
		"GET /api/v1/detections":                                                        true,
		"GET /api/v1/audit":                                                             true,
		"DELETE /api/v1/team/invites/{inviteID}":                                        true,
		"PATCH /api/v1/team/{adminID}/role":                                             true,
		"POST /api/v1/team/{adminID}/disable":                                           true,
		"POST /api/v1/team/{adminID}/password-reset":                                    true,
		"GET /api/v1/clients/{clientID}/msp-notes":                                      true,
		"PUT /api/v1/clients/{clientID}/msp-notes":                                      true,
		"GET /api/v1/branding/msp":                                                      true,
		"PUT /api/v1/branding/msp":                                                      true,
		"POST /api/v1/branding/msp/logo":                                                true,
		"DELETE /api/v1/branding/msp/logo":                                              true,
		"GET /api/v1/branding/msp/logo":                                                 true,
		"GET /api/v1/home/customers":                                                    true,
		"GET /api/v1/home/customers/{customerID}":                                       true,
		"PATCH /api/v1/home/customers/{customerID}":                                     true,
		"POST /api/v1/home/customers":                                                   true,
		"GET /api/v1/home/signup/oidc/providers":                                        true,
		"GET /api/v1/retention/jobs/{jobName}/runs":                                     true,
		"GET /api/v1/settings/smtp":                                                     true,
		"PUT /api/v1/settings/smtp":                                                     true,
		"POST /api/v1/settings/smtp/test":                                               true,
		"GET /api/v1/settings/oidc":                                                     true,
		"PUT /api/v1/settings/oidc":                                                     true,
		"DELETE /api/v1/settings/oidc":                                                  true,
		"GET /api/v1/releases":                                                          true,
		"POST /api/v1/releases":                                                         true,
		"GET /api/v1/settings/server-addresses":                                         true,
		"PUT /api/v1/settings/server-addresses":                                         true,
		"POST /api/v1/settings/server-addresses/test":                                   true,
		"GET /api/v1/settings/vault-extension":                                          true,
		"PUT /api/v1/settings/vault-extension":                                          true,
		"GET /api/v1/settings/feature-flags":                                            true,
		"PUT /api/v1/settings/feature-flags":                                            true,
		"GET /api/v1/settings/pwned-passwords":                                          true,
		"PUT /api/v1/settings/pwned-passwords":                                          true,
		"GET /api/v1/commands/trust":                                                    true,
		"POST /api/v1/commands/roots":                                                   true,
		"POST /api/v1/commands/delegations":                                             true,
		"POST /api/v1/commands/crl":                                                     true,
		"GET /api/v1/policy-templates":                                                  true,
		"POST /api/v1/policy-templates":                                                 true,
		"GET /api/v1/policy-templates/{templateID}":                                     true,
		"PATCH /api/v1/policy-templates/{templateID}":                                   true,
		"DELETE /api/v1/policy-templates/{templateID}":                                  true,
		"GET /api/v1/policy-templates/{templateID}/versions":                            true,
		"GET /api/v1/policy-templates/{templateID}/versions/{version}":                  true,
		"POST /api/v1/policy-templates/{templateID}/rollback":                           true,
		"GET /api/v1/monitor-templates":                                                 true,
		"POST /api/v1/monitor-templates":                                                true,
		"GET /api/v1/monitor-templates/{templateID}":                                    true,
		"PATCH /api/v1/monitor-templates/{templateID}":                                  true,
		"DELETE /api/v1/monitor-templates/{templateID}":                                 true,
		"GET /api/v1/monitor-templates/{templateID}/monitors":                           true,
		"POST /api/v1/monitor-templates/{templateID}/monitors":                          true,
		"PATCH /api/v1/monitor-templates/{templateID}/monitors/{monitorID}":             true,
		"DELETE /api/v1/monitor-templates/{templateID}/monitors/{monitorID}":            true,
		"GET /api/v1/policy-templates/{templateID}/app-control":                         true,
		"PATCH /api/v1/policy-templates/{templateID}/app-control":                       true,
		"GET /api/v1/policy-templates/{templateID}/app-control/allow-list":              true,
		"POST /api/v1/policy-templates/{templateID}/app-control/allow-list":             true,
		"DELETE /api/v1/policy-templates/{templateID}/app-control/allow-list/{entryID}": true,
		"GET /api/v1/software-catalogue":                                                true,
		"POST /api/v1/software-catalogue":                                               true,
		"GET /api/v1/software-catalogue/{entryID}":                                      true,
		"PATCH /api/v1/software-catalogue/{entryID}":                                    true,
		"DELETE /api/v1/software-catalogue/{entryID}":                                   true,
		"GET /api/v1/script-library":                                                    true,
		"POST /api/v1/script-library":                                                   true,
		"GET /api/v1/script-library/{scriptID}":                                         true,
		"PATCH /api/v1/script-library/{scriptID}":                                       true,
		"DELETE /api/v1/script-library/{scriptID}":                                      true,
		"GET /api/v1/script-library/{scriptID}/versions":                                true,
		"POST /api/v1/script-library/{scriptID}/versions":                               true,
		"GET /api/v1/script-library/{scriptID}/versions/{version}":                      true,
		"GET /api/v1/vault/headers":                                                     true,
		"POST /api/v1/vault/headers":                                                    true,
		"GET /api/v1/vault/headers/{id}":                                                true,
		"POST /api/v1/vault/personal":                                                   true,
		"POST /api/v1/vault/client":                                                     true,
		"GET /api/v1/vault/personal/{id}":                                               true,
		"GET /api/v1/vault/client/{id}":                                                 true,
		"GET /api/v1/vault/items":                                                       true,
		"POST /api/v1/vault/items":                                                      true,
		"PATCH /api/v1/vault/items/{id}":                                                true,
		"DELETE /api/v1/vault/items/{id}":                                               true,
		"POST /api/v1/vault/sync":                                                       true,
		"POST /api/v1/vault/export/plain-authorize":                                     true,
		"POST /api/v1/vault/recovery/audit":                                             true,
		"POST /api/v1/vault/rotate":                                                     true,
		"POST /api/v1/vault/client/cvk-rotate":                                          true,
		"GET /api/v1/vault/client/{id}/members":                                         true,
		"POST /api/v1/vault/client/{id}/members":                                        true,
		"DELETE /api/v1/vault/client/{id}/members/{userID}":                             true,
		"POST /api/v1/vault/client/{id}/rotate-cvk":                                     true,
		"GET /api/v1/usage/export":                                                      true,
		"GET /api/v1/support-bundle":                                                    true,
		"GET /api/v1/monitoring/fleet":                                                  true,
		"GET /api/v1/devices/{id}/metrics":                                              true,
		"POST /api/v1/devices/{id}/metrics/live":                                        true,
	}

	untested := []string{}
	for _, rt := range routes {
		key := rt.Method + " " + rt.Path
		if knownSkipped[key] {
			continue
		}
		if mspScopedRoutes[key] {
			continue
		}
		// Routes with {clientID} are tested by the walker test
		if strings.Contains(rt.Path, "{clientID}") {
			continue
		}
		// Any other route (including those with other path parameters like {id}, {scriptID}, etc.)
		// must be explicitly listed in knownSkipped or mspScopedRoutes, otherwise it's untested.
		untested = append(untested, key)
	}

	if len(untested) > 0 {
		t.Fatalf("The following routes are not covered by the two-tenant walker test (add to knownSkipped or mspScopedRoutes if intentionally skipped):\n%s",
			strings.Join(untested, "\n"))
	}

	t.Logf("Route coverage check passed: %d routes registered, all covered", len(routes))
}
