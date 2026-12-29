// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
)

// Store persists installation-level authentication records (admins, passkeys,
// server-side sessions, single-use invites, and single-use Owner recovery code
// hashes). Production uses PgStore backed by PostgreSQL; tests use MemStore.
type Store interface {
	CreateOwner(ctx context.Context, owner *Admin) error
	GetAdminByID(ctx context.Context, id string) (*Admin, error)
	GetAdminByEmail(ctx context.Context, email string) (*Admin, error)
	ListAdmins(ctx context.Context) ([]*Admin, error)
	ListClientUsers(ctx context.Context, clientID string) ([]*Admin, error)
	CreateClientUser(ctx context.Context, adm *Admin, clientID string, role Role) error
	UpdateAdminRole(ctx context.Context, targetID string, newRole Role, newTenantIDs []string) error
	DisableAdmin(ctx context.Context, targetID string, disabledAt time.Time) error
	ResetAdminMFA(ctx context.Context, targetID string) error
	SetAdminTOTP(ctx context.Context, adminID string, sealedSecret []byte, initialStep int64) error
	AdvanceTOTPStepAtomic(ctx context.Context, adminID string, newStep int64) error
	SetAdminPasswordHash(ctx context.Context, adminID, passwordHash string) error
	SetAdminPasswordHashAndBumpVersion(ctx context.Context, adminID, passwordHash string) error
	AddAdminPasskey(ctx context.Context, adminID string, key approval.Key, createdAt time.Time) error
	RemoveAdminPasskey(ctx context.Context, adminID string, credentialID []byte) error
	DisableAdminTOTP(ctx context.Context, adminID string) error
	CountUnusedRecoveryCodes(ctx context.Context, adminID string) (int, error)
	ReplaceRecoveryCodes(ctx context.Context, adminID string, codeHashes [][]byte, createdAt time.Time) error
	ConsumeRecoveryCodeAndAddPasskey(ctx context.Context, adminID string, codeHash []byte, newKey approval.Key, usedAt time.Time) (*Admin, error)
	BumpSessionVersion(ctx context.Context, adminID string) error

	CreateInvite(ctx context.Context, inv *Invite) error
	ListInvites(ctx context.Context) ([]*Invite, error)
	RevokeInvite(ctx context.Context, inviteID string) error
	GetInviteByTokenHash(ctx context.Context, tokenHash []byte) (*Invite, error)
	AcceptInviteAtomic(ctx context.Context, tokenHash []byte, usedAt time.Time, adm *Admin) error
	AddTenantRolesFromInviteAtomic(ctx context.Context, tokenHash []byte, usedAt time.Time, adminID string, mspElevation Role, tenantRoles map[string]Role) (*Admin, error)

	CreateSession(ctx context.Context, sess *Session, expectedVersion uint64) error
	GetSessionByTokenHash(ctx context.Context, tokenHash []byte) (*Session, error)
	TouchSession(ctx context.Context, tokenHash []byte, lastSeen time.Time) error
	RevokeSessionByTokenHash(ctx context.Context, tokenHash []byte) error
	RevokeSessionByID(ctx context.Context, adminID, sessionID string) error
	DeleteSessionByTokenHash(ctx context.Context, tokenHash []byte) error
	DeleteSessionByID(ctx context.Context, adminID, sessionID string) error
	ListActiveSessions(ctx context.Context, adminID string, sessionVersion uint64, now time.Time, maxIdle time.Duration) ([]*Session, error)
	// GetAdminByOIDCSubjectKey retrieves an admin by their OIDC subject key.
	GetAdminByOIDCSubjectKey(ctx context.Context, subjectKey string) (*Admin, error)

	// Home customer session methods (Critical #1).
	CreateHomeCustomerSession(ctx context.Context, sess *HomeCustomerSession) error
	GetHomeCustomerSessionByTokenHash(ctx context.Context, tokenHash []byte) (*HomeCustomerSession, error)
	TouchHomeCustomerSession(ctx context.Context, tokenHash []byte, now time.Time) error
	RevokeHomeCustomerSession(ctx context.Context, tokenHash []byte) error
	RevokeAllHomeCustomerSessions(ctx context.Context, tenantID string) error
}

// MemStore is an in-memory Store for unit tests. Never use in production.
type MemStore struct {
	mu                       sync.Mutex
	adminsByID               map[string]*Admin
	adminsByMail             map[string]*Admin
	invites                  map[string]*Invite              // keyed by hex(tokenHash)
	sessions                 map[string]*Session             // keyed by hex(tokenHash)
	sessionsByID             map[string]*Session             // keyed by session.ID
	homeCustomerSessions     map[string]*HomeCustomerSession // keyed by session.ID
	homeCustomerSessionsByTH map[string]*HomeCustomerSession // keyed by hex(tokenHash)
}

// NewMemStore creates an empty in-memory auth store for unit tests.
func NewMemStore() *MemStore {
	return &MemStore{
		adminsByID:               make(map[string]*Admin),
		adminsByMail:             make(map[string]*Admin),
		invites:                  make(map[string]*Invite),
		sessions:                 make(map[string]*Session),
		sessionsByID:             make(map[string]*Session),
		homeCustomerSessions:     make(map[string]*HomeCustomerSession),
		homeCustomerSessionsByTH: make(map[string]*HomeCustomerSession),
	}
}

func deepCopyAdmin(a *Admin) *Admin {
	if a == nil {
		return nil
	}
	cp := *a
	cp.TenantIDs = append([]string(nil), a.TenantIDs...)
	if a.TenantRoles != nil {
		cp.TenantRoles = make(map[string]Role, len(a.TenantRoles))
		for k, v := range a.TenantRoles {
			cp.TenantRoles[k] = v
		}
	}
	cp.Passkeys = make([]approval.Key, len(a.Passkeys))
	for i, k := range a.Passkeys {
		cp.Passkeys[i] = approval.Key{
			AdminID:      k.AdminID,
			CredentialID: append([]byte(nil), k.CredentialID...),
			Alg:          k.Alg,
			PublicKey:    append([]byte(nil), k.PublicKey...),
		}
	}
	cp.RecoveryCodeHashes = make([][]byte, len(a.RecoveryCodeHashes))
	for i, h := range a.RecoveryCodeHashes {
		cp.RecoveryCodeHashes[i] = append([]byte(nil), h...)
	}
	cp.TOTPSecretEnc = append([]byte(nil), a.TOTPSecretEnc...)
	return &cp
}

func deepCopyInvite(inv *Invite) *Invite {
	if inv == nil {
		return nil
	}
	cp := *inv
	cp.TenantIDs = append([]string(nil), inv.TenantIDs...)
	cp.TokenHash = append([]byte(nil), inv.TokenHash...)
	if inv.UsedAt != nil {
		u := *inv.UsedAt
		cp.UsedAt = &u
	}
	return &cp
}

func deepCopySession(s *Session) *Session {
	if s == nil {
		return nil
	}
	cp := *s
	cp.TokenHash = append([]byte(nil), s.TokenHash...)
	cp.CSRFSecret = append([]byte(nil), s.CSRFSecret...)
	return &cp
}

// CreateOwner inserts the single installation Owner account atomically.
func (m *MemStore) CreateOwner(_ context.Context, owner *Admin) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.adminsByID {
		if existing.Role == RoleOwner {
			return ErrOwnerAlreadyExists
		}
	}
	if _, dup := m.adminsByMail[owner.Email]; dup {
		return ErrOwnerAlreadyExists
	}
	stored := deepCopyAdmin(owner)
	m.adminsByID[stored.ID] = stored
	m.adminsByMail[stored.Email] = stored
	return nil
}

// GetAdminByID looks up an admin by ID.
func (m *MemStore) GetAdminByID(_ context.Context, id string) (*Admin, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	adm, ok := m.adminsByID[id]
	if !ok {
		return nil, ErrAdminNotFound
	}
	return deepCopyAdmin(adm), nil
}

// GetAdminByEmail looks up an admin by normalized email.
func (m *MemStore) GetAdminByEmail(_ context.Context, email string) (*Admin, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	adm, ok := m.adminsByMail[email]
	if !ok {
		return nil, ErrAdminNotFound
	}
	return deepCopyAdmin(adm), nil
}

// GetAdminByOIDCSubjectKey looks up an admin by their OIDC subject key.
func (m *MemStore) GetAdminByOIDCSubjectKey(_ context.Context, subjectKey string) (*Admin, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, adm := range m.adminsByID {
		if adm.OIDCSubjectKey == subjectKey && !adm.Disabled {
			return deepCopyAdmin(adm), nil
		}
	}
	return nil, ErrAdminNotFound
}

// UpdateAdminRole updates installation-wide role or per-tenant roles and bumps session_version.
func (m *MemStore) UpdateAdminRole(_ context.Context, targetID string, newRole Role, newTenantIDs []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.adminsByID[targetID]
	if !ok {
		return ErrAdminNotFound
	}
	if !newRole.Valid() || newRole == RoleOwner {
		return ErrForbidden
	}
	tenants := newTenantIDs
	if tenants == nil {
		tenants = []string{}
	}
	if newRole == RoleMSPAdmin || newRole == RoleMSPReadOnly {
		target.Role = newRole
		target.TenantRoles = nil
		target.TenantIDs = nil
	} else if newRole == RoleTechnician {
		target.Role = RoleTechnician
		target.TenantRoles = nil
		target.TenantIDs = tenants
	} else {
		if len(tenants) == 0 {
			return ErrForbidden
		}
		target.Role = RoleNone
		target.TenantRoles = make(map[string]Role, len(tenants))
		for _, tid := range tenants {
			if tid != "" {
				target.TenantRoles[tid] = newRole
			}
		}
		target.TenantIDs = target.AccessibleTenantIDs()
	}
	target.SessionVersion++
	return nil
}

// DisableAdmin marks an admin disabled and bumps session_version.
func (m *MemStore) DisableAdmin(_ context.Context, targetID string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.adminsByID[targetID]
	if !ok {
		return ErrAdminNotFound
	}
	target.Disabled = true
	target.SessionVersion++
	return nil
}

// ResetAdminMFA wipes passkeys, TOTP, and recovery codes, sets must_reenrol_mfa, and bumps session_version.
func (m *MemStore) ResetAdminMFA(_ context.Context, targetID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.adminsByID[targetID]
	if !ok {
		return ErrAdminNotFound
	}
	target.Passkeys = nil
	target.TOTPEnabled = false
	target.TOTPSecretEnc = nil
	target.TOTPLastStep = 0
	target.RecoveryCodeHashes = nil
	target.MustReenrolMFA = true
	target.SessionVersion++
	return nil
}

// SetAdminTOTP stores the AES-GCM sealed TOTP secret and initial verified step.
func (m *MemStore) SetAdminTOTP(_ context.Context, adminID string, sealedSecret []byte, initialStep int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.adminsByID[adminID]
	if !ok {
		return ErrAdminNotFound
	}
	target.TOTPEnabled = true
	target.TOTPSecretEnc = append([]byte(nil), sealedSecret...)
	target.TOTPLastStep = initialStep
	target.MustReenrolMFA = false
	return nil
}

// AdvanceTOTPStepAtomic atomically advances TOTPLastStep only when newStep > current step.
func (m *MemStore) AdvanceTOTPStepAtomic(_ context.Context, adminID string, newStep int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.adminsByID[adminID]
	if !ok || !target.TOTPEnabled || newStep <= target.TOTPLastStep {
		return ErrTOTPInvalid
	}
	target.TOTPLastStep = newStep
	return nil
}

// SetAdminPasswordHash updates the admin's stored Argon2id password hash without bumping session_version.
// Used for transparent pepper rehashes in upgradeAdminPasswordHash.
func (m *MemStore) SetAdminPasswordHash(_ context.Context, adminID, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.adminsByID[adminID]
	if !ok {
		return ErrAdminNotFound
	}
	target.PasswordHash = passwordHash
	return nil
}

// SetAdminPasswordHashAndBumpVersion updates the admin's stored Argon2id password hash and bumps session_version.
// Used when the user explicitly changes their password (SetOrChangePassword).
func (m *MemStore) SetAdminPasswordHashAndBumpVersion(_ context.Context, adminID, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.adminsByID[adminID]
	if !ok {
		return ErrAdminNotFound
	}
	target.PasswordHash = passwordHash
	target.SessionVersion++
	return nil
}

// AddAdminPasskey registers an additional passkey credential on adminID (B-001).
func (m *MemStore) AddAdminPasskey(_ context.Context, adminID string, key approval.Key, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.adminsByID[adminID]
	if !ok {
		return ErrAdminNotFound
	}
	for _, existing := range target.Passkeys {
		if subtle.ConstantTimeCompare(existing.CredentialID, key.CredentialID) == 1 {
			return errors.New("auth: passkey already registered")
		}
	}
	key.AdminID = adminID
	target.Passkeys = append(target.Passkeys, approval.Key{
		AdminID:      adminID,
		CredentialID: append([]byte(nil), key.CredentialID...),
		Alg:          key.Alg,
		PublicKey:    append([]byte(nil), key.PublicKey...),
	})
	target.MustReenrolMFA = false
	return nil
}

// RemoveAdminPasskey removes 1 passkey credential from adminID (B-001).
func (m *MemStore) RemoveAdminPasskey(_ context.Context, adminID string, credentialID []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.adminsByID[adminID]
	if !ok {
		return ErrAdminNotFound
	}
	idx := -1
	for i, k := range target.Passkeys {
		if subtle.ConstantTimeCompare(k.CredentialID, credentialID) == 1 {
			idx = i
			break
		}
	}
	if idx < 0 {
		return ErrPasskeyRequired
	}
	target.Passkeys = append(target.Passkeys[:idx], target.Passkeys[idx+1:]...)
	return nil
}

// DisableAdminTOTP removes the admin's TOTP secret (B-001).
func (m *MemStore) DisableAdminTOTP(_ context.Context, adminID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.adminsByID[adminID]
	if !ok {
		return ErrAdminNotFound
	}
	target.TOTPEnabled = false
	target.TOTPSecretEnc = nil
	target.TOTPLastStep = 0
	return nil
}

// CountUnusedRecoveryCodes returns how many unused recovery codes remain for adminID (B-001).
func (m *MemStore) CountUnusedRecoveryCodes(_ context.Context, adminID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.adminsByID[adminID]
	if !ok {
		return 0, ErrAdminNotFound
	}
	return len(target.RecoveryCodeHashes), nil
}

// ReplaceRecoveryCodes replaces all recovery code hashes for adminID atomically (B-001).
func (m *MemStore) ReplaceRecoveryCodes(_ context.Context, adminID string, codeHashes [][]byte, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.adminsByID[adminID]
	if !ok {
		return ErrAdminNotFound
	}
	copied := make([][]byte, len(codeHashes))
	for i, h := range codeHashes {
		copied[i] = append([]byte(nil), h...)
	}
	target.RecoveryCodeHashes = copied
	return nil
}

// ConsumeRecoveryCodeAndAddPasskey atomically burns 1 single-use recovery code
// hash, registers the new passkey, and increments session_version.
func (m *MemStore) ConsumeRecoveryCodeAndAddPasskey(_ context.Context, adminID string, codeHash []byte, newKey approval.Key, _ time.Time) (*Admin, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	adm, ok := m.adminsByID[adminID]
	if !ok || adm.Role != RoleOwner || adm.Disabled {
		return nil, ErrRecoveryInvalid
	}
	matchedIdx := -1
	for i, h := range adm.RecoveryCodeHashes {
		if len(h) == len(codeHash) && subtle.ConstantTimeCompare(h, codeHash) == 1 {
			matchedIdx = i
			break
		}
	}
	if matchedIdx < 0 {
		return nil, ErrRecoveryInvalid
	}
	for i := range adm.RecoveryCodeHashes[matchedIdx] {
		adm.RecoveryCodeHashes[matchedIdx][i] = 0
	}
	adm.RecoveryCodeHashes = append(adm.RecoveryCodeHashes[:matchedIdx], adm.RecoveryCodeHashes[matchedIdx+1:]...)
	adm.Passkeys = append(adm.Passkeys, approval.Key{
		AdminID:      newKey.AdminID,
		CredentialID: append([]byte(nil), newKey.CredentialID...),
		Alg:          newKey.Alg,
		PublicKey:    append([]byte(nil), newKey.PublicKey...),
	})
	adm.SessionVersion++
	adm.MustReenrolMFA = false
	return deepCopyAdmin(adm), nil
}

// BumpSessionVersion increments session_version to revoke every active session.
func (m *MemStore) BumpSessionVersion(_ context.Context, adminID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	adm, ok := m.adminsByID[adminID]
	if !ok {
		return ErrAdminNotFound
	}
	adm.SessionVersion++
	return nil
}

// CreateInvite stores a hashed single-use invite (including invites for existing
// users that require fresh authentication before role merge).
func (m *MemStore) CreateInvite(_ context.Context, inv *Invite) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.invites[hex.EncodeToString(inv.TokenHash)] = deepCopyInvite(inv)
	return nil
}

// ListAdmins returns all admins ordered by creation time.
func (m *MemStore) ListAdmins(_ context.Context) ([]*Admin, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Admin, 0, len(m.adminsByID))
	for _, adm := range m.adminsByID {
		out = append(out, deepCopyAdmin(adm))
	}
	return out, nil
}

// ListClientUsers returns non-MSP admins holding a membership in clientID (including disabled users).
func (m *MemStore) ListClientUsers(_ context.Context, clientID string) ([]*Admin, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []*Admin{}
	for _, adm := range m.adminsByID {
		if adm.IsMSPScope() {
			continue
		}
		if hasClientMembership(adm, clientID) {
			out = append(out, deepCopyAdmin(adm))
		}
	}
	return out, nil
}

func hasClientMembership(adm *Admin, clientID string) bool {
	if adm == nil || clientID == "" {
		return false
	}
	if r, ok := adm.TenantRoles[clientID]; ok && r.IsClientRole() {
		return true
	}
	for _, tid := range adm.TenantIDs {
		if tid == clientID {
			return true
		}
	}
	return false
}

// CreateClientUser persists a new client-scoped local user with a single client role.
func (m *MemStore) CreateClientUser(_ context.Context, adm *Admin, clientID string, role Role) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.adminsByMail[adm.Email]; exists {
		return ErrEmailAlreadyExists
	}
	cp := deepCopyAdmin(adm)
	cp.Role = RoleNone
	cp.TenantRoles = map[string]Role{clientID: role}
	cp.TenantIDs = []string{clientID}
	m.adminsByID[cp.ID] = cp
	m.adminsByMail[cp.Email] = cp
	return nil
}

// ListInvites returns all invites (never exposing token hashes).
func (m *MemStore) ListInvites(_ context.Context) ([]*Invite, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Invite, 0, len(m.invites))
	for _, inv := range m.invites {
		out = append(out, deepCopyInvite(inv))
	}
	return out, nil
}

// RevokeInvite removes a pending invite by ID.
func (m *MemStore) RevokeInvite(_ context.Context, inviteID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, inv := range m.invites {
		if inv.ID == inviteID {
			delete(m.invites, k)
			return nil
		}
	}
	return ErrInvalidInvite
}

// GetInviteByTokenHash looks up an invite by its SHA-256 token hash.
func (m *MemStore) GetInviteByTokenHash(_ context.Context, tokenHash []byte) (*Invite, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inv, ok := m.invites[hex.EncodeToString(tokenHash)]
	if !ok {
		return nil, ErrInvalidInvite
	}
	return deepCopyInvite(inv), nil
}

// AcceptInviteAtomic consumes an unused unexpired invite and inserts the new admin.
func (m *MemStore) AcceptInviteAtomic(_ context.Context, tokenHash []byte, usedAt time.Time, adm *Admin) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	inv, ok := m.invites[hex.EncodeToString(tokenHash)]
	if !ok || inv.UsedAt != nil || usedAt.After(inv.ExpiresAt) {
		return ErrInvalidInvite
	}
	if _, dup := m.adminsByMail[inv.Email]; dup {
		return ErrInvalidInvite
	}
	u := usedAt
	inv.UsedAt = &u
	stored := deepCopyAdmin(adm)
	m.adminsByID[stored.ID] = stored
	m.adminsByMail[stored.Email] = stored
	return nil
}

// AddTenantRolesFromInviteAtomic consumes an unused unexpired invite and inserts
// ONLY the invited per-Client memberships into admin_roles (never altering
// existing memberships on other Clients or installation-wide admins.role unless
// mspElevation is explicitly RoleMSPAdmin from an MSP-scoped invite, ).
func (m *MemStore) AddTenantRolesFromInviteAtomic(_ context.Context, tokenHash []byte, usedAt time.Time, adminID string, mspElevation Role, tenantRoles map[string]Role) (*Admin, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inv, ok := m.invites[hex.EncodeToString(tokenHash)]
	if !ok || inv.UsedAt != nil || usedAt.After(inv.ExpiresAt) {
		return nil, ErrInvalidInvite
	}
	adm, exists := m.adminsByID[adminID]
	if !exists || adm.Disabled || adm.Email != inv.Email {
		return nil, ErrInvalidInvite
	}
	u := usedAt
	inv.UsedAt = &u
	if mspElevation == RoleMSPAdmin {
		adm.Role = RoleMSPAdmin
		adm.TenantRoles = nil
		adm.TenantIDs = nil
	} else {
		if adm.TenantRoles == nil {
			adm.TenantRoles = make(map[string]Role)
		}
		for tid, r := range tenantRoles {
			if tid != "" && r.IsClientRole() {
				adm.TenantRoles[tid] = r
			}
		}
		adm.TenantIDs = adm.AccessibleTenantIDs()
	}
	adm.SessionVersion++
	return deepCopyAdmin(adm), nil
}

// CreateSession persists a new session only if the admin is enabled and matches expectedVersion.
func (m *MemStore) CreateSession(_ context.Context, sess *Session, expectedVersion uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	adm, ok := m.adminsByID[sess.AdminID]
	if !ok || adm.Disabled || adm.SessionVersion != expectedVersion {
		return ErrInvalidCredentials
	}
	stored := deepCopySession(sess)
	m.sessions[hex.EncodeToString(stored.TokenHash)] = stored
	m.sessionsByID[stored.ID] = stored
	return nil
}

// GetSessionByTokenHash fetches a session by SHA-256 cookie hash.
func (m *MemStore) GetSessionByTokenHash(_ context.Context, tokenHash []byte) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[hex.EncodeToString(tokenHash)]
	if !ok {
		return nil, ErrSessionExpired
	}
	return deepCopySession(sess), nil
}

// TouchSession updates last_seen_at for idle tracking.
func (m *MemStore) TouchSession(_ context.Context, tokenHash []byte, lastSeen time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sess, ok := m.sessions[hex.EncodeToString(tokenHash)]; ok {
		sess.LastSeenAt = lastSeen
	}
	return nil
}

// RevokeSessionByTokenHash revokes a session by token hash.
func (m *MemStore) RevokeSessionByTokenHash(_ context.Context, tokenHash []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sess, ok := m.sessions[hex.EncodeToString(tokenHash)]; ok {
		sess.Revoked = true
	}
	return nil
}

// RevokeSessionByID revokes 1 session belonging to adminID.
func (m *MemStore) RevokeSessionByID(_ context.Context, adminID, sessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessionsByID[sessionID]
	if !ok || sess.AdminID != adminID {
		return ErrForbidden
	}
	sess.Revoked = true
	return nil
}

// DeleteSessionByTokenHash removes a session row completely (session rotation).
func (m *MemStore) DeleteSessionByTokenHash(_ context.Context, tokenHash []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := hex.EncodeToString(tokenHash)
	if sess, ok := m.sessions[key]; ok {
		delete(m.sessions, key)
		delete(m.sessionsByID, sess.ID)
	}
	return nil
}

// DeleteSessionByID removes a session row completely by ID (session rotation).
func (m *MemStore) DeleteSessionByID(_ context.Context, adminID, sessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessionsByID[sessionID]
	if !ok || sess.AdminID != adminID {
		return nil
	}
	delete(m.sessionsByID, sessionID)
	delete(m.sessions, hex.EncodeToString(sess.TokenHash))
	return nil
}

// ListActiveSessions lists all live sessions for adminID matching sessionVersion.
func (m *MemStore) ListActiveSessions(_ context.Context, adminID string, sessionVersion uint64, now time.Time, maxIdle time.Duration) ([]*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*Session
	for _, sess := range m.sessionsByID {
		if sess.AdminID == adminID && !sess.Revoked && sess.SessionVersion == sessionVersion &&
			now.Before(sess.ExpiresAt) && now.Sub(sess.LastSeenAt) <= maxIdle {
			out = append(out, deepCopySession(sess))
		}
	}
	return out, nil
}

// CreateHomeCustomerSession creates a new session for a Home customer.
func (m *MemStore) CreateHomeCustomerSession(_ context.Context, sess *HomeCustomerSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	thKey := hex.EncodeToString(sess.TokenHash)
	m.homeCustomerSessions[sess.ID] = sess
	m.homeCustomerSessionsByTH[thKey] = sess
	return nil
}

// GetHomeCustomerSessionByTokenHash retrieves a session by its token hash.
func (m *MemStore) GetHomeCustomerSessionByTokenHash(_ context.Context, tokenHash []byte) (*HomeCustomerSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	thKey := hex.EncodeToString(tokenHash)
	sess, ok := m.homeCustomerSessionsByTH[thKey]
	if !ok {
		return nil, ErrNotFound
	}
	return sess, nil
}

// TouchHomeCustomerSession updates the last_seen_at timestamp for a session.
func (m *MemStore) TouchHomeCustomerSession(_ context.Context, tokenHash []byte, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	thKey := hex.EncodeToString(tokenHash)
	if sess, ok := m.homeCustomerSessionsByTH[thKey]; ok {
		sess.LastSeenAt = now
	}
	return nil
}

// RevokeHomeCustomerSession revokes a session by token hash.
func (m *MemStore) RevokeHomeCustomerSession(_ context.Context, tokenHash []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	thKey := hex.EncodeToString(tokenHash)
	if sess, ok := m.homeCustomerSessionsByTH[thKey]; ok {
		sess.Revoked = true
	}
	return nil
}

// RevokeAllHomeCustomerSessions revokes all sessions for a tenant.
func (m *MemStore) RevokeAllHomeCustomerSessions(_ context.Context, tenantID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, sess := range m.homeCustomerSessions {
		if sess.TenantID == tenantID {
			sess.Revoked = true
		}
	}
	return nil
}
