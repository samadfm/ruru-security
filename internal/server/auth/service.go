// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/exposure"
)

var recoveryBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

type challengePurpose string

const (
	purposeLogin    challengePurpose = "login"
	purposeRegister challengePurpose = "register"
)

type loginChallenge struct {
	id        string
	email     string
	purpose   challengePurpose
	challenge []byte
	expiresAt time.Time
}

// Config configures an auth Service.
type Config struct {
	RP              approval.RelyingParty
	AllowedRPs      []approval.RelyingParty // Optional additional exact RPs (e.g. LAN hostname + localhost in LAN mode, B-012)
	Store           Store                   // Defaults to NewMemStore() in unit tests; wire NewPgStore(db) in production.
	BreachedChecker *BreachedPasswordChecker
	PwnedChecker    *PwnedPasswordChecker
	RateLimiter     *RateLimiter
	Audit           AuditSink
	SealTOTP        func(aad, plain []byte) ([]byte, error)
	OpenTOTP        func(aad, sealed []byte) ([]byte, error)
	PasswordPepper  []byte // Derived from server master key file outside DB (docs/DELIVERY.md sec 5)
	RecoveryPepper  []byte // Derived from server master key file outside DB (docs/DELIVERY.md sec 5)
	Now             func() time.Time
}

type pendingTOTP struct {
	adminID   string
	secret    []byte
	expiresAt time.Time
}

type pendingStepUp struct {
	id              string
	adminID         string
	sessionID       string
	actionType      string
	canonicalTarget string
	nonce           []byte
	challenge       []byte
	expiresAt       time.Time
}

// Service manages invite-only admins, passkey & TOTP MFA, Argon2id passwords,
// action-bound step-up challenges, server-side __Host- sessions with
// session_version, and Owner break-glass recovery (T-063, Stage 2.5).
type Service struct {
	rp             approval.RelyingParty
	allowedRPs     []approval.RelyingParty
	store          Store
	breached       *BreachedPasswordChecker
	pwned          *PwnedPasswordChecker
	limiter        *RateLimiter
	audit          AuditSink
	sealTOTP       func(aad, plain []byte) ([]byte, error)
	openTOTP       func(aad, sealed []byte) ([]byte, error)
	passwordPepper []byte
	recoveryPepper []byte
	now            func() time.Time

	chMu           sync.Mutex
	pwnedMu        sync.RWMutex
	challenges     map[string]*loginChallenge      // short-lived 5m single-use challenges
	pendingTOTPs   map[string]*pendingTOTP         // keyed by adminID (5m enrollment TTL)
	stepUps        map[string]*pendingStepUp       // keyed by stepUpID (60s single-use TTL)
	passwordResets map[[32]byte]*pendingResetToken // SHA-256(token) -> 15m single-use reset
	resetRate      map[string][]time.Time          // sourceIP -> recent reset requests
}

// NewService constructs a Service bound strictly to cfg.RP (the canonical
// sign-in origin per ADR-032).
func NewService(cfg Config) (*Service, error) {
	if strings.TrimSpace(cfg.RP.ID) == "" || strings.TrimSpace(cfg.RP.Origin) == "" {
		return nil, errors.New("auth: RelyingParty ID and Origin are required")
	}
	if cfg.Store == nil {
		cfg.Store = NewMemStore()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.BreachedChecker == nil {
		cfg.BreachedChecker = NewDefaultBreachedChecker()
	}
	if cfg.RateLimiter == nil {
		cfg.RateLimiter = NewRateLimiter(DefaultAccountMaxFailures, DefaultIPMaxFailures, DefaultRateWindow, cfg.Now)
	}
	rps := []approval.RelyingParty{cfg.RP}
	seenRP := map[string]struct{}{cfg.RP.ID + "|" + cfg.RP.Origin: {}}
	for _, extra := range cfg.AllowedRPs {
		id := strings.TrimSpace(extra.ID)
		origin := strings.TrimRight(strings.TrimSpace(extra.Origin), "/")
		if id == "" || origin == "" {
			continue
		}
		k := id + "|" + origin
		if _, dup := seenRP[k]; dup {
			continue
		}
		seenRP[k] = struct{}{}
		rps = append(rps, approval.RelyingParty{ID: id, Origin: origin})
	}
	return &Service{
		rp:             cfg.RP,
		allowedRPs:     rps,
		store:          cfg.Store,
		breached:       cfg.BreachedChecker,
		pwned:          cfg.PwnedChecker,
		limiter:        cfg.RateLimiter,
		audit:          cfg.Audit,
		sealTOTP:       cfg.SealTOTP,
		openTOTP:       cfg.OpenTOTP,
		passwordPepper: append([]byte(nil), cfg.PasswordPepper...),
		recoveryPepper: append([]byte(nil), cfg.RecoveryPepper...),
		now:            cfg.Now,
		challenges:     make(map[string]*loginChallenge),
		pendingTOTPs:   make(map[string]*pendingTOTP),
		stepUps:        make(map[string]*pendingStepUp),
		passwordResets: make(map[[32]byte]*pendingResetToken),
		resetRate:      make(map[string][]time.Time),
	}, nil
}

// verifyRegistration validates a WebAuthn registration against the configured
// exact RelyingParty list (primary RP plus any explicitly allowed RP such as
// localhost alongside the LAN hostname in LAN mode, B-012).
func (s *Service) verifyRegistration(reg approval.Registration, adminID string, challenge []byte) (approval.Key, uint32, error) {
	var lastErr error
	for _, rp := range s.allowedRPs {
		pk, signCount, err := approval.VerifyRegistration(reg, adminID, challenge, rp)
		if err == nil {
			return pk, signCount, nil
		}
		lastErr = err
	}
	return approval.Key{}, 0, lastErr
}

// VerifyAssertion validates a WebAuthn assertion against the configured exact
// RelyingParty list so existing localhost passkeys continue working on localhost
// while LAN hostname passkeys work on the LAN hostname (B-012).
func (s *Service) VerifyAssertion(assertion approval.Assertion, key approval.Key, challenge []byte) (uint32, error) {
	var lastErr error
	for _, rp := range s.allowedRPs {
		sc, err := approval.Verify(assertion, key, challenge, rp)
		if err == nil {
			return sc, nil
		}
		lastErr = err
	}
	return 0, lastErr
}

// BeginPasskeyRegistration issues a single-use 256-bit WebAuthn registration
// challenge bound to email with a 5-minute TTL (T-092).
func (s *Service) BeginPasskeyRegistration(ctx context.Context, email, sourceIP string) (string, []byte, error) {
	mail := normalizeEmail(email)
	if mail == "" {
		return "", nil, errors.New("auth: valid email required")
	}
	if err := s.limiter.CheckIP(sourceIP); err != nil {
		s.emitAudit(ctx, AuditEvent{Action: "auth.register_begin", Outcome: "rate_limited", Email: mail, SourceIP: sourceIP})
		return "", nil, ErrRateLimited
	}
	return s.mintChallenge(mail, purposeRegister)
}

func (s *Service) mintChallenge(mail string, purpose challengePurpose) (string, []byte, error) {
	chBytes := make([]byte, 32)
	if _, err := rand.Read(chBytes); err != nil {
		return "", nil, fmt.Errorf("auth: generate challenge: %w", err)
	}
	chID, err := randomUUID()
	if err != nil {
		return "", nil, err
	}

	now := s.now().UTC()
	s.chMu.Lock()
	defer s.chMu.Unlock()
	s.pruneChallengesLocked(now)
	// Enforce max map size
	if len(s.challenges) >= maxChallenges {
		// Evict oldest expired or any oldest entry
		oldest := ""
		oldestTime := now
		for id, ch := range s.challenges {
			if ch.expiresAt.Before(oldestTime) {
				oldest = id
				oldestTime = ch.expiresAt
			}
		}
		if oldest == "" {
			// No expired entries, evict the first one
			for id := range s.challenges {
				oldest = id
				break
			}
		}
		delete(s.challenges, oldest)
	}
	s.challenges[chID] = &loginChallenge{
		id:        chID,
		email:     mail,
		purpose:   purpose,
		challenge: chBytes,
		expiresAt: now.Add(ChallengeTTL),
	}
	return chID, append([]byte(nil), chBytes...), nil
}

func (s *Service) consumeChallenge(challengeID, mail string, wantPurpose challengePurpose, now time.Time) ([]byte, error) {
	s.chMu.Lock()
	defer s.chMu.Unlock()
	ch, ok := s.challenges[challengeID]
	// Single-use even on failure (prevents replay/oracle probing).
	delete(s.challenges, challengeID)
	if !ok || now.After(ch.expiresAt) || ch.email != mail || ch.purpose != wantPurpose {
		return nil, ErrInvalidChallenge
	}
	return ch.challenge, nil
}

// CreateOwner creates the installation Owner account once (called only by the
// T-071 setup wizard). Verifies the browser WebAuthn registration ceremony via
// approval.VerifyRegistration over a single-use server challenge and returns 8
// single-use 128-bit recovery codes to print once at setup.
func (s *Service) CreateOwner(ctx context.Context, challengeID, email, displayName, optionalPassword string, reg approval.Registration) (*Admin, []string, error) {
	mail := normalizeEmail(email)
	if mail == "" || strings.TrimSpace(displayName) == "" {
		return nil, nil, errors.New("auth: email and display name are required")
	}

	var pwHash string
	if optionalPassword != "" {
		h, err := s.hashPassword(optionalPassword)
		if err != nil {
			return nil, nil, err
		}
		pwHash = h
	}

	codes, codeHashes, err := s.generatePepperedRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		return nil, nil, err
	}

	id, err := randomUUID()
	if err != nil {
		return nil, nil, err
	}

	now := s.now().UTC()
	challenge, err := s.consumeChallenge(challengeID, mail, purposeRegister, now)
	if err != nil {
		return nil, nil, err
	}
	passkey, _, err := s.verifyRegistration(reg, id, challenge)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrPasskeyRequired, err)
	}

	owner := &Admin{
		ID:                 id,
		Email:              mail,
		DisplayName:        strings.TrimSpace(displayName),
		Role:               RoleOwner,
		PasswordHash:       pwHash,
		Passkeys:           []approval.Key{passkey},
		SessionVersion:     1,
		RecoveryCodeHashes: codeHashes,
		CreatedAt:          now,
	}
	if err := s.store.CreateOwner(ctx, owner); err != nil {
		return nil, nil, err
	}
	s.emitAudit(ctx, AuditEvent{
		Action: "auth.owner_created", Outcome: "success", ActorID: id, TargetID: id, Email: mail,
	})
	return cloneAdmin(owner), codes, nil
}

// CreateInvite creates a single-use 24-hour invite for a new admin. Only an
// Owner, MSP Admin, or Client Admin (for their own Client only) may invite.
// Public self-registration does not exist.
func (s *Service) CreateInvite(ctx context.Context, inviterID, email string, role Role, tenantIDs []string) (string, *Invite, error) {
	mail := normalizeEmail(email)
	if mail == "" {
		return "", nil, errors.New("auth: valid email required")
	}
	if !role.Valid() || role == RoleOwner {
		return "", nil, fmt.Errorf("%w: invalid or forbidden invite role", ErrForbidden)
	}
	// MSP Admin and MSP Read Only can be invited without tenant assignments.
	// Technician and all client roles require at least 1 tenant assignment.
	if role != RoleMSPAdmin && role != RoleMSPReadOnly && len(tenantIDs) == 0 {
		return "", nil, fmt.Errorf("%w: at least 1 Client tenant assignment required for role %s", ErrForbidden, role)
	}

	inviter, err := s.store.GetAdminByID(ctx, inviterID)
	if err != nil || inviter.Disabled {
		return "", nil, ErrForbidden
	}
	if !canInvite(inviter, role, tenantIDs) {
		return "", nil, ErrForbidden
	}

	rawToken, tokenHash, err := randomTokenAndHash(32)
	if err != nil {
		return "", nil, err
	}
	invID, err := randomUUID()
	if err != nil {
		return "", nil, err
	}

	now := s.now().UTC()
	scope := InviteScopeClient
	clientID := ""
	if role == RoleMSPAdmin || role == RoleMSPReadOnly || role == RoleTechnician {
		scope = InviteScopeMSP
	} else if len(tenantIDs) > 0 {
		clientID = tenantIDs[0]
	}
	inv := &Invite{
		ID:        invID,
		Email:     mail,
		Role:      role,
		Scope:     scope,
		ClientID:  clientID,
		TenantIDs: append([]string(nil), tenantIDs...),
		TokenHash: tokenHash,
		InvitedBy: inviterID,
		CreatedAt: now,
		ExpiresAt: now.Add(InviteTTL),
	}
	if err := s.store.CreateInvite(ctx, inv); err != nil {
		return "", nil, err
	}
	s.emitAudit(ctx, AuditEvent{
		Action: "auth.invite_created", Outcome: "success", ActorID: inviterID, TargetID: invID, Email: mail,
	})
	return rawToken, cloneInvite(inv), nil
}

// ListTeam returns all admins and invites visible to actorID (Owner/MSP Admin
// see the full installation; Client Admins see only members and invites scoped
// to their own Clients).
func (s *Service) ListTeam(ctx context.Context, actorID string) ([]*Admin, []*Invite, error) {
	actor, err := s.store.GetAdminByID(ctx, actorID)
	if err != nil || actor.Disabled {
		return nil, nil, ErrForbidden
	}
	allAdmins, err := s.store.ListAdmins(ctx)
	if err != nil {
		return nil, nil, err
	}
	allInvites, err := s.store.ListInvites(ctx)
	if err != nil {
		return nil, nil, err
	}
	if actor.IsMSPScope() {
		admins := make([]*Admin, 0, len(allAdmins))
		for _, a := range allAdmins {
			admins = append(admins, cloneAdmin(a))
		}
		invites := make([]*Invite, 0, len(allInvites))
		for _, inv := range allInvites {
			invites = append(invites, cloneInvite(inv))
		}
		return admins, invites, nil
	}
	// Client Admins see ONLY admins/invites sharing a Client where actor holds client_admin.
	adminTenants := make(map[string]struct{})
	for _, tid := range actor.AccessibleTenantIDs() {
		if r, ok := actor.RoleForTenant(tid); ok && r == RoleClientAdmin {
			adminTenants[tid] = struct{}{}
		}
	}
	if len(adminTenants) == 0 {
		return nil, nil, ErrForbidden
	}
	sharesAdminTenant := func(tids []string) bool {
		for _, tid := range tids {
			if _, ok := adminTenants[tid]; ok {
				return true
			}
		}
		return false
	}
	admins := []*Admin{}
	for _, a := range allAdmins {
		if a.IsMSPScope() {
			continue
		}
		if sharesAdminTenant(a.AccessibleTenantIDs()) {
			admins = append(admins, cloneAdmin(a))
		}
	}
	invites := []*Invite{}
	for _, inv := range allInvites {
		if inv.Role == RoleMSPAdmin || inv.Role == RoleOwner {
			continue
		}
		if sharesAdminTenant(inv.TenantIDs) {
			invites = append(invites, cloneInvite(inv))
		}
	}
	return admins, invites, nil
}

// RevokeInvite cancels a pending unused invite. Owner or MSP Admin may revoke
// any invite; Client Admins may revoke invites scoped strictly to their own Clients.
func (s *Service) RevokeInvite(ctx context.Context, actorID, inviteID string) error {
	actor, err := s.store.GetAdminByID(ctx, actorID)
	if err != nil || actor.Disabled {
		return ErrForbidden
	}
	if !actor.IsMSPAdmin() {
		invites, err := s.store.ListInvites(ctx)
		if err != nil {
			return err
		}
		var targetInv *Invite
		for _, inv := range invites {
			if inv.ID == inviteID {
				targetInv = inv
				break
			}
		}
		if targetInv == nil {
			return ErrInvalidInvite
		}
		if !targetInv.Role.IsClientRole() || len(targetInv.TenantIDs) == 0 {
			return ErrForbidden
		}
		for _, tid := range targetInv.TenantIDs {
			r, ok := actor.RoleForTenant(tid)
			if !ok || r != RoleClientAdmin {
				return ErrForbidden
			}
		}
	}
	if err := s.store.RevokeInvite(ctx, inviteID); err != nil {
		return err
	}
	s.emitAudit(ctx, AuditEvent{
		Action: "auth.invite_revoked", Outcome: "success", ActorID: actorID, TargetID: inviteID,
	})
	return nil
}

// ListClientUsers returns non-MSP users and pending client invites for clientID.
func (s *Service) ListClientUsers(ctx context.Context, actorID, clientID string) ([]*Admin, []*Invite, error) {
	actor, err := s.store.GetAdminByID(ctx, actorID)
	if err != nil || actor.Disabled || strings.TrimSpace(clientID) == "" {
		return nil, nil, ErrForbidden
	}
	if !actor.IsMSPScope() && !actor.CanAccessTenant(clientID) {
		return nil, nil, ErrForbidden
	}
	users, err := s.store.ListClientUsers(ctx, clientID)
	if err != nil {
		return nil, nil, err
	}
	allInvites, err := s.store.ListInvites(ctx)
	if err != nil {
		return nil, nil, err
	}
	invites := []*Invite{}
	for _, inv := range allInvites {
		if !inv.Role.IsClientRole() {
			continue
		}
		for _, tid := range inv.TenantIDs {
			if tid == clientID {
				invites = append(invites, cloneInvite(inv))
				break
			}
		}
	}
	admins := make([]*Admin, 0, len(users))
	for _, u := range users {
		admins = append(admins, cloneAdmin(u))
	}
	return admins, invites, nil
}

// CreateClientUser creates a client-scoped local user for clientID.
// When consoleAccess is true, password is validated via the installation password
// policy and offline/pwned breach checks, and hashed with Argon2id.
// When consoleAccess is false, no password is set and the account is created disabled.
func (s *Service) CreateClientUser(ctx context.Context, actorID, clientID, email, displayName string, role Role, consoleAccess bool, password string) (*Admin, error) {
	actor, err := s.store.GetAdminByID(ctx, actorID)
	if err != nil || actor.Disabled || strings.TrimSpace(clientID) == "" {
		return nil, ErrForbidden
	}
	if !role.IsClientRole() {
		return nil, fmt.Errorf("%w: invalid client role", ErrForbidden)
	}
	if !actor.IsMSPAdmin() {
		r, ok := actor.RoleForTenant(clientID)
		if !ok || r != RoleClientAdmin || (role != RoleClientAdmin && role != RoleViewer) {
			return nil, ErrForbidden
		}
	}
	mail := normalizeEmail(email)
	if mail == "" {
		return nil, errors.New("auth: valid email required")
	}
	name := strings.TrimSpace(displayName)
	if name == "" || len(name) > 128 {
		return nil, errors.New("auth: display name must be 1..128 characters")
	}

	var pwHash string
	if consoleAccess {
		if password == "" {
			return nil, ErrPasswordTooShort
		}
		h, err := s.hashPassword(password)
		if err != nil {
			return nil, err
		}
		pwHash = h
	}

	id, err := randomUUID()
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	adm := &Admin{
		ID:             id,
		Email:          mail,
		DisplayName:    name,
		PasswordHash:   pwHash,
		Role:           RoleNone,
		TenantRoles:    map[string]Role{clientID: role},
		TenantIDs:      []string{clientID},
		SessionVersion: 1,
		Disabled:       !consoleAccess,
		CreatedAt:      now,
	}
	if err := s.store.CreateClientUser(ctx, adm, clientID, role); err != nil {
		return nil, err
	}
	s.emitAudit(ctx, AuditEvent{
		Action:   "auth.client_user_created",
		Outcome:  "success",
		ActorID:  actorID,
		TargetID: adm.ID,
		Email:    mail,
		Detail:   fmt.Sprintf("client=%s role=%s console_access=%t", clientID, role, consoleAccess),
	})
	return cloneAdmin(adm), nil
}

// UpdateClientUserRole updates targetUserID's role within clientID and bumps session_version.
func (s *Service) UpdateClientUserRole(ctx context.Context, actorID, clientID, targetUserID string, newRole Role) error {
	actor, err := s.store.GetAdminByID(ctx, actorID)
	if err != nil || actor.Disabled || strings.TrimSpace(clientID) == "" {
		return ErrForbidden
	}
	if !newRole.IsClientRole() {
		return fmt.Errorf("%w: invalid client role", ErrForbidden)
	}
	if !actor.IsMSPAdmin() {
		r, ok := actor.RoleForTenant(clientID)
		if !ok || r != RoleClientAdmin || (newRole != RoleClientAdmin && newRole != RoleViewer) {
			return ErrForbidden
		}
	}
	target, err := s.store.GetAdminByID(ctx, targetUserID)
	if err != nil {
		return ErrAdminNotFound
	}
	if target.Role == RoleOwner || target.IsMSPScope() {
		return ErrForbidden
	}
	if !hasClientMembership(target, clientID) {
		return ErrAdminNotFound
	}
	// A user who belongs to several Clients is managed from the Team page, never from one Client,
	// because a role change or disable here would hit every other Client too.
	if len(target.TenantRoles) > 1 || len(target.TenantIDs) > 1 {
		return ErrForbidden
	}
	if err := s.store.UpdateAdminRole(ctx, targetUserID, newRole, []string{clientID}); err != nil {
		return err
	}
	s.emitAudit(ctx, AuditEvent{
		Action:   "auth.role_changed",
		Outcome:  "success",
		ActorID:  actorID,
		TargetID: targetUserID,
		Detail:   fmt.Sprintf("client=%s role=%s", clientID, newRole),
	})
	return nil
}

// DisableClientUser disables a client-scoped local user belonging to clientID.
func (s *Service) DisableClientUser(ctx context.Context, actorID, clientID, targetUserID string) error {
	actor, err := s.store.GetAdminByID(ctx, actorID)
	if err != nil || actor.Disabled || actor.ID == targetUserID || strings.TrimSpace(clientID) == "" {
		return ErrForbidden
	}
	if !actor.IsMSPAdmin() {
		r, ok := actor.RoleForTenant(clientID)
		if !ok || r != RoleClientAdmin {
			return ErrForbidden
		}
	}
	target, err := s.store.GetAdminByID(ctx, targetUserID)
	if err != nil {
		return ErrAdminNotFound
	}
	if target.Role == RoleOwner || target.IsMSPScope() {
		return ErrForbidden
	}
	if !hasClientMembership(target, clientID) {
		return ErrAdminNotFound
	}
	// A user who belongs to several Clients is managed from the Team page, never from one Client,
	// because a role change or disable here would hit every other Client too.
	if len(target.TenantRoles) > 1 || len(target.TenantIDs) > 1 {
		return ErrForbidden
	}
	if err := s.store.DisableAdmin(ctx, targetUserID, s.now().UTC()); err != nil {
		return err
	}
	s.emitAudit(ctx, AuditEvent{
		Action:   "auth.admin_disabled",
		Outcome:  "success",
		ActorID:  actorID,
		TargetID: targetUserID,
		Detail:   fmt.Sprintf("client=%s", clientID),
	})
	return nil
}

// BeginInviteAcceptance validates an unused unexpired invite token and mints a
// single-use WebAuthn registration challenge bound to the invite's exact email.
func (s *Service) BeginInviteAcceptance(ctx context.Context, plainToken, sourceIP string) (challengeID string, challenge []byte, email string, role Role, err error) {
	if err := s.limiter.CheckIP(sourceIP); err != nil {
		return "", nil, "", "", ErrRateLimited
	}
	tok := strings.TrimSpace(plainToken)
	if tok == "" {
		return "", nil, "", "", ErrInvalidInvite
	}
	sum := sha256.Sum256([]byte(tok))
	inv, err := s.store.GetInviteByTokenHash(ctx, sum[:])
	if err != nil {
		return "", nil, "", "", ErrInvalidInvite
	}
	now := s.now().UTC()
	if inv.UsedAt != nil {
		return "", nil, "", "", fmt.Errorf("%w: %w", ErrInvalidInvite, ErrInviteAlreadyUsed)
	}
	if now.After(inv.ExpiresAt) {
		return "", nil, "", "", ErrInvalidInvite
	}
	chID, ch, err := s.mintChallenge(inv.Email, purposeRegister)
	if err != nil {
		return "", nil, "", "", err
	}
	return chID, ch, inv.Email, inv.Role, nil
}

// AcceptInvite redeems a single-use 48-hour invite token, verifies the WebAuthn
// registration ceremony via approval.VerifyRegistration over a single-use server
// challenge, validates optional password, and consumes the invite atomically.
func (s *Service) AcceptInvite(ctx context.Context, challengeID, plainToken, displayName, optionalPassword string, reg approval.Registration) (*Admin, error) {
	if strings.TrimSpace(plainToken) == "" || strings.TrimSpace(displayName) == "" {
		return nil, ErrInvalidInvite
	}

	var pwHash string
	if optionalPassword != "" {
		h, err := s.hashPassword(optionalPassword)
		if err != nil {
			return nil, err
		}
		pwHash = h
	}

	sum := sha256.Sum256([]byte(strings.TrimSpace(plainToken)))
	inv, err := s.store.GetInviteByTokenHash(ctx, sum[:])
	if err != nil {
		return nil, ErrInvalidInvite
	}
	now := s.now().UTC()
	if inv.UsedAt != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInvite, ErrInviteAlreadyUsed)
	}
	if now.After(inv.ExpiresAt) {
		return nil, ErrInvalidInvite
	}
	// Existing users MUST provide fresh authentication in the accept request
	// before merging any invited role or Client assignment.
	if _, err := s.store.GetAdminByEmail(ctx, inv.Email); err == nil {
		return nil, ErrFreshAuthRequiredForMerge
	}

	challenge, err := s.consumeChallenge(challengeID, inv.Email, purposeRegister, now)
	if err != nil {
		return nil, err
	}

	id, err := randomUUID()
	if err != nil {
		return nil, err
	}
	passkey, _, err := s.verifyRegistration(reg, id, challenge)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPasskeyRequired, err)
	}

	invScope, _ := inv.EffectiveScope()
	installRole := RoleNone
	var tenantRoles map[string]Role
	if invScope == InviteScopeMSP {
		if inv.Role == RoleMSPAdmin {
			installRole = RoleMSPAdmin
		} else if inv.Role == RoleTechnician || inv.Role == RoleMSPReadOnly {
			installRole = inv.Role
			// For Technician, TenantIDs will be set from invite's TenantIDs
		}
	} else {
		tenantRoles = make(map[string]Role, len(inv.TenantIDs))
		for _, tid := range inv.TenantIDs {
			if tid != "" {
				tenantRoles[tid] = inv.Role
			}
		}
	}
	adm := &Admin{
		ID:             id,
		Email:          inv.Email,
		DisplayName:    strings.TrimSpace(displayName),
		Role:           installRole,
		TenantRoles:    tenantRoles,
		TenantIDs:      append([]string(nil), inv.TenantIDs...),
		PasswordHash:   pwHash,
		Passkeys:       []approval.Key{passkey},
		SessionVersion: 1,
		CreatedAt:      now,
	}
	if err := s.store.AcceptInviteAtomic(ctx, sum[:], now, adm); err != nil {
		return nil, err
	}
	s.emitAudit(ctx, AuditEvent{
		Action: "auth.invite_accepted", Outcome: "success", ActorID: id, TargetID: inv.ID, Email: inv.Email,
	})
	return cloneAdmin(adm), nil
}

// VerifiedOIDCCallback is an unforgeable proof created ONLY by the server's
// OIDC callback handler after verifying ID token signature, iss, aud, nonce,
// PKCE, and browser-binding cookie. Because its fields are unexported,
// JSON request bodies can NEVER set or spoof OIDC verification.
type VerifiedOIDCCallback struct {
	verified         bool
	providerID       string
	providerScope    string
	providerClientID string
	issuer           string
	subject          string
}

// NewVerifiedOIDCCallback constructs a verified OIDC callback proof strictly
// from server-verified OIDC callback claims.
func NewVerifiedOIDCCallback(providerID, providerScope, providerClientID, issuer, subject string) VerifiedOIDCCallback {
	if strings.TrimSpace(providerID) == "" || strings.TrimSpace(issuer) == "" || strings.TrimSpace(subject) == "" {
		return VerifiedOIDCCallback{}
	}
	return VerifiedOIDCCallback{
		verified:         true,
		providerID:       strings.TrimSpace(providerID),
		providerScope:    strings.ToLower(strings.TrimSpace(providerScope)),
		providerClientID: strings.TrimSpace(providerClientID),
		issuer:           strings.TrimSpace(issuer),
		subject:          strings.TrimSpace(subject),
	}
}

// SubjectKey returns the canonical (provider|issuer|subject) identity key.
func (v VerifiedOIDCCallback) SubjectKey() string {
	if !v.verified {
		return ""
	}
	return v.providerID + "|" + v.issuer + "|" + v.subject
}

// ExistingUserFreshAuth holds the fresh authentication proof required inside an
// invite accept request when the invited email already belongs to an existing
// admin account.
type ExistingUserFreshAuth struct {
	ChallengeID string
	Assertion   *approval.Assertion
	Password    string
	TOTPCode    string
	OIDC        *VerifiedOIDCCallback // Set ONLY by server OIDC callback handler, never JSON
	SourceIP    string
}

// VerifyInviteOIDCScope enforces invite-to-OIDC provider isolation:
//   - An "msp" invite can ONLY be claimed through an installation-level provider.
//   - A "client" invite can ONLY be claimed through that exact Client's provider
//     (never through another Client's provider or an installation provider).
func VerifyInviteOIDCScope(inv *Invite, providerScope, providerClientID string) error {
	if inv == nil {
		return ErrInvalidInvite
	}
	invScope, invClientID := inv.EffectiveScope()
	provScope := strings.ToLower(strings.TrimSpace(providerScope))
	provClient := strings.TrimSpace(providerClientID)
	switch invScope {
	case InviteScopeMSP:
		if provScope != "installation" || provClient != "" {
			return ErrInviteScopeMismatch
		}
		return nil
	case InviteScopeClient:
		if invClientID == "" || provScope != "client" || provClient != invClientID {
			return ErrInviteScopeMismatch
		}
		return nil
	default:
		return ErrInviteScopeMismatch
	}
}

// AcceptInviteWithOIDC claims an invite via an already-verified OIDC callback
// (new user only; existing users must use AcceptInviteForExistingUser with fresh
// authentication / ) while strictly enforcing invite-to-provider
// scope isolation and pinning the admin's exact (provider|issuer|subject).
func (s *Service) AcceptInviteWithOIDC(ctx context.Context, plainToken, displayName string, cb VerifiedOIDCCallback) (*Admin, error) {
	if !cb.verified || strings.TrimSpace(plainToken) == "" || strings.TrimSpace(displayName) == "" {
		return nil, ErrInvalidInvite
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(plainToken)))
	inv, err := s.store.GetInviteByTokenHash(ctx, sum[:])
	if err != nil {
		return nil, ErrInvalidInvite
	}
	now := s.now().UTC()
	if inv.UsedAt != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInvite, ErrInviteAlreadyUsed)
	}
	if now.After(inv.ExpiresAt) {
		return nil, ErrInvalidInvite
	}
	if err := VerifyInviteOIDCScope(inv, cb.providerScope, cb.providerClientID); err != nil {
		s.emitAudit(ctx, AuditEvent{
			Action: "auth.invite_oidc_scope_denied", Outcome: "failure", TargetID: inv.ID, Email: inv.Email, Detail: err.Error(),
		})
		return nil, err
	}
	if _, err := s.store.GetAdminByEmail(ctx, inv.Email); err == nil {
		return nil, ErrFreshAuthRequiredForMerge
	}
	id, err := randomUUID()
	if err != nil {
		return nil, err
	}
	invScope, _ := inv.EffectiveScope()
	installRole := RoleNone
	var tenantRoles map[string]Role
	if invScope == InviteScopeMSP {
		if inv.Role == RoleMSPAdmin {
			installRole = RoleMSPAdmin
		} else if inv.Role == RoleTechnician || inv.Role == RoleMSPReadOnly {
			installRole = inv.Role
		}
	} else {
		tenantRoles = make(map[string]Role, len(inv.TenantIDs))
		for _, tid := range inv.TenantIDs {
			if tid != "" {
				tenantRoles[tid] = inv.Role
			}
		}
	}
	adm := &Admin{
		ID:             id,
		Email:          inv.Email,
		DisplayName:    strings.TrimSpace(displayName),
		Role:           installRole,
		TenantRoles:    tenantRoles,
		TenantIDs:      append([]string(nil), inv.TenantIDs...),
		OIDCSubjectKey: cb.SubjectKey(),
		SessionVersion: 1,
		CreatedAt:      now,
	}
	if err := s.store.AcceptInviteAtomic(ctx, sum[:], now, adm); err != nil {
		return nil, err
	}
	s.emitAudit(ctx, AuditEvent{
		Action: "auth.invite_accepted_oidc", Outcome: "success", ActorID: id, TargetID: inv.ID, Email: inv.Email,
	})
	return cloneAdmin(adm), nil
}

// AcceptInviteForExistingUser adds ONLY the invited per-Client membership row
// (or MSP elevation strictly when an owner/msp_admin issued an msp-scoped invite)
// after verifying fresh authentication inside this accept request.
func (s *Service) AcceptInviteForExistingUser(ctx context.Context, plainToken string, proof ExistingUserFreshAuth) (*Admin, error) {
	if strings.TrimSpace(plainToken) == "" {
		return nil, ErrInvalidInvite
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(plainToken)))
	inv, err := s.store.GetInviteByTokenHash(ctx, sum[:])
	if err != nil {
		return nil, ErrInvalidInvite
	}
	now := s.now().UTC()
	if inv.UsedAt != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInvite, ErrInviteAlreadyUsed)
	}
	if now.After(inv.ExpiresAt) {
		return nil, ErrInvalidInvite
	}
	adm, err := s.store.GetAdminByEmail(ctx, inv.Email)
	if err != nil || adm.Disabled {
		return nil, ErrInvalidInvite
	}

	// Rate limit the invite acceptance for existing users
	if err := s.limiter.Check(adm.Email, proof.SourceIP); err != nil {
		s.emitAudit(ctx, AuditEvent{Action: "auth.invite_merge", Outcome: "rate_limited", Email: adm.Email, SourceIP: proof.SourceIP})
		return nil, ErrRateLimited
	}

	authenticated := false
	switch {
	case proof.Assertion != nil && proof.ChallengeID != "":
		challenge, err := s.consumeChallenge(proof.ChallengeID, adm.Email, purposeLogin, now)
		if err != nil {
			return nil, ErrFreshAuthRequiredForMerge
		}
		key, found := findPasskey(adm.Passkeys, proof.Assertion.CredentialID)
		if !found {
			return nil, ErrFreshAuthRequiredForMerge
		}
		if _, err := s.VerifyAssertion(*proof.Assertion, key, challenge); err != nil {
			return nil, ErrFreshAuthRequiredForMerge
		}
		authenticated = true
	case proof.Password != "" && proof.TOTPCode != "":
		if adm.PasswordHash == "" || !adm.TOTPEnabled || s.openTOTP == nil || len(adm.TOTPSecretEnc) == 0 {
			_, _ = VerifyPassword(proof.Password, dummyArgon2Hash)
			return nil, ErrFreshAuthRequiredForMerge
		}
		matched, needsRehash, err := s.verifyAdminPassword(adm, proof.Password)
		if err != nil || !matched {
			return nil, ErrFreshAuthRequiredForMerge
		}
		secret, err := s.openAdminTOTPSecret(adm.ID, adm.TOTPSecretEnc)
		if err != nil {
			return nil, ErrFreshAuthRequiredForMerge
		}
		step, ok := VerifyTOTPCode(secret, proof.TOTPCode, now, adm.TOTPLastStep)
		if !ok {
			return nil, ErrFreshAuthRequiredForMerge
		}
		if err := s.store.AdvanceTOTPStepAtomic(ctx, adm.ID, step); err != nil {
			return nil, ErrFreshAuthRequiredForMerge
		}
		if needsRehash {
			s.upgradeAdminPasswordHash(ctx, adm, proof.Password)
		}
		authenticated = true
	case proof.OIDC != nil && proof.OIDC.verified:
		if err := VerifyInviteOIDCScope(inv, proof.OIDC.providerScope, proof.OIDC.providerClientID); err != nil {
			return nil, err
		}
		// verified callback identity MUST equal the exact (provider|issuer|subject)
		// already bound to THIS existing admin (never a different subject from the same provider).
		if adm.OIDCSubjectKey == "" || subtle.ConstantTimeCompare([]byte(adm.OIDCSubjectKey), []byte(proof.OIDC.SubjectKey())) != 1 {
			return nil, ErrFreshAuthRequiredForMerge
		}
		authenticated = true
	}
	if !authenticated {
		s.limiter.RecordFailure(adm.Email, proof.SourceIP)
		return nil, ErrFreshAuthRequiredForMerge
	}
	s.limiter.ResetAccount(adm.Email)

	// No invite path can EVER alter installation-wide roles except an
	// Owner or MSP Admin creating an msp-scoped invite. Client invites ONLY insert
	// per-Client rows in admin_roles and NEVER touch other Clients' roles.
	invScope, _ := inv.EffectiveScope()
	var mspElevation Role
	var addTenantRoles map[string]Role
	if invScope == InviteScopeMSP {
		inviter, invErr := s.store.GetAdminByID(ctx, inv.InvitedBy)
		if invErr != nil || inviter.Disabled || !inviter.IsMSPAdmin() || inv.Role != RoleMSPAdmin {
			return nil, ErrForbidden
		}
		mspElevation = RoleMSPAdmin
	} else {
		if !inv.Role.IsClientRole() || len(inv.TenantIDs) == 0 {
			return nil, ErrForbidden
		}
		addTenantRoles = make(map[string]Role, len(inv.TenantIDs))
		for _, tid := range inv.TenantIDs {
			if tid != "" {
				addTenantRoles[tid] = inv.Role
			}
		}
	}

	updated, err := s.store.AddTenantRolesFromInviteAtomic(ctx, sum[:], now, adm.ID, mspElevation, addTenantRoles)
	if err != nil {
		return nil, err
	}
	s.emitAudit(ctx, AuditEvent{
		Action: "auth.invite_merged_existing_user", Outcome: "success", ActorID: adm.ID, TargetID: inv.ID, Email: inv.Email, SourceIP: proof.SourceIP,
	})
	return cloneAdmin(updated), nil
}

// AccountBackoff returns the current progressive backoff delay for email
// (never hard-locks a valid passkey assertion).
func (s *Service) AccountBackoff(email string) time.Duration {
	return s.limiter.AccountBackoff(normalizeEmail(email))
}

// BeginPasskeyLogin issues a single-use 256-bit WebAuthn challenge bound to
// email with a 5-minute TTL. Enforces per-source-IP rate limiting without
// letting an attacker lock out a known admin email from passkey login.
func (s *Service) BeginPasskeyLogin(ctx context.Context, email, sourceIP string) (string, []byte, error) {
	mail := normalizeEmail(email)
	if err := s.limiter.CheckIP(sourceIP); err != nil {
		s.emitAudit(ctx, AuditEvent{Action: "auth.login_begin", Outcome: "rate_limited", Email: mail, SourceIP: sourceIP})
		return "", nil, ErrRateLimited
	}
	return s.mintChallenge(mail, purposeLogin)
}

// CompletePasskeyLogin verifies the single-use WebAuthn challenge, optional
// Argon2id password (when configured on the account), and mandatory WebAuthn
// passkey assertion, then mints a brand-new server-side session token (immune
// to session fixation).
func (s *Service) CompletePasskeyLogin(ctx context.Context, challengeID, email, optionalPassword string, assertion approval.Assertion, sourceIP string) (string, *Session, error) {
	mail := normalizeEmail(email)
	if err := s.limiter.Check(mail, sourceIP); err != nil {
		s.emitAudit(ctx, AuditEvent{Action: "auth.login", Outcome: "rate_limited", Email: mail, SourceIP: sourceIP})
		return "", nil, ErrRateLimited
	}

	now := s.now().UTC()
	chBytes, chErr := s.consumeChallenge(challengeID, mail, purposeLogin, now)
	if chErr != nil {
		s.limiter.RecordFailure(mail, sourceIP)
		s.emitAudit(ctx, AuditEvent{Action: "auth.login", Outcome: "failure", Email: mail, SourceIP: sourceIP, Detail: "invalid_challenge"})
		return "", nil, ErrInvalidChallenge
	}

	adm, err := s.store.GetAdminByEmail(ctx, mail)
	if err != nil || adm.Disabled {
		s.limiter.RecordFailure(mail, sourceIP)
		s.emitAudit(ctx, AuditEvent{Action: "auth.login", Outcome: "failure", Email: mail, SourceIP: sourceIP, Detail: "unknown_or_disabled"})
		return "", nil, ErrInvalidCredentials
	}
	if adm.MustReenrolMFA {
		s.emitAudit(ctx, AuditEvent{Action: "auth.login", Outcome: "failure", ActorID: adm.ID, Email: mail, SourceIP: sourceIP, Detail: "must_reenrol_mfa"})
		return "", nil, ErrMustReenrolMFA
	}

	// If account has a password configured, verify Argon2id (defer pepper rehash until passkey MFA succeeds, B-011).
	var needsPasswordRehash bool
	if adm.PasswordHash != "" {
		matched, needsRehash, err := s.verifyAdminPassword(adm, optionalPassword)
		if err != nil || !matched {
			s.limiter.RecordFailure(mail, sourceIP)
			s.emitAudit(ctx, AuditEvent{Action: "auth.login", Outcome: "failure", ActorID: adm.ID, Email: mail, SourceIP: sourceIP, Detail: "bad_password"})
			return "", nil, ErrInvalidCredentials
		}
		needsPasswordRehash = needsRehash
	}

	// Mandatory WebAuthn passkey verification.
	key, found := findPasskey(adm.Passkeys, assertion.CredentialID)
	if !found {
		s.limiter.RecordFailure(mail, sourceIP)
		s.emitAudit(ctx, AuditEvent{Action: "auth.login", Outcome: "failure", ActorID: adm.ID, Email: mail, SourceIP: sourceIP, Detail: "unknown_passkey"})
		return "", nil, ErrInvalidCredentials
	}
	if _, err := s.VerifyAssertion(assertion, key, chBytes); err != nil {
		s.limiter.RecordFailure(mail, sourceIP)
		s.emitAudit(ctx, AuditEvent{Action: "auth.login", Outcome: "failure", ActorID: adm.ID, Email: mail, SourceIP: sourceIP, Detail: "webauthn_failed"})
		return "", nil, ErrInvalidCredentials
	}
	if needsPasswordRehash {
		s.upgradeAdminPasswordHash(ctx, adm, optionalPassword)
	}

	// Mint a brand-new server-side session token + per-session CSRF secret.
	rawCookie, cookieHash, err := randomTokenAndHash(32)
	if err != nil {
		return "", nil, err
	}
	csrfSecret := make([]byte, 32)
	if _, err := rand.Read(csrfSecret); err != nil {
		return "", nil, err
	}
	sessID, err := randomUUID()
	if err != nil {
		return "", nil, err
	}

	sess := &Session{
		ID:              sessID,
		TokenHash:       cookieHash,
		AdminID:         adm.ID,
		SessionVersion:  adm.SessionVersion,
		CSRFSecret:      csrfSecret,
		CreatedAt:       now,
		LastSeenAt:      now,
		ExpiresAt:       now.Add(MaxSessionLifetime),
		FreshWebAuthnAt: now,
		SourceIP:        sourceIP,
	}

	if err := s.store.CreateSession(ctx, sess, adm.SessionVersion); err != nil {
		return "", nil, ErrInvalidCredentials
	}

	s.limiter.ResetAccount(mail)
	s.emitAudit(ctx, AuditEvent{Action: "auth.login", Outcome: "success", ActorID: adm.ID, Email: mail, SourceIP: sourceIP})
	return rawCookie, cloneSession(sess), nil
}

// AuthenticateSession verifies rawCookieToken against the server-side session
// table, enforcing absolute 12h lifetime, 30m idle timeout, admin enabled
// status, and exact session_version match.
func (s *Service) AuthenticateSession(ctx context.Context, rawCookieToken string) (*Session, *Admin, error) {
	tok := strings.TrimSpace(rawCookieToken)
	if tok == "" {
		return nil, nil, ErrUnauthorized
	}
	sum := sha256.Sum256([]byte(tok))
	now := s.now().UTC()

	sess, err := s.store.GetSessionByTokenHash(ctx, sum[:])
	if err != nil || sess.Revoked {
		return nil, nil, ErrSessionExpired
	}
	if now.After(sess.ExpiresAt) || now.Sub(sess.LastSeenAt) > MaxSessionIdle {
		_ = s.store.RevokeSessionByTokenHash(ctx, sum[:])
		return nil, nil, ErrSessionExpired
	}
	adm, err := s.store.GetAdminByID(ctx, sess.AdminID)
	if err != nil || adm.Disabled || sess.SessionVersion != adm.SessionVersion || (adm.MustReenrolMFA && !sess.MFASetupOnly) {
		_ = s.store.RevokeSessionByTokenHash(ctx, sum[:])
		return nil, nil, ErrSessionExpired
	}

	sess.LastSeenAt = now
	_ = s.store.TouchSession(ctx, sum[:], now)
	return cloneSession(sess), cloneAdmin(adm), nil
}

// UpdateAdminRole changes targetAdminID's role/tenants and immediately bumps
// session_version so every existing session dies at once.
// Only Owner or MSP Admin can perform this action.
func (s *Service) UpdateAdminRole(ctx context.Context, actorID, targetAdminID string, newRole Role, newTenantIDs []string) error {
	actor, err := s.store.GetAdminByID(ctx, actorID)
	if err != nil || actor.Disabled || !actor.IsMSPAdmin() {
		return ErrForbidden
	}
	target, err := s.store.GetAdminByID(ctx, targetAdminID)
	if err != nil {
		return ErrAdminNotFound
	}
	if target.Role == RoleOwner || newRole == RoleOwner {
		return ErrForbidden
	}
	if err := s.store.UpdateAdminRole(ctx, targetAdminID, newRole, newTenantIDs); err != nil {
		return err
	}
	s.emitAudit(ctx, AuditEvent{
		Action: "auth.role_changed", Outcome: "success", ActorID: actorID, TargetID: targetAdminID,
	})
	return nil
}

// DisableAdmin suspends targetAdminID and increments session_version so every
// active session terminates immediately.
// Only Owner or MSP Admin can perform this action.
func (s *Service) DisableAdmin(ctx context.Context, actorID, targetAdminID string) error {
	actor, err := s.store.GetAdminByID(ctx, actorID)
	if err != nil || actor.Disabled || !actor.IsMSPAdmin() {
		return ErrForbidden
	}
	target, err := s.store.GetAdminByID(ctx, targetAdminID)
	if err != nil {
		return ErrAdminNotFound
	}
	if target.Role == RoleOwner {
		return ErrForbidden
	}
	if err := s.store.DisableAdmin(ctx, targetAdminID, s.now().UTC()); err != nil {
		return err
	}
	s.emitAudit(ctx, AuditEvent{
		Action: "auth.admin_disabled", Outcome: "success", ActorID: actorID, TargetID: targetAdminID,
	})
	return nil
}

// ResetAdminMFA lets an Owner or MSP Admin reset a non-owner admin's MFA,
// killing active sessions and forcing passkey re-enrollment (ADR-032 A.5).
// Client Admins can reset MFA for admins on their assigned Clients.
func (s *Service) ResetAdminMFA(ctx context.Context, actorID, targetAdminID string) error {
	actor, err := s.store.GetAdminByID(ctx, actorID)
	if err != nil || actor.Disabled {
		return ErrForbidden
	}
	target, err := s.store.GetAdminByID(ctx, targetAdminID)
	if err != nil {
		return ErrAdminNotFound
	}
	if target.Role == RoleOwner {
		return ErrForbidden
	}
	if !actor.IsMSPAdmin() {
		if actor.Role != RoleClientAdmin || len(target.TenantIDs) == 0 {
			return ErrForbidden
		}
		for _, tid := range target.TenantIDs {
			if !actor.CanAccessTenant(tid) {
				return ErrForbidden
			}
		}
	}
	if err := s.store.ResetAdminMFA(ctx, targetAdminID); err != nil {
		return err
	}
	s.emitAudit(ctx, AuditEvent{
		Action: "auth.mfa_reset", Outcome: "success", ActorID: actorID, TargetID: targetAdminID,
	})
	return nil
}

// RecoverOwnerWithCode allows the Owner to recover access using 1 single-use
// 128-bit offline recovery code printed at setup (never by email alone),
// verifying the new WebAuthn passkey registration via approval.VerifyRegistration
// and bumping session_version (ADR-032 A.5, T-092).
func (s *Service) RecoverOwnerWithCode(ctx context.Context, challengeID, email, code, sourceIP string, reg approval.Registration) (*Admin, error) {
	mail := normalizeEmail(email)
	if err := s.limiter.CheckIP(sourceIP); err != nil {
		return nil, ErrRateLimited
	}
	canonical, ok := normalizeRecoveryCode(code)
	if !ok {
		s.limiter.RecordFailure(mail, sourceIP)
		return nil, ErrRecoveryInvalid
	}
	pepperedHash := s.hashRecoveryCode(canonical)
	legacyHash := sha256.Sum256([]byte(canonical))

	now := s.now().UTC()
	challenge, err := s.consumeChallenge(challengeID, mail, purposeRegister, now)
	if err != nil {
		s.limiter.RecordFailure(mail, sourceIP)
		return nil, ErrInvalidChallenge
	}

	adm, err := s.store.GetAdminByEmail(ctx, mail)
	if err != nil || adm.Role != RoleOwner || adm.Disabled {
		s.limiter.RecordFailure(mail, sourceIP)
		return nil, ErrRecoveryInvalid
	}

	newPasskey, _, err := s.verifyRegistration(reg, adm.ID, challenge)
	if err != nil {
		s.limiter.RecordFailure(mail, sourceIP)
		return nil, fmt.Errorf("%w: %v", ErrPasskeyRequired, err)
	}

	updated, err := s.store.ConsumeRecoveryCodeAndAddPasskey(ctx, adm.ID, pepperedHash, newPasskey, now)
	if err != nil && len(s.recoveryPepper) > 0 {
		updated, err = s.store.ConsumeRecoveryCodeAndAddPasskey(ctx, adm.ID, legacyHash[:], newPasskey, now)
	}
	if err != nil {
		s.limiter.RecordFailure(mail, sourceIP)
		s.emitAudit(ctx, AuditEvent{Action: "auth.owner_recovery", Outcome: "failure", ActorID: adm.ID, Email: mail, SourceIP: sourceIP})
		return nil, ErrRecoveryInvalid
	}
	s.emitAudit(ctx, AuditEvent{Action: "auth.owner_recovery", Outcome: "success", ActorID: adm.ID, Email: mail, SourceIP: sourceIP})
	return cloneAdmin(updated), nil
}

// ListSessions returns all non-revoked, non-expired sessions for adminID.
func (s *Service) ListSessions(adminID string) []*Session {
	return s.ListSessionsContext(context.Background(), adminID)
}

// ListSessionsContext returns all non-revoked, non-expired sessions for adminID.
func (s *Service) ListSessionsContext(ctx context.Context, adminID string) []*Session {
	adm, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil {
		return nil
	}
	sessions, err := s.store.ListActiveSessions(ctx, adminID, adm.SessionVersion, s.now().UTC(), MaxSessionIdle)
	if err != nil {
		return nil
	}
	out := make([]*Session, 0, len(sessions))
	for _, sess := range sessions {
		out = append(out, cloneSession(sess))
	}
	return out
}

// RevokeSession ends 1 specific session belonging to adminID.
func (s *Service) RevokeSession(ctx context.Context, adminID, sessionID string) error {
	if err := s.store.RevokeSessionByID(ctx, adminID, sessionID); err != nil {
		return err
	}
	s.emitAudit(ctx, AuditEvent{Action: "auth.session_revoked", Outcome: "success", ActorID: adminID, TargetID: sessionID})
	return nil
}

// RevokeAllSessions bumps adminID's session_version so every active session
// terminates at once.
func (s *Service) RevokeAllSessions(ctx context.Context, adminID string) error {
	if err := s.store.BumpSessionVersion(ctx, adminID); err != nil {
		return err
	}
	s.emitAudit(ctx, AuditEvent{Action: "auth.sessions_revoked_all", Outcome: "success", ActorID: adminID})
	return nil
}

func (s *Service) pruneChallengesLocked(now time.Time) {
	for id, ch := range s.challenges {
		if now.After(ch.expiresAt) {
			delete(s.challenges, id)
		}
	}
}

func (s *Service) emitAudit(ctx context.Context, ev AuditEvent) {
	if s.audit == nil {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = s.now().UTC()
	}
	s.audit.RecordAuthEvent(ctx, ev)
}

func canInvite(inviter *Admin, targetRole Role, targetTenants []string) bool {
	if inviter.IsMSPAdmin() {
		return true
	}
	// Client Admins may only invite client_admin or viewer strictly within Clients
	// where the inviter holds client_admin.
	if (targetRole != RoleClientAdmin && targetRole != RoleViewer) || len(targetTenants) == 0 {
		return false
	}
	for _, tid := range targetTenants {
		r, ok := inviter.RoleForTenant(tid)
		if !ok || r != RoleClientAdmin {
			return false
		}
	}
	return true
}

func findPasskey(keys []approval.Key, credID []byte) (approval.Key, bool) {
	for _, k := range keys {
		if bytes.Equal(k.CredentialID, credID) {
			return k, true
		}
	}
	return approval.Key{}, false
}

func normalizeEmail(email string) string {
	m := strings.ToLower(strings.TrimSpace(email))
	if m == "" || len(m) > 254 || !strings.Contains(m, "@") {
		return ""
	}
	return m
}

func randomUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func randomTokenAndHash(numBytes int) (string, []byte, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	tok := base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(tok))
	return tok, sum[:], nil
}

func generateRecoveryCodes(count int) ([]string, [][]byte, error) {
	codes := make([]string, 0, count)
	hashes := make([][]byte, 0, count)
	for i := 0; i < count; i++ {
		raw := make([]byte, RecoveryCodeEntropyBytes)
		if _, err := rand.Read(raw); err != nil {
			return nil, nil, err
		}
		enc := recoveryBase32.EncodeToString(raw)
		formatted := fmt.Sprintf("%s-%s-%s-%s-%s",
			enc[0:5], enc[5:10], enc[10:15], enc[15:20], enc[20:26])
		sum := sha256.Sum256([]byte(enc))
		codes = append(codes, formatted)
		hashes = append(hashes, sum[:])
	}
	return codes, hashes, nil
}

func normalizeRecoveryCode(code string) (string, bool) {
	cleaned := strings.ToUpper(strings.TrimSpace(code))
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	if cleaned == "" {
		return "", false
	}
	raw, err := recoveryBase32.DecodeString(cleaned)
	if err != nil || len(raw) < RecoveryCodeEntropyBytes {
		return "", false
	}
	return cleaned, true
}

func cloneAdmin(a *Admin) *Admin {
	cp := *a
	cp.TenantIDs = append([]string(nil), a.TenantIDs...)
	if a.TenantRoles != nil {
		cp.TenantRoles = make(map[string]Role, len(a.TenantRoles))
		for k, v := range a.TenantRoles {
			cp.TenantRoles[k] = v
		}
	}
	cp.Passkeys = append([]approval.Key(nil), a.Passkeys...)
	cp.PasswordHash = ""
	cp.OIDCSubjectKey = ""
	cp.TOTPSecretEnc = nil
	cp.TOTPLastStep = 0
	cp.RecoveryCodeHashes = nil
	return &cp
}

// BeginTOTPEnrollment generates a fresh 160-bit TOTP secret for adminID and
// returns its Base32 secret and otpauth:// URI for authenticator app setup.
func (s *Service) BeginTOTPEnrollment(ctx context.Context, adminID, issuer string) (secretB32 string, otpauthURI string, err error) {
	if s.sealTOTP == nil || s.openTOTP == nil {
		return "", "", errors.New("auth: TOTP master key sealing is not configured")
	}
	adm, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil || adm.Disabled {
		return "", "", ErrForbidden
	}
	raw, b32, err := GenerateTOTPSecret()
	if err != nil {
		return "", "", err
	}
	now := s.now().UTC()
	s.chMu.Lock()
	// Enforce max map size
	if len(s.pendingTOTPs) >= maxPendingTOTPs {
		oldest := ""
		oldestTime := now
		for id, p := range s.pendingTOTPs {
			if p.expiresAt.Before(oldestTime) {
				oldest = id
				oldestTime = p.expiresAt
			}
		}
		if oldest == "" {
			for id := range s.pendingTOTPs {
				oldest = id
				break
			}
		}
		delete(s.pendingTOTPs, oldest)
	}
	s.pendingTOTPs[adminID] = &pendingTOTP{
		adminID:   adminID,
		secret:    raw,
		expiresAt: now.Add(ChallengeTTL),
	}
	s.chMu.Unlock()
	return b32, BuildOTPAuthURI(issuer, adm.Email, raw), nil
}

// ConfirmTOTPEnrollment verifies the first 6-digit code from the authenticator app,
// seals the TOTP secret under AES-256-GCM with AAD = TOTPAAD(adminID, 1), and
// persists it with the matched step so the enrollment code cannot be replayed.
func (s *Service) ConfirmTOTPEnrollment(ctx context.Context, adminID, code string) error {
	if s.sealTOTP == nil || s.openTOTP == nil {
		return errors.New("auth: TOTP master key sealing is not configured")
	}
	now := s.now().UTC()
	s.chMu.Lock()
	pend, ok := s.pendingTOTPs[adminID]
	s.chMu.Unlock()
	if !ok || now.After(pend.expiresAt) {
		return ErrInvalidChallenge
	}
	step, valid := VerifyTOTPCode(pend.secret, code, now, 0)
	if !valid {
		return ErrTOTPInvalid
	}
	sealed, err := s.sealTOTP(TOTPAAD(adminID, TOTPCiphertextVersion1), pend.secret)
	if err != nil {
		return fmt.Errorf("auth: seal TOTP secret: %w", err)
	}
	tagged := TagTOTPCiphertext(TOTPCiphertextVersion1, sealed)
	if err := s.store.SetAdminTOTP(ctx, adminID, tagged, step); err != nil {
		return err
	}
	s.chMu.Lock()
	delete(s.pendingTOTPs, adminID)
	s.chMu.Unlock()
	s.emitAudit(ctx, AuditEvent{Action: "auth.totp_enrolled", Outcome: "success", ActorID: adminID})
	return nil
}

func (s *Service) openAdminTOTPSecret(adminID string, stored []byte) ([]byte, error) {
	if s.openTOTP == nil {
		return nil, errors.New("auth: TOTP master key sealing is not configured")
	}
	ver, sealed, _, err := ParseTOTPCiphertext(stored)
	if err != nil {
		return nil, err
	}
	if ver != TOTPCiphertextVersion1 {
		return nil, ErrTOTPInvalid
	}
	return s.openTOTP(TOTPAAD(adminID, ver), sealed)
}

// DeleteSessionCookie deletes an old session row by its raw cookie token when
// rotating sessions on login, MFA enrollment, or OIDC callback.
func (s *Service) DeleteSessionCookie(ctx context.Context, rawCookie string) {
	rawCookie = strings.TrimSpace(rawCookie)
	if rawCookie == "" {
		return
	}
	sum := sha256.Sum256([]byte(rawCookie))
	_ = s.store.DeleteSessionByTokenHash(ctx, sum[:])
}

// RotateSession deletes any prior session row (by oldSessionID and/or oldCookieToken)
// and issues a brand-new server-side session row and opaque cookie token.
func (s *Service) RotateSession(ctx context.Context, adminID, oldSessionID, oldCookieToken, sourceIP string, mfaSetupOnly bool) (string, *Session, error) {
	if oldSessionID != "" {
		_ = s.store.DeleteSessionByID(ctx, adminID, oldSessionID)
	}
	if oldCookieToken != "" {
		s.DeleteSessionCookie(ctx, oldCookieToken)
	}
	adm, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil || adm.Disabled {
		return "", nil, ErrInvalidCredentials
	}
	rawCookie, cookieHash, err := randomTokenAndHash(32)
	if err != nil {
		return "", nil, err
	}
	csrfSecret := make([]byte, 32)
	if _, err := rand.Read(csrfSecret); err != nil {
		return "", nil, err
	}
	sessID, err := randomUUID()
	if err != nil {
		return "", nil, err
	}
	now := s.now().UTC()
	sess := &Session{
		ID:             sessID,
		TokenHash:      cookieHash,
		AdminID:        adm.ID,
		SessionVersion: adm.SessionVersion,
		CSRFSecret:     csrfSecret,
		CreatedAt:      now,
		LastSeenAt:     now,
		ExpiresAt:      now.Add(MaxSessionLifetime),
		SourceIP:       sourceIP,
		MFASetupOnly:   mfaSetupOnly,
	}
	if err := s.store.CreateSession(ctx, sess, adm.SessionVersion); err != nil {
		return "", nil, ErrInvalidCredentials
	}
	s.emitAudit(ctx, AuditEvent{
		Action: "auth.session_rotated", Outcome: "success", ActorID: adm.ID, TargetID: sessID, SourceIP: sourceIP,
	})
	return rawCookie, cloneSession(sess), nil
}

// ConfirmTOTPEnrollmentAndRotateSession verifies the authenticator code, seals
// the TOTP secret, deletes the prior (including mfa_setup_only) session row,
// and mints a brand-new full-privilege session row and __Host- cookie.
func (s *Service) ConfirmTOTPEnrollmentAndRotateSession(ctx context.Context, adminID, oldSessionID, oldCookieToken, code, sourceIP string) (string, *Session, error) {
	if err := s.ConfirmTOTPEnrollment(ctx, adminID, code); err != nil {
		return "", nil, err
	}
	return s.RotateSession(ctx, adminID, oldSessionID, oldCookieToken, sourceIP, false)
}

// CompleteOIDCLogin issues a brand-new session row on a verified OIDC callback
// and deletes any pre-existing session row (prevents session fixation).
func (s *Service) CompleteOIDCLogin(ctx context.Context, adminID, oldCookieToken, sourceIP string) (string, *Session, error) {
	adm, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil || adm.Disabled {
		return "", nil, ErrInvalidCredentials
	}
	return s.RotateSession(ctx, adm.ID, "", oldCookieToken, sourceIP, adm.MustReenrolMFA)
}

// dummyArgon2Hash is verified whenever an email is unknown, disabled, or lacks
// a password so every failed password-TOTP login pays the same Argon2id cost
// (eliminates timing-based account enumeration).
var dummyArgon2Hash = mustDummyArgon2Hash()

func mustDummyArgon2Hash() string {
	h, err := ValidateAndHashPassword("Ruru-Timing-Equalizer-Dummy-Password-01!", nil)
	if err != nil {
		return "$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	}
	return h
}

// CompletePasswordTOTPLogin authenticates an admin with Argon2id password + RFC 6238
// TOTP code, enforcing constant-cost failure timing, post-password MFA state
// checks, and monotonic step replay protection.
func (s *Service) CompletePasswordTOTPLogin(ctx context.Context, email, password, totpCode, sourceIP string) (string, *Session, error) {
	if s.openTOTP == nil {
		return "", nil, errors.New("auth: TOTP master key sealing is not configured")
	}
	mail := normalizeEmail(email)
	if err := s.limiter.Check(mail, sourceIP); err != nil {
		s.emitAudit(ctx, AuditEvent{Action: "auth.totp_login", Outcome: "rate_limited", Email: mail, SourceIP: sourceIP})
		return "", nil, ErrRateLimited
	}
	adm, err := s.store.GetAdminByEmail(ctx, mail)
	if err != nil || adm.Disabled || adm.PasswordHash == "" {
		// Always pay the same Argon2id verification cost to prevent timing enumeration.
		_, _ = VerifyPassword(password, dummyArgon2Hash)
		s.limiter.RecordFailure(mail, sourceIP)
		s.emitAudit(ctx, AuditEvent{Action: "auth.totp_login", Outcome: "failure", Email: mail, SourceIP: sourceIP, Detail: "invalid_account_or_password"})
		return "", nil, ErrInvalidCredentials
	}
	// Verify password BEFORE checking MustReenrolMFA or TOTP status so an attacker
	// cannot probe MFA reset state without knowing the account password.
	// Defer pepper rehash until TOTP MFA also succeeds (B-011).
	matched, needsPasswordRehash, err := s.verifyAdminPassword(adm, password)
	if err != nil || !matched {
		s.limiter.RecordFailure(mail, sourceIP)
		s.emitAudit(ctx, AuditEvent{Action: "auth.totp_login", Outcome: "failure", ActorID: adm.ID, Email: mail, SourceIP: sourceIP, Detail: "bad_password"})
		return "", nil, ErrInvalidCredentials
	}
	if adm.MustReenrolMFA {
		s.emitAudit(ctx, AuditEvent{Action: "auth.totp_login", Outcome: "failure", ActorID: adm.ID, Email: mail, SourceIP: sourceIP, Detail: "must_reenrol_mfa"})
		return "", nil, ErrMustReenrolMFA
	}
	if !adm.TOTPEnabled || len(adm.TOTPSecretEnc) == 0 {
		s.limiter.RecordFailure(mail, sourceIP)
		s.emitAudit(ctx, AuditEvent{Action: "auth.totp_login", Outcome: "failure", ActorID: adm.ID, Email: mail, SourceIP: sourceIP, Detail: "totp_not_enrolled"})
		return "", nil, ErrInvalidCredentials
	}
	secret, err := s.openAdminTOTPSecret(adm.ID, adm.TOTPSecretEnc)
	if err != nil {
		s.limiter.RecordFailure(mail, sourceIP)
		s.emitAudit(ctx, AuditEvent{Action: "auth.totp_login", Outcome: "failure", ActorID: adm.ID, Email: mail, SourceIP: sourceIP, Detail: "totp_unseal_failed"})
		return "", nil, ErrTOTPInvalid
	}
	now := s.now().UTC()
	step, ok := VerifyTOTPCode(secret, totpCode, now, adm.TOTPLastStep)
	if !ok {
		s.limiter.RecordFailure(mail, sourceIP)
		s.emitAudit(ctx, AuditEvent{Action: "auth.totp_login", Outcome: "failure", ActorID: adm.ID, Email: mail, SourceIP: sourceIP, Detail: "bad_or_replayed_totp"})
		return "", nil, ErrTOTPInvalid
	}
	if err := s.store.AdvanceTOTPStepAtomic(ctx, adm.ID, step); err != nil {
		s.limiter.RecordFailure(mail, sourceIP)
		s.emitAudit(ctx, AuditEvent{Action: "auth.totp_login", Outcome: "failure", ActorID: adm.ID, Email: mail, SourceIP: sourceIP, Detail: "totp_replay_race"})
		return "", nil, ErrTOTPInvalid
	}
	if needsPasswordRehash {
		s.upgradeAdminPasswordHash(ctx, adm, password)
	}

	rawCookie, cookieHash, err := randomTokenAndHash(32)
	if err != nil {
		return "", nil, err
	}
	csrfSecret := make([]byte, 32)
	if _, err := rand.Read(csrfSecret); err != nil {
		return "", nil, err
	}
	sessID, err := randomUUID()
	if err != nil {
		return "", nil, err
	}
	sess := &Session{
		ID:             sessID,
		TokenHash:      cookieHash,
		AdminID:        adm.ID,
		SessionVersion: adm.SessionVersion,
		CSRFSecret:     csrfSecret,
		CreatedAt:      now,
		LastSeenAt:     now,
		ExpiresAt:      now.Add(MaxSessionLifetime),
		SourceIP:       sourceIP,
	}
	if err := s.store.CreateSession(ctx, sess, adm.SessionVersion); err != nil {
		return "", nil, ErrInvalidCredentials
	}
	s.limiter.ResetAccount(mail)
	s.emitAudit(ctx, AuditEvent{Action: "auth.totp_login", Outcome: "success", ActorID: adm.ID, Email: mail, SourceIP: sourceIP})
	return rawCookie, cloneSession(sess), nil
}

// BeginActionStepUp mints a 60-second single-use WebAuthn step-up challenge bound
// cryptographically to (nonce, sessionID, actionType, canonicalTargetHash).
func (s *Service) BeginActionStepUp(_ context.Context, adminID, sessionID, actionType, canonicalTarget string) (stepUpID string, challenge []byte, err error) {
	if strings.TrimSpace(actionType) == "" || strings.TrimSpace(canonicalTarget) == "" || sessionID == "" {
		return "", nil, ErrStepUpMismatch
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return "", nil, err
	}
	id, err := randomUUID()
	if err != nil {
		return "", nil, err
	}
	ch := DeriveActionStepUpChallenge(nonce, sessionID, actionType, canonicalTarget)
	now := s.now().UTC()

	s.chMu.Lock()
	defer s.chMu.Unlock()
	for k, v := range s.stepUps {
		if now.After(v.expiresAt) {
			delete(s.stepUps, k)
		}
	}
	// Enforce max map size
	if len(s.stepUps) >= maxStepUps {
		oldest := ""
		oldestTime := now
		for id, su := range s.stepUps {
			if su.expiresAt.Before(oldestTime) {
				oldest = id
				oldestTime = su.expiresAt
			}
		}
		if oldest == "" {
			for id := range s.stepUps {
				oldest = id
				break
			}
		}
		delete(s.stepUps, oldest)
	}
	s.stepUps[id] = &pendingStepUp{
		id:              id,
		adminID:         adminID,
		sessionID:       sessionID,
		actionType:      strings.TrimSpace(actionType),
		canonicalTarget: strings.TrimSpace(canonicalTarget),
		nonce:           nonce,
		challenge:       ch,
		expiresAt:       now.Add(ActionStepUpTTL),
	}
	return id, append([]byte(nil), ch...), nil
}

// VerifyActionStepUp consumes stepUpID once and verifies the WebAuthn assertion
// against the exact (adminID, sessionID, actionType, canonicalTarget) binding.
func (s *Service) VerifyActionStepUp(ctx context.Context, stepUpID, adminID, sessionID, actionType, canonicalTarget string, assertion approval.Assertion) error {
	now := s.now().UTC()
	s.chMu.Lock()
	st, ok := s.stepUps[stepUpID]
	delete(s.stepUps, stepUpID) // single-use even on mismatch
	s.chMu.Unlock()

	if !ok || now.After(st.expiresAt) {
		return ErrInvalidChallenge
	}
	if st.adminID != adminID || st.sessionID != sessionID ||
		st.actionType != strings.TrimSpace(actionType) ||
		st.canonicalTarget != strings.TrimSpace(canonicalTarget) {
		return ErrStepUpMismatch
	}
	expectedCh := DeriveActionStepUpChallenge(st.nonce, sessionID, actionType, canonicalTarget)
	if !bytes.Equal(expectedCh, st.challenge) {
		return ErrStepUpMismatch
	}
	adm, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil || adm.Disabled {
		return ErrForbidden
	}
	key, found := findPasskey(adm.Passkeys, assertion.CredentialID)
	if !found {
		return ErrPasskeyRequired
	}
	if _, err := s.VerifyAssertion(assertion, key, expectedCh); err != nil {
		return fmt.Errorf("%w: %v", ErrPasskeyRequired, err)
	}
	s.emitAudit(ctx, AuditEvent{
		Action:   "auth.stepup_verified",
		Outcome:  "success",
		ActorID:  adminID,
		TargetID: canonicalTarget,
		Detail:   actionType,
	})
	return nil
}

// VerifyHomeCustomerActionStepUp verifies a single-use passkey step-up for a
// Home customer (residential family) session. target is the canonical server
// side step-up target struct; it is marshalled inside this method so callers
// cannot supply a forged target hash. passkeys are the Home customer's stored
// WebAuthn credentials for the session's tenant (looked up by the caller); the
// assertion is verified against them. It reuses the same single-use,
// TTL-bounded challenge store as admin step-up (B-017 pattern).
func (s *Service) VerifyHomeCustomerActionStepUp(ctx context.Context, stepUpID, tenantID, sessionID, actionType string, version int, target any, assertion approval.Assertion, passkeys []approval.Key, email string) error {
	canon, err := MarshalCanonicalStepUpTarget(version, actionType, target)
	if err != nil {
		return ErrStepUpMismatch
	}
	now := s.now().UTC()
	s.chMu.Lock()
	st, ok := s.stepUps[stepUpID]
	delete(s.stepUps, stepUpID) // single-use even on mismatch
	s.chMu.Unlock()

	if !ok || now.After(st.expiresAt) {
		return ErrInvalidChallenge
	}
	if st.adminID != tenantID || st.sessionID != sessionID ||
		st.actionType != strings.TrimSpace(actionType) ||
		st.canonicalTarget != strings.TrimSpace(canon) {
		return ErrStepUpMismatch
	}
	expectedCh := DeriveActionStepUpChallenge(st.nonce, sessionID, actionType, canon)
	if !bytes.Equal(expectedCh, st.challenge) {
		return ErrStepUpMismatch
	}
	key, found := findPasskey(passkeys, assertion.CredentialID)
	if !found {
		return ErrPasskeyRequired
	}
	if _, err := s.VerifyAssertion(assertion, key, expectedCh); err != nil {
		return fmt.Errorf("%w: %v", ErrPasskeyRequired, err)
	}
	s.emitAudit(ctx, AuditEvent{
		Action:   "auth.home_customer_stepup_verified",
		Outcome:  "success",
		ActorID:  tenantID,
		TargetID: canon,
		Email:    email,
		Detail:   actionType,
	})
	return nil
}

// ResetMFACLI performs local break-glass MFA reset from the server host CLI
// (`ruru-server auth reset-mfa --email ...`): deletes passkeys, TOTP, and recovery
// codes, rotates session_version (immediately killing all existing cookies), sets
// must_reenrol_mfa=true, and records an audit event with the OS user.
func (s *Service) ResetMFACLI(ctx context.Context, email, osUser string) error {
	mail := normalizeEmail(email)
	if mail == "" {
		return ErrAdminNotFound
	}
	adm, err := s.store.GetAdminByEmail(ctx, mail)
	if err != nil {
		return err
	}
	if err := s.store.ResetAdminMFA(ctx, adm.ID); err != nil {
		return err
	}
	s.emitAudit(ctx, AuditEvent{
		Action:   "auth.cli_reset_mfa",
		Outcome:  "success",
		TargetID: adm.ID,
		Email:    mail,
		Detail:   "os_user=" + strings.TrimSpace(osUser),
	})
	return nil
}

func cloneInvite(inv *Invite) *Invite {
	cp := *inv
	cp.TenantIDs = append([]string(nil), inv.TenantIDs...)
	cp.TokenHash = nil
	return &cp
}

func cloneSession(s *Session) *Session {
	cp := *s
	cp.TokenHash = nil
	cp.CSRFSecret = append([]byte(nil), s.CSRFSecret...)
	return &cp
}

// PasswordPepper returns a copy of the password pepper for use in password hashing.
func (s *Service) PasswordPepper() []byte {
	if s.passwordPepper == nil {
		return nil
	}
	return append([]byte(nil), s.passwordPepper...)
}

// BreachedChecker returns the breached password checker.
func (s *Service) BreachedChecker() *BreachedPasswordChecker {
	return s.breached
}

// HomeCustomerAuthStore defines the store interface for Home customer authentication.
// This is implemented by the main api.PgStore.
type HomeCustomerAuthStore interface {
	GetHomeCustomerAuth(ctx context.Context, tenantID string) (HomeCustomerAuth, error)
	CreateHomeCustomerAuth(ctx context.Context, auth HomeCustomerAuth) error
	UpdateHomeCustomerAuth(ctx context.Context, auth HomeCustomerAuth) error
	CreateHomeCustomerSession(ctx context.Context, sess HomeCustomerSession) error
	GetHomeCustomerSessionByTokenHash(ctx context.Context, tokenHash []byte) (HomeCustomerSession, error)
	TouchHomeCustomerSession(ctx context.Context, tokenHash []byte, now time.Time) error
	RevokeHomeCustomerSession(ctx context.Context, tokenHash []byte) error
	RevokeAllHomeCustomerSessions(ctx context.Context, tenantID string) error
	CheckHomeCustomerRateLimit(ctx context.Context, email, sourceIP string) error
	RecordHomeCustomerFailure(email, sourceIP string)
	ResetHomeCustomerRateLimit(email string)
	VerifyHomeCustomerPassword(auth HomeCustomerAuth, password string) (matched bool, needsRehash bool, err error)
	OpenTOTPSecret(tenantID string, sealed []byte) ([]byte, error)
	ConsumeHomeCustomerChallenge(challengeID, email string, now time.Time) ([]byte, error)
	// Home customer passkey registration
	BeginHomeCustomerPasskeyRegistration(ctx context.Context, email, sourceIP string) (string, []byte, error)
	ConsumeHomeCustomerRegistrationChallenge(challengeID, email string, now time.Time) ([]byte, error)
	VerifyHomeCustomerPasskeyRegistration(reg approval.Registration, tenantID string, challenge []byte) (approval.Key, error)
	// Home customer TOTP crypto helpers (database operations handled by caller)
	GenerateTOTPSecretForHomeCustomer(ctx context.Context, email, issuer string) (secretB32, otpauthURI string, rawSecret []byte, err error)
	VerifyAndSealHomeCustomerTOTP(email, code string, rawSecret []byte) (sealedSecret []byte, step int, err error)
}

// HomeCustomerAuth stores authentication credentials for a Home edition tenant.
type HomeCustomerAuth struct {
	TenantID       string
	Email          string
	PasswordHash   string
	Passkeys       []approval.Key
	TOTPSecretEnc  []byte
	TOTPLastStep   int
	SessionVersion int
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// HomeCustomerSession represents a server-side session for a Home customer.
type HomeCustomerSession struct {
	ID              string
	TenantID        string
	TokenHash       []byte
	CSRFSecret      []byte
	CreatedAt       time.Time
	LastSeenAt      time.Time
	ExpiresAt       time.Time
	FreshWebAuthnAt time.Time
	SourceIP        netip.Addr
	Revoked         bool
}

// CheckHomeCustomerRateLimit checks if a login attempt is allowed for a Home customer.
func (s *Service) CheckHomeCustomerRateLimit(ctx context.Context, email, sourceIP string) error {
	return s.limiter.Check(email, sourceIP)
}

// RecordHomeCustomerFailure records a failed login attempt for a Home customer.
func (s *Service) RecordHomeCustomerFailure(email, sourceIP string) {
	s.limiter.RecordFailure(email, sourceIP)
}

// ResetHomeCustomerRateLimit resets the rate limit for a Home customer email.
func (s *Service) ResetHomeCustomerRateLimit(email string) {
	s.limiter.ResetAccount(email)
}

// VerifyHomeCustomerPassword verifies a Home customer's Argon2id password with pepper.
func (s *Service) VerifyHomeCustomerPassword(auth HomeCustomerAuth, password string) (bool, bool, error) {
	return s.verifyAdminPassword(&Admin{PasswordHash: auth.PasswordHash}, password)
}

// OpenTOTPSecret decrypts a Home customer's TOTP secret.
func (s *Service) OpenTOTPSecret(tenantID string, sealed []byte) ([]byte, error) {
	if s.openTOTP == nil {
		return nil, errors.New("auth: TOTP master key sealing is not configured")
	}
	ver, cipherBytes, _, err := ParseTOTPCiphertext(sealed)
	if err != nil {
		return nil, err
	}
	if ver != TOTPCiphertextVersion1 {
		return nil, ErrTOTPInvalid
	}
	return s.openTOTP(TOTPAAD(tenantID, ver), cipherBytes)
}

// ConsumeHomeCustomerChallenge consumes a single-use challenge for Home customer login.
func (s *Service) ConsumeHomeCustomerChallenge(challengeID, email string, now time.Time) ([]byte, error) {
	s.chMu.Lock()
	defer s.chMu.Unlock()
	ch, ok := s.challenges[challengeID]
	if !ok || now.After(ch.expiresAt) || ch.email != email || ch.purpose != purposeLogin {
		return nil, ErrInvalidChallenge
	}
	delete(s.challenges, challengeID)
	return ch.challenge, nil
}

// BeginHomeCustomerPasskeyRegistration issues a single-use WebAuthn registration
// challenge for a Home customer bound to email with a 5-minute TTL.
func (s *Service) BeginHomeCustomerPasskeyRegistration(ctx context.Context, email, sourceIP string) (string, []byte, error) {
	mail := normalizeEmail(email)
	if mail == "" {
		return "", nil, errors.New("auth: valid email required")
	}
	if err := s.limiter.CheckIP(sourceIP); err != nil {
		s.emitAudit(ctx, AuditEvent{Action: "auth.home_register_begin", Outcome: "rate_limited", Email: mail, SourceIP: sourceIP})
		return "", nil, ErrRateLimited
	}
	return s.mintChallenge(mail, purposeRegister)
}

// ConsumeHomeCustomerRegistrationChallenge consumes a single-use challenge for Home customer passkey registration.
func (s *Service) ConsumeHomeCustomerRegistrationChallenge(challengeID, email string, now time.Time) ([]byte, error) {
	s.chMu.Lock()
	defer s.chMu.Unlock()
	ch, ok := s.challenges[challengeID]
	if !ok || now.After(ch.expiresAt) || ch.email != email || ch.purpose != purposeRegister {
		return nil, ErrInvalidChallenge
	}
	delete(s.challenges, challengeID)
	return ch.challenge, nil
}

// VerifyHomeCustomerPasskeyRegistration validates a WebAuthn registration for a Home customer
// against the configured exact RelyingParty list.
func (s *Service) VerifyHomeCustomerPasskeyRegistration(reg approval.Registration, tenantID string, challenge []byte) (approval.Key, error) {
	var lastErr error
	for _, rp := range s.allowedRPs {
		pk, _, err := approval.VerifyRegistration(reg, tenantID, challenge, rp)
		if err == nil {
			return pk, nil
		}
		lastErr = err
	}
	return approval.Key{}, lastErr
}

// GenerateTOTPSecretForHomeCustomer generates a fresh 160-bit TOTP secret for a Home customer
// and returns its Base32 secret, otpauth:// URI, and the raw secret bytes.
// The caller is responsible for storing the raw secret temporarily and passing it to
// VerifyAndSealHomeCustomerTOTP when the user enters their code.
func (s *Service) GenerateTOTPSecretForHomeCustomer(ctx context.Context, tenantID, issuer string) (secretB32, otpauthURI string, rawSecret []byte, err error) {
	if s.sealTOTP == nil || s.openTOTP == nil {
		return "", "", nil, errors.New("auth: TOTP master key sealing is not configured")
	}
	raw, b32, err := GenerateTOTPSecret()
	if err != nil {
		return "", "", nil, err
	}
	now := s.now().UTC()
	s.chMu.Lock()
	// Enforce max map size
	if len(s.pendingTOTPs) >= maxPendingTOTPs {
		oldest := ""
		oldestTime := now
		for id, p := range s.pendingTOTPs {
			if p.expiresAt.Before(oldestTime) {
				oldest = id
				oldestTime = p.expiresAt
			}
		}
		if oldest == "" {
			for id := range s.pendingTOTPs {
				oldest = id
				break
			}
		}
		delete(s.pendingTOTPs, oldest)
	}
	s.pendingTOTPs[tenantID] = &pendingTOTP{
		adminID:   tenantID,
		secret:    raw,
		expiresAt: now.Add(ChallengeTTL),
	}
	s.chMu.Unlock()
	return b32, BuildOTPAuthURI(issuer, tenantID, raw), raw, nil
}

// VerifyAndSealHomeCustomerTOTP verifies a TOTP code against a previously generated raw secret
// stored in the pending TOTP map, and returns the sealed secret (tagged ciphertext) and the matched step.
// The secret is sealed with AAD = TOTPAAD(tenantID, 1).
// The caller is responsible for storing the sealed secret in the tenant record.
func (s *Service) VerifyAndSealHomeCustomerTOTP(tenantID, code string) (sealedSecret []byte, step int, err error) {
	if s.sealTOTP == nil || s.openTOTP == nil {
		return nil, 0, errors.New("auth: TOTP master key sealing is not configured")
	}
	now := s.now().UTC()
	s.chMu.Lock()
	pend, ok := s.pendingTOTPs[tenantID]
	s.chMu.Unlock()
	if !ok || now.After(pend.expiresAt) {
		return nil, 0, ErrInvalidChallenge
	}
	matchedStep, valid := VerifyTOTPCode(pend.secret, code, now, 0)
	if !valid {
		return nil, 0, ErrTOTPInvalid
	}
	sealed, err := s.sealTOTP(TOTPAAD(tenantID, TOTPCiphertextVersion1), pend.secret)
	if err != nil {
		return nil, 0, fmt.Errorf("auth: seal TOTP secret: %w", err)
	}
	tagged := TagTOTPCiphertext(TOTPCiphertextVersion1, sealed)
	s.chMu.Lock()
	delete(s.pendingTOTPs, tenantID)
	s.chMu.Unlock()
	return tagged, int(matchedStep), nil
}

// HomeCustomerPrincipalFromContext retrieves the Home customer session from context.
func HomeCustomerPrincipalFromContext(ctx context.Context) (*HomeCustomerSession, string, bool) {
	sess, ok1 := ctx.Value(ctxKeyHomeSession).(*HomeCustomerSession)
	if !ok1 || sess == nil {
		return nil, "", false
	}
	tenantID := sess.TenantID
	if tenantID == "" {
		return nil, "", false
	}
	return sess, tenantID, true
}

// ConfigurePwnedChecker atomically updates the live PwnedPasswordChecker used by the service.
// This is called after saving pwned password settings to the database.
func (s *Service) ConfigurePwnedChecker(cfg PwnedPasswordConfig) error {
	if cfg.Mode == "" {
		cfg.Mode = PwnedModeOnline
	}

	var httpClient *http.Client
	if cfg.HTTPClient != nil {
		httpClient = cfg.HTTPClient
	} else {
		safeClient, err := exposure.NewSafeHTTPClient(
			cfg.AllowedIP,
			10,
			5*time.Minute,
			nil,
			false,
		)
		if err != nil {
			return fmt.Errorf("auth: create SSRF-safe HTTP client: %w", err)
		}
		httpClient = safeClient.Client()
	}

	apiBaseURL := cfg.APIBaseURL
	if apiBaseURL == "" {
		apiBaseURL = pwnedPasswordAPI
	}

	checker := &PwnedPasswordChecker{
		mode:       cfg.Mode,
		filterPath: cfg.FilterPath,
		httpClient: httpClient,
		logger:     cfg.Logger,
		apiBaseURL: apiBaseURL,
	}

	if cfg.Mode == PwnedModeOffline {
		if strings.TrimSpace(cfg.FilterPath) == "" {
			return errors.New("auth: offline mode requires filter_path")
		}
	}

	// Validate offline filter path if provided
	if cfg.Mode == PwnedModeOffline && cfg.FilterPath != "" {
		if err := validateOfflineFilterPath(cfg.FilterPath); err != nil {
			return fmt.Errorf("auth: invalid filter_path: %w", err)
		}
	}

	s.pwnedMu.Lock()
	s.pwned = checker
	s.pwnedMu.Unlock()

	return nil
}

// pwnedChecker returns the current PwnedPasswordChecker with read lock.
func (s *Service) pwnedChecker() *PwnedPasswordChecker {
	s.pwnedMu.RLock()
	defer s.pwnedMu.RUnlock()
	return s.pwned
}

// DummyArgon2Hash returns a dummy Argon2id hash for constant-time password verification.
func DummyArgon2Hash() string {
	return dummyArgon2Hash
}

// AuthenticateHomeCustomerSession validates a Home customer session cookie
// and returns the session and tenant ID.
func (s *Service) AuthenticateHomeCustomerSession(ctx context.Context, cookieValue string) (*HomeCustomerSession, string, error) {
	cookieValue = strings.TrimSpace(cookieValue)
	if cookieValue == "" {
		return nil, "", ErrUnauthorized
	}
	tokenHash := sha256.Sum256([]byte(cookieValue))
	sess, err := s.store.GetHomeCustomerSessionByTokenHash(ctx, tokenHash[:])
	if err != nil {
		return nil, "", err
	}
	if sess == nil {
		return nil, "", ErrInvalidCredentials
	}
	now := s.now().UTC()
	if now.After(sess.ExpiresAt) || now.Sub(sess.LastSeenAt) > MaxSessionIdle {
		_ = s.store.RevokeHomeCustomerSession(ctx, tokenHash[:])
		return nil, "", ErrSessionExpired
	}
	if sess.Revoked {
		return nil, "", ErrInvalidCredentials
	}
	// Update last seen
	if err := s.store.TouchHomeCustomerSession(ctx, tokenHash[:], now); err != nil {
		return nil, "", err
	}
	tenantID := sess.TenantID
	if tenantID == "" {
		return nil, "", ErrInvalidCredentials
	}
	return sess, tenantID, nil
}

// Store returns the underlying auth.Store for direct access to auth operations.
func (s *Service) Store() Store {
	return s.store
}

// RandomTokenAndHash generates a random token and its SHA-256 hash.
func RandomTokenAndHash(numBytes int) (string, []byte, error) {
	return randomTokenAndHash(numBytes)
}

// RandomUUID generates a random UUID v4.
func RandomUUID() (string, error) {
	return randomUUID()
}

// AlertRecipientEmails returns the emails of every active admin who can cancel a command on this
// Client: the installation Owner, MSP Admins and the Client Admins of that Client. It is meant for
// server side alerts, so it does not depend on what the signing admin is allowed to see.
func (s *Service) AlertRecipientEmails(ctx context.Context, clientID string) ([]string, error) {
	admins, err := s.store.ListAdmins(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range admins {
		if a == nil || a.Disabled || strings.TrimSpace(a.Email) == "" {
			continue
		}
		if a.Role == RoleOwner || a.Role == RoleMSPAdmin {
			out = append(out, a.Email)
			continue
		}
		if r, ok := a.RoleForTenant(clientID); ok && r == RoleClientAdmin {
			out = append(out, a.Email)
		}
	}
	return out, nil
}
