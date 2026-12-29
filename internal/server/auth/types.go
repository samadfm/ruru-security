// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"context"
	"errors"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
)

// Role defines an admin's authorization scope.
type Role string

// Supported admin roles. Installation-wide roles on Admin.Role are strictly
// owner, msp_admin, technician, msp_read_only, or none; per-Client memberships
// live in Admin.TenantRoles backed by the admin_roles table.
const (
	RoleOwner             Role = "owner"
	RoleMSPAdmin          Role = "msp_admin"
	RoleTechnician        Role = "technician"
	RoleMSPReadOnly       Role = "msp_read_only"
	RoleNone              Role = "none"
	RoleClientAdmin       Role = "client_admin"
	RoleAnalyst           Role = "analyst"
	RoleViewer            Role = "viewer"
	RoleEscalationPartner Role = "escalation_partner"
	RoleClientReadOnly    Role = "client_read_only"
)

// Valid reports whether r is a recognised console role.
func (r Role) Valid() bool {
	switch r {
	case RoleOwner, RoleMSPAdmin, RoleTechnician, RoleMSPReadOnly, RoleClientAdmin, RoleAnalyst, RoleViewer, RoleEscalationPartner, RoleClientReadOnly:
		return true
	default:
		return false
	}
}

// IsClientRole reports whether r is valid for a per-Client membership in admin_roles.
func (r Role) IsClientRole() bool {
	switch r {
	case RoleClientAdmin, RoleAnalyst, RoleViewer, RoleEscalationPartner, RoleClientReadOnly:
		return true
	default:
		return false
	}
}

// IsInstallationRole reports whether r is an installation-wide role (owner, msp_admin, technician, msp_read_only).
func (r Role) IsInstallationRole() bool {
	switch r {
	case RoleOwner, RoleMSPAdmin, RoleTechnician, RoleMSPReadOnly:
		return true
	default:
		return false
	}
}

// Session, invite, challenge, and recovery policy constants (ADR-032 A / W2.d).
const (
	SessionCookieName         = "__Host-ruru_session"
	HomeSessionCookieName     = "__Host-ruru_home_session"
	CSRFHeaderName            = "X-Ruru-CSRF"
	InviteTTL                 = 48 * time.Hour
	ChallengeTTL              = 5 * time.Minute
	MaxSessionLifetime        = 12 * time.Hour
	MaxSessionIdle            = 30 * time.Minute
	DefaultFreshWebAuthnAge   = 5 * time.Minute
	RecoveryCodeCount         = 8
	RecoveryCodeEntropyBytes  = 16 // 128 bits per recovery code
	DefaultAccountMaxFailures = 5
	DefaultIPMaxFailures      = 20
	DefaultRateWindow         = 15 * time.Minute
)

// Sentinel errors returned by auth operations.
var (
	ErrOwnerAlreadyExists        = errors.New("auth: installation owner already exists")
	ErrUnauthorized              = errors.New("auth: authentication required")
	ErrForbidden                 = errors.New("auth: permission denied")
	ErrInvalidCredentials        = errors.New("auth: invalid credentials")
	ErrInvalidInvite             = errors.New("auth: invite token is invalid, expired, or already used")
	ErrInviteAlreadyUsed         = errors.New("auth: invite token already used")
	ErrInvalidChallenge          = errors.New("auth: WebAuthn challenge is invalid, expired, or already used")
	ErrPasswordTooShort          = errors.New("auth: password must be at least 12 characters")
	ErrPasswordTooLong           = errors.New("auth: password exceeds 128 bytes")
	ErrPasswordBreached          = errors.New("auth: password appears on the offline breached password list")
	ErrPasswordPwned             = errors.New("auth: password has appeared in a known data breach")
	ErrPasskeyRequired           = errors.New("auth: at least one WebAuthn passkey is required")
	ErrRateLimited               = errors.New("auth: too many failed authentication attempts")
	ErrSessionExpired            = errors.New("auth: session expired or invalidated")
	ErrCSRFInvalid               = errors.New("auth: invalid or missing CSRF token or origin")
	ErrFreshWebAuthnNeeded       = errors.New("auth: fresh WebAuthn verification required for sensitive action")
	ErrMustReenrolMFA            = errors.New("auth: account requires passkey re-enrollment before sign in")
	ErrRecoveryInvalid           = errors.New("auth: invalid or already used recovery code")
	ErrAdminNotFound             = errors.New("auth: admin not found")
	ErrNotFound                  = errors.New("auth: not found")
	ErrTOTPInvalid               = errors.New("auth: invalid or replayed authenticator code")
	ErrStepUpMismatch            = errors.New("auth: step-up verification does not match action or target")
	ErrInviteScopeMismatch       = errors.New("auth: invite scope does not match identity provider scope")
	ErrFreshAuthRequiredForMerge = errors.New("auth: existing user must provide fresh authentication to claim an invite")
	ErrEmailAlreadyExists        = errors.New("auth: email already exists")
)

// Max in-memory map sizes to prevent unbounded growth.
const (
	maxChallenges     = 4096
	maxPendingTOTPs   = 4096
	maxStepUps        = 4096
	maxPasswordResets = 4096
)

// InviteScope classifies whether an invite grants installation/MSP scope or
// single-Client scope.
type InviteScope string

const (
	// InviteScopeMSP marks an installation/MSP-wide invitation.
	InviteScopeMSP InviteScope = "msp"
	// InviteScopeClient marks a Client-scoped invitation bound to ClientID.
	InviteScopeClient InviteScope = "client"
)

// Admin represents an invited or Owner console administrator.
// Role holds installation-wide authority ONLY (owner, msp_admin, or none).
// Per-Client memberships live in TenantRoles (tenant_id -> role) backed by
// admin_roles so an admin can hold different roles on different Clients.
type Admin struct {
	ID                 string          `json:"id"`
	Email              string          `json:"email"`
	DisplayName        string          `json:"display_name"`
	Role               Role            `json:"role"`
	TenantRoles        map[string]Role `json:"tenant_roles,omitempty"`
	TenantIDs          []string        `json:"tenant_ids,omitempty"`
	OIDCSubjectKey     string          `json:"-"` // Bound (provider|issuer|subject) key
	PasswordHash       string          `json:"-"` // Optional Argon2id PHC string
	Passkeys           []approval.Key  `json:"passkeys"`
	TOTPEnabled        bool            `json:"totp_enabled"`
	TOTPSecretEnc      []byte          `json:"-"` // AES-256-GCM sealed with AAD = TOTPAAD(ID, 1)
	TOTPLastStep       int64           `json:"-"` // Monotonic last accepted 30s step (anti-replay)
	SessionVersion     uint64          `json:"session_version"`
	Disabled           bool            `json:"disabled"`
	MustReenrolMFA     bool            `json:"must_reenrol_mfa"`
	RecoveryCodeHashes [][]byte        `json:"-"` // Single-use SHA-256 hashes (Owner only)
	CreatedAt          time.Time       `json:"created_at"`
}

// IsMSPScope reports whether the admin holds installation/MSP-level authority.
func (a *Admin) IsMSPScope() bool {
	return a.Role == RoleOwner || a.Role == RoleMSPAdmin || a.Role == RoleTechnician || a.Role == RoleMSPReadOnly
}

// IsMSPAdmin reports whether the admin is an installation Owner or MSP Admin
// (the only roles allowed to perform installation-wide admin actions).
func (a *Admin) IsMSPAdmin() bool {
	return a != nil && !a.Disabled && (a.Role == RoleOwner || a.Role == RoleMSPAdmin)
}

// RoleForTenant returns the admin's effective role strictly for tenantID.
// Installation-wide owners/msp_admins hold their installation role on every tenant;
// Technicians and MSPReadOnly need explicit client-scoped roles in TenantRoles;
// Client-scoped users hold ONLY the specific role recorded for tenantID in TenantRoles.
func (a *Admin) RoleForTenant(tenantID string) (Role, bool) {
	if a == nil || a.Disabled || tenantID == "" {
		return "", false
	}
	// Owner and MSPAdmin have cross-tenant access.
	if a.Role == RoleOwner || a.Role == RoleMSPAdmin {
		return a.Role, true
	}
	// Technician: if assigned to this tenant via TenantRoles, return the explicit client role
	// (e.g., client_admin), or RoleTechnician if assigned but no client role specified.
	if a.Role == RoleTechnician {
		if len(a.TenantRoles) > 0 {
			r, ok := a.TenantRoles[tenantID]
			if ok && r.IsClientRole() {
				return r, true
			}
			// Technician assigned to tenant but no client role -> return RoleTechnician for MSP notes access
			if ok {
				return RoleTechnician, true
			}
			// Legacy fallback using TenantIDs when TenantRoles is empty
			for _, tid := range a.TenantIDs {
				if tid == tenantID {
					return RoleTechnician, true
				}
			}
			return "", false
		}
		if len(a.TenantIDs) > 0 {
			for _, tid := range a.TenantIDs {
				if tid == tenantID {
					return RoleTechnician, true
				}
			}
		}
		return "", false
	}
	// MSPReadOnly: read access across all tenants they are assigned to
	if a.Role == RoleMSPReadOnly {
		if len(a.TenantRoles) > 0 {
			if _, ok := a.TenantRoles[tenantID]; ok {
				return RoleMSPReadOnly, true
			}
			return "", false
		}
		for _, tid := range a.TenantIDs {
			if tid == tenantID {
				return RoleMSPReadOnly, true
			}
		}
		return "", false
	}
	// Client-scoped roles: only the specific role recorded for tenantID
	if len(a.TenantRoles) > 0 {
		r, ok := a.TenantRoles[tenantID]
		if !ok || !r.IsClientRole() {
			return "", false
		}
		return r, true
	}
	// Legacy fallback only when TenantRoles map is unpopulated (e.g. unit test structs).
	if a.Role.IsClientRole() {
		for _, tid := range a.TenantIDs {
			if tid == tenantID {
				return a.Role, true
			}
		}
	}
	return "", false
}

// CanAccessTenant reports whether the admin may view or act on tenantID.
func (a *Admin) CanAccessTenant(tenantID string) bool {
	_, ok := a.RoleForTenant(tenantID)
	return ok
}

// CanWriteTenant reports whether the admin holds a write role (owner, msp_admin,
// or client_admin) strictly on tenantID.
// Analyst and escalation_partner have read-only access to devices/health/threats.
// Technicians need explicit client-scoped roles (client_admin) to write.
func (a *Admin) CanWriteTenant(tenantID string) bool {
	r, ok := a.RoleForTenant(tenantID)
	if !ok {
		return false
	}
	return r == RoleOwner || r == RoleMSPAdmin || r == RoleClientAdmin
}

// CanTriageAlerts reports whether the admin may acknowledge alerts on tenantID.
// Owner, MSP Admin, Technician (assigned), Client Admin, Analyst, Escalation Partner may triage.
// MSP Read Only and Client Read Only may not.
func (a *Admin) CanTriageAlerts(tenantID string) bool {
	r, ok := a.RoleForTenant(tenantID)
	if !ok {
		return false
	}
	switch r {
	case RoleOwner, RoleMSPAdmin, RoleTechnician, RoleClientAdmin, RoleAnalyst, RoleEscalationPartner:
		return true
	default:
		return false
	}
}

// CanIsolateTenant reports whether the admin may initiate device isolation strictly
// on tenantID (viewer on Client B can never isolate on B even if escalation_partner on A).
// Owner, MSP Admin, Technician (assigned), Client Admin, Analyst, Escalation Partner may isolate.
// MSP Read Only and Client Read Only may not.
func (a *Admin) CanIsolateTenant(tenantID string) bool {
	r, ok := a.RoleForTenant(tenantID)
	if !ok {
		return false
	}
	switch r {
	case RoleOwner, RoleMSPAdmin, RoleTechnician, RoleClientAdmin, RoleAnalyst, RoleEscalationPartner:
		return true
	default:
		return false
	}
}

// AccessibleTenantIDs returns the sorted list of Client tenant IDs this admin has
// memberships in (computed from TenantRoles / admin_roles for app.tenant_ids RLS).
func (a *Admin) AccessibleTenantIDs() []string {
	if a == nil || a.Disabled {
		return nil
	}
	if len(a.TenantRoles) > 0 {
		out := make([]string, 0, len(a.TenantRoles))
		for tid, r := range a.TenantRoles {
			if tid != "" && r.IsClientRole() {
				out = append(out, tid)
			}
		}
		// deterministic ordering
		for i := 0; i < len(out); i++ {
			for j := i + 1; j < len(out); j++ {
				if out[j] < out[i] {
					out[i], out[j] = out[j], out[i]
				}
			}
		}
		return out
	}
	return append([]string(nil), a.TenantIDs...)
}

// Invite is a single-use, 48-hour invitation storing only the SHA-256 hash of
// the invite link token plus explicit scope binding.
type Invite struct {
	ID        string      `json:"id"`
	Email     string      `json:"email"`
	Role      Role        `json:"role"`
	Scope     InviteScope `json:"scope"`
	ClientID  string      `json:"client_id,omitempty"`
	TenantIDs []string    `json:"tenant_ids,omitempty"`
	TokenHash []byte      `json:"-"`
	InvitedBy string      `json:"invited_by"`
	CreatedAt time.Time   `json:"created_at"`
	ExpiresAt time.Time   `json:"expires_at"`
	UsedAt    *time.Time  `json:"used_at,omitempty"`
}

// EffectiveScope derives InviteScope and primary ClientID even for rows loaded
// before explicit scope columns existed.
func (i *Invite) EffectiveScope() (InviteScope, string) {
	if i == nil {
		return "", ""
	}
	if i.Scope == InviteScopeMSP || i.Role == RoleOwner || i.Role == RoleMSPAdmin || i.Role == RoleTechnician || i.Role == RoleMSPReadOnly {
		return InviteScopeMSP, ""
	}
	cid := i.ClientID
	if cid == "" && len(i.TenantIDs) > 0 {
		cid = i.TenantIDs[0]
	}
	return InviteScopeClient, cid
}

// Session is a server-side admin session keyed strictly by the SHA-256 hash of
// its opaque random cookie token and pinned to Admin.SessionVersion.
type Session struct {
	ID              string    `json:"id"`
	TokenHash       []byte    `json:"-"`
	AdminID         string    `json:"admin_id"`
	SessionVersion  uint64    `json:"session_version"`
	CSRFSecret      []byte    `json:"-"`
	CreatedAt       time.Time `json:"created_at"`
	LastSeenAt      time.Time `json:"last_seen_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	FreshWebAuthnAt time.Time `json:"fresh_webauthn_at"`
	SourceIP        string    `json:"source_ip"`
	Revoked         bool      `json:"revoked"`
	MFASetupOnly    bool      `json:"mfa_setup_only,omitempty"`
}

// AuditEvent captures every authentication and session lifecycle action.
type AuditEvent struct {
	Time     time.Time `json:"time"`
	Action   string    `json:"action"`
	Outcome  string    `json:"outcome"`
	ActorID  string    `json:"actor_id,omitempty"`
	TargetID string    `json:"target_id,omitempty"`
	Email    string    `json:"email,omitempty"`
	SourceIP string    `json:"source_ip,omitempty"`
	Detail   string    `json:"detail,omitempty"`
}

// AuditSink records security audit events (wired to hash-chained audit_log in DB).
type AuditSink interface {
	RecordAuthEvent(ctx context.Context, ev AuditEvent)
}
