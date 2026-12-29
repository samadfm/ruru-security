// SPDX-License-Identifier: AGPL-3.0-only
package oidc

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// ProviderScope classifies whether an OIDC provider belongs to the installation
// (MSP level) or a single Client tenant.
type ProviderScope string

const (
	// ProviderScopeInstallation represents an MSP / installation-wide OIDC provider.
	ProviderScopeInstallation ProviderScope = "installation"
	// ProviderScopeClient represents a Client-scoped OIDC provider.
	ProviderScopeClient ProviderScope = "client"
)

// BindingPolicy governs first-time invite claim checks for an OIDC provider.
type BindingPolicy struct {
	Issuer              string
	AllowedEntraTenants []string      // Required if Entra issuer is multi-tenant or to pin tid
	RequiredGoogleHD    string        // Required Workspace hosted domain (hd) for Google Workspace
	ProviderScope       ProviderScope // "installation" or "client"
	ProviderClientID    string        // Required when ProviderScope == "client"
}

// InviteClaimContext carries the invite's scope so OIDC login cannot escalate
// a Client provider into an MSP invite or cross-claim another Client's invite.
type InviteClaimContext struct {
	Scope    string // "msp" or "client"
	ClientID string // Non-empty when Scope == "client"
}

var (
	// ErrEntraMultiTenantForbidden rejects common/organizations/consumers without explicit allowed tenants.
	ErrEntraMultiTenantForbidden = errors.New("oidc: Entra multi-tenant issuer requires explicit allowed_tenants")
	// ErrBindingDenied is returned when first-time invite binding fails email_verified, tid, or hd rules.
	ErrBindingDenied = errors.New("oidc: identity failed invite binding checks")
	// ErrInviteScopeMismatch is returned when an OIDC provider scope does not match the invite scope.
	ErrInviteScopeMismatch = errors.New("oidc: provider scope cannot claim this invite")
)

// ValidateProviderIssuer checks HTTPS format and rejects Microsoft Entra
// multi-tenant issuers (common, organizations, consumers) unless explicit
// allowedEntraTenants are configured.
func ValidateProviderIssuer(issuer string, allowedEntraTenants []string) error {
	u, err := ValidateHTTPSOutboundURL(issuer)
	if err != nil || u.RawQuery != "" || u.Fragment != "" {
		return ErrProvider
	}
	host := strings.ToLower(u.Hostname())
	if host == "login.microsoftonline.com" || host == "sts.windows.net" {
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(segs) == 0 || segs[0] == "" {
			return ErrProvider
		}
		seg := strings.ToLower(segs[0])
		if seg == "common" || seg == "organizations" || seg == "consumers" {
			if len(allowedEntraTenants) == 0 {
				return ErrEntraMultiTenantForbidden
			}
		}
	}
	return nil
}

// VerifyIdentityForInvite validates that id may bind to an invited email address
// on first login. After binding, callers MUST match strictly on
// (provider, id.Issuer, id.Subject) via id.Key() and NEVER match by email again.
func VerifyIdentityForInvite(id *Identity, invitedEmail string, policy BindingPolicy) error {
	if id == nil || !id.EmailVerified {
		return fmt.Errorf("%w: email_verified must be true", ErrBindingDenied)
	}
	wantEmail := strings.ToLower(strings.TrimSpace(invitedEmail))
	gotEmail := strings.ToLower(strings.TrimSpace(id.Email))
	if wantEmail == "" || gotEmail == "" || subtle.ConstantTimeCompare([]byte(wantEmail), []byte(gotEmail)) != 1 {
		return fmt.Errorf("%w: email mismatch", ErrBindingDenied)
	}

	u, err := url.Parse(id.Issuer)
	if err != nil {
		return ErrBindingDenied
	}
	host := strings.ToLower(u.Hostname())

	// Google Workspace hosted domain check.
	if host == "accounts.google.com" && strings.TrimSpace(policy.RequiredGoogleHD) != "" {
		if !strings.EqualFold(strings.TrimSpace(id.HostedDomain), strings.TrimSpace(policy.RequiredGoogleHD)) {
			return fmt.Errorf("%w: Google Workspace hd mismatch", ErrBindingDenied)
		}
	}

	// Microsoft Entra tenant ID (tid) enforcement.
	if host == "login.microsoftonline.com" || host == "sts.windows.net" {
		if strings.TrimSpace(id.TenantID) == "" {
			return fmt.Errorf("%w: Entra tid claim required", ErrBindingDenied)
		}
		if len(policy.AllowedEntraTenants) > 0 {
			matched := false
			for _, allowed := range policy.AllowedEntraTenants {
				if strings.EqualFold(strings.TrimSpace(allowed), strings.TrimSpace(id.TenantID)) {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("%w: Entra tid %q not in allowed tenants", ErrBindingDenied, id.TenantID)
			}
		}
	}
	return nil
}

// VerifyIdentityForInviteWithScope enforces both identity binding (email_verified,
// tid, hd) AND strict invite-to-provider scope isolation:
//   - An "msp" invite may ONLY be claimed through an installation-level provider.
//   - A "client" invite may ONLY be claimed through that exact Client's provider
//     (never through another Client's provider or an installation provider).
func VerifyIdentityForInviteWithScope(id *Identity, invitedEmail string, policy BindingPolicy, inv InviteClaimContext) error {
	scope := strings.ToLower(strings.TrimSpace(inv.Scope))
	invClientID := strings.TrimSpace(inv.ClientID)
	provScope := policy.ProviderScope
	provClientID := strings.TrimSpace(policy.ProviderClientID)

	switch scope {
	case "msp":
		if provScope != ProviderScopeInstallation || provClientID != "" {
			return fmt.Errorf("%w: msp invite requires an installation-level OIDC provider", ErrInviteScopeMismatch)
		}
	case "client":
		if invClientID == "" {
			return fmt.Errorf("%w: client invite missing client_id", ErrInviteScopeMismatch)
		}
		if provScope != ProviderScopeClient || provClientID == "" || subtle.ConstantTimeCompare([]byte(provClientID), []byte(invClientID)) != 1 {
			return fmt.Errorf("%w: client invite can only be claimed by that Client's OIDC provider", ErrInviteScopeMismatch)
		}
	default:
		return fmt.Errorf("%w: unknown invite scope %q", ErrInviteScopeMismatch, inv.Scope)
	}
	return VerifyIdentityForInvite(id, invitedEmail, policy)
}

// BoundTransactionStore wraps TransactionStore with a browser-binding cookie
// SHA-256 hash so a stolen authorization code cannot be replayed in another browser.
type BoundTransactionStore struct {
	inner    *TransactionStore
	bindings map[string][32]byte // state -> sha256(browserBindingCookie)
}

// NewBoundTransactionStore creates a single-use state store with browser cookie binding.
func NewBoundTransactionStore(max int) *BoundTransactionStore {
	return &BoundTransactionStore{
		inner:    NewTransactionStore(max),
		bindings: make(map[string][32]byte),
	}
}

// Begin starts a 5-minute single-use OIDC flow and returns the transaction plus
// the opaque browser binding cookie value to set as HttpOnly/SameSite=Lax.
func (b *BoundTransactionStore) Begin(providerID, host string, now time.Time) (Transaction, string, error) {
	tx, err := b.inner.Begin(providerID, host, now)
	if err != nil {
		return Transaction{}, "", err
	}
	bindingCookie := random(32)
	b.inner.mu.Lock()
	b.bindings[tx.State] = sha256.Sum256([]byte(bindingCookie))
	b.inner.mu.Unlock()
	return tx, bindingCookie, nil
}

// Finish consumes state atomically once and verifies host, provider, RFC 9207 iss,
// and exact browser binding cookie hash.
func (b *BoundTransactionStore) Finish(state, host, issParam, bindingCookie string, p *Provider, now time.Time) (Transaction, error) {
	b.inner.mu.Lock()
	wantHash, hasBinding := b.bindings[state]
	delete(b.bindings, state)
	b.inner.mu.Unlock()

	tx, err := b.inner.Finish(state, host, issParam, p, now)
	if err != nil {
		return Transaction{}, err
	}
	if !hasBinding || bindingCookie == "" {
		return Transaction{}, ErrState
	}
	gotHash := sha256.Sum256([]byte(bindingCookie))
	if subtle.ConstantTimeCompare(gotHash[:], wantHash[:]) != 1 {
		return Transaction{}, ErrState
	}
	return tx, nil
}
