// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"
)

// MaxDelegationTTL is the maximum lifetime of a root-signed admin delegation (B-017 R2.1).
const MaxDelegationTTL = 30 * 24 * time.Hour

// RootAuthenticator is an owner passkey pinned into the agent at enrollment
// time (B-017 R2.1). The server holds only public keys and never mints signatures.
type RootAuthenticator struct {
	KeyID         string `json:"key_id"`
	AdminID       string `json:"admin_id"`
	Algorithm     string `json:"algorithm"`       // "ES256" or "Ed25519"
	PublicKeySPKI string `json:"public_key_spki"` // base64url PKIX SPKI
}

// TrustStore holds the immutable trust anchors pinned on the agent at enrollment.
type TrustStore struct {
	InstallationID string
	Roots          []RootAuthenticator
	WebAuthn       WebAuthnPolicy
}

// FindRoot looks up a pinned root authenticator by credential KeyID.
func (t TrustStore) FindRoot(keyID string) (RootAuthenticator, crypto.PublicKey, bool) {
	for _, r := range t.Roots {
		if r.KeyID == keyID {
			pub, alg, err := ParseSPKIPublicKey(r.PublicKeySPKI)
			if err != nil {
				return RootAuthenticator{}, nil, false
			}
			if r.Algorithm != "" && r.Algorithm != alg {
				return RootAuthenticator{}, nil, false
			}
			return r, pub, true
		}
	}
	return RootAuthenticator{}, nil, false
}

type unsignedDelegation struct {
	V              int      `json:"v"`
	DelegationID   string   `json:"delegation_id"`
	InstallationID string   `json:"installation_id"`
	AdminID        string   `json:"admin_id"`
	KeyID          string   `json:"key_id"`
	Algorithm      string   `json:"algorithm"`
	PublicKeySPKI  string   `json:"public_key_spki"`
	AllowedClients []string `json:"allowed_clients"`
	AllowedActions []string `json:"allowed_actions"`
	IssuedAt       string   `json:"issued_at"`
	ExpiresAt      string   `json:"expires_at"`
}

// CanonicalSigningPayload returns RFC 8785 JCS bytes of the delegation record
// without root_signature.
func (d DelegationRecord) CanonicalSigningPayload() ([]byte, error) {
	u := unsignedDelegation{
		V:              d.V,
		DelegationID:   d.DelegationID,
		InstallationID: d.InstallationID,
		AdminID:        d.AdminID,
		KeyID:          d.KeyID,
		Algorithm:      d.Algorithm,
		PublicKeySPKI:  d.PublicKeySPKI,
		AllowedClients: d.AllowedClients,
		AllowedActions: d.AllowedActions,
		IssuedAt:       d.IssuedAt,
		ExpiresAt:      d.ExpiresAt,
	}
	return CanonicalizeValue(u)
}

// SigningChallenge returns SHA-256(CanonicalSigningPayload) for the root authenticator assertion.
func (d DelegationRecord) SigningChallenge() ([32]byte, error) {
	jcs, err := d.CanonicalSigningPayload()
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(jcs), nil
}

// VerifyDelegation validates a root-signed delegation record against the agent's
// pinned root authenticators (B-017 R2.1).
func VerifyDelegation(rec DelegationRecord, trust TrustStore, now time.Time, prevRootSignCount uint32) (crypto.PublicKey, uint32, error) {
	if rec.V != 1 {
		return nil, 0, fmt.Errorf("delegation: unsupported version %d", rec.V)
	}
	if !isUUID(rec.DelegationID) {
		return nil, 0, errors.New("delegation: invalid delegation_id")
	}
	if !strings.EqualFold(rec.InstallationID, trust.InstallationID) {
		return nil, 0, errors.New("delegation: installation_id mismatch")
	}
	if strings.TrimSpace(rec.AdminID) == "" || strings.TrimSpace(rec.KeyID) == "" {
		return nil, 0, errors.New("delegation: admin_id and key_id are required")
	}
	pub, alg, err := ParseSPKIPublicKey(rec.PublicKeySPKI)
	if err != nil {
		return nil, 0, fmt.Errorf("delegation: %w", err)
	}
	if rec.Algorithm != "" && rec.Algorithm != alg {
		return nil, 0, fmt.Errorf("delegation: algorithm %q does not match key %q", rec.Algorithm, alg)
	}
	if len(rec.AllowedClients) == 0 {
		return nil, 0, errors.New("delegation: allowed_clients must not be empty")
	}
	for _, cid := range rec.AllowedClients {
		if strings.Contains(cid, "*") || !isUUID(cid) {
			return nil, 0, fmt.Errorf("delegation: invalid client UUID %q", cid)
		}
	}
	if len(rec.AllowedActions) == 0 {
		return nil, 0, errors.New("delegation: allowed_actions must not be empty")
	}
	for _, act := range rec.AllowedActions {
		if !IsAllowedAction(act) {
			return nil, 0, fmt.Errorf("delegation: action %q is not allowlisted", act)
		}
	}
	issuedAt, err := time.Parse(time.RFC3339, rec.IssuedAt)
	if err != nil {
		return nil, 0, fmt.Errorf("delegation: invalid issued_at: %w", err)
	}
	expiresAt, err := time.Parse(time.RFC3339, rec.ExpiresAt)
	if err != nil {
		return nil, 0, fmt.Errorf("delegation: invalid expires_at: %w", err)
	}
	if !expiresAt.After(issuedAt) {
		return nil, 0, errors.New("delegation: expires_at must be after issued_at")
	}
	if expiresAt.Sub(issuedAt) > MaxDelegationTTL {
		return nil, 0, fmt.Errorf("delegation: TTL %s exceeds 30 days", expiresAt.Sub(issuedAt))
	}
	if now.UTC().After(expiresAt.UTC()) {
		return nil, 0, errors.New("delegation: expired")
	}
	if now.UTC().Add(5 * time.Minute).Before(issuedAt.UTC()) {
		return nil, 0, errors.New("delegation: not yet valid")
	}
	if rec.RootSignature == nil {
		return nil, 0, errors.New("delegation: missing root_signature")
	}
	_, rootPub, ok := trust.FindRoot(rec.RootSignature.KeyID)
	if !ok {
		return nil, 0, errors.New("delegation: root_signature key is not a pinned root authenticator")
	}
	ch, err := rec.SigningChallenge()
	if err != nil {
		return nil, 0, err
	}
	newSC, err := VerifyWebAuthnAssertion(*rec.RootSignature, rootPub, ch, trust.WebAuthn, prevRootSignCount)
	if err != nil {
		return nil, 0, fmt.Errorf("delegation: root signature invalid: %w", err)
	}
	return pub, newSC, nil
}

// DelegationAllows reports whether rec authorizes the given clientID and action.
func DelegationAllows(rec DelegationRecord, clientID, action string) bool {
	clientOK := false
	for _, c := range rec.AllowedClients {
		if strings.EqualFold(c, clientID) {
			clientOK = true
			break
		}
	}
	if !clientOK {
		return false
	}
	for _, a := range rec.AllowedActions {
		if a == action {
			return true
		}
	}
	return false
}
