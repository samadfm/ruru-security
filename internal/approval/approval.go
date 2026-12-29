// SPDX-License-Identifier: AGPL-3.0-only

// Package approval lets the agent itself verify that real admins approved a
// high risk command (ADR-029 change 1, task T-055).
//
// The Server is treated as an untrusted messenger. A Tier 2 command carries
// WebAuthn assertions made by admins' security keys over a challenge derived
// from the exact command bytes. The agent checks each assertion against the
// admin public keys in its Client manifest. The manifest itself is approved
// by the Client root credential (held on the Owner's security key), whose
// public key the agent pinned at enrollment. A fully compromised Server holds
// none of these private keys, so it can not produce a valid approval.
package approval

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// COSE algorithm identifiers supported for admin and root credentials.
const (
	AlgES256 = -7 // ECDSA P-256 with SHA-256
	AlgEdDSA = -8 // Ed25519
)

// Domain prefixes keep a challenge for one purpose from being valid for another.
const (
	commandDomain  = "ruru-approval-cmd-v1"
	manifestDomain = "ruru-approval-manifest-v1"
	addressDomain  = "ruru-approval-address-v1"
)

// Limits on untrusted input.
const (
	MaxClientDataJSON = 2048
	MaxAuthData       = 1024
	MaxSignature      = 128
	MaxCredentialID   = 1023 // WebAuthn upper bound
	MaxManifestBytes  = 64 << 10
	MaxManifestKeys   = 64
	MaxAssertions     = 8
)

// Authenticator data flags.
const (
	flagUP = 0x01 // user present
	flagUV = 0x04 // user verified (PIN or biometric)
)

// Errors. Callers should treat every error as "not approved".
var (
	ErrBadInput         = errors.New("approval: malformed input")
	ErrUnknownKey       = errors.New("approval: credential not in manifest")
	ErrChallenge        = errors.New("approval: challenge mismatch")
	ErrOrigin           = errors.New("approval: origin or relying party mismatch")
	ErrUserVerification = errors.New("approval: user presence and verification required")
	ErrSignature        = errors.New("approval: signature invalid")
	ErrQuorum           = errors.New("approval: not enough distinct admins approved")
	ErrRollback         = errors.New("approval: manifest version is not newer")
	ErrTenant           = errors.New("approval: manifest is for another tenant")
)

// Key is 1 registered WebAuthn credential.
type Key struct {
	AdminID      string `json:"admin_id"`
	CredentialID []byte `json:"credential_id"`
	Alg          int    `json:"alg"`
	// PublicKey is the 65 byte uncompressed P-256 point for ES256, or the 32
	// byte key for EdDSA.
	PublicKey []byte `json:"public_key"`
}

// Assertion is what the browser returns from navigator.credentials.get.
type Assertion struct {
	CredentialID      []byte `json:"credential_id"`
	AuthenticatorData []byte `json:"authenticator_data"`
	ClientDataJSON    []byte `json:"client_data_json"`
	Signature         []byte `json:"signature"`
}

// RelyingParty pins where assertions must come from: the console origin and
// its RP ID, both fixed in the agent's enrollment bundle.
type RelyingParty struct {
	ID     string // for example ruru.example.co.nz
	Origin string // for example https://ruru.example.co.nz
}

// CommandChallenge binds an approval to the exact signed command payload.
func CommandChallenge(commandPayload []byte) []byte {
	return domainHash(commandDomain, commandPayload)
}

// ManifestChallenge binds the root approval to the exact manifest bytes.
func ManifestChallenge(manifest []byte) []byte {
	return domainHash(manifestDomain, manifest)
}

// AddressChangeChallenge binds the root approval to the exact bytes of a
// Server address change file (ADR-030 point 7).
func AddressChangeChallenge(change []byte) []byte {
	return domainHash(addressDomain, change)
}

func domainHash(domain string, payload []byte) []byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0x0A})
	h.Write(payload)
	return h.Sum(nil)
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
	TopOrigin   string `json:"topOrigin"`
}

// Verify checks 1 assertion made by key over challenge. It returns the
// authenticator's signature counter for optional clone detection.
func Verify(a Assertion, key Key, challenge []byte, rp RelyingParty) (uint32, error) {
	if len(a.ClientDataJSON) == 0 || len(a.ClientDataJSON) > MaxClientDataJSON ||
		len(a.AuthenticatorData) < 37 || len(a.AuthenticatorData) > MaxAuthData ||
		len(a.Signature) == 0 || len(a.Signature) > MaxSignature ||
		len(a.CredentialID) == 0 || len(a.CredentialID) > MaxCredentialID {
		return 0, ErrBadInput
	}
	if !bytes.Equal(a.CredentialID, key.CredentialID) {
		return 0, ErrUnknownKey
	}

	var cd clientData
	if err := json.Unmarshal(a.ClientDataJSON, &cd); err != nil {
		return 0, ErrBadInput
	}
	if cd.Type != "webauthn.get" {
		return 0, ErrBadInput
	}
	got, err := base64.RawURLEncoding.DecodeString(cd.Challenge)
	if err != nil || subtle.ConstantTimeCompare(got, challenge) != 1 {
		return 0, ErrChallenge
	}
	if cd.Origin != rp.Origin || cd.CrossOrigin || cd.TopOrigin != "" {
		return 0, ErrOrigin
	}

	ad := a.AuthenticatorData
	rpHash := sha256.Sum256([]byte(rp.ID))
	if subtle.ConstantTimeCompare(ad[:32], rpHash[:]) != 1 {
		return 0, ErrOrigin
	}
	flags := ad[32]
	if flags&flagUP == 0 || flags&flagUV == 0 {
		return 0, ErrUserVerification
	}
	counter := uint32(ad[33])<<24 | uint32(ad[34])<<16 | uint32(ad[35])<<8 | uint32(ad[36])

	cdHash := sha256.Sum256(a.ClientDataJSON)
	signed := make([]byte, 0, len(ad)+len(cdHash))
	signed = append(signed, ad...)
	signed = append(signed, cdHash[:]...)

	switch key.Alg {
	case AlgES256:
		pub, err := ecdsa.ParseUncompressedPublicKey(ecdsaP256(), key.PublicKey)
		if err != nil {
			return 0, ErrBadInput
		}
		digest := sha256.Sum256(signed)
		if !ecdsa.VerifyASN1(pub, digest[:], a.Signature) {
			return 0, ErrSignature
		}
	case AlgEdDSA:
		if len(key.PublicKey) != ed25519.PublicKeySize || len(a.Signature) != ed25519.SignatureSize {
			return 0, ErrBadInput
		}
		if !ed25519.Verify(ed25519.PublicKey(key.PublicKey), signed, a.Signature) {
			return 0, ErrSignature
		}
	default:
		return 0, ErrBadInput
	}
	return counter, nil
}

// Manifest lists the admins of 1 Client whose approvals the agent accepts.
type Manifest struct {
	TenantID string `json:"tenant_id"`
	Version  uint64 `json:"version"`
	Keys     []Key  `json:"keys"`
}

// VerifyManifest checks that the pinned root credential approved raw, and
// that raw is a newer manifest for this tenant. raw must be the exact bytes
// the root approved.
func VerifyManifest(raw []byte, rootApproval Assertion, root Key, rp RelyingParty, tenantID string, heldVersion uint64) (*Manifest, error) {
	if len(raw) == 0 || len(raw) > MaxManifestBytes {
		return nil, ErrBadInput
	}
	if _, err := Verify(rootApproval, root, ManifestChallenge(raw), rp); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil || dec.More() {
		return nil, ErrBadInput
	}
	if m.TenantID != tenantID {
		return nil, ErrTenant
	}
	if m.Version <= heldVersion {
		return nil, ErrRollback
	}
	if len(m.Keys) == 0 || len(m.Keys) > MaxManifestKeys {
		return nil, ErrBadInput
	}
	seen := make(map[string]struct{}, len(m.Keys))
	for _, k := range m.Keys {
		if k.AdminID == "" || len(k.AdminID) > 64 || len(k.CredentialID) == 0 || len(k.CredentialID) > MaxCredentialID {
			return nil, ErrBadInput
		}
		switch k.Alg {
		case AlgES256:
			if _, err := ecdsa.ParseUncompressedPublicKey(ecdsaP256(), k.PublicKey); err != nil {
				return nil, ErrBadInput
			}
		case AlgEdDSA:
			if len(k.PublicKey) != ed25519.PublicKeySize {
				return nil, ErrBadInput
			}
		default:
			return nil, ErrBadInput
		}
		id := string(k.CredentialID)
		if _, dup := seen[id]; dup {
			return nil, ErrBadInput
		}
		seen[id] = struct{}{}
	}
	return &m, nil
}

// VerifyQuorum checks that at least need distinct admins (not just distinct
// keys) approved commandPayload. 1 admin with 2 security keys counts once.
func VerifyQuorum(m *Manifest, assertions []Assertion, commandPayload []byte, rp RelyingParty, need int) error {
	_, err := VerifyQuorumAdmins(m, assertions, commandPayload, rp, need)
	return err
}

// VerifyQuorumAdmins verifies assertions against m and returns the sorted list
// of distinct verified AdminIDs if at least need distinct admins approved
// commandPayload. 1 admin with 2 security keys counts once.
func VerifyQuorumAdmins(m *Manifest, assertions []Assertion, commandPayload []byte, rp RelyingParty, need int) ([]string, error) {
	if m == nil || need < 1 || need > MaxAssertions || len(assertions) > MaxAssertions {
		return nil, ErrBadInput
	}
	challenge := CommandChallenge(commandPayload)
	admins := make(map[string]struct{}, len(assertions))
	for _, a := range assertions {
		key, ok := findKey(m, a.CredentialID)
		if !ok {
			continue
		}
		if _, err := Verify(a, key, challenge, rp); err != nil {
			continue
		}
		admins[key.AdminID] = struct{}{}
	}
	if len(admins) < need {
		return nil, fmt.Errorf("%w: have %d, need %d", ErrQuorum, len(admins), need)
	}
	out := make([]string, 0, len(admins))
	for id := range admins {
		out = append(out, id)
	}
	sort.Strings(out)
	return out, nil
}

func findKey(m *Manifest, credID []byte) (Key, bool) {
	for _, k := range m.Keys {
		if bytes.Equal(k.CredentialID, credID) {
			return k, true
		}
	}
	return Key{}, false
}
