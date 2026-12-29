// SPDX-License-Identifier: AGPL-3.0-only
package sign

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

const maxManifestJSONDepth = 5

// RootKey represents a pinned offline root Ed25519 public key authorised solely
// to sign key ring manifests (PurposeKeyRing).
type RootKey struct {
	KID       string
	PublicKey ed25519.PublicKey
	NotBefore time.Time // Optional; zero means unbounded lower limit.
	NotAfter  time.Time // Optional; zero means unbounded upper limit.
}

// KeyEntry is the JSON wire format for an operational public key inside a
// root-signed key ring manifest.
type KeyEntry struct {
	KID          string    `json:"kid"`
	Purpose      Purpose   `json:"purpose"`
	Alg          string    `json:"alg"`
	PublicKeyB64 string    `json:"public_key_b64"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
}

// Manifest is the root-signed key ring payload per docs/PROTOCOL.md section 2b.
type Manifest struct {
	Version  uint64     `json:"version"`
	IssuedAt time.Time  `json:"issued_at"`
	Keys     []KeyEntry `json:"keys"`
}

// Key is a validated operational Ed25519 public key stored inside a Ring.
type Key struct {
	KID       string
	Purpose   Purpose
	PublicKey ed25519.PublicKey
	NotBefore time.Time
	NotAfter  time.Time
}

// VerifiedInfo describes which key authenticated a verified envelope.
type VerifiedInfo struct {
	KID     string
	Purpose Purpose
}

// Ring holds pinned offline root public keys and the latest root-signed
// operational key ring. It is safe for concurrent use by multiple goroutines.
type Ring struct {
	mu      sync.RWMutex
	roots   map[string]RootKey
	version uint64
	keys    map[string]Key
}

// NewRing constructs a key ring pinned to one or more offline root public keys.
func NewRing(roots []RootKey) (*Ring, error) {
	if len(roots) == 0 {
		return nil, fmt.Errorf("%w: at least one root key is required", ErrInvalidKeyMaterial)
	}
	rootMap := make(map[string]RootKey, len(roots))
	seenPubs := make(map[[ed25519.PublicKeySize]byte]struct{}, len(roots))

	for _, rk := range roots {
		if err := ValidateKID(rk.KID); err != nil {
			return nil, err
		}
		if _, dup := rootMap[rk.KID]; dup {
			return nil, fmt.Errorf("%w: duplicate root kid %q", ErrInvalidKeyMaterial, rk.KID)
		}
		if len(rk.PublicKey) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: root key %q length %d", ErrInvalidKeyMaterial, rk.KID, len(rk.PublicKey))
		}
		if !rk.NotBefore.IsZero() && !rk.NotAfter.IsZero() && !rk.NotAfter.After(rk.NotBefore) {
			return nil, fmt.Errorf("%w: root key %q has invalid validity window", ErrInvalidKeyMaterial, rk.KID)
		}
		var pubArr [ed25519.PublicKeySize]byte
		copy(pubArr[:], rk.PublicKey)
		if _, dup := seenPubs[pubArr]; dup {
			return nil, fmt.Errorf("%w: duplicate root public key material", ErrInvalidKeyMaterial)
		}
		seenPubs[pubArr] = struct{}{}

		pubCopy := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(pubCopy, rk.PublicKey)
		rootMap[rk.KID] = RootKey{
			KID:       rk.KID,
			PublicKey: pubCopy,
			NotBefore: rk.NotBefore,
			NotAfter:  rk.NotAfter,
		}
	}

	return &Ring{
		roots: rootMap,
		keys:  make(map[string]Key),
	}, nil
}

// Version returns the monotonically increasing version of the currently active
// root-signed key ring manifest (0 before any manifest has been applied).
func (r *Ring) Version() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.version
}

// KeyCount returns the number of operational keys currently loaded in the ring.
func (r *Ring) KeyCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.keys)
}

// SignManifest marshals m and signs the raw JSON bytes with an offline root
// private key under PurposeKeyRing.
func SignManifest(rootKID string, rootPriv ed25519.PrivateKey, m Manifest) ([]byte, error) {
	if _, err := validateManifest(m, nil); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return Sign(PurposeKeyRing, rootKID, rootPriv, payload)
}

// ApplyManifestEnvelope verifies a root-signed key ring manifest envelope
// BEFORE parsing the manifest JSON, enforces strict monotonic versioning,
// validates all operational key constraints, and atomically replaces the active
// key set (immediately revoking any key omitted from the new manifest).
func (r *Ring) ApplyManifestEnvelope(envelopeJSON []byte, now time.Time) (Manifest, error) {
	decoded, err := DecodeEnvelope(envelopeJSON)
	if err != nil {
		return Manifest{}, err
	}

	r.mu.RLock()
	root, ok := r.roots[decoded.KID]
	r.mu.RUnlock()
	if !ok {
		return Manifest{}, fmt.Errorf("%w: root key %q", ErrUnknownKey, decoded.KID)
	}
	if !root.NotBefore.IsZero() && now.Before(root.NotBefore) {
		return Manifest{}, fmt.Errorf("%w: root key %q", ErrKeyNotYetValid, decoded.KID)
	}
	if !root.NotAfter.IsZero() && now.After(root.NotAfter) {
		return Manifest{}, fmt.Errorf("%w: root key %q", ErrKeyExpired, decoded.KID)
	}

	// Verify Ed25519 signature over raw payload bytes BEFORE parsing JSON.
	if err := VerifyDetached(PurposeKeyRing, root.PublicKey, decoded.Payload, decoded.Signature); err != nil {
		return Manifest{}, err
	}

	if err := validateStrictJSON(decoded.Payload, maxManifestJSONDepth); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(decoded.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	if err := ensureEOF(dec); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if m.Version <= r.version {
		return Manifest{}, fmt.Errorf("%w: got %d, current %d", ErrManifestReplay, m.Version, r.version)
	}

	parsedKeys, err := validateManifest(m, r.roots)
	if err != nil {
		return Manifest{}, err
	}

	r.keys = parsedKeys
	r.version = m.Version
	return m, nil
}

// Verify authenticates an operational signed envelope against the current key
// ring for the expected purpose and timestamp. It returns the verified raw
// payload bytes untouched so callers only parse JSON after authentication.
func (r *Ring) Verify(purpose Purpose, envelopeJSON []byte, now time.Time) ([]byte, VerifiedInfo, error) {
	if !purpose.ValidOperational() {
		return nil, VerifiedInfo{}, fmt.Errorf("%w: %q", ErrInvalidPurpose, purpose)
	}

	decoded, err := DecodeEnvelope(envelopeJSON)
	if err != nil {
		return nil, VerifiedInfo{}, err
	}

	r.mu.RLock()
	key, ok := r.keys[decoded.KID]
	r.mu.RUnlock()
	if !ok {
		return nil, VerifiedInfo{}, fmt.Errorf("%w: %q", ErrUnknownKey, decoded.KID)
	}

	if key.Purpose != purpose {
		return nil, VerifiedInfo{}, fmt.Errorf("%w: key %q is for %q, not %q", ErrPurposeMismatch, key.KID, key.Purpose, purpose)
	}
	if now.Before(key.NotBefore) {
		return nil, VerifiedInfo{}, fmt.Errorf("%w: key %q valid from %s", ErrKeyNotYetValid, key.KID, key.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(key.NotAfter) {
		return nil, VerifiedInfo{}, fmt.Errorf("%w: key %q expired at %s", ErrKeyExpired, key.KID, key.NotAfter.UTC().Format(time.RFC3339))
	}

	if err := VerifyDetached(purpose, key.PublicKey, decoded.Payload, decoded.Signature); err != nil {
		return nil, VerifiedInfo{}, err
	}

	return decoded.Payload, VerifiedInfo{
		KID:     key.KID,
		Purpose: key.Purpose,
	}, nil
}

func validateManifest(m Manifest, roots map[string]RootKey) (map[string]Key, error) {
	if m.Version == 0 {
		return nil, fmt.Errorf("%w: version must be >= 1", ErrInvalidManifest)
	}
	if m.IssuedAt.IsZero() {
		return nil, fmt.Errorf("%w: issued_at is required", ErrInvalidManifest)
	}
	if len(m.Keys) == 0 {
		return nil, fmt.Errorf("%w: manifest must contain at least one key", ErrInvalidManifest)
	}
	if len(m.Keys) > MaxKeysPerManifest {
		return nil, fmt.Errorf("%w: key count %d exceeds max %d", ErrInvalidManifest, len(m.Keys), MaxKeysPerManifest)
	}

	rootPubs := make(map[[ed25519.PublicKeySize]byte]struct{}, len(roots))
	for _, rk := range roots {
		var arr [ed25519.PublicKeySize]byte
		copy(arr[:], rk.PublicKey)
		rootPubs[arr] = struct{}{}
	}

	out := make(map[string]Key, len(m.Keys))
	seenPubs := make(map[[ed25519.PublicKeySize]byte]struct{}, len(m.Keys))

	for _, entry := range m.Keys {
		if err := ValidateKID(entry.KID); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
		}
		if _, dup := out[entry.KID]; dup {
			return nil, fmt.Errorf("%w: duplicate kid %q", ErrInvalidManifest, entry.KID)
		}
		if !entry.Purpose.ValidOperational() {
			return nil, fmt.Errorf("%w: key %q has non-operational purpose %q", ErrInvalidManifest, entry.KID, entry.Purpose)
		}
		if entry.Alg != AlgEd25519 {
			return nil, fmt.Errorf("%w: key %q unsupported alg %q", ErrInvalidManifest, entry.KID, entry.Alg)
		}
		pubBytes, err := b64Strict.DecodeString(entry.PublicKeyB64)
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: key %q has invalid public_key_b64", ErrInvalidManifest, entry.KID)
		}
		if entry.NotBefore.IsZero() || entry.NotAfter.IsZero() || !entry.NotAfter.After(entry.NotBefore) {
			return nil, fmt.Errorf("%w: key %q has invalid validity window", ErrInvalidManifest, entry.KID)
		}

		// PROTOCOL.md section 2: one key per purpose, never reuse a key or root key.
		var pubArr [ed25519.PublicKeySize]byte
		copy(pubArr[:], pubBytes)
		if _, isRoot := rootPubs[pubArr]; isRoot {
			return nil, fmt.Errorf("%w: operational key %q cannot reuse a root public key", ErrInvalidManifest, entry.KID)
		}
		if _, dup := seenPubs[pubArr]; dup {
			return nil, fmt.Errorf("%w: duplicate public key material for %q (no key may serve 2 purposes)", ErrInvalidManifest, entry.KID)
		}
		seenPubs[pubArr] = struct{}{}

		out[entry.KID] = Key{
			KID:       entry.KID,
			Purpose:   entry.Purpose,
			PublicKey: ed25519.PublicKey(pubBytes),
			NotBefore: entry.NotBefore,
			NotAfter:  entry.NotAfter,
		}
	}

	return out, nil
}

// EncodePublicKey encodes an Ed25519 public key as unpadded base64url for use
// in Manifest KeyEntry records.
func EncodePublicKey(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("%w: public key length %d", ErrInvalidKeyMaterial, len(pub))
	}
	return b64Strict.EncodeToString(pub), nil
}
