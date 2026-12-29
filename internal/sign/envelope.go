// SPDX-License-Identifier: AGPL-3.0-only
package sign

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

// Envelope and manifest safety limits per docs/PROTOCOL.md v0.2.
const (
	// AlgEd25519 is the only signature algorithm accepted by Ruru envelopes.
	AlgEd25519 = "ed25519"

	// MaxEnvelopeBytes is the maximum accepted JSON envelope size (1 MiB).
	MaxEnvelopeBytes = 1 << 20

	// MaxPayloadBytes is the maximum raw decoded payload size (512 KiB).
	MaxPayloadBytes = 512 * 1024

	// MaxKeysPerManifest bounds the number of keys in a single key ring manifest.
	MaxKeysPerManifest = 64

	maxEnvelopeJSONDepth = 4
)

// Purpose identifies a domain separation prefix per docs/PROTOCOL.md v0.2 section 2a.
type Purpose string

// Supported domain separation prefixes. A signature created under one purpose
// can never verify under another.
const (
	PurposePolicy  Purpose = "ruru-policy-v1"
	PurposeCommand Purpose = "ruru-cmd-v1"
	PurposeDNS     Purpose = "ruru-dns-v1"
	PurposeRenew   Purpose = "ruru-renew-v1"
	PurposeLicence Purpose = "ruru-licence-v1"
	PurposeKeyRing Purpose = "ruru-keyring-v1"
)

// ValidOperational reports whether p is one of the 5 operational signing purposes
// allowed for keys inside a key ring manifest.
func (p Purpose) ValidOperational() bool {
	switch p {
	case PurposePolicy, PurposeCommand, PurposeDNS, PurposeRenew, PurposeLicence:
		return true
	default:
		return false
	}
}

// Valid reports whether p is any recognised Ruru signing domain prefix.
func (p Purpose) Valid() bool {
	return p.ValidOperational() || p == PurposeKeyRing
}

// Sentinel errors returned by envelope decoding, verification, and key ring operations.
var (
	ErrEnvelopeTooLarge   = errors.New("signed envelope exceeds maximum size")
	ErrPayloadTooLarge    = errors.New("signed payload exceeds maximum size")
	ErrPayloadEmpty       = errors.New("signed payload is empty")
	ErrInvalidEnvelope    = errors.New("invalid signed envelope")
	ErrUnsupportedAlg     = errors.New("unsupported signature algorithm")
	ErrInvalidKID         = errors.New("invalid key id")
	ErrInvalidPurpose     = errors.New("invalid signing purpose")
	ErrUnknownKey         = errors.New("unknown key id")
	ErrPurposeMismatch    = errors.New("key purpose does not match expected domain")
	ErrKeyNotYetValid     = errors.New("signing key is not yet valid")
	ErrKeyExpired         = errors.New("signing key has expired")
	ErrInvalidSignature   = errors.New("signature verification failed")
	ErrManifestReplay     = errors.New("key ring manifest version is not newer than current version")
	ErrInvalidManifest    = errors.New("invalid key ring manifest")
	ErrInvalidKeyMaterial = errors.New("invalid ed25519 key material")
)

var (
	reKID     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	b64Strict = base64.RawURLEncoding.Strict()
)

// SignatureBlock is the wire representation of the "sig" object in an Envelope.
type SignatureBlock struct {
	KID   string `json:"kid"`
	Alg   string `json:"alg"`
	Value string `json:"value"`
}

// Envelope is the wire format of a detached signed object per docs/PROTOCOL.md section 2a.
type Envelope struct {
	PayloadB64 string         `json:"payload_b64"`
	Sig        SignatureBlock `json:"sig"`
}

// DecodedEnvelope holds validated, base64url-decoded envelope components prior
// to signature verification. The Payload bytes are never parsed by this package.
type DecodedEnvelope struct {
	KID       string
	Alg       string
	Payload   []byte
	Signature []byte
}

// ValidateKID checks whether kid matches the strict lowercase key identifier rule.
func ValidateKID(kid string) error {
	if !reKID.MatchString(kid) {
		return fmt.Errorf("%w: %q", ErrInvalidKID, kid)
	}
	return nil
}

// SigningInput returns the exact byte sequence signed by Ed25519:
// domain_prefix || 0x0A || payload_bytes.
func SigningInput(purpose Purpose, payload []byte) []byte {
	out := make([]byte, len(purpose)+1+len(payload))
	n := copy(out, purpose)
	out[n] = 0x0A
	copy(out[n+1:], payload)
	return out
}

// SignDetached computes a raw Ed25519 signature over purpose || 0x0A || payload.
func SignDetached(purpose Purpose, priv ed25519.PrivateKey, payload []byte) ([]byte, error) {
	if !purpose.Valid() {
		return nil, fmt.Errorf("%w: %q", ErrInvalidPurpose, purpose)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: private key length %d", ErrInvalidKeyMaterial, len(priv))
	}
	if len(payload) == 0 {
		return nil, ErrPayloadEmpty
	}
	if len(payload) > MaxPayloadBytes {
		return nil, ErrPayloadTooLarge
	}
	return ed25519.Sign(priv, SigningInput(purpose, payload)), nil
}

// VerifyDetached verifies a raw Ed25519 signature over purpose || 0x0A || payload.
func VerifyDetached(purpose Purpose, pub ed25519.PublicKey, payload, sig []byte) error {
	if !purpose.Valid() {
		return fmt.Errorf("%w: %q", ErrInvalidPurpose, purpose)
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: public key length %d", ErrInvalidKeyMaterial, len(pub))
	}
	if len(payload) == 0 {
		return ErrPayloadEmpty
	}
	if len(payload) > MaxPayloadBytes {
		return ErrPayloadTooLarge
	}
	if len(sig) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	if !ed25519.Verify(pub, SigningInput(purpose, payload), sig) {
		return ErrInvalidSignature
	}
	return nil
}

// Sign signs the exact payload bytes under purpose using priv and encodes the
// detached wire JSON envelope.
func Sign(purpose Purpose, kid string, priv ed25519.PrivateKey, payload []byte) ([]byte, error) {
	if err := ValidateKID(kid); err != nil {
		return nil, err
	}
	sig, err := SignDetached(purpose, priv, payload)
	if err != nil {
		return nil, err
	}
	env := Envelope{
		PayloadB64: b64Strict.EncodeToString(payload),
		Sig: SignatureBlock{
			KID:   kid,
			Alg:   AlgEd25519,
			Value: b64Strict.EncodeToString(sig),
		},
	}
	out, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	if len(out) > MaxEnvelopeBytes {
		return nil, ErrEnvelopeTooLarge
	}
	return out, nil
}

// DecodeEnvelope strictly parses and validates the outer signed envelope JSON
// without touching or parsing the inner payload bytes.
func DecodeEnvelope(raw []byte) (DecodedEnvelope, error) {
	if len(raw) == 0 {
		return DecodedEnvelope{}, fmt.Errorf("%w: empty input", ErrInvalidEnvelope)
	}
	if len(raw) > MaxEnvelopeBytes {
		return DecodedEnvelope{}, ErrEnvelopeTooLarge
	}

	if err := validateStrictJSON(raw, maxEnvelopeJSONDepth); err != nil {
		return DecodedEnvelope{}, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}

	var env Envelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return DecodedEnvelope{}, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	if err := ensureEOF(dec); err != nil {
		return DecodedEnvelope{}, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}

	if env.Sig.Alg != AlgEd25519 {
		return DecodedEnvelope{}, fmt.Errorf("%w: %q", ErrUnsupportedAlg, env.Sig.Alg)
	}
	if err := ValidateKID(env.Sig.KID); err != nil {
		return DecodedEnvelope{}, err
	}
	if env.PayloadB64 == "" {
		return DecodedEnvelope{}, ErrPayloadEmpty
	}
	if b64Strict.DecodedLen(len(env.PayloadB64)) > MaxPayloadBytes {
		return DecodedEnvelope{}, ErrPayloadTooLarge
	}
	payload, err := b64Strict.DecodeString(env.PayloadB64)
	if err != nil {
		return DecodedEnvelope{}, fmt.Errorf("%w: invalid payload_b64: %v", ErrInvalidEnvelope, err)
	}
	if len(payload) == 0 {
		return DecodedEnvelope{}, ErrPayloadEmpty
	}
	if len(payload) > MaxPayloadBytes {
		return DecodedEnvelope{}, ErrPayloadTooLarge
	}

	if env.Sig.Value == "" {
		return DecodedEnvelope{}, fmt.Errorf("%w: empty signature value", ErrInvalidEnvelope)
	}
	sigBytes, err := b64Strict.DecodeString(env.Sig.Value)
	if err != nil {
		return DecodedEnvelope{}, fmt.Errorf("%w: invalid sig.value: %v", ErrInvalidEnvelope, err)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return DecodedEnvelope{}, fmt.Errorf("%w: signature length %d", ErrInvalidEnvelope, len(sigBytes))
	}

	return DecodedEnvelope{
		KID:       env.Sig.KID,
		Alg:       env.Sig.Alg,
		Payload:   payload,
		Signature: sigBytes,
	}, nil
}

// validateStrictJSON walks raw JSON tokens to reject duplicate object keys,
// excessive nesting depth, non-object roots, and trailing garbage.
func validateStrictJSON(raw []byte, maxDepth int) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("root JSON value must be an object")
	}
	if err := walkObject(dec, 1, maxDepth); err != nil {
		return err
	}
	return ensureEOF(dec)
}

func walkObject(dec *json.Decoder, depth, maxDepth int) error {
	if depth > maxDepth {
		return fmt.Errorf("JSON depth exceeds %d", maxDepth)
	}
	seen := make(map[string]struct{})
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return errors.New("expected string object key")
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("duplicate JSON key %q", key)
		}
		seen[key] = struct{}{}

		valTok, err := dec.Token()
		if err != nil {
			return err
		}
		if err := walkValue(dec, valTok, depth, maxDepth); err != nil {
			return err
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return errors.New("expected closing object delimiter")
	}
	return nil
}

func walkArray(dec *json.Decoder, depth, maxDepth int) error {
	if depth > maxDepth {
		return fmt.Errorf("JSON depth exceeds %d", maxDepth)
	}
	for dec.More() {
		valTok, err := dec.Token()
		if err != nil {
			return err
		}
		if err := walkValue(dec, valTok, depth, maxDepth); err != nil {
			return err
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != ']' {
		return errors.New("expected closing array delimiter")
	}
	return nil
}

func walkValue(dec *json.Decoder, tok json.Token, depth, maxDepth int) error {
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		return walkObject(dec, depth+1, maxDepth)
	case '[':
		return walkArray(dec, depth+1, maxDepth)
	default:
		return fmt.Errorf("unexpected delimiter %q", delim)
	}
}

func ensureEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON data")
		}
		return err
	}
	return nil
}
