// SPDX-License-Identifier: AGPL-3.0-only

package approval

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

// Registration ceremony verification (task T-092). The browser returns
// clientDataJSON and attestationObject from navigator.credentials.create.
// Ruru does not trust attestation certificates (it requests attestation
// "none"); it only needs the credential public key, proof that the ceremony
// was for this server's challenge, origin and RP ID, and that the user was
// present and verified. Standard library only, with a small strict CBOR reader.

// Limits on untrusted registration input.
const (
	MaxAttestationObject = 16 << 10
	maxCBORDepth         = 8
	maxCBORItems         = 256
	flagAT               = 0x40 // attested credential data included
	flagED               = 0x80 // extension data included
)

// ErrRegistration is returned for any registration that must not be accepted.
var ErrRegistration = errors.New("approval: invalid passkey registration")

// Registration is the browser's response to navigator.credentials.create.
type Registration struct {
	ClientDataJSON    []byte `json:"client_data_json"`
	AttestationObject []byte `json:"attestation_object"`
}

// VerifyRegistration checks a registration ceremony and returns the new key.
// adminID is attached to the key; challenge is the single use server value.
func VerifyRegistration(r Registration, adminID string, challenge []byte, rp RelyingParty) (Key, uint32, error) {
	fail := func(why string) (Key, uint32, error) {
		return Key{}, 0, fmt.Errorf("%w: %s", ErrRegistration, why)
	}
	if adminID == "" || len(adminID) > 64 || len(challenge) < 16 {
		return fail("bad arguments")
	}
	if len(r.ClientDataJSON) == 0 || len(r.ClientDataJSON) > MaxClientDataJSON ||
		len(r.AttestationObject) == 0 || len(r.AttestationObject) > MaxAttestationObject {
		return fail("size")
	}
	var cd clientData
	if err := json.Unmarshal(r.ClientDataJSON, &cd); err != nil || cd.Type != "webauthn.create" {
		return fail("client data type")
	}
	got, err := base64.RawURLEncoding.DecodeString(cd.Challenge)
	if err != nil || subtle.ConstantTimeCompare(got, challenge) != 1 {
		return fail("challenge")
	}
	if cd.Origin != rp.Origin || cd.CrossOrigin || cd.TopOrigin != "" {
		return fail("origin")
	}

	obj, used, err := decodeCBOR(r.AttestationObject, 0)
	if err != nil || used != len(r.AttestationObject) {
		return fail("attestation object encoding")
	}
	m, ok := obj.(map[any]any)
	if !ok {
		return fail("attestation object type")
	}
	if fmtName, _ := m["fmt"].(string); fmtName == "" {
		return fail("attestation format")
	}
	ad, ok := m["authData"].([]byte)
	if !ok || len(ad) < 37+16+2 {
		return fail("authenticator data")
	}
	rpHash := sha256.Sum256([]byte(rp.ID))
	if subtle.ConstantTimeCompare(ad[:32], rpHash[:]) != 1 {
		return fail("relying party")
	}
	flags := ad[32]
	if flags&flagUP == 0 || flags&flagUV == 0 {
		return fail("user presence and verification required")
	}
	if flags&flagAT == 0 {
		return fail("no credential data")
	}
	counter := binary.BigEndian.Uint32(ad[33:37])
	p := 37 + 16 // skip AAGUID
	credLen := int(binary.BigEndian.Uint16(ad[p : p+2]))
	p += 2
	if credLen == 0 || credLen > MaxCredentialID || p+credLen > len(ad) {
		return fail("credential id")
	}
	credID := append([]byte(nil), ad[p:p+credLen]...)
	p += credLen
	coseItem, n, err := decodeCBOR(ad[p:], 0)
	if err != nil {
		return fail("credential key encoding")
	}
	if rest := len(ad) - p - n; rest != 0 && flags&flagED == 0 {
		return fail("trailing authenticator data")
	}
	key, err := coseToKey(coseItem)
	if err != nil {
		return fail(err.Error())
	}
	key.AdminID = adminID
	key.CredentialID = credID
	return key, counter, nil
}

// coseToKey accepts only ES256 on P-256 and EdDSA on Ed25519.
func coseToKey(item any) (Key, error) {
	m, ok := item.(map[any]any)
	if !ok {
		return Key{}, errors.New("credential key type")
	}
	kty, _ := m[int64(1)].(int64)
	alg, _ := m[int64(3)].(int64)
	crv, _ := m[int64(-1)].(int64)
	x, _ := m[int64(-2)].([]byte)
	switch {
	case kty == 2 && alg == AlgES256 && crv == 1:
		y, _ := m[int64(-3)].([]byte)
		if len(x) != 32 || len(y) != 32 {
			return Key{}, errors.New("ec point size")
		}
		pub := append([]byte{4}, append(append([]byte{}, x...), y...)...)
		if _, err := ecdsa.ParseUncompressedPublicKey(ecdsaP256(), pub); err != nil {
			return Key{}, errors.New("ec point invalid")
		}
		return Key{Alg: AlgES256, PublicKey: pub}, nil
	case kty == 1 && alg == AlgEdDSA && crv == 6:
		if len(x) != ed25519.PublicKeySize {
			return Key{}, errors.New("ed25519 key size")
		}
		return Key{Alg: AlgEdDSA, PublicKey: append([]byte(nil), x...)}, nil
	}
	return Key{}, errors.New("unsupported key algorithm")
}

// decodeCBOR reads 1 definite length CBOR item (RFC 8949 subset: unsigned
// and negative integers, byte and text strings, arrays, maps with integer or
// text keys, simple false, true and null). Indefinite lengths, tags, floats,
// duplicate map keys and deep nesting are refused. Returns bytes used.
func decodeCBOR(b []byte, depth int) (any, int, error) {
	if depth > maxCBORDepth {
		return nil, 0, errors.New("cbor too deep")
	}
	if len(b) == 0 {
		return nil, 0, errors.New("cbor empty")
	}
	major := b[0] >> 5
	info := b[0] & 0x1f
	var arg uint64
	p := 1
	switch {
	case info < 24:
		arg = uint64(info)
	case info == 24:
		if len(b) < 2 {
			return nil, 0, errors.New("cbor short")
		}
		arg, p = uint64(b[1]), 2
	case info == 25:
		if len(b) < 3 {
			return nil, 0, errors.New("cbor short")
		}
		arg, p = uint64(binary.BigEndian.Uint16(b[1:3])), 3
	case info == 26:
		if len(b) < 5 {
			return nil, 0, errors.New("cbor short")
		}
		arg, p = uint64(binary.BigEndian.Uint32(b[1:5])), 5
	case info == 27:
		if len(b) < 9 {
			return nil, 0, errors.New("cbor short")
		}
		arg, p = binary.BigEndian.Uint64(b[1:9]), 9
	default:
		return nil, 0, errors.New("cbor indefinite or reserved")
	}
	switch major {
	case 0:
		if arg > 1<<62 {
			return nil, 0, errors.New("cbor int range")
		}
		return int64(arg), p, nil // #nosec G115 -- checked above
	case 1:
		if arg > 1<<62 {
			return nil, 0, errors.New("cbor int range")
		}
		return -1 - int64(arg), p, nil // #nosec G115 -- checked above
	case 2, 3:
		if arg > uint64(len(b)-p) { // #nosec G115 -- len(b)-p is not negative
			return nil, 0, errors.New("cbor string length")
		}
		n := int(arg) // #nosec G115 -- bounded by len(b)
		s := append([]byte(nil), b[p:p+n]...)
		if major == 3 {
			return string(s), p + n, nil
		}
		return s, p + n, nil
	case 4:
		if arg > maxCBORItems {
			return nil, 0, errors.New("cbor array too long")
		}
		out := make([]any, 0, arg)
		for i := uint64(0); i < arg; i++ {
			v, n, err := decodeCBOR(b[p:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			out = append(out, v)
			p += n
		}
		return out, p, nil
	case 5:
		if arg > maxCBORItems {
			return nil, 0, errors.New("cbor map too long")
		}
		out := make(map[any]any, arg)
		for i := uint64(0); i < arg; i++ {
			k, n, err := decodeCBOR(b[p:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			p += n
			switch k.(type) {
			case int64, string:
			default:
				return nil, 0, errors.New("cbor map key type")
			}
			if _, dup := out[k]; dup {
				return nil, 0, errors.New("cbor duplicate key")
			}
			v, n, err := decodeCBOR(b[p:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			p += n
			out[k] = v
		}
		return out, p, nil
	case 7:
		switch info {
		case 20:
			return false, p, nil
		case 21:
			return true, p, nil
		case 22:
			return nil, p, nil
		}
		return nil, 0, errors.New("cbor simple or float not allowed")
	}
	return nil, 0, errors.New("cbor tags not allowed")
}
