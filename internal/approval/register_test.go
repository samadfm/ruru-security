// SPDX-License-Identifier: AGPL-3.0-only

package approval

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sort"
	"testing"
)

// Minimal CBOR encoder for tests only.
func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	case n < 65536:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
	b := []byte{major<<5 | 26, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[1:], uint32(n))
	return b
}

func cbor(v any) []byte {
	switch x := v.(type) {
	case int:
		if x >= 0 {
			return cborHead(0, uint64(x))
		}
		return cborHead(1, uint64(-1-x))
	case []byte:
		return append(cborHead(2, uint64(len(x))), x...)
	case string:
		return append(cborHead(3, uint64(len(x))), x...)
	case kv:
		out := cborHead(5, uint64(len(x)))
		for _, p := range x {
			out = append(out, cbor(p.k)...)
			out = append(out, cbor(p.v)...)
		}
		return out
	}
	panic("unsupported")
}

type pair struct{ k, v any }
type kv []pair

type regOpts struct {
	typ, origin, rpID string
	flags             byte
	challenge         []byte
	fmt               string
	trailing          []byte
}

func goodReg(ch []byte) regOpts {
	return regOpts{"webauthn.create", rp.Origin, rp.ID, flagUP | flagUV | flagAT, ch, "none", nil}
}

func makeReg(t *testing.T, cose kv, credID []byte, o regOpts) Registration {
	t.Helper()
	cd, _ := json.Marshal(map[string]any{"type": o.typ, "challenge": base64.RawURLEncoding.EncodeToString(o.challenge), "origin": o.origin})
	h := sha256.Sum256([]byte(o.rpID))
	ad := append([]byte{}, h[:]...)
	ad = append(ad, o.flags, 0, 0, 0, 0)
	ad = append(ad, make([]byte, 16)...)
	ad = append(ad, byte(len(credID)>>8), byte(len(credID)))
	ad = append(ad, credID...)
	ad = append(ad, cbor(cose)...)
	ad = append(ad, o.trailing...)
	att := cbor(kv{{"fmt", o.fmt}, {"attStmt", kv{}}, {"authData", ad}})
	return Registration{ClientDataJSON: cd, AttestationObject: att}
}

func ecCOSE(t *testing.T) (kv, *ecdsa.PrivateKey) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := priv.PublicKey.Bytes()
	return kv{{1, 2}, {3, -7}, {-1, 1}, {-2, pub[1:33]}, {-3, pub[33:]}}, priv
}

func TestRegistrationValid(t *testing.T) {
	ch := bytes.Repeat([]byte{7}, 32)
	cose, priv := ecCOSE(t)
	k, _, err := VerifyRegistration(makeReg(t, cose, []byte("cred-1"), goodReg(ch)), "alice", ch, rp)
	if err != nil {
		t.Fatal(err)
	}
	// The registered key must verify a real assertion from the same private key.
	a := &authenticator{key: k, ec: priv}
	if _, err := Verify(a.assert(t, CommandChallenge([]byte("x")), defaults()), k, CommandChallenge([]byte("x")), rp); err != nil {
		t.Fatalf("registered key does not verify assertions: %v", err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, _, err := VerifyRegistration(makeReg(t, kv{{1, 1}, {3, -8}, {-1, 6}, {-2, []byte(pub)}}, []byte("cred-2"), goodReg(ch)), "bob", ch, rp); err != nil {
		t.Fatalf("ed25519: %v", err)
	}
}

func TestRegistrationAttacks(t *testing.T) {
	ch := bytes.Repeat([]byte{7}, 32)
	cose, _ := ecCOSE(t)
	mut := func(f func(*regOpts)) regOpts { o := goodReg(ch); f(&o); return o }
	cases := map[string]Registration{
		"assertion type":     makeReg(t, cose, []byte("c"), mut(func(o *regOpts) { o.typ = "webauthn.get" })),
		"other challenge":    makeReg(t, cose, []byte("c"), mut(func(o *regOpts) { o.challenge = bytes.Repeat([]byte{8}, 32) })),
		"other origin":       makeReg(t, cose, []byte("c"), mut(func(o *regOpts) { o.origin = "https://evil.example" })),
		"other rp":           makeReg(t, cose, []byte("c"), mut(func(o *regOpts) { o.rpID = "evil.example" })),
		"no user verify":     makeReg(t, cose, []byte("c"), mut(func(o *regOpts) { o.flags = flagUP | flagAT })),
		"no user presence":   makeReg(t, cose, []byte("c"), mut(func(o *regOpts) { o.flags = flagUV | flagAT })),
		"no credential data": makeReg(t, cose, []byte("c"), mut(func(o *regOpts) { o.flags = flagUP | flagUV })),
		"trailing data":      makeReg(t, cose, []byte("c"), mut(func(o *regOpts) { o.trailing = []byte{1, 2, 3} })),
		"empty fmt":          makeReg(t, cose, []byte("c"), mut(func(o *regOpts) { o.fmt = "" })),
		"empty cred id":      makeReg(t, cose, nil, goodReg(ch)),
		"RS256 key":          makeReg(t, kv{{1, 3}, {3, -257}, {-1, []byte{1}}, {-2, []byte{1, 0, 1}}}, []byte("c"), goodReg(ch)),
		"EC on wrong curve":  makeReg(t, kv{{1, 2}, {3, -7}, {-1, 2}, {-2, make([]byte, 32)}, {-3, make([]byte, 32)}}, []byte("c"), goodReg(ch)),
		"EC point off curve": makeReg(t, kv{{1, 2}, {3, -7}, {-1, 1}, {-2, make([]byte, 32)}, {-3, make([]byte, 32)}}, []byte("c"), goodReg(ch)),
		"EdDSA short key":    makeReg(t, kv{{1, 1}, {3, -8}, {-1, 6}, {-2, make([]byte, 31)}}, []byte("c"), goodReg(ch)),
		"alg mismatch":       makeReg(t, kv{{1, 1}, {3, -7}, {-1, 6}, {-2, make([]byte, 32)}}, []byte("c"), goodReg(ch)),
	}
	names := make([]string, 0, len(cases))
	for n := range cases {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if _, _, err := VerifyRegistration(cases[n], "alice", ch, rp); !errors.Is(err, ErrRegistration) {
			t.Errorf("%s accepted: %v", n, err)
		}
	}
	// Extra bytes after the attestation object.
	r := makeReg(t, cose, []byte("c"), goodReg(ch))
	r.AttestationObject = append(r.AttestationObject, 0)
	if _, _, err := VerifyRegistration(r, "alice", ch, rp); err == nil {
		t.Error("trailing attestation bytes accepted")
	}
}

func TestCBORRejects(t *testing.T) {
	bad := map[string][]byte{
		"indefinite map":   {0xbf, 0xff},
		"tag":              {0xc0, 0x00},
		"float":            {0xf9, 0x00, 0x00},
		"duplicate key":    append(append(cborHead(5, 2), cbor("a")...), append(cbor(1), append(cbor("a"), cbor(2)...)...)...),
		"string too long":  {0x45, 1, 2},
		"short header":     {0x19, 1},
		"huge array":       cborHead(4, 100000),
		"bytes as map key": append(append(cborHead(5, 1), cbor([]byte{1})...), cbor(1)...),
	}
	deep := []byte{}
	for i := 0; i < 20; i++ {
		deep = append(deep, 0x81)
	}
	bad["too deep"] = append(deep, 0x00)
	for n, b := range bad {
		if _, _, err := decodeCBOR(b, 0); err == nil {
			t.Errorf("%s accepted", n)
		}
	}
}

func FuzzVerifyRegistration(f *testing.F) {
	ch := bytes.Repeat([]byte{7}, 32)
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, att []byte) {
		cd, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": base64.RawURLEncoding.EncodeToString(ch), "origin": rp.Origin})
		k, _, err := VerifyRegistration(Registration{ClientDataJSON: cd, AttestationObject: att}, "x", ch, rp)
		if err == nil && (len(k.CredentialID) == 0 || (k.Alg != AlgES256 && k.Alg != AlgEdDSA)) {
			t.Fatalf("invalid key accepted: %+v", k)
		}
	})
}

func FuzzDecodeCBOR(f *testing.F) {
	f.Add([]byte{0xa1, 0x01, 0x02})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, n, err := decodeCBOR(b, 0)
		if err == nil && (n < 1 || n > len(b)) {
			t.Fatalf("bad length %d of %d", n, len(b))
		}
	})
}
