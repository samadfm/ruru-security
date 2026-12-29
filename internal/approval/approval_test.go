// SPDX-License-Identifier: AGPL-3.0-only

package approval

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
)

var rp = RelyingParty{ID: "ruru.example.nz", Origin: "https://ruru.example.nz"}

const tenant = "11111111-1111-1111-1111-111111111111"

// authenticator simulates a security key.
type authenticator struct {
	key  Key
	ec   *ecdsa.PrivateKey
	ed   ed25519.PrivateKey
	sign uint32
}

func newES256(t testing.TB, admin, cred string) *authenticator {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return &authenticator{key: Key{AdminID: admin, CredentialID: []byte(cred), Alg: AlgES256, PublicKey: pub}, ec: priv}
}

func newEd(t testing.TB, admin, cred string) *authenticator {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &authenticator{key: Key{AdminID: admin, CredentialID: []byte(cred), Alg: AlgEdDSA, PublicKey: pub}, ed: priv}
}

type opts struct {
	typ, origin, rpID string
	flags             byte
	cross             bool
}

func defaults() opts { return opts{"webauthn.get", rp.Origin, rp.ID, flagUP | flagUV, false} }

func (a *authenticator) assert(t testing.TB, challenge []byte, o opts) Assertion {
	cd, _ := json.Marshal(map[string]any{
		"type": o.typ, "challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"origin": o.origin, "crossOrigin": o.cross,
	})
	rpHash := sha256.Sum256([]byte(o.rpID))
	a.sign++
	ad := append(rpHash[:], o.flags, byte(a.sign>>24), byte(a.sign>>16), byte(a.sign>>8), byte(a.sign))
	cdHash := sha256.Sum256(cd)
	signed := append(append([]byte{}, ad...), cdHash[:]...)
	var sig []byte
	if a.ec != nil {
		d := sha256.Sum256(signed)
		var err error
		sig, err = ecdsa.SignASN1(rand.Reader, a.ec, d[:])
		if err != nil {
			t.Fatal(err)
		}
	} else {
		sig = ed25519.Sign(a.ed, signed)
	}
	return Assertion{CredentialID: a.key.CredentialID, AuthenticatorData: ad, ClientDataJSON: cd, Signature: sig}
}

func TestVerify(t *testing.T) {
	ch := CommandChallenge([]byte(`{"cmd":"isolate"}`))
	for _, a := range []*authenticator{newES256(t, "alice", "c1"), newEd(t, "bob", "c2")} {
		if _, err := Verify(a.assert(t, ch, defaults()), a.key, ch, rp); err != nil {
			t.Fatalf("alg %d valid assertion rejected: %v", a.key.Alg, err)
		}
		bad := func(name string, o opts, want error) {
			t.Helper()
			if _, err := Verify(a.assert(t, ch, o), a.key, ch, rp); !errors.Is(err, want) {
				t.Errorf("alg %d %s: got %v want %v", a.key.Alg, name, err, want)
			}
		}
		o := defaults()
		o.typ = "webauthn.create"
		bad("create type", o, ErrBadInput)
		o = defaults()
		o.origin = "https://evil.example"
		bad("origin", o, ErrOrigin)
		o = defaults()
		o.cross = true
		bad("cross origin", o, ErrOrigin)
		o = defaults()
		o.rpID = "evil.example"
		bad("rp id", o, ErrOrigin)
		o = defaults()
		o.flags = flagUP
		bad("no UV", o, ErrUserVerification)
		o = defaults()
		o.flags = flagUV
		bad("no UP", o, ErrUserVerification)

		other := CommandChallenge([]byte(`{"cmd":"release"}`))
		if _, err := Verify(a.assert(t, other, defaults()), a.key, ch, rp); !errors.Is(err, ErrChallenge) {
			t.Errorf("other challenge: %v", err)
		}
		as := a.assert(t, ch, defaults())
		as.Signature[len(as.Signature)/2] ^= 0xFF
		if _, err := Verify(as, a.key, ch, rp); err == nil {
			t.Error("tampered signature accepted")
		}
		as = a.assert(t, ch, defaults())
		as.AuthenticatorData[33] ^= 0x01
		if _, err := Verify(as, a.key, ch, rp); !errors.Is(err, ErrSignature) {
			t.Errorf("tampered authdata: %v", err)
		}
	}
}

func TestChallengeDomainSeparation(t *testing.T) {
	p := []byte("same bytes")
	cmd := string(CommandChallenge(p))
	man := string(ManifestChallenge(p))
	addr := string(AddressChangeChallenge(p))
	if cmd == man || cmd == addr || man == addr {
		t.Fatal("command, manifest, and address challenges must all differ")
	}
}

func signedManifest(t *testing.T, root *authenticator, m Manifest) ([]byte, Assertion) {
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw, root.assert(t, ManifestChallenge(raw), defaults())
}

func TestManifestAndQuorum(t *testing.T) {
	root := newES256(t, "owner", "root")
	alice := newES256(t, "alice", "a1")
	alice2 := newEd(t, "alice", "a2") // second key, same admin
	bob := newEd(t, "bob", "b1")
	mallory := newES256(t, "mallory", "m1") // not in manifest

	raw, rootSig := signedManifest(t, root, Manifest{TenantID: tenant, Version: 2, Keys: []Key{alice.key, alice2.key, bob.key}})
	m, err := VerifyManifest(raw, rootSig, root.key, rp, tenant, 1)
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	if _, err := VerifyManifest(raw, rootSig, root.key, rp, tenant, 2); !errors.Is(err, ErrRollback) {
		t.Errorf("rollback: %v", err)
	}
	if _, err := VerifyManifest(raw, rootSig, root.key, rp, "22222222-2222-2222-2222-222222222222", 1); !errors.Is(err, ErrTenant) {
		t.Errorf("tenant: %v", err)
	}
	// A server forged manifest signed by a non root key.
	fraw, fsig := signedManifest(t, mallory, Manifest{TenantID: tenant, Version: 9, Keys: []Key{mallory.key}})
	if _, err := VerifyManifest(fraw, fsig, root.key, rp, tenant, 1); err == nil {
		t.Error("manifest not signed by root accepted")
	}
	// Changing 1 byte after approval.
	tampered := append([]byte{}, raw...)
	tampered[len(tampered)-2] = ' '
	if _, err := VerifyManifest(tampered, rootSig, root.key, rp, tenant, 1); err == nil {
		t.Error("tampered manifest accepted")
	}

	cmd := []byte(`{"cmd":"run_script","device":"d1","seq":7}`)
	ch := CommandChallenge(cmd)
	if err := VerifyQuorum(m, []Assertion{alice.assert(t, ch, defaults()), bob.assert(t, ch, defaults())}, cmd, rp, 2); err != nil {
		t.Errorf("2 admins: %v", err)
	}
	if err := VerifyQuorum(m, []Assertion{alice.assert(t, ch, defaults()), alice2.assert(t, ch, defaults())}, cmd, rp, 2); !errors.Is(err, ErrQuorum) {
		t.Errorf("same admin twice counted: %v", err)
	}
	a := alice.assert(t, ch, defaults())
	if err := VerifyQuorum(m, []Assertion{a, a}, cmd, rp, 2); !errors.Is(err, ErrQuorum) {
		t.Errorf("replayed assertion counted twice: %v", err)
	}
	if err := VerifyQuorum(m, []Assertion{alice.assert(t, ch, defaults()), mallory.assert(t, ch, defaults())}, cmd, rp, 2); !errors.Is(err, ErrQuorum) {
		t.Errorf("unknown key counted: %v", err)
	}
	other := []byte(`{"cmd":"run_script","device":"d2","seq":7}`)
	if err := VerifyQuorum(m, []Assertion{alice.assert(t, ch, defaults()), bob.assert(t, ch, defaults())}, other, rp, 2); !errors.Is(err, ErrQuorum) {
		t.Errorf("approval reused for another device: %v", err)
	}
}

func FuzzVerify(f *testing.F) {
	a := newES256(f, "alice", "c1")
	ch := CommandChallenge([]byte("x"))
	good := a.assert(f, ch, defaults())
	f.Add(good.AuthenticatorData, good.ClientDataJSON, good.Signature)
	f.Fuzz(func(t *testing.T, ad, cd, sig []byte) {
		as := Assertion{CredentialID: a.key.CredentialID, AuthenticatorData: ad, ClientDataJSON: cd, Signature: sig}
		if _, err := Verify(as, a.key, ch, rp); err == nil {
			// Only the genuine assertion may pass.
			if string(ad) != string(good.AuthenticatorData) || string(cd) != string(good.ClientDataJSON) {
				t.Fatalf("forged assertion accepted")
			}
		}
	})
}

func FuzzVerifyManifest(f *testing.F) {
	root := newEd(f, "owner", "root")
	f.Add([]byte(`{"tenant_id":"` + tenant + `","version":2,"keys":[]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		// The root never signed raw, so nothing may be accepted.
		sig := root.assert(t, ManifestChallenge([]byte("something else")), defaults())
		if _, err := VerifyManifest(raw, sig, root.key, rp, tenant, 0); err == nil {
			t.Fatal("unsigned manifest accepted")
		}
	})
}
