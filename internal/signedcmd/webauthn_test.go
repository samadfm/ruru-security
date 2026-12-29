// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"
)

func makeTestWebAuthnAssertion(t *testing.T, keyID string, priv crypto.Signer, rpID, origin string, challenge [32]byte, flags byte, signCount uint32) Signature {
	t.Helper()
	rpHash := sha256.Sum256([]byte(rpID))
	authData := make([]byte, 37)
	copy(authData[:32], rpHash[:])
	authData[32] = flags
	binary.BigEndian.PutUint32(authData[33:37], signCount)

	cdRaw, err := json.Marshal(clientData{
		Type:      "webauthn.get",
		Challenge: base64.RawURLEncoding.EncodeToString(challenge[:]),
		Origin:    origin,
	})
	if err != nil {
		t.Fatal(err)
	}
	cdHash := sha256.Sum256(cdRaw)
	signed := append(append([]byte(nil), authData...), cdHash[:]...)

	var sigBytes []byte
	switch k := priv.(type) {
	case *ecdsa.PrivateKey:
		digest := sha256.Sum256(signed)
		sigBytes, err = ecdsa.SignASN1(rand.Reader, k, digest[:])
		if err != nil {
			t.Fatal(err)
		}
	case ed25519.PrivateKey:
		sigBytes = ed25519.Sign(k, signed)
	default:
		t.Fatalf("unsupported key type %T", priv)
	}

	return Signature{
		KeyID:             keyID,
		AuthenticatorData: base64.RawURLEncoding.EncodeToString(authData),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(cdRaw),
		Signature:         base64.RawURLEncoding.EncodeToString(sigBytes),
	}
}

func spkiB64(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(der)
}

func TestVerifyWebAuthnAssertionES256AndEd25519(t *testing.T) {
	policy := WebAuthnPolicy{
		AllowedOrigins: []string{"https://console.example.co.nz"},
	}
	ch := sha256.Sum256([]byte(`{"action":"firewall.enable"}`))

	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPub, alg, err := ParseSPKIPublicKey(spkiB64(t, &ecPriv.PublicKey))
	if err != nil || alg != "ES256" {
		t.Fatalf("ParseSPKIPublicKey(ES256) = (%v, %q, %v)", ecPub, alg, err)
	}
	ecSig := makeTestWebAuthnAssertion(t, "cred-es256", ecPriv, "console.example.co.nz", "https://console.example.co.nz", ch, webAuthnFlagUP|webAuthnFlagUV, 5)
	sc, err := VerifyWebAuthnAssertion(ecSig, ecPub, ch, policy, 4)
	if err != nil || sc != 5 {
		t.Fatalf("ES256 verify failed: sc=%d err=%v", sc, err)
	}

	// SignCount rollback must fail.
	if _, err := VerifyWebAuthnAssertion(ecSig, ecPub, ch, policy, 5); err == nil {
		t.Fatal("expected signCount rollback (5 <= 5) to fail")
	}

	// Ed25519 assertion succeeds.
	edPubRaw, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, alg, err := ParseSPKIPublicKey(spkiB64(t, edPubRaw))
	if err != nil || alg != "Ed25519" {
		t.Fatalf("ParseSPKIPublicKey(Ed25519) = (%v, %q, %v)", edPub, alg, err)
	}
	edSig := makeTestWebAuthnAssertion(t, "cred-ed25519", edPriv, "console.example.co.nz", "https://console.example.co.nz", ch, webAuthnFlagUP|webAuthnFlagUV, 0)
	if _, err := VerifyWebAuthnAssertion(edSig, edPub, ch, policy, 0); err != nil {
		t.Fatalf("Ed25519 verify failed: %v", err)
	}

	// Failure cases: missing UV flag, wrong origin, wrong rpIdHash, wrong challenge.
	noUV := makeTestWebAuthnAssertion(t, "cred-es256", ecPriv, "console.example.co.nz", "https://console.example.co.nz", ch, webAuthnFlagUP, 6)
	if _, err := VerifyWebAuthnAssertion(noUV, ecPub, ch, policy, 5); err == nil {
		t.Fatal("expected missing UV flag to fail")
	}
	wrongOrigin := makeTestWebAuthnAssertion(t, "cred-es256", ecPriv, "console.example.co.nz", "https://evil.example.com", ch, webAuthnFlagUP|webAuthnFlagUV, 6)
	if _, err := VerifyWebAuthnAssertion(wrongOrigin, ecPub, ch, policy, 5); err == nil {
		t.Fatal("expected wrong origin to fail")
	}
	wrongRP := makeTestWebAuthnAssertion(t, "cred-es256", ecPriv, "evil.example.com", "https://console.example.co.nz", ch, webAuthnFlagUP|webAuthnFlagUV, 6)
	if _, err := VerifyWebAuthnAssertion(wrongRP, ecPub, ch, policy, 5); err == nil {
		t.Fatal("expected wrong rpIdHash to fail")
	}
	wrongCh := sha256.Sum256([]byte(`{"action":"script.run"}`))
	if _, err := VerifyWebAuthnAssertion(ecSig, ecPub, wrongCh, policy, 4); err == nil {
		t.Fatal("expected wrong challenge to fail")
	}
}
