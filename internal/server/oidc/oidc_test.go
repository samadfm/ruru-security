// SPDX-License-Identifier: AGPL-3.0-only

package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

const issuer = "https://login.example.com/tenant-a/v2.0"

type idp struct {
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey
}

func newIdP(t testing.TB) *idp {
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &idp{rsa: r, ec: e}
}

func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (i *idp) jwks() []byte {
	pad := func(b []byte) []byte { out := make([]byte, 32); copy(out[32-len(b):], b); return out }
	doc := map[string]any{"keys": []map[string]any{
		{"kty": "RSA", "kid": "r1", "use": "sig", "alg": "RS256", "n": enc(i.rsa.N.Bytes()), "e": enc(big.NewInt(int64(i.rsa.E)).Bytes())},
		{"kty": "EC", "kid": "e1", "crv": "P-256", "x": enc(pad(i.ec.X.Bytes())), "y": enc(pad(i.ec.Y.Bytes()))},
	}}
	b, _ := json.Marshal(doc)
	return b
}

func (i *idp) sign(t testing.TB, hdr map[string]any, cl map[string]any) string {
	hb, _ := json.Marshal(hdr)
	cb, _ := json.Marshal(cl)
	input := enc(hb) + "." + enc(cb)
	d := sha256.Sum256([]byte(input))
	var sig []byte
	switch hdr["alg"] {
	case "RS256":
		s, err := rsa.SignPKCS1v15(rand.Reader, i.rsa, crypto.SHA256, d[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = s
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, i.ec, d[:])
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case "HS256":
		// Classic confusion: HMAC with the public key as the secret.
		m := hmac.New(sha256.New, i.jwks())
		m.Write([]byte(input))
		sig = m.Sum(nil)
	case "none":
		sig = nil
	}
	return input + "." + enc(sig)
}

func goodClaims() map[string]any {
	return map[string]any{"iss": issuer, "sub": "user-123", "aud": "ruru-client", "exp": now.Add(5 * time.Minute).Unix(),
		"iat": now.Unix(), "nonce": "n-1", "email": "alice@example.com", "email_verified": true}
}

func provider(t testing.TB, i *idp) *Provider {
	p := &Provider{ID: "p1", Issuer: issuer, ClientID: "ruru-client"}
	if err := p.SetJWKS(i.jwks()); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestValidTokens(t *testing.T) {
	i := newIdP(t)
	p := provider(t, i)
	for _, h := range []map[string]any{{"alg": "RS256", "kid": "r1"}, {"alg": "ES256", "kid": "e1", "typ": "JWT"}} {
		id, err := p.VerifyIDToken(i.sign(t, h, goodClaims()), "n-1", now)
		if err != nil {
			t.Fatalf("%v: %v", h["alg"], err)
		}
		if id.Key() != issuer+"|user-123" {
			t.Fatalf("key %q", id.Key())
		}
	}
}

func TestAttacks(t *testing.T) {
	i := newIdP(t)
	p := provider(t, i)
	evil := newIdP(t)
	rs := map[string]any{"alg": "RS256", "kid": "r1"}
	with := func(k string, v any) map[string]any { c := goodClaims(); c[k] = v; return c }
	without := func(k string) map[string]any { c := goodClaims(); delete(c, k); return c }

	cases := []struct {
		name  string
		token string
		nonce string
		want  error
	}{
		{"alg none", i.sign(t, map[string]any{"alg": "none", "kid": "r1"}, goodClaims()), "n-1", ErrAlgorithm},
		{"HS256 with public key", i.sign(t, map[string]any{"alg": "HS256", "kid": "r1"}, goodClaims()), "n-1", ErrAlgorithm},
		{"RS256 header on EC key", i.sign(t, map[string]any{"alg": "RS256", "kid": "e1"}, goodClaims()), "n-1", ErrAlgorithm},
		{"jku header", i.sign(t, map[string]any{"alg": "RS256", "kid": "r1", "jku": "https://evil.example/keys"}, goodClaims()), "n-1", ErrAlgorithm},
		{"embedded jwk", i.sign(t, map[string]any{"alg": "RS256", "kid": "r1", "jwk": map[string]any{"kty": "RSA"}}, goodClaims()), "n-1", ErrAlgorithm},
		{"x5u header", i.sign(t, map[string]any{"alg": "RS256", "kid": "r1", "x5u": "https://evil.example"}, goodClaims()), "n-1", ErrAlgorithm},
		{"crit header", i.sign(t, map[string]any{"alg": "RS256", "kid": "r1", "crit": []string{"x"}}, goodClaims()), "n-1", ErrAlgorithm},
		{"unknown kid", i.sign(t, map[string]any{"alg": "RS256", "kid": "zz"}, goodClaims()), "n-1", ErrKey},
		{"signed by other IdP", evil.sign(t, rs, goodClaims()), "n-1", ErrSignature},
		{"wrong issuer", i.sign(t, rs, with("iss", "https://login.example.com/tenant-b/v2.0")), "n-1", ErrClaims},
		{"issuer trailing slash", i.sign(t, rs, with("iss", issuer+"/")), "n-1", ErrClaims},
		{"other audience", i.sign(t, rs, with("aud", "other-app")), "n-1", ErrClaims},
		{"multi aud without azp", i.sign(t, rs, with("aud", []string{"ruru-client", "other"})), "n-1", ErrClaims},
		{"azp other client", i.sign(t, rs, with("azp", "other")), "n-1", ErrClaims},
		{"expired", i.sign(t, rs, with("exp", now.Add(-2*time.Minute).Unix())), "n-1", ErrTime},
		{"no exp", i.sign(t, rs, without("exp")), "n-1", ErrTime},
		{"iat in future", i.sign(t, rs, with("iat", now.Add(10*time.Minute).Unix())), "n-1", ErrTime},
		{"old iat", i.sign(t, rs, with("iat", now.Add(-10*time.Minute).Unix())), "n-1", ErrTime},
		{"nbf future", i.sign(t, rs, with("nbf", now.Add(10*time.Minute).Unix())), "n-1", ErrTime},
		{"nonce mismatch", i.sign(t, rs, goodClaims()), "n-2", ErrNonce},
		{"empty nonce expected", i.sign(t, rs, with("nonce", "")), "", ErrNonce},
		{"empty sub", i.sign(t, rs, with("sub", "")), "n-1", ErrClaims},
		{"sub with separator", i.sign(t, rs, with("sub", "a|b")), "n-1", ErrClaims},
		{"2 parts", "a.b", "n-1", ErrToken},
		{"padded base64", strings.Replace(i.sign(t, rs, goodClaims()), ".", "=.", 1), "n-1", ErrToken},
	}
	for _, c := range cases {
		if _, err := p.VerifyIDToken(c.token, c.nonce, now); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v want %v", c.name, err, c.want)
		}
	}

	// Tampered payload: swap the email and subject after signing.
	tok := i.sign(t, rs, goodClaims())
	parts := strings.Split(tok, ".")
	c := goodClaims()
	c["sub"], c["email"] = "victim", "victim@example.com"
	cb, _ := json.Marshal(c)
	if _, err := p.VerifyIDToken(parts[0]+"."+enc(cb)+"."+parts[2], "n-1", now); !errors.Is(err, ErrSignature) {
		t.Errorf("tampered payload: %v", err)
	}
}

func TestEmailIsNotIdentity(t *testing.T) {
	i := newIdP(t)
	p := provider(t, i)
	rs := map[string]any{"alg": "RS256", "kid": "r1"}
	a, _ := p.VerifyIDToken(i.sign(t, rs, goodClaims()), "n-1", now)
	c := goodClaims()
	c["sub"] = "attacker-999" // same email, different person (nOAuth)
	b, _ := p.VerifyIDToken(i.sign(t, rs, c), "n-1", now)
	if a.Key() == b.Key() {
		t.Fatal("2 different subjects with the same email map to 1 account")
	}
}

func TestWeakKeysRefused(t *testing.T) {
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	doc, _ := json.Marshal(map[string]any{"keys": []map[string]any{{"kty": "RSA", "kid": "s", "n": enc(small.N.Bytes()), "e": enc(big.NewInt(int64(small.E)).Bytes())}}})
	p := &Provider{ID: "p", Issuer: issuer, ClientID: "c"}
	if err := p.SetJWKS(doc); !errors.Is(err, ErrProvider) {
		t.Fatalf("1024 bit key accepted: %v", err)
	}
	p2 := &Provider{ID: "p", Issuer: "http://insecure.example", ClientID: "c"}
	if err := p2.SetJWKS(newIdP(t).jwks()); !errors.Is(err, ErrProvider) {
		t.Fatal("http issuer accepted")
	}
}

func TestTransactions(t *testing.T) {
	s := NewTransactionStore(100)
	p := &Provider{ID: "p1", Issuer: issuer, RequireIssParam: true}
	tx, err := s.Begin("p1", "console.example", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(tx.CodeVerifier) < 43 || tx.CodeChallenge() == tx.CodeVerifier {
		t.Fatal("bad PKCE")
	}
	if _, err := s.Finish(tx.State, "console.example", issuer, p, now.Add(time.Minute)); err != nil {
		t.Fatalf("valid finish: %v", err)
	}
	if _, err := s.Finish(tx.State, "console.example", issuer, p, now.Add(time.Minute)); !errors.Is(err, ErrState) {
		t.Error("state reused")
	}
	check := func(name, host, iss string, prov *Provider, at time.Time, want error) {
		t.Helper()
		tx, _ := s.Begin("p1", "console.example", now)
		if _, err := s.Finish(tx.State, host, iss, prov, at); !errors.Is(err, want) {
			t.Errorf("%s: got %v want %v", name, err, want)
		}
	}
	check("expired", "console.example", issuer, p, now.Add(6*time.Minute), ErrState)
	check("other host", "evil.example", issuer, p, now, ErrState)
	check("mix up other provider", "console.example", issuer, &Provider{ID: "p2", Issuer: issuer}, now, ErrState)
	check("iss missing when required", "console.example", "", p, now, ErrIssuerParam)
	check("iss from other IdP", "console.example", "https://evil.example", p, now, ErrIssuerParam)
	if _, err := s.Finish("", "console.example", issuer, p, now); !errors.Is(err, ErrState) {
		t.Error("empty state accepted")
	}
	small := NewTransactionStore(1)
	_, _ = small.Begin("p1", "h", now)
	if _, err := small.Begin("p1", "h", now); err == nil {
		t.Error("store bound ignored")
	}
}

func FuzzVerifyIDToken(f *testing.F) {
	i := newIdP(f)
	p := provider(f, i)
	good := i.sign(f, map[string]any{"alg": "RS256", "kid": "r1"}, goodClaims())
	f.Add(good)
	f.Add("eyJhbGciOiJub25lIn0.e30.")
	f.Fuzz(func(t *testing.T, tok string) {
		if _, err := p.VerifyIDToken(tok, "n-1", now); err == nil && tok != good {
			t.Fatalf("forged token accepted: %q", tok)
		}
	})
}
