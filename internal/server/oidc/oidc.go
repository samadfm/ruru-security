// SPDX-License-Identifier: AGPL-3.0-only

// Package oidc verifies OpenID Connect sign in for the Ruru console
// (ADR-032 B, task T-064). Standard library only.
//
// Rules enforced here:
//   - Accounts are keyed by issuer plus subject, never by email (nOAuth 2023).
//   - Only RS256 (2048 bit or larger) and ES256 (P-256) signatures.
//   - Tokens carrying jku, x5u, jwk, x5c or crit headers are refused, so a
//     token can never point at its own verification key.
//   - Exact issuer; audience must contain the client id; azp must equal the
//     client id when present or when there are several audiences.
//   - exp, nbf and iat checked with 60 seconds of skew; iat no older than 5 minutes.
//   - nonce, state and PKCE are bound to 1 provider and 1 host in a single
//     use, 5 minute transaction; the RFC 9207 iss callback parameter is checked.
package oidc

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"
)

// Limits.
const (
	MaxTokenBytes   = 16 << 10
	MaxJWKSBytes    = 64 << 10
	MaxKeys         = 32
	MinRSABits      = 2048
	ClockSkew       = 60 * time.Second
	MaxTokenAge     = 5 * time.Minute
	TransactionTTL  = 5 * time.Minute
	maxSubjectBytes = 255
)

// Errors. Any error means: do not sign the user in.
var (
	ErrToken       = errors.New("oidc: malformed token")
	ErrAlgorithm   = errors.New("oidc: algorithm or header not allowed")
	ErrKey         = errors.New("oidc: unknown or unsafe signing key")
	ErrSignature   = errors.New("oidc: signature invalid")
	ErrClaims      = errors.New("oidc: claims invalid")
	ErrTime        = errors.New("oidc: token expired or not yet valid")
	ErrNonce       = errors.New("oidc: nonce mismatch")
	ErrState       = errors.New("oidc: unknown, expired or reused state")
	ErrIssuerParam = errors.New("oidc: callback issuer mismatch (RFC 9207)")
	ErrProvider    = errors.New("oidc: provider configuration invalid")
)

// Provider is 1 configured identity provider (for the MSP or for 1 Client).
type Provider struct {
	ID       string // Ruru id of this provider configuration
	Issuer   string // exact issuer URL from discovery
	ClientID string
	// RequireIssParam is true when the provider advertises
	// authorization_response_iss_parameter_supported.
	RequireIssParam bool
	keys            map[string]crypto.PublicKey
}

// Identity is the verified result. Key() is the only value to match
// accounts on; Email is for display only.
type Identity struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified bool
	TenantID      string // Microsoft Entra tid claim
	HostedDomain  string // Google Workspace hd claim
	AuthTime      time.Time
	AMR           []string
}

// Key returns the stable account key: issuer and subject.
func (id Identity) Key() string { return id.Issuer + "|" + id.Subject }

// SetJWKS loads the provider's signing keys from a JWKS document fetched
// from the jwks_uri found in discovery (never from a token).
func (p *Provider) SetJWKS(raw []byte) error {
	if p.Issuer == "" || p.ClientID == "" || !strings.HasPrefix(p.Issuer, "https://") {
		return ErrProvider
	}
	if len(raw) == 0 || len(raw) > MaxJWKSBytes {
		return ErrProvider
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Keys) == 0 || len(doc.Keys) > MaxKeys {
		return ErrProvider
	}
	keys := make(map[string]crypto.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kid == "" || len(k.Kid) > 128 || (k.Use != "" && k.Use != "sig") {
			continue
		}
		switch k.Kty {
		case "RSA":
			if k.Alg != "" && k.Alg != "RS256" {
				continue
			}
			n, err1 := b64(k.N)
			e, err2 := b64(k.E)
			if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
				continue
			}
			pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
			if pub.N.BitLen() < MinRSABits || pub.E < 3 || pub.E%2 == 0 {
				continue
			}
			keys[k.Kid] = pub
		case "EC":
			if k.Crv != "P-256" || (k.Alg != "" && k.Alg != "ES256") {
				continue
			}
			x, err1 := b64(k.X)
			y, err2 := b64(k.Y)
			if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
				continue
			}
			point := append([]byte{4}, append(x, y...)...)
			pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
			if err != nil {
				continue
			}
			keys[k.Kid] = pub
		}
	}
	if len(keys) == 0 {
		return ErrProvider
	}
	p.keys = keys
	return nil
}

type header struct {
	Alg  string          `json:"alg"`
	Kid  string          `json:"kid"`
	Typ  string          `json:"typ"`
	Jku  json.RawMessage `json:"jku"`
	X5u  json.RawMessage `json:"x5u"`
	Jwk  json.RawMessage `json:"jwk"`
	X5c  json.RawMessage `json:"x5c"`
	Crit json.RawMessage `json:"crit"`
}

type claims struct {
	Iss           string          `json:"iss"`
	Sub           string          `json:"sub"`
	Aud           json.RawMessage `json:"aud"`
	Azp           string          `json:"azp"`
	Exp           *int64          `json:"exp"`
	Iat           *int64          `json:"iat"`
	Nbf           *int64          `json:"nbf"`
	Nonce         string          `json:"nonce"`
	Email         string          `json:"email"`
	EmailVerified bool            `json:"email_verified"`
	TenantID      string          `json:"tid"`
	HostedDomain  string          `json:"hd"`
	AuthTime      *int64          `json:"auth_time"`
	AMR           []string        `json:"amr"`
}

// VerifyIDToken checks signature and claims and returns the identity.
func (p *Provider) VerifyIDToken(raw string, nonce string, now time.Time) (*Identity, error) {
	if p.keys == nil {
		return nil, ErrProvider
	}
	if len(raw) == 0 || len(raw) > MaxTokenBytes {
		return nil, ErrToken
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, ErrToken
	}
	hb, err := b64(parts[0])
	if err != nil {
		return nil, ErrToken
	}
	var h header
	if err := strictUnmarshal(hb, &h); err != nil {
		return nil, ErrToken
	}
	if h.Jku != nil || h.X5u != nil || h.Jwk != nil || h.X5c != nil || h.Crit != nil {
		return nil, ErrAlgorithm
	}
	if h.Typ != "" && h.Typ != "JWT" {
		return nil, ErrAlgorithm
	}
	key, ok := p.keys[h.Kid]
	if !ok {
		return nil, ErrKey
	}
	sig, err := b64(parts[2])
	if err != nil {
		return nil, ErrToken
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	switch h.Alg {
	case "RS256":
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return nil, ErrAlgorithm
		}
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) != nil {
			return nil, ErrSignature
		}
	case "ES256":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return nil, ErrAlgorithm
		}
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub, digest[:], r, s) {
			return nil, ErrSignature
		}
	default:
		return nil, ErrAlgorithm
	}

	cb, err := b64(parts[1])
	if err != nil {
		return nil, ErrToken
	}
	var c claims
	if err := json.Unmarshal(cb, &c); err != nil {
		return nil, ErrToken
	}
	if c.Iss != p.Issuer {
		return nil, fmt.Errorf("%w: issuer", ErrClaims)
	}
	if c.Sub == "" || len(c.Sub) > maxSubjectBytes || strings.ContainsAny(c.Sub, "|\x00") {
		return nil, fmt.Errorf("%w: subject", ErrClaims)
	}
	auds, err := audiences(c.Aud)
	if err != nil || !contains(auds, p.ClientID) {
		return nil, fmt.Errorf("%w: audience", ErrClaims)
	}
	if (len(auds) > 1 || c.Azp != "") && c.Azp != p.ClientID {
		return nil, fmt.Errorf("%w: azp", ErrClaims)
	}
	if c.Exp == nil || c.Iat == nil {
		return nil, ErrTime
	}
	exp, iat := time.Unix(*c.Exp, 0), time.Unix(*c.Iat, 0)
	if !now.Before(exp.Add(ClockSkew)) || iat.After(now.Add(ClockSkew)) || now.Sub(iat) > MaxTokenAge {
		return nil, ErrTime
	}
	if c.Nbf != nil && now.Add(ClockSkew).Before(time.Unix(*c.Nbf, 0)) {
		return nil, ErrTime
	}
	if nonce == "" || subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1 {
		return nil, ErrNonce
	}
	id := &Identity{
		Issuer:        c.Iss,
		Subject:       c.Sub,
		Email:         c.Email,
		EmailVerified: c.EmailVerified,
		TenantID:      c.TenantID,
		HostedDomain:  c.HostedDomain,
		AMR:           c.AMR,
	}
	if c.AuthTime != nil {
		id.AuthTime = time.Unix(*c.AuthTime, 0)
	}
	return id, nil
}

// Transaction is the server side record of 1 sign in attempt.
type Transaction struct {
	State        string
	Nonce        string
	CodeVerifier string // PKCE verifier, sent only to the token endpoint
	ProviderID   string
	Host         string
	Expires      time.Time
}

// CodeChallenge is the PKCE S256 challenge for the authorization request.
func (t *Transaction) CodeChallenge() string {
	sum := sha256.Sum256([]byte(t.CodeVerifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// TransactionStore keeps transactions server side; each state is usable once.
type TransactionStore struct {
	mu  sync.Mutex
	txs map[string]Transaction
	max int
}

// NewTransactionStore bounds the number of pending sign ins.
func NewTransactionStore(max int) *TransactionStore {
	return &TransactionStore{txs: make(map[string]Transaction), max: max}
}

// Begin creates a transaction bound to 1 provider and 1 host.
func (s *TransactionStore) Begin(providerID, host string, now time.Time) (Transaction, error) {
	t := Transaction{State: random(32), Nonce: random(32), CodeVerifier: random(48),
		ProviderID: providerID, Host: host, Expires: now.Add(TransactionTTL)}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.txs {
		if !now.Before(v.Expires) {
			delete(s.txs, k)
		}
	}
	if len(s.txs) >= s.max {
		return Transaction{}, errors.New("oidc: too many pending sign ins")
	}
	s.txs[t.State] = t
	return t, nil
}

// Finish consumes the transaction for state. It checks that the callback
// arrived on the same host, for the same provider, in time, and that the
// RFC 9207 iss parameter (when present or required) matches.
func (s *TransactionStore) Finish(state, host, issParam string, p *Provider, now time.Time) (Transaction, error) {
	s.mu.Lock()
	t, ok := s.txs[state]
	delete(s.txs, state) // single use, even on failure
	s.mu.Unlock()
	if !ok || state == "" || !now.Before(t.Expires) || t.Host != host || t.ProviderID != p.ID {
		return Transaction{}, ErrState
	}
	if (p.RequireIssParam || issParam != "") && issParam != p.Issuer {
		return Transaction{}, ErrIssuerParam
	}
	return t, nil
}

func random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("oidc: no randomness")
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func b64(s string) ([]byte, error) {
	if strings.ContainsAny(s, "=+/") {
		return nil, ErrToken
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

func strictUnmarshal(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return ErrToken
	}
	return nil
}

func audiences(raw json.RawMessage) ([]string, error) {
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return []string{one}, nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil || len(many) == 0 || len(many) > 16 {
		return nil, ErrClaims
	}
	return many, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
