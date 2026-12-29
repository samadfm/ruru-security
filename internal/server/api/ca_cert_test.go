// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

func formatColonSHA256(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = strings.ToUpper(hex.EncodeToString([]byte{b}))
	}
	return strings.Join(parts, ":")
}

// normalizeTrustFingerprint mirrors the exact PowerShell normalization in
// console/src/lib/trust.ts: strip colons, hyphens, and whitespace, then lowercase.
func normalizeTrustFingerprint(s string) string {
	r := strings.NewReplacer(":", "", "-", "", " ", "", "\t", "", "\r", "", "\n", "")
	return strings.ToLower(r.Replace(s))
}

// TestConsoleCADEREndpointAndHashMatch verifies F9 & F10:
//   - GET /api/v1/ca/console.crt is public, read-only, serves strictly DER with
//     application/pkix-cert, attachment disposition, no-store, and nosniff.
//   - Served DER bytes hash to ConsoleCASHA256 using the exact same normalization
//     as the PowerShell certutil -hashfile trust command (colons, spaces, case).
//   - Zero private key PEM markers ever appear in the response.
func TestConsoleCADEREndpointAndHashMatch(t *testing.T) {
	t.Parallel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Ruru Console CA Test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	fp := formatColonSHA256(der)

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		ConsoleCASHA256: fp,
		ConsoleCADER:    der,
		Store:           NewMemStore(),
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/ca/console.crt", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/ca/console.crt status = %d (%s)", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/pkix-cert" {
		t.Fatalf("Content-Type = %q, want application/pkix-cert", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment") {
		t.Fatalf("Content-Disposition = %q, want attachment", cd)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	if xcto := rec.Header().Get("X-Content-Type-Options"); xcto != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", xcto)
	}

	body := rec.Body.Bytes()
	if !bytes.Equal(body, der) {
		t.Fatal("served bytes do not match Console CA DER bytes")
	}
	// Never leak any PEM or private key marker.
	if bytes.Contains(body, []byte("PRIVATE KEY")) || bytes.Contains(body, []byte("-----BEGIN")) {
		t.Fatal("SECURITY VIOLATION: served CA bytes contain PEM or private key marker")
	}
	parsed, err := x509.ParseCertificate(body)
	if err != nil || !parsed.IsCA {
		t.Fatalf("served DER is not a valid CA certificate: err=%v", err)
	}

	// Verify certutil -hashfile SHA256 equivalence against ConsoleCASHA256 with colon/space/case normalization.
	sum := sha256.Sum256(body)
	actualHex := hex.EncodeToString(sum[:])
	for _, variant := range []string{
		fp,
		strings.ToLower(fp),
		strings.ReplaceAll(fp, ":", " "),
		strings.ReplaceAll(fp, ":", "-"),
		actualHex,
	} {
		wantNorm := normalizeTrustFingerprint(variant)
		if len(wantNorm) != 64 || wantNorm != actualHex {
			t.Fatalf("fingerprint normalization mismatch for %q: got %q, want %q", variant, wantNorm, actualHex)
		}
	}

	// Mutating methods on the public CA endpoint must be rejected.
	postReq := httptest.NewRequest(http.MethodPost, "/api/v1/ca/console.crt", nil)
	postRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed && postRec.Code != http.StatusForbidden {
		t.Fatalf("POST /api/v1/ca/console.crt status = %d, want 405 or 403", postRec.Code)
	}
}
