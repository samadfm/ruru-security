// SPDX-License-Identifier: AGPL-3.0-only
package agentapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/api"
)

func TestPolicyOfferedReleaseAndRollbackRoute(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	const (
		tenantUUID = "11111111-1111-4111-8111-111111111111"
		deviceUUID = "22222222-2222-4222-8222-222222222222"
	)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tenantURI, _ := url.Parse("urn:ruru:tenant:" + tenantUUID)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: deviceUUID},
		URIs:         []*url.URL{tenantURI},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	var gotRollback RollbackEvent
	h := &Handler{
		Store: &stubDetectionStore{},
		Now:   func() time.Time { return now },
		OfferRelease: func(_ context.Context, tid, did, _ string) *api.OfferedRelease {
			if tid == tenantUUID && did == deviceUUID {
				return &api.OfferedRelease{
					ReleaseID:      "rel-2",
					KeyID:          "k1",
					ReleaseCounter: 2,
					Version:        "2.0.0",
				}
			}
			return nil
		},
		OnRollback: func(_ context.Context, _, _ string, ev RollbackEvent) bool {
			gotRollback = ev
			return true
		},
	}
	mux := http.NewServeMux()
	h.Routes(mux)

	// 1. GET /agent/v1/policy returns offered_release.
	reqPol := httptest.NewRequest(http.MethodGet, "/agent/v1/policy", nil)
	reqPol.TLS = &tls.ConnectionState{
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{cert},
		VerifiedChains:    [][]*x509.Certificate{{cert}},
	}
	recPol := httptest.NewRecorder()
	mux.ServeHTTP(recPol, reqPol)
	if recPol.Code != http.StatusOK {
		t.Fatalf("GET /agent/v1/policy = %d: %s", recPol.Code, recPol.Body.String())
	}
	var pol Policy
	if err := json.Unmarshal(recPol.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}
	if pol.OfferedRelease == nil || pol.OfferedRelease.ReleaseID != "rel-2" {
		t.Fatalf("expected offered_release rel-2, got %+v", pol.OfferedRelease)
	}

	// 2. POST /agent/v1/rollback without client cert fails with 401.
	reqNoCert := httptest.NewRequest(http.MethodPost, "/agent/v1/rollback", bytes.NewReader([]byte(`{"release_id":"rel-2","release_counter":2}`)))
	recNoCert := httptest.NewRecorder()
	mux.ServeHTTP(recNoCert, reqNoCert)
	if recNoCert.Code != http.StatusUnauthorized {
		t.Fatalf("rollback without cert = %d, want 401", recNoCert.Code)
	}

	// 3. POST /agent/v1/rollback with valid mTLS cert: allowed up to 3/hour, 4th returns 429.
	rbBody := `{"release_id":"rel-2","key_id":"k1","release_counter":2,"version":"2.0.0","reason":"no check-in within 5 minutes"}`
	for i := 1; i <= MaxRollbacksPerDevicePerHour; i++ {
		reqRB := httptest.NewRequest(http.MethodPost, "/agent/v1/rollback", bytes.NewReader([]byte(rbBody)))
		reqRB.TLS = reqPol.TLS
		recRB := httptest.NewRecorder()
		mux.ServeHTTP(recRB, reqRB)
		if recRB.Code != http.StatusOK || gotRollback.ReleaseID != "rel-2" {
			t.Fatalf("rollback attempt %d = %d (%s)", i, recRB.Code, recRB.Body.String())
		}
	}
	reqRB4 := httptest.NewRequest(http.MethodPost, "/agent/v1/rollback", bytes.NewReader([]byte(rbBody)))
	reqRB4.TLS = reqPol.TLS
	recRB4 := httptest.NewRecorder()
	mux.ServeHTTP(recRB4, reqRB4)
	if recRB4.Code != http.StatusTooManyRequests {
		t.Fatalf("4th rollback within 1h = %d, want 429", recRB4.Code)
	}

	// 4. GET /agent/v1/releases/{id}/{file...} (4d1): mTLS only, manifest allowlist, os.OpenRoot.
	storeDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(storeDir, "manifest.json"), []byte(`{"format":1}`), 0o600)
	_ = os.WriteFile(filepath.Join(storeDir, "manifest.sig"), []byte("sigbytes"), 0o600)
	_ = os.WriteFile(filepath.Join(storeDir, "unlisted.txt"), []byte("secret"), 0o600)
	_ = os.MkdirAll(filepath.Join(storeDir, "linux-amd64"), 0o700)
	_ = os.WriteFile(filepath.Join(storeDir, "linux-amd64", "ruru-agent"), []byte("agentbin"), 0o600)

	h.LookupRelease = func(_ context.Context, relID string) (string, []string, bool) {
		if relID == "rel-2" {
			return storeDir, []string{"linux-amd64/ruru-agent"}, true
		}
		return "", nil, false
	}

	// Without mTLS cert -> 401.
	reqNoTLS := httptest.NewRequest(http.MethodGet, "/agent/v1/releases/rel-2/manifest.json", nil)
	recNoTLS := httptest.NewRecorder()
	mux.ServeHTTP(recNoTLS, reqNoTLS)
	if recNoTLS.Code != http.StatusUnauthorized {
		t.Fatalf("release file without cert = %d, want 401", recNoTLS.Code)
	}

	// Allowed files -> 200.
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/agent/v1/releases/rel-2/manifest.json", `{"format":1}`},
		{"/agent/v1/releases/rel-2/manifest.sig", "sigbytes"},
		{"/agent/v1/releases/rel-2/files/linux-amd64/ruru-agent", "agentbin"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.TLS = reqPol.TLS
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != tc.want {
			t.Fatalf("GET %s = (%d, %q), want (200, %q)", tc.path, rec.Code, rec.Body.String(), tc.want)
		}
	}

	// Unlisted file and traversal -> 404 (or 400 from RejectUnsafePathMiddleware).
	for _, badPath := range []string{
		"/agent/v1/releases/rel-2/files/unlisted.txt",
		"/agent/v1/releases/rel-2/unlisted.txt",
		"/agent/v1/releases/rel-2/files/%2e%2e/manifest.json",
	} {
		req := httptest.NewRequest(http.MethodGet, badPath, nil)
		req.TLS = reqPol.TLS
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", badPath, rec.Code)
		}
	}
}

func TestPolicyIncludesServerAddressesCappedAt8(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	const (
		tenantUUID = "11111111-1111-4111-8111-111111111111"
		deviceUUID = "22222222-2222-4222-8222-222222222222"
	)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tenantURI, _ := url.Parse("urn:ruru:tenant:" + tenantUUID)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(101),
		Subject:      pkix.Name{CommonName: deviceUUID},
		URIs:         []*url.URL{tenantURI},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)

	h := &Handler{
		Store: &stubDetectionStore{},
		Now:   func() time.Time { return now },
		OfferServerAddresses: func(_ context.Context) []string {
			return []string{
				"https://ruru.example.com:8443",
				"https://10.0.0.1:8443",
				"https://10.0.0.2:8443",
				"https://10.0.0.3:8443",
				"https://10.0.0.4:8443",
				"https://10.0.0.5:8443",
				"https://10.0.0.6:8443",
				"https://10.0.0.7:8443",
				"https://10.0.0.8:8443",
				"https://10.0.0.9:8443",
			}
		},
	}
	mux := http.NewServeMux()
	h.Routes(mux)

	req := httptest.NewRequest(http.MethodGet, "/agent/v1/policy", nil)
	req.TLS = &tls.ConnectionState{
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{cert},
		VerifiedChains:    [][]*x509.Certificate{{cert}},
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /agent/v1/policy = %d: %s", rec.Code, rec.Body.String())
	}
	var pol Policy
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}
	if len(pol.ServerAddresses) != api.MaxPolicyServerAddresses {
		t.Fatalf("len(ServerAddresses) = %d, want %d", len(pol.ServerAddresses), api.MaxPolicyServerAddresses)
	}
	if pol.ServerAddresses[0] != "https://ruru.example.com:8443" {
		t.Fatalf("ServerAddresses[0] = %q", pol.ServerAddresses[0])
	}
}
