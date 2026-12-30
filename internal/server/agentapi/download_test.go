// SPDX-License-Identifier: AGPL-3.0-only
package agentapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	gosync "sync"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/api"
	srvenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

func TestBinaryServerAllowListIntegrityAndRateLimit(t *testing.T) {
	t.Parallel()

	relDir := t.TempDir()
	winDir := filepath.Join(relDir, "windows-amd64")
	if err := os.MkdirAll(winDir, 0o700); err != nil {
		t.Fatalf("mkdir windows-amd64: %v", err)
	}
	payload := []byte("MZ-fake-ruru-agent-binary-for-unit-test")
	if err := os.WriteFile(filepath.Join(winDir, "ruru-agent.exe"), payload, 0o600); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	wantSumBytes := sha256.Sum256(payload)
	wantSum := hex.EncodeToString(wantSumBytes[:])

	now := time.Date(2026, 12, 2, 7, 30, 0, 0, time.UTC)
	srv := &BinaryServer{
		ReleaseDir: relDir,
		Now:        func() time.Time { return now },
		MaxPerIP:   2,
		Window:     time.Minute,
	}

	catalog := srv.CatalogSHA256()
	if catalog["windows/amd64"] != wantSum {
		t.Fatalf("CatalogSHA256 windows/amd64 = %q, want %q", catalog["windows/amd64"], wantSum)
	}
	if _, ok := catalog["linux/amd64"]; ok {
		t.Fatalf("unstaged linux/amd64 should not appear in catalog: %+v", catalog)
	}

	mux := http.NewServeMux()
	srv.Routes(mux)

	// 1. Allowed target returns exact bytes + X-Ruru-SHA256 + no-store + nosniff.
	req := httptest.NewRequest(http.MethodGet, "/agent/v1/download/windows/amd64", nil)
	req.RemoteAddr = "192.168.77.20:51234"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("download status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Ruru-SHA256") != wantSum {
		t.Fatalf("X-Ruru-SHA256 = %q, want %q", rec.Header().Get("X-Ruru-SHA256"), wantSum)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers: %+v", rec.Header())
	}
	if rec.Body.String() != string(payload) {
		t.Fatalf("unexpected payload body: %q", rec.Body.String())
	}

	// 2. Unsupported targets and traversal attempts are rejected with 404.
	for i, badPath := range []string{
		"/agent/v1/download/darwin/amd64",
		"/agent/v1/download/windows/386",
		"/agent/v1/download/..%2Fwindows/amd64",
	} {
		badReq := httptest.NewRequest(http.MethodGet, badPath, nil)
		badReq.RemoteAddr = "192.168.99." + string(rune('1'+i)) + "0:40000"
		badRec := httptest.NewRecorder()
		mux.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusNotFound {
			t.Fatalf("path %s status = %d, want 404", badPath, badRec.Code)
		}
	}

	// 3. Per-IP rate limit blocks the 3rd request in the same window even when
	// the caller rotates spoofed X-Forwarded-For headers.
	req2 := httptest.NewRequest(http.MethodGet, "/agent/v1/download/windows/amd64", nil)
	req2.RemoteAddr = "192.168.77.20:51235"
	req2.Header.Set("X-Forwarded-For", "203.0.113.10")
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("2nd request status = %d, want 200", rec2.Code)
	}

	req3 := httptest.NewRequest(http.MethodGet, "/agent/v1/download/windows/amd64", nil)
	req3.RemoteAddr = "192.168.77.20:51236"
	req3.Header.Set("X-Forwarded-For", "198.51.100.77")
	rec3 := httptest.NewRecorder()
	mux.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd request with spoofed X-Forwarded-For status = %d, want 429", rec3.Code)
	}
}

type stubPendingStore struct{}

func (stubPendingStore) AgentCertStatus(_ context.Context, _, _, _ string) (string, error) {
	return "pending", nil
}
func (stubPendingStore) GetDevice(_ context.Context, _, _ string) (api.Device, error) {
	return api.Device{}, nil
}
func (stubPendingStore) UpsertDevice(_ context.Context, _ api.Device) error { return nil }
func (stubPendingStore) AddAlert(_ context.Context, a api.Alert) (api.Alert, error) {
	return a, nil
}
func (stubPendingStore) AddAgentAlert(_ context.Context, a api.Alert) (api.Alert, error) {
	return a, nil
}
func (stubPendingStore) ListUSBExceptions(_ context.Context, _ string, _ time.Time) ([]api.USBException, error) {
	return nil, nil
}
func (stubPendingStore) GetFeatureFlags(_ context.Context) (api.FeatureFlags, error) {
	return api.FeatureFlags{}, nil
}

func (stubPendingStore) GetInstallationMeta(_ context.Context) (string, []string, string, string, error) {
	return "", nil, "", "", nil
}

func (stubPendingStore) SaveDiagBundle(_ context.Context, _, _ string, _ []byte) error {
	return nil
}

func (stubPendingStore) InsertDeviceMetrics(_ context.Context, _, _ string, _ []api.DeviceMetricSample) error {
	return nil
}

func (stubPendingStore) GetDeviceMetricsLiveUntil(_ context.Context, _, _ string) (time.Time, error) {
	return time.Time{}, nil
}

// TestPendingAgentGets403OnReportAndPolicyButHeartbeatOK verifies B.3.
func TestPendingAgentGets403OnReportAndPolicyButHeartbeatOK(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	ca, err := srvenroll.NewCA("Pending Test CA", now)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	devKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, devKey)
	mem := api.NewMemStore()
	c, _ := mem.CreateClient(context.Background(), api.Client{Name: "Pending Co"})
	tok, _, _ := mem.CreateToken(context.Background(), c.ID, "Pend", 2, time.Hour, true)
	en := &srvenroll.Enroller{CA: ca, Store: mem, Now: func() time.Time { return now }}
	res, err := en.Enroll(context.Background(), srvenroll.Request{
		Token:    tok,
		CSRPEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}),
		Hostname: "PEND-LAPTOP",
	})
	if err != nil || res.Status != "pending" {
		t.Fatalf("Enroll pending: status=%q err=%v", res.Status, err)
	}
	blk, _ := pem.Decode(res.CertPEM)
	devCert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}

	h := &Handler{Store: stubPendingStore{}, Now: func() time.Time { return now }}
	mux := http.NewServeMux()
	h.Routes(mux)

	tlsState := &tls.ConnectionState{
		Version:           tls.VersionTLS13,
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{devCert, ca.Cert},
		VerifiedChains:    [][]*x509.Certificate{{devCert, ca.Cert}},
	}

	// 1. Report MUST return 403 for pending device.
	repReq := httptest.NewRequest(http.MethodPost, "/agent/v1/report", strings.NewReader(`{"hostname":"PEND-LAPTOP"}`))
	repReq.TLS = tlsState
	repRec := httptest.NewRecorder()
	mux.ServeHTTP(repRec, repReq)
	if repRec.Code != http.StatusForbidden {
		t.Fatalf("pending POST /agent/v1/report status = %d, want 403", repRec.Code)
	}

	// 2. Policy MUST return 403 for pending device.
	polReq := httptest.NewRequest(http.MethodGet, "/agent/v1/policy", nil)
	polReq.TLS = tlsState
	polRec := httptest.NewRecorder()
	mux.ServeHTTP(polRec, polReq)
	if polRec.Code != http.StatusForbidden {
		t.Fatalf("pending GET /agent/v1/policy status = %d, want 403", polRec.Code)
	}

	// 3. Heartbeat check-in returns 200 OK with status="pending".
	hbReq := httptest.NewRequest(http.MethodPost, "/agent/v1/heartbeat", nil)
	hbReq.TLS = tlsState
	hbRec := httptest.NewRecorder()
	mux.ServeHTTP(hbRec, hbReq)
	if hbRec.Code != http.StatusOK || !strings.Contains(hbRec.Body.String(), `"pending"`) {
		t.Fatalf("pending POST /agent/v1/heartbeat status=%d body=%s", hbRec.Code, hbRec.Body.String())
	}
}

func makeTestReleaseDir(t *testing.T, payload []byte) string {
	t.Helper()
	relDir := t.TempDir()
	winDir := filepath.Join(relDir, "windows-amd64")
	if err := os.MkdirAll(winDir, 0o700); err != nil {
		t.Fatalf("mkdir windows-amd64: %v", err)
	}
	if err := os.WriteFile(filepath.Join(winDir, "ruru-agent.exe"), payload, 0o600); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	return relDir
}

// TestBinaryServerConcurrencyCap11thGets503 verifies B-008: 10 concurrent
// downloads are allowed and the 11th immediately returns 503 with Retry-After.
func TestBinaryServerConcurrencyCap11thGets503(t *testing.T) {
	t.Parallel()

	payload := []byte("MZ-ruru-concurrency-test-payload")
	relDir := makeTestReleaseDir(t, payload)

	entered := make(chan struct{}, 20)
	release := make(chan struct{})

	srv := &BinaryServer{
		ReleaseDir:    relDir,
		Now:           time.Now,
		MaxPerIP:      100,
		MaxConcurrent: 10,
		afterAcquireHook: func() {
			entered <- struct{}{}
			<-release
		},
	}
	mux := http.NewServeMux()
	srv.Routes(mux)

	var wg gosync.WaitGroup
	codes := make([]int, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/agent/v1/download/windows/amd64", nil)
			req.RemoteAddr = fmt.Sprintf("198.51.100.%d:50000", idx+1)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			codes[idx] = rec.Code
		}(i)
	}

	// Wait until all 10 download slots are occupied.
	for i := 0; i < 10; i++ {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for slot %d to enter", i+1)
		}
	}

	// 11th concurrent download MUST fail immediately with 503 + Retry-After.
	req11 := httptest.NewRequest(http.MethodGet, "/agent/v1/download/windows/amd64", nil)
	req11.RemoteAddr = "198.51.100.99:50001"
	rec11 := httptest.NewRecorder()
	mux.ServeHTTP(rec11, req11)
	if rec11.Code != http.StatusServiceUnavailable {
		t.Fatalf("11th concurrent download status = %d, want 503", rec11.Code)
	}
	if rec11.Header().Get("Retry-After") == "" {
		t.Fatalf("11th concurrent download missing Retry-After header: %+v", rec11.Header())
	}

	// Release all 10 in-flight downloads and verify they completed cleanly with 200.
	close(release)
	wg.Wait()
	for i, code := range codes {
		if code != http.StatusOK {
			t.Fatalf("in-flight download %d status = %d, want 200", i, code)
		}
	}

	// Subsequent download after slots drain succeeds with 200.
	srv.afterAcquireHook = nil
	req12 := httptest.NewRequest(http.MethodGet, "/agent/v1/download/windows/amd64", nil)
	req12.RemoteAddr = "198.51.100.100:50002"
	rec12 := httptest.NewRecorder()
	mux.ServeHTTP(rec12, req12)
	if rec12.Code != http.StatusOK {
		t.Fatalf("post-drain download status = %d, want 200", rec12.Code)
	}
}

// TestBinaryServerBoundedLRU50000IPv6 verifies B-008: 50,000 distinct IPv6 /64
// sources keep the LRU rate limiter strictly bounded at 10,000 entries, and two
// distinct hosts inside the same IPv6 /64 share 1 rate-limit bucket.
func TestBinaryServerBoundedLRU50000IPv6(t *testing.T) {
	t.Parallel()

	payload := []byte("MZ-ruru-ipv6-lru-test")
	relDir := makeTestReleaseDir(t, payload)
	now := time.Date(2026, 12, 2, 13, 0, 0, 0, time.UTC)

	srv := &BinaryServer{
		ReleaseDir: relDir,
		Now:        func() time.Time { return now },
		MaxPerIP:   2,
		Window:     10 * time.Minute,
	}

	// Flood 50,000 distinct IPv6 /64 prefixes.
	for i := 0; i < 50000; i++ {
		hi := (i >> 16) & 0xffff
		lo := i & 0xffff
		addr := fmt.Sprintf("[2001:db8:%x:%x::1]:44321", hi+1, lo)
		if !srv.allowIP(addr, "") {
			t.Fatalf("first request from distinct IPv6 /64 %s unexpectedly denied", addr)
		}
	}
	if got := srv.TrackedKeyCount(); got > defaultMaxTrackedDownloadKeys {
		t.Fatalf("LRU table exceeded cap: got %d, want <= %d", got, defaultMaxTrackedDownloadKeys)
	}
	if got := srv.TrackedKeyCount(); got != defaultMaxTrackedDownloadKeys {
		t.Fatalf("LRU table count = %d, want exact cap %d after 50,000 inserts", got, defaultMaxTrackedDownloadKeys)
	}

	// Distinct host IIDs inside the SAME IPv6 /64 MUST share 1 bucket (MaxPerIP=2 -> 3rd gets 429).
	mux := http.NewServeMux()
	srv.Routes(mux)
	samePrefixHosts := []string{
		"[2001:db8:cafe:1234::1]:50001",
		"[2001:db8:cafe:1234::abcd:9999]:50002",
		"[2001:db8:cafe:1234:ffff:ffff:ffff:ffff]:50003",
	}
	for i, remote := range samePrefixHosts {
		req := httptest.NewRequest(http.MethodGet, "/agent/v1/download/windows/amd64", nil)
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		want := http.StatusOK
		if i == 2 {
			want = http.StatusTooManyRequests
		}
		if rec.Code != want {
			t.Fatalf("IPv6 /64 request %d (%s) status = %d, want %d", i+1, remote, rec.Code, want)
		}
	}
}

// TestBinaryServerSignedDownloadHMAC verifies B-008 optional HMAC-signed download URLs.
func TestBinaryServerSignedDownloadHMAC(t *testing.T) {
	t.Parallel()

	payload := []byte("MZ-ruru-hmac-signed-download")
	relDir := makeTestReleaseDir(t, payload)
	now := time.Date(2026, 12, 2, 13, 0, 0, 0, time.UTC)
	hmacKey := []byte("0123456789abcdef0123456789abcdef")

	srv := &BinaryServer{
		ReleaseDir:            relDir,
		Now:                   func() time.Time { return now },
		MaxPerIP:              50,
		DownloadHMACKey:       hmacKey,
		RequireSignedDownload: true,
	}
	mux := http.NewServeMux()
	srv.Routes(mux)

	tokenID := "11111111-2222-4333-8444-555555555555"
	validQ := SignDownloadQuery(hmacKey, "windows/amd64", tokenID, now.Add(time.Hour))
	wrongTargetQ := SignDownloadQuery(hmacKey, "linux/amd64", tokenID, now.Add(time.Hour))
	expiredQ := SignDownloadQuery(hmacKey, "windows/amd64", tokenID, now.Add(-time.Second))
	tamperedQ := validQ[:len(validQ)-1] + "0"
	if tamperedQ == validQ {
		tamperedQ = validQ[:len(validQ)-1] + "1"
	}
	tamperedTIDQ := strings.Replace(validQ, tokenID, "99999999-2222-4333-8444-555555555555", 1)

	cases := []struct {
		name string
		url  string
		want int
	}{
		{"missing signature", "/agent/v1/download/windows/amd64", http.StatusForbidden},
		{"valid signature", "/agent/v1/download/windows/amd64?" + validQ, http.StatusOK},
		{"wrong target signature", "/agent/v1/download/windows/amd64?" + wrongTargetQ, http.StatusForbidden},
		{"expired signature", "/agent/v1/download/windows/amd64?" + expiredQ, http.StatusForbidden},
		{"tampered signature", "/agent/v1/download/windows/amd64?" + tamperedQ, http.StatusForbidden},
		{"tampered token id", "/agent/v1/download/windows/amd64?" + tamperedTIDQ, http.StatusForbidden},
	}
	for i, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, tc.url, nil)
		req.RemoteAddr = fmt.Sprintf("203.0.113.%d:45000", i+1)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s: status = %d, want %d (body=%s)", tc.name, rec.Code, tc.want, rec.Body.String())
		}
	}

	// When RequireSignedDownload is false, unsigned works, valid signed works,
	// and a tampered signature is still rejected (fail closed).
	srv.RequireSignedDownload = false
	for _, tc := range []struct {
		name string
		url  string
		want int
	}{
		{"optional unsigned", "/agent/v1/download/windows/amd64", http.StatusOK},
		{"optional valid signed", "/agent/v1/download/windows/amd64?" + validQ, http.StatusOK},
		{"optional tampered signed", "/agent/v1/download/windows/amd64?" + tamperedQ, http.StatusForbidden},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.url, nil)
		req.RemoteAddr = "203.0.113.55:45000"
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s: status = %d, want %d", tc.name, rec.Code, tc.want)
		}
	}
}

// TestA1TrustedProxiesRightToLeftXFF verifies A1:
//  1. Default empty TrustedProxies ignores X-Forwarded-For completely.
//  2. When r.RemoteAddr is inside TrustedProxies, X-Forwarded-For is parsed
//     right-to-left stopping at the first non-trusted IP so callers cannot spoof
//     leftmost entries, while distinct real clients behind a proxy receive
//     separate rate-limit buckets.
//  3. Untrusted r.RemoteAddr always ignores X-Forwarded-For.
func TestA1TrustedProxiesRightToLeftXFF(t *testing.T) {
	t.Parallel()

	if _, err := ParseTrustedProxies("127.0.0.1/32, not-a-cidr"); err == nil {
		t.Fatalf("expected ParseTrustedProxies to reject malformed CIDR")
	}
	trusted, err := ParseTrustedProxies("127.0.0.1/32, 172.18.0.0/16, ::1")
	if err != nil {
		t.Fatalf("ParseTrustedProxies: %v", err)
	}

	// Unit checks for ResolveClientIP.
	if got := ResolveClientIP("127.0.0.1:5000", "203.0.113.9", nil); got != "127.0.0.1" {
		t.Fatalf("empty trusted proxies used XFF: got %q, want 127.0.0.1", got)
	}
	if got := ResolveClientIP("198.51.100.40:5000", "203.0.113.9", trusted); got != "198.51.100.40" {
		t.Fatalf("untrusted remote used XFF: got %q, want 198.51.100.40", got)
	}
	if got := ResolveClientIP("127.0.0.1:5000", "1.1.1.1, 198.51.100.22, 172.18.0.5", trusted); got != "198.51.100.22" {
		t.Fatalf("right-to-left XFF = %q, want 198.51.100.22", got)
	}
	if got := ResolveClientIP("[::ffff:127.0.0.1]:5000", "203.0.113.8, 172.18.4.4", trusted); got != "203.0.113.8" {
		t.Fatalf("v4-mapped trusted peer = %q, want 203.0.113.8", got)
	}
	if got := ResolveClientIP("127.0.0.1:5000", "not-an-ip, 172.18.0.5", trusted); got != "127.0.0.1" {
		t.Fatalf("malformed hop should fail closed to peer IP, got %q", got)
	}

	// End-to-end rate limit behind trusted reverse proxy:
	// Attacker behind proxy sends rotating spoofed leftmost XFF, real client IP
	// stays 198.51.100.22 -> hits 429 on 3rd request, while legitimate client
	// 203.0.113.44 behind the SAME reverse proxy still gets 200 OK.
	payload := []byte("MZ-ruru-trusted-proxy-test")
	relDir := makeTestReleaseDir(t, payload)
	now := time.Date(2026, 12, 2, 15, 0, 0, 0, time.UTC)
	srv := &BinaryServer{
		ReleaseDir:     relDir,
		Now:            func() time.Time { return now },
		MaxPerIP:       2,
		Window:         10 * time.Minute,
		TrustedProxies: trusted,
	}
	mux := http.NewServeMux()
	srv.Routes(mux)

	for i, spoofedLeft := range []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"} {
		req := httptest.NewRequest(http.MethodGet, "/agent/v1/download/windows/amd64", nil)
		req.RemoteAddr = "127.0.0.1:54321"
		req.Header.Set("X-Forwarded-For", spoofedLeft+", 198.51.100.22, 172.18.0.5")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		want := http.StatusOK
		if i == 2 {
			want = http.StatusTooManyRequests
		}
		if rec.Code != want {
			t.Fatalf("attacker request %d status = %d, want %d", i+1, rec.Code, want)
		}
	}

	// Distinct real client behind the same reverse proxy is NOT DoSed.
	legitReq := httptest.NewRequest(http.MethodGet, "/agent/v1/download/windows/amd64", nil)
	legitReq.RemoteAddr = "127.0.0.1:54322"
	legitReq.Header.Set("X-Forwarded-For", "203.0.113.44, 172.18.0.5")
	legitRec := httptest.NewRecorder()
	mux.ServeHTTP(legitRec, legitReq)
	if legitRec.Code != http.StatusOK {
		t.Fatalf("distinct client behind trusted proxy status = %d, want 200", legitRec.Code)
	}
}

// TestA1DownloadSignatureRevokedTokenBlocked verifies A1: binding the download
// signature to enrollment token ID means revoking the token immediately blocks
// further binary downloads with 403 Forbidden.
func TestA1DownloadSignatureRevokedTokenBlocked(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := api.NewMemStore()
	c, err := store.CreateClient(ctx, api.Client{Name: "A1 Revocation Co"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	_, tok, err := store.CreateToken(ctx, c.ID, "Laptop Batch", 5, time.Hour, false)
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	payload := []byte("MZ-ruru-token-revocation-test")
	relDir := makeTestReleaseDir(t, payload)
	hmacKey := []byte("abcdef0123456789abcdef0123456789")
	srv := &BinaryServer{
		ReleaseDir:            relDir,
		Now:                   time.Now,
		MaxPerIP:              50,
		DownloadHMACKey:       hmacKey,
		RequireSignedDownload: true,
		IsTokenActive:         store.IsEnrollmentTokenActive,
	}
	mux := http.NewServeMux()
	srv.Routes(mux)

	signedURL := "/agent/v1/download/windows/amd64?" + SignDownloadQuery(hmacKey, "windows/amd64", tok.ID, tok.ExpiresAt)

	// Active token: 200 OK.
	req1 := httptest.NewRequest(http.MethodGet, signedURL, nil)
	req1.RemoteAddr = "203.0.113.80:51000"
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("active token download status = %d, want 200 (%s)", rec1.Code, rec1.Body.String())
	}

	// Revoke enrollment token -> exact same signed URL MUST immediately return 403.
	if _, err := store.RevokeToken(ctx, c.ID, tok.ID); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	req2 := httptest.NewRequest(http.MethodGet, signedURL, nil)
	req2.RemoteAddr = "203.0.113.81:51001"
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("revoked token download status = %d, want 403 (%s)", rec2.Code, rec2.Body.String())
	}
}
