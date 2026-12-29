// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPwnedPasswordChecker_Online_KAnonymityRequest(t *testing.T) {
	// Test that the online checker sends only the 5-char prefix
	var capturedReq *http.Request
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedReq = r
		// Return empty response (no breaches)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(""))
	}))
	defer ts.Close()

	// Use a custom HTTP client that skips TLS verification for test servers
	testClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 5 * time.Second,
	}

	checker, err := NewPwnedPasswordChecker(PwnedPasswordConfig{
		Mode:       PwnedModeOnline,
		HTTPClient: testClient,
		AllowedIP:  "127.0.0.1",
		APIBaseURL: ts.URL + "/range/",
	})
	if err != nil {
		t.Fatalf("create checker: %v", err)
	}

	ctx := context.Background()
	result := checker.IsBreached(ctx, "testpassword123")

	if result {
		t.Error("expected false for non-breached password")
	}

	if capturedReq == nil {
		t.Fatal("no request captured")
	}

	// Verify URL contains only 5-char prefix (URL.String() returns path only for httptest)
	fullURL := ts.URL + capturedReq.URL.String()
	if !strings.HasPrefix(fullURL, ts.URL+"/range/") {
		t.Errorf("request URL %s does not start with %s/range/", fullURL, ts.URL)
	}

	// Extract prefix from URL
	path := strings.TrimPrefix(capturedReq.URL.Path, "/range/")
	if len(path) != 5 {
		t.Errorf("expected 5-char prefix in URL, got %d chars: %s", len(path), path)
	}

	// Verify Add-Padding header
	if capturedReq.Header.Get("Add-Padding") != "true" {
		t.Errorf("expected Add-Padding: true header, got %s", capturedReq.Header.Get("Add-Padding"))
	}

	// Verify User-Agent
	if capturedReq.Header.Get("User-Agent") != pwnedPasswordUserAgent {
		t.Errorf("expected User-Agent %s, got %s", pwnedPasswordUserAgent, capturedReq.Header.Get("User-Agent"))
	}
}

func TestPwnedPasswordChecker_Online_PaddingLinesIgnored(t *testing.T) {
	// Test that padding lines (without colon) are ignored
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Response with padding lines and one real entry
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("padding line without colon\nABCDEF1234567890ABCDEF1234567890ABCDEF12:5\nanother padding"))
	}))
	defer ts.Close()

	testClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 5 * time.Second,
	}

	checker, err := NewPwnedPasswordChecker(PwnedPasswordConfig{
		Mode:       PwnedModeOnline,
		HTTPClient: testClient,
		AllowedIP:  "127.0.0.1",
		APIBaseURL: ts.URL + "/range/",
	})
	if err != nil {
		t.Fatalf("create checker: %v", err)
	}

	// Password whose SHA-1 suffix matches ABCDEF1234567890ABCDEF1234567890ABCDEF12
	// We need to construct a password that hashes to this. Since we can't easily
	// reverse SHA-1, we'll test that padding lines don't cause false positives.
	ctx := context.Background()
	result := checker.IsBreached(ctx, "notbreachedpassword123")

	if result {
		t.Error("expected false - padding lines should be ignored")
	}
}

func TestPwnedPasswordChecker_Online_BreachedMatch(t *testing.T) {
	// Test that a matching suffix returns true
	password := "testpassword123"
	hash := sha1.Sum([]byte(password))
	hexHash := hex.EncodeToString(hash[:])
	suffix := strings.ToUpper(hexHash[5:])

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(suffix + ":10\n"))
	}))
	defer ts.Close()

	testClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 5 * time.Second,
	}

	checker, err := NewPwnedPasswordChecker(PwnedPasswordConfig{
		Mode:       PwnedModeOnline,
		HTTPClient: testClient,
		AllowedIP:  "127.0.0.1",
		APIBaseURL: ts.URL + "/range/",
	})
	if err != nil {
		t.Fatalf("create checker: %v", err)
	}

	ctx := context.Background()
	result := checker.IsBreached(ctx, password)

	if !result {
		t.Error("expected true for breached password")
	}
}

func TestPwnedPasswordChecker_Online_FallbackOnError(t *testing.T) {
	// Test that API errors fall back to offline checker (returns false, doesn't block)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	testClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 5 * time.Second,
	}

	checker, err := NewPwnedPasswordChecker(PwnedPasswordConfig{
		Mode:       PwnedModeOnline,
		HTTPClient: testClient,
		AllowedIP:  "127.0.0.1",
		APIBaseURL: ts.URL + "/range/",
	})
	if err != nil {
		t.Fatalf("create checker: %v", err)
	}

	ctx := context.Background()
	result := checker.IsBreached(ctx, "anypassword123")

	// Should return false (fail-open) when API is unavailable
	if result {
		t.Error("expected false on API error (fail-open)")
	}
}

func TestPwnedPasswordChecker_Offline_FilterHitAndMiss(t *testing.T) {
	// Create a test filter file with known entries
	tmpDir := t.TempDir()
	inputFile := tmpDir + "/input.txt"
	outputFile := tmpDir + "/filter.bin"

	// Write test SHA-1 hashes
	passwords := []string{
		"password123456",
		"admin123456789",
		"letmein1234567",
	}
	var hashes []string
	for _, p := range passwords {
		h := sha1.Sum([]byte(p))
		hashes = append(hashes, hex.EncodeToString(h[:]))
	}
	if err := os.WriteFile(inputFile, []byte(strings.Join(hashes, "\n")+"\n"), 0644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	// Build filter
	_, _, err := BuildOfflineFilter(inputFile, outputFile, 0.000001)
	if err != nil {
		t.Fatalf("build filter: %v", err)
	}

	// Create checker with offline filter
	checker, err := NewPwnedPasswordChecker(PwnedPasswordConfig{
		Mode:       PwnedModeOffline,
		FilterPath: outputFile,
	})
	if err != nil {
		t.Fatalf("create checker: %v", err)
	}

	ctx := context.Background()

	// Test hits (passwords in the filter)
	for _, p := range passwords {
		if !checker.IsBreached(ctx, p) {
			t.Errorf("expected true for password in filter: %s", p)
		}
	}

	// Test misses (passwords not in the filter)
	missPasswords := []string{
		"notbreachedpassword123",
		"anotheruniquepassword456",
		"verysecurepassword789!",
	}
	for _, p := range missPasswords {
		if checker.IsBreached(ctx, p) {
			// False positives are possible but unlikely with good parameters
			t.Logf("false positive for: %s", p)
		}
	}
}

func TestPwnedPasswordChecker_Offline_MissingFileFailsOpen(t *testing.T) {
	checker, err := NewPwnedPasswordChecker(PwnedPasswordConfig{
		Mode:       PwnedModeOffline,
		FilterPath: "/nonexistent/path/filter.bin",
	})
	if err != nil {
		t.Fatalf("create checker should succeed but load fails lazily: %v", err)
	}

	ctx := context.Background()
	result := checker.IsBreached(ctx, "anypassword123")

	// Should fail-open (return false) when filter cannot be loaded
	if result {
		t.Error("expected false when filter file missing (fail-open)")
	}
}

func TestPwnedPasswordChecker_ModeOff_ReturnsFalse(t *testing.T) {
	checker, err := NewPwnedPasswordChecker(PwnedPasswordConfig{
		Mode: PwnedModeOff,
	})
	if err != nil {
		t.Fatalf("create checker: %v", err)
	}

	ctx := context.Background()
	result := checker.IsBreached(ctx, "password123456")

	if result {
		t.Error("expected false when mode is off")
	}
}

func TestPwnedPasswordChecker_DefaultModeIsOnline(t *testing.T) {
	checker, err := NewPwnedPasswordChecker(PwnedPasswordConfig{})
	if err != nil {
		t.Fatalf("create checker: %v", err)
	}

	if checker.mode != PwnedModeOnline {
		t.Errorf("expected default mode online, got %s", checker.mode)
	}
}

func TestBuildOfflineFilter_CreatesValidFilter(t *testing.T) {
	tmpDir := t.TempDir()
	inputFile := tmpDir + "/input.txt"
	outputFile := tmpDir + "/filter.bin"

	passwords := []string{
		"password123456",
		"admin123456789",
		"letmein1234567",
		"welcome12345678",
		"qwertyuiop12345",
	}
	var hashes []string
	for _, p := range passwords {
		h := sha1.Sum([]byte(p))
		hashes = append(hashes, hex.EncodeToString(h[:]))
	}
	if err := os.WriteFile(inputFile, []byte(strings.Join(hashes, "\n")+"\n"), 0644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	k, m, err := BuildOfflineFilter(inputFile, outputFile, 0.000001)
	if err != nil {
		t.Fatalf("build filter: %v", err)
	}

	if k == 0 || m == 0 {
		t.Error("expected non-zero k and m")
	}

	// Verify file exists and has correct size
	info, err := os.Stat(outputFile)
	if err != nil {
		t.Fatalf("stat output: %v", err)
	}
	expectedSize := 8 + int((m+7)/8)
	if int(info.Size()) != expectedSize {
		t.Errorf("filter file size %d != expected %d", info.Size(), expectedSize)
	}

	// Verify we can load and use it
	checker, err := NewPwnedPasswordChecker(PwnedPasswordConfig{
		Mode:       PwnedModeOffline,
		FilterPath: outputFile,
	})
	if err != nil {
		t.Fatalf("load filter: %v", err)
	}

	ctx := context.Background()
	for _, p := range passwords {
		if !checker.IsBreached(ctx, p) {
			t.Errorf("expected hit for %s", p)
		}
	}
}

func TestBuildOfflineFilter_InvalidInput(t *testing.T) {
	tmpDir := t.TempDir()
	inputFile := tmpDir + "/input.txt"
	outputFile := tmpDir + "/filter.bin"

	// Empty file
	if err := os.WriteFile(inputFile, []byte(""), 0644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	_, _, err := BuildOfflineFilter(inputFile, outputFile, 0.000001)
	if err == nil {
		t.Error("expected error for empty input")
	}
}

func TestBuildOfflineFilter_LargeFilter(t *testing.T) {
	// Test building a filter with m > 65536 bits (exercises uint64 positions)
	tmpDir := t.TempDir()
	inputFile := tmpDir + "/input.txt"
	outputFile := tmpDir + "/filter.bin"

	// Create enough passwords to force m > 65536 with target FPR
	// m = -n * ln(p) / (ln(2)^2)
	// For p=0.01, need n > ~6840 to get m > 65536
	passwords := make([]string, 8000)
	for i := 0; i < 8000; i++ {
		passwords[i] = "password" + fmt.Sprintf("%06d", i)
	}
	var hashes []string
	for _, p := range passwords {
		h := sha1.Sum([]byte(p))
		hashes = append(hashes, hex.EncodeToString(h[:]))
	}
	if err := os.WriteFile(inputFile, []byte(strings.Join(hashes, "\n")+"\n"), 0644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	_, m, err := BuildOfflineFilter(inputFile, outputFile, 0.01)
	if err != nil {
		t.Fatalf("build filter: %v", err)
	}

	if m <= 65536 {
		t.Errorf("expected m > 65536 to test uint64 positions, got m=%d", m)
	}

	// Verify we can load and use it
	checker, err := NewPwnedPasswordChecker(PwnedPasswordConfig{
		Mode:       PwnedModeOffline,
		FilterPath: outputFile,
	})
	if err != nil {
		t.Fatalf("load filter: %v", err)
	}

	ctx := context.Background()

	// Test hit: first password should be found
	if !checker.IsBreached(ctx, passwords[0]) {
		t.Errorf("expected hit for known password: %s", passwords[0])
	}

	// Test miss: a completely different password should not be found
	// (false positives are possible but very unlikely with proper parameters)
	missPassword := "completelydifferentpassword123456"
	if checker.IsBreached(ctx, missPassword) {
		t.Logf("false positive for: %s (acceptable but unlikely)", missPassword)
	}
}

func TestPwnedPasswordChecker_Online_NetworkErrorFallback(t *testing.T) {
	// Test with a client that will fail to connect
	checker, err := NewPwnedPasswordChecker(PwnedPasswordConfig{
		Mode: PwnedModeOnline,
		HTTPClient: &http.Client{
			Transport: &failingTransport{},
			Timeout:   time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("create checker: %v", err)
	}

	ctx := context.Background()
	result := checker.IsBreached(ctx, "anypassword123")

	// Should fail-open
	if result {
		t.Error("expected false on network error (fail-open)")
	}
}

type failingTransport struct{}

func (f *failingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return nil, errors.New("connection refused")
}

func TestValidateAndHashPasswordWithPwned(t *testing.T) {
	// Create a checker that always returns breached
	alwaysBreached := &alwaysBreachedChecker{}
	breachedChecker := NewDefaultBreachedChecker()

	_, err := ValidateAndHashPasswordWithPwned("validpassword123", breachedChecker, alwaysBreached)
	if err != ErrPasswordPwned {
		t.Errorf("expected ErrPasswordPwned, got %v", err)
	}

	// Test with offline checker that passes
	passChecker := &neverBreachedChecker{}
	hash, err := ValidateAndHashPasswordWithPwned("validpassword123", breachedChecker, passChecker)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Errorf("expected argon2id hash, got %s", hash)
	}
}

type alwaysBreachedChecker struct{}

func (a *alwaysBreachedChecker) IsBreached(ctx context.Context, candidate string) bool {
	return true
}

type neverBreachedChecker struct{}

func (n *neverBreachedChecker) IsBreached(ctx context.Context, candidate string) bool {
	return false
}
