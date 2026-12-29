//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

// TestWindowsInstallerPinnedDownloaderSecurityCases runs the exact CLM-safe
// curl.exe --cacert downloader and junction-safe staging helpers extracted from
// packaging/windows/install-agent.ps1 inside real Windows PowerShell
// ConstrainedLanguage mode (where Add-Type and arbitrary .NET calls are blocked)
// against live TLS servers to verify every requirement A,
// and B-007:
//  0. Static check: install-agent.ps1 contains zero Add-Type calls.
//  1. Valid pinned CA (--cacert) + matching SHA-256 succeeds under ConstrainedLanguage.
//  2. Valid OTHER CA cert (not in --cacert) is rejected by Schannel curl.exe.
//  3. Forged leaf naming the pinned CA as issuer alongside pinned CA cert is REJECTED.
//  4. 1 flipped byte in binary aborts with SHA-256 mismatch and deletes staged file.
//  5. A junction (ReparsePoint) at the staging path inside t.TempDir() aborts before
//     writing a single byte to the junction target.
func TestWindowsInstallerPinnedDownloaderSecurityCases(t *testing.T) {
	psPath, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not available")
	}

	psScriptRaw, err := os.ReadFile(filepath.Join("..", "..", "packaging", "windows", "install-agent.ps1"))
	if err != nil {
		t.Fatalf("read install-agent.ps1: %v", err)
	}
	scriptStr := string(psScriptRaw)
	if strings.Contains(strings.ToLower(scriptStr), "add-type") {
		t.Fatal("B-007 violation: packaging/windows/install-agent.ps1 still references Add-Type")
	}
	if strings.Contains(strings.ToLower(scriptStr), "-decode") {
		t.Fatal("A3 violation: packaging/windows/install-agent.ps1 still references certutil -decode")
	}
	startMarker := "#RURU_CLM_INSTALLER_HELPERS_START"
	endMarker := "#RURU_CLM_INSTALLER_HELPERS_END"
	sIdx := strings.Index(scriptStr, startMarker)
	eIdx := strings.Index(scriptStr, endMarker)
	if sIdx < 0 || eIdx <= sIdx {
		t.Fatal("missing RURU_CLM_INSTALLER_HELPERS markers in install-agent.ps1")
	}
	helpersBlock := scriptStr[sIdx+len(startMarker) : eIdx]

	now := time.Now().UTC()
	caGood, err := serverenroll.NewCA("Good Ruru CA", now)
	if err != nil {
		t.Fatalf("NewCA good: %v", err)
	}
	caOther, err := serverenroll.NewCA("Other Unpinned CA", now)
	if err != nil {
		t.Fatalf("NewCA other: %v", err)
	}

	payload := []byte("MZ-ruru-agent-verified-binary-payload-v2-clm")
	sumBytes := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(sumBytes[:])
	flipped := append([]byte(nil), payload...)
	flipped[len(flipped)-1] ^= 0x01

	makeTLSServer := func(cert tls.Certificate, body []byte) *httptest.Server {
		ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/agent/v1/download/windows/amd64" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(body)
		}))
		ts.TLS = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		}
		ts.StartTLS()
		t.Cleanup(ts.Close)
		return ts
	}

	// Server 1: Valid leaf signed by caGood + [leaf, caGood].
	goodKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	goodLeaf, err := caGood.IssueServer(&goodKey.PublicKey, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, now)
	if err != nil {
		t.Fatalf("IssueServer good: %v", err)
	}
	goodCert := tls.Certificate{Certificate: [][]byte{goodLeaf.Raw, caGood.Cert.Raw}, PrivateKey: goodKey}
	srvGood := makeTLSServer(goodCert, payload)
	srvFlipped := makeTLSServer(goodCert, flipped)

	// Server 2: Valid leaf signed by caOther (unpinned CA).
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherLeaf, err := caOther.IssueServer(&otherKey.PublicKey, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, now)
	if err != nil {
		t.Fatalf("IssueServer other: %v", err)
	}
	srvOther := makeTLSServer(tls.Certificate{Certificate: [][]byte{otherLeaf.Raw, caOther.Cert.Raw}, PrivateKey: otherKey}, payload)

	// Server 3: Forged MITM leaf claiming caGood as issuer, signed by attacker key,
	// presenting [forgedLeaf, caGood.Cert].
	attackerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	forgedTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99991),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	fakeParent := &x509.Certificate{
		Subject:               caGood.Cert.Subject,
		SubjectKeyId:          caGood.Cert.SubjectKeyId,
		SerialNumber:          big.NewInt(1),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	forgedDER, err := x509.CreateCertificate(rand.Reader, forgedTmpl, fakeParent, &attackerKey.PublicKey, attackerKey)
	if err != nil {
		t.Fatalf("CreateCertificate forged: %v", err)
	}
	srvForged := makeTLSServer(tls.Certificate{Certificate: [][]byte{forgedDER, caGood.Cert.Raw}, PrivateKey: attackerKey}, payload)

	// All test files and the junction live strictly inside t.TempDir() (NEVER in C:\RURU-build).
	tmpDir := t.TempDir()
	caPEMFile := filepath.Join(tmpDir, "good-ca.pem")
	if err := os.WriteFile(caPEMFile, caGood.CertPEM(), 0o600); err != nil {
		t.Fatalf("write ca pem: %v", err)
	}
	stagingOK := filepath.Join(tmpDir, "staging-ok")
	junctionTarget := filepath.Join(tmpDir, "junction-target")
	junctionStaging := filepath.Join(tmpDir, "staging-junction")
	if err := os.MkdirAll(junctionTarget, 0o700); err != nil {
		t.Fatalf("mkdir junction target: %v", err)
	}
	// #nosec G204 -- creating a temporary NTFS junction strictly inside t.TempDir() to test ReparsePoint detection.
	mklinkCmd := exec.Command("cmd.exe", "/c", "mklink", "/J", junctionStaging, junctionTarget)
	if mkOut, err := mklinkCmd.CombinedOutput(); err != nil {
		t.Fatalf("mklink /J inside t.TempDir() failed: %v (%s)", err, string(mkOut))
	}
	t.Cleanup(func() {
		// Remove junction safely via rmdir without traversing target.
		// #nosec G204 -- removing test junction inside t.TempDir().
		_ = exec.Command("cmd.exe", "/c", "rmdir", junctionStaging).Run()
	})

	harnessPath := filepath.Join(tmpDir, "test_clm_download.ps1")
	goodOut := filepath.Join(tmpDir, "good.exe")
	otherOut := filepath.Join(tmpDir, "other.exe")
	forgedOut := filepath.Join(tmpDir, "forged.exe")
	flippedOut := filepath.Join(tmpDir, "flipped.exe")
	junctionOut := filepath.Join(tmpDir, "junction.exe")

	harness := `
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
` + helpersBlock + `
$caPem = Get-Content -LiteralPath $args[4] -Raw -Encoding Ascii

# Switch to real ConstrainedLanguage mode so Add-Type and arbitrary .NET calls are blocked!
$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'
if ($ExecutionContext.SessionState.LanguageMode -ne 'ConstrainedLanguage') {
    throw "Failed to enter ConstrainedLanguage mode"
}
$addTypeBlocked = $false
try {
    Add-Type -TypeDefinition 'public class BlockedInCLM {}'
} catch {
    $addTypeBlocked = $true
}
if (-not $addTypeBlocked) {
    throw "Add-Type was not blocked under ConstrainedLanguage mode!"
}

# Case 1: Valid pinned CA + matching hash MUST succeed under ConstrainedLanguage mode.
$h = Invoke-RuruVerifiedDownload -ServerUrls @($args[0]) -CaCertPem $caPem -ExpectedSha256 $args[5] -DestinationPath $args[6] -StagingRoot $args[11] -SkipAcl
if ($h -ne $args[5]) { throw "Case 1 bad hash: $h" }
if (-not (Test-Path -LiteralPath $args[6])) { throw "Case 1 missing output file" }

# Case 2: Valid unpinned CA MUST be rejected by curl.exe --cacert.
$otherFailed = $false
try {
    [void](Invoke-RuruVerifiedDownload -ServerUrls @($args[1]) -CaCertPem $caPem -ExpectedSha256 $args[5] -DestinationPath $args[7] -StagingRoot $args[11] -SkipAcl)
} catch { $otherFailed = $true }
if (-not $otherFailed) { throw "Case 2 SECURITY FAILURE: unpinned CA accepted!" }
if (Test-Path -LiteralPath $args[7]) { throw "Case 2 CLEANUP FAILURE: output file written on failure!" }

# Case 3: Forged leaf naming pinned CA as issuer MUST be rejected by curl.exe --cacert.
$forgedFailed = $false
try {
    [void](Invoke-RuruVerifiedDownload -ServerUrls @($args[2]) -CaCertPem $caPem -ExpectedSha256 $args[5] -DestinationPath $args[8] -StagingRoot $args[11] -SkipAcl)
} catch { $forgedFailed = $true }
if (-not $forgedFailed) { throw "Case 3 SECURITY FAILURE: forged signature chain accepted!" }

# Case 4: 1 flipped byte MUST fail SHA-256 check AND leave no output or staged file.
$flipFailed = $false
try {
    [void](Invoke-RuruVerifiedDownload -ServerUrls @($args[3]) -CaCertPem $caPem -ExpectedSha256 $args[5] -DestinationPath $args[9] -StagingRoot $args[11] -SkipAcl)
} catch {
    if ($_.Exception.Message -like '*SHA-256 mismatch*') { $flipFailed = $true }
}
if (-not $flipFailed) { throw "Case 4 SECURITY FAILURE: flipped byte not rejected!" }
if (Test-Path -LiteralPath $args[9]) { throw "Case 4 CLEANUP FAILURE: tampered file written!" }

# Case 5: Junction (ReparsePoint) at staging path MUST abort before writing a single byte.
$junctionFailed = $false
try {
    [void](Invoke-RuruVerifiedDownload -ServerUrls @($args[0]) -CaCertPem $caPem -ExpectedSha256 $args[5] -DestinationPath $args[10] -StagingRoot $args[12] -SkipAcl)
} catch {
    if ($_.Exception.Message -like '*reparse point or junction detected*') { $junctionFailed = $true }
}
if (-not $junctionFailed) { throw "Case 5 SECURITY FAILURE: junction staging path not rejected!" }
if (Test-Path -LiteralPath $args[10]) { throw "Case 5 CLEANUP FAILURE: file written through junction!" }

# Case 6 (A3): Pure-PowerShell Base64 -> UTF-8 decoder works under ConstrainedLanguage without certutil -decode.
$decoded = ConvertFrom-RuruBase64ToUtf8 -Base64Text 'eyJmb3JtYXQiOjIsIm5hbWUiOiJSdXJ1IEFvdGVhcm9hIn0='
if ($decoded -ne '{"format":2,"name":"Ruru Aotearoa"}') {
    throw "Case 6 A3 FAILURE: base64 decoded to unexpected string: $decoded"
}

# Case 7 (A3): -ProxyUrl validation accepts clean http/https proxies and rejects injection strings.
if (-not (Test-RuruValidProxyUrl -ProxyUrl 'http://proxy.corp.local:8080')) {
    throw "Case 7 A3 FAILURE: valid ProxyUrl rejected"
}
if (Test-RuruValidProxyUrl -ProxyUrl 'http://proxy:8080 --proxy-insecure') {
    throw "Case 7 A3 SECURITY FAILURE: injected ProxyUrl accepted"
}
$badProxyFailed = $false
try {
    [void](Invoke-RuruVerifiedDownload -ServerUrls @($args[0]) -CaCertPem $caPem -ExpectedSha256 $args[5] -DestinationPath $args[10] -StagingRoot $args[11] -ProxyUrl 'http://evil:8080 --insecure' -SkipAcl)
} catch {
    if ($_.Exception.Message -like '*invalid -ProxyUrl*') { $badProxyFailed = $true }
}
if (-not $badProxyFailed) { throw "Case 7 A3 SECURITY FAILURE: invalid ProxyUrl not rejected by downloader!" }

Write-Output 'ALL_CLM_AND_JUNCTION_TESTS_PASSED'
`
	if err := os.WriteFile(harnessPath, []byte(harness), 0o600); err != nil {
		t.Fatalf("write harness: %v", err)
	}

	// #nosec G204 -- invoking PowerShell test harness with static test arguments only.
	cmd := exec.Command(psPath, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", harnessPath,
		srvGood.URL, srvOther.URL, srvForged.URL, srvFlipped.URL,
		caPEMFile, wantHash, goodOut, otherOut, forgedOut, flippedOut, junctionOut,
		stagingOK, junctionStaging)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "ALL_CLM_AND_JUNCTION_TESTS_PASSED") {
		t.Fatalf("PowerShell CLM pinned downloader security test failed: err=%v\noutput:\n%s", err, string(out))
	}

	// Double-check exact bytes written in Case 1 and zero files created inside junctionTarget in Case 5.
	gotPayload, err := os.ReadFile(goodOut)
	if err != nil || string(gotPayload) != string(payload) {
		t.Fatalf("Case 1 payload mismatch: err=%v len=%d", err, len(gotPayload))
	}
	entries, err := os.ReadDir(junctionTarget)
	if err != nil {
		t.Fatalf("readdir junctionTarget: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("Case 5 SECURITY FAILURE: files written inside junction target: %+v", entries)
	}
}
