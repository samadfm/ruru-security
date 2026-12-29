// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	serverapi "github.com/ruru-security/ruru/internal/server/api"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

func TestParseFilenameConfigAndSidecar(t *testing.T) {
	var pin [32]byte
	for i := range pin {
		pin[i] = byte(i + 1)
	}
	code := "4J8K9M2P7Q3R"
	fn := serverapi.BuildWindowsSetupFilename("https://ruru-srv.lan:8443", pin, code)

	cfg, err := ParseFilenameConfig(`C:\Users\Sam\Downloads\` + fn)
	if err != nil {
		t.Fatalf("ParseFilenameConfig(%s): %v", fn, err)
	}
	if cfg.ServerHostPort != "ruru-srv.lan:8443" || cfg.CAPin != pin || cfg.Code != code {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	// Browser duplicate suffix " (1)" must be stripped cleanly.
	dupName := strings.TrimSuffix(fn, ".exe") + " (1).exe"
	cfgDup, err := ParseFilenameConfig(dupName)
	if err != nil || cfgDup != cfg {
		t.Fatalf("browser duplicate suffix parse = (%+v, %v), want %+v", cfgDup, err, cfg)
	}

	// Sidecar ruru-setup.json takes precedence over filename in ResolveConfig.
	dir := t.TempDir()
	sidecar := map[string]string{
		"server":        "https://10.20.30.40:8443",
		"ca_pin_sha256": hex.EncodeToString(pin[:]),
		"code":          "ABCD-EFGH-0123",
	}
	raw, _ := json.Marshal(sidecar)
	if err := os.WriteFile(filepath.Join(dir, "ruru-setup.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	resolved, err := ResolveConfig(filepath.Join(dir, "RuruSetup.exe"), "", "", "")
	if err != nil {
		t.Fatalf("ResolveConfig with sidecar: %v", err)
	}
	if resolved.ServerHostPort != "10.20.30.40:8443" || resolved.Code != "ABCDEFGH0123" || resolved.CAPin != pin {
		t.Fatalf("unexpected sidecar config: %+v", resolved)
	}
}

func TestRedeemAndDownloadPinnedTLSAndSHA256(t *testing.T) {
	now := time.Now().UTC()
	ca, err := serverenroll.NewCA("Ruru Test CA", now)
	if err != nil {
		t.Fatal(err)
	}
	otherCA, err := serverenroll.NewCA("Wrong CA", now)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := ca.IssueServer(&leafKey.PublicKey, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, now)
	if err != nil {
		t.Fatal(err)
	}

	agentBytes := []byte("fake-windows-agent-binary-payload")
	agentSum := sha256.Sum256(agentBytes)
	agentSHA := hex.EncodeToString(agentSum[:])

	tamper := false
	var srvURL string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /agent/v1/install/{code}/bundle", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("code") != "4J8K9M2P7Q3R" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"enrollment_bundle": map[string]any{
				"format":    2,
				"tenant_id": "11111111-1111-4111-8111-111111111111",
				"token":     "child-token",
			},
			"downloads": map[string]map[string]string{
				"windows/amd64": {
					"url":    srvURL + "/agent/v1/download/windows/amd64",
					"sha256": agentSHA,
				},
			},
		})
	})
	mux.HandleFunc("GET /agent/v1/download/windows/amd64", func(w http.ResponseWriter, _ *http.Request) {
		if tamper {
			_, _ = w.Write([]byte("tampered-bytes"))
			return
		}
		_, _ = w.Write(agentBytes)
	})

	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafCert.Raw, ca.Cert.Raw},
			PrivateKey:  leafKey,
		}},
	}
	ts.StartTLS()
	defer ts.Close()
	srvURL = ts.URL
	hostPort := strings.TrimPrefix(ts.URL, "https://")

	// 1. Valid CA pin + matching SHA-256 succeeds.
	dl, err := RedeemAndDownload(context.Background(), SetupConfig{
		ServerHostPort: hostPort,
		CAPin:          ca.Pin(),
		Code:           "4J8K9M2P7Q3R",
	}, t.TempDir(), func() time.Time { return now })
	if err != nil {
		t.Fatalf("RedeemAndDownload valid: %v", err)
	}
	if dl.AgentPath == "" || len(dl.BundleJSON) == 0 {
		t.Fatalf("expected downloaded agent and bundle, got %+v", dl)
	}

	// 2. Wrong CA pin fails closed.
	if _, err := RedeemAndDownload(context.Background(), SetupConfig{
		ServerHostPort: hostPort,
		CAPin:          otherCA.Pin(),
		Code:           "4J8K9M2P7Q3R",
	}, t.TempDir(), func() time.Time { return now }); err == nil {
		t.Fatal("expected TLS failure with wrong CA pin")
	}

	// 3. Tampered binary (SHA-256 mismatch) fails closed and removes file.
	tamper = true
	tmp := t.TempDir()
	if _, err := RedeemAndDownload(context.Background(), SetupConfig{
		ServerHostPort: hostPort,
		CAPin:          ca.Pin(),
		Code:           "4J8K9M2P7Q3R",
	}, tmp, func() time.Time { return now }); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmp, "ruru-agent.exe")); !os.IsNotExist(err) {
		t.Fatal("tampered ruru-agent.exe must be deleted on SHA-256 mismatch")
	}
}
