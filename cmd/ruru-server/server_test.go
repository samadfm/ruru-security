// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentenroll "github.com/ruru-security/ruru/internal/agent/enroll"
	serverapi "github.com/ruru-security/ruru/internal/server/api"
	"github.com/ruru-security/ruru/internal/server/masterkey"
)

func TestLoadConfigDefaultsAndPortSeparation(t *testing.T) {
	t.Parallel()

	cfg, err := LoadConfig(func(string) string { return "" })
	if err != nil {
		t.Fatalf("LoadConfig defaults: %v", err)
	}
	if cfg.AgentAddr != DefaultAgentAddr || cfg.ConsoleAddr != DefaultConsoleAddr {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	// Same port for agent and console MUST be rejected per ADR-030.
	if _, err := LoadConfig(func(k string) string {
		switch k {
		case "RURU_AGENT_ADDR":
			return ":8443"
		case "RURU_CONSOLE_ADDR":
			return "127.0.0.1:8443"
		default:
			return ""
		}
	}); err == nil {
		t.Fatal("expected error when agent and console share the same port")
	}
}

func TestServerRuntimeSeparatedPortsSecurityHeadersAndShutdown(t *testing.T) {
	t.Parallel()

	rt, err := NewRuntime(Config{
		AgentAddr:             "127.0.0.1:0",
		ConsoleAddr:           "127.0.0.1:0",
		ConsoleDir:            t.TempDir(),
		DataDir:               t.TempDir(),
		PlainHTTPForTests:     true,
		AllowInMemoryForTests: true,
	})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- rt.Start(ctx)
	}()

	// Wait briefly for ephemeral listeners to bind.
	deadline := time.Now().Add(2 * time.Second)
	for rt.AgentAddress() == "" || rt.ConsoleAddress() == "" {
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("timed out waiting for server listeners to bind")
		}
		time.Sleep(10 * time.Millisecond)
	}

	client := &http.Client{Timeout: 2 * time.Second}

	resp, err := client.Get("http://" + rt.ConsoleAddress() + "/api/v1/status")
	if err != nil {
		cancel()
		t.Fatalf("GET console /api/v1/status: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("console status=%d, want 200", resp.StatusCode)
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers on console response: %+v", resp.Header)
	}
	var payload map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode status JSON: %v", err)
	}
	if payload["service"] != ServiceName {
		t.Fatalf("unexpected status payload: %+v", payload)
	}

	respA, err := client.Get("http://" + rt.AgentAddress() + "/agent/v1/healthz")
	if err != nil {
		cancel()
		t.Fatalf("GET agent /agent/v1/healthz: %v", err)
	}
	_ = respA.Body.Close()
	if respA.StatusCode != http.StatusOK {
		t.Fatalf("agent healthz status=%d, want 200", respA.StatusCode)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Start returned error on shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not shut down cleanly")
	}
}

// TestServerTLS13PinnedChainAndLiveAgentEnrollment proves T-089 + T-086:
// ruru-server serves TLS 1.3 with the [server leaf, installation CA] chain
// carrying localhost, 127.0.0.1, LAN IP, and hostname, and a real
// internal/agent/enroll.Client pins CA.Pin() and enrolls over POST /agent/v1/enroll.
func TestServerTLS13PinnedChainAndLiveAgentEnrollment(t *testing.T) {
	t.Parallel()

	rt, err := NewRuntime(Config{
		AgentAddr:             "127.0.0.1:0",
		ConsoleAddr:           "127.0.0.1:0",
		ConsoleDir:            t.TempDir(),
		DataDir:               t.TempDir(),
		AllowInMemoryForTests: true,
	})
	if err != nil {
		t.Fatalf("NewRuntime TLS: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- rt.Start(ctx)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for rt.AgentAddress() == "" || rt.ConsoleAddress() == "" {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for TLS listeners")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Create Client + enrollment token on Server store.
	client, err := rt.store.CreateClient(ctx, serverapi.Client{
		Name:         "Sam Home PC",
		ContactEmail: "sam@home.nz",
		IsSelf:       true,
	})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	plainTok, _, err := rt.store.CreateToken(ctx, client.ID, "Home PC", 5, time.Hour, false)
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	pin := rt.ca.Pin()
	bundleJSON, _ := json.Marshal(map[string]any{
		"format":        1,
		"tenant_id":     client.ID,
		"servers":       []string{"https://" + rt.AgentAddress()},
		"ca_pin_sha256": hex.EncodeToString(pin[:]),
		"token":         plainTok,
		"expires_at":    time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	})
	bundle, err := agentenroll.ParseBundle(bundleJSON, time.Now().UTC())
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	enrClient := &agentenroll.Client{
		Bundle:   bundle,
		Key:      agentKey,
		Hostname: "SAM-WINDOWS-PC",
		Now:      time.Now,
		HTTPClient: func(_ agentenroll.Server, tlsConf *tls.Config) *http.Client {
			return &http.Client{
				Transport: &http.Transport{TLSClientConfig: tlsConf},
				Timeout:   5 * time.Second,
			}
		},
	}
	sel := agentenroll.NewSelector(bundle.Servers, agentenroll.Server{})
	id, err := enrClient.Enroll(ctx, sel)
	if err != nil {
		t.Fatalf("live TLS 1.3 pinned agent enrollment failed: %v", err)
	}
	if id.TenantID != client.ID || id.Status != "active" {
		t.Fatalf("unexpected enrolled identity: %+v", id)
	}

	// Enrolled PC must now appear in the Server store under Sam's Client.
	devs, err := rt.store.ListDevices(ctx, client.ID)
	if err != nil || len(devs) != 1 || devs[0].Hostname != "SAM-WINDOWS-PC" {
		t.Fatalf("enrolled device not found in Server store: devs=%+v err=%v", devs, err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("TLS server shutdown error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("TLS server did not shut down cleanly")
	}
}

// TestProductionRefusesToStartWithoutDatabaseDSN proves HIGH #1/#2:
// production startups refuse to boot into an in-memory store.
func TestProductionRefusesToStartWithoutDatabaseDSN(t *testing.T) {
	t.Parallel()
	_, err := NewRuntime(Config{
		AgentAddr:   "127.0.0.1:0",
		ConsoleAddr: "127.0.0.1:0",
		ConsoleDir:  t.TempDir(),
		DataDir:     t.TempDir(),
	})
	if err == nil {
		t.Fatal("expected NewRuntime to refuse starting without RURU_DATABASE_DSN")
	}
}

// TestPersistedInstallationCASurvivesRestart proves the Installation CA pin
// stays identical across restarts and tampered sealed keys are rejected.
func TestPersistedInstallationCASurvivesRestart(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	mk, err := masterkey.Generate()
	if err != nil {
		t.Fatalf("Generate masterkey: %v", err)
	}
	defer mk.Zero()

	ca1, err := loadOrCreatePersistedCA(dataDir, mk)
	if err != nil {
		t.Fatalf("loadOrCreatePersistedCA first start: %v", err)
	}
	ca2, err := loadOrCreatePersistedCA(dataDir, mk)
	if err != nil {
		t.Fatalf("loadOrCreatePersistedCA restart: %v", err)
	}
	if ca1.Pin() != ca2.Pin() {
		t.Fatalf("CA pin changed across restart: %x vs %x", ca1.Pin(), ca2.Pin())
	}

	// Wrong master key must fail unsealing the CA private key.
	wrongMK, _ := masterkey.Generate()
	defer wrongMK.Zero()
	if _, err := loadOrCreatePersistedCA(dataDir, wrongMK); err == nil {
		t.Fatal("expected wrong master key to fail unsealing CA key")
	}

	// Tampered sealed key file must fail authentication.
	keyPath := filepath.Join(dataDir, "ruru-ca.key.sealed")
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read sealed key: %v", err)
	}
	raw[len(raw)-1] ^= 0xFF
	if err := os.WriteFile(keyPath, raw, 0o600); err != nil {
		t.Fatalf("write tampered key: %v", err)
	}
	if _, err := loadOrCreatePersistedCA(dataDir, mk); err == nil {
		t.Fatal("expected tampered sealed CA key to be refused")
	}
}

// TestConsoleCAIsNameConstrainedAndPersistedSeparatelyFromAgentCA verifies
// HIGH: port 9443 uses a separate name-constrained Console CA
// persisted independently from the Agent CA, refusing arbitrary external
// domains/IPs, and install-all-local.ps1 imports ONLY ruru-console-ca.crt.
func TestConsoleCAIsNameConstrainedAndPersistedSeparatelyFromAgentCA(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	mk, err := masterkey.Generate()
	if err != nil {
		t.Fatalf("Generate masterkey: %v", err)
	}
	defer mk.Zero()

	agentCA, err := loadOrCreatePersistedCA(dataDir, mk)
	if err != nil {
		t.Fatalf("loadOrCreatePersistedCA: %v", err)
	}
	consoleCA1, err := loadOrCreatePersistedConsoleCA(dataDir, mk, nil)
	if err != nil {
		t.Fatalf("loadOrCreatePersistedConsoleCA first start: %v", err)
	}
	consoleCA2, err := loadOrCreatePersistedConsoleCA(dataDir, mk, nil)
	if err != nil {
		t.Fatalf("loadOrCreatePersistedConsoleCA restart: %v", err)
	}
	if consoleCA1.Pin() != consoleCA2.Pin() {
		t.Fatal("console CA changed across restart")
	}
	if consoleCA1.Pin() == agentCA.Pin() {
		t.Fatal("console CA must be completely separate from agent CA")
	}
	if !consoleCA1.Cert.PermittedDNSDomainsCritical {
		t.Fatal("console CA must carry critical X.509 name constraints")
	}

	// Verify stolen console CA key cannot produce a trusted cert for external sites/IPs.
	roots := x509.NewCertPool()
	roots.AddCert(consoleCA1.Cert)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Now().UTC()

	okLeaf, err := consoleCA1.IssueConsole(&leafKey.PublicKey, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, now)
	if err != nil {
		t.Fatalf("IssueConsole localhost: %v", err)
	}
	if _, err := okLeaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "localhost", CurrentTime: now}); err != nil {
		t.Fatalf("expected localhost console cert to verify: %v", err)
	}

	evilLeaf, err := consoleCA1.IssueConsole(&leafKey.PublicKey, []string{"login.microsoftonline.com"}, []net.IP{net.ParseIP("8.8.8.8")}, now)
	if err != nil {
		t.Fatalf("IssueConsole evil: %v", err)
	}
	if _, err := evilLeaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "login.microsoftonline.com", CurrentTime: now}); err == nil {
		t.Fatal("name-constrained console CA trusted login.microsoftonline.com!")
	}
	if _, err := evilLeaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "8.8.8.8", CurrentTime: now}); err == nil {
		t.Fatal("name-constrained console CA trusted 8.8.8.8!")
	}

	// Audit install-all-local.ps1: -TrustLocalCA MUST import ruru-console-ca.crt, NEVER ruru-ca.crt.
	psRaw, err := os.ReadFile(filepath.Join("..", "..", "packaging", "windows", "install-all-local.ps1"))
	if err != nil {
		t.Fatalf("read install-all-local.ps1: %v", err)
	}
	ps := string(psRaw)
	if !strings.Contains(ps, "ruru-console-ca.crt") {
		t.Fatal("install-all-local.ps1 must import ruru-console-ca.crt")
	}
	if strings.Contains(ps, "Import-Certificate -FilePath $caCertPath") {
		t.Fatal("install-all-local.ps1 must never import unconstrained agent CA")
	}
}

// TestServiceModeLoadsServerEnvWithBOM proves the Windows service startup path
// (LoadConfig(nil)) reads server.env from RURU_DATA_DIR, tolerating UTF-8 BOM
// and applying custom agent port + master key + DSN.
func TestServiceModeLoadsServerEnvWithBOM(t *testing.T) {
	dir := t.TempDir()
	envContent := "\xef\xbb\xbfRURU_AGENT_ADDR=:8444\nRURU_CONSOLE_ADDR=127.0.0.1:9443\nRURU_MASTER_KEY_FILE=C:\\ProgramData\\Ruru\\Keys\\master.key\nRURU_DATABASE_DSN=postgres://ruru_app:pw@127.0.0.1:5432/ruru?sslmode=disable\n"
	if err := os.WriteFile(filepath.Join(dir, "server.env"), []byte(envContent), 0o600); err != nil {
		t.Fatalf("write server.env: %v", err)
	}
	t.Setenv("RURU_DATA_DIR", dir)
	for _, k := range []string{"RURU_AGENT_ADDR", "RURU_CONSOLE_ADDR", "RURU_MASTER_KEY_FILE", "RURU_DATABASE_DSN", "RURU_DATABASE_URL"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	cfg, err := LoadConfig(nil)
	if err != nil {
		t.Fatalf("LoadConfig(nil) from server.env: %v", err)
	}
	if cfg.AgentAddr != ":8444" || cfg.ConsoleAddr != "127.0.0.1:9443" || cfg.DatabaseURL == "" || cfg.MasterKeyFile == "" {
		t.Fatalf("unexpected service-mode config from server.env: %+v", cfg)
	}
}

// TestDetectRecommendedAgentAddressesPrefersNonLoopback verifies W1.a:
// LAN IPs and hostnames appear before localhost, preserving the configured port.
func TestDetectRecommendedAgentAddressesPrefersNonLoopback(t *testing.T) {
	t.Parallel()

	addrs := detectRecommendedAgentAddresses(":8444", []string{"ruru.office.local", "192.168.10.25"})
	if len(addrs) < 3 {
		t.Fatalf("expected at least 3 addresses (IP, host, localhost), got %v", addrs)
	}
	if addrs[len(addrs)-1] != "https://localhost:8444" {
		t.Fatalf("expected localhost last as local failover, got %v", addrs)
	}
	foundHost := false
	foundIP := false
	for _, a := range addrs[:len(addrs)-1] {
		if a == "https://ruru.office.local:8444" {
			foundHost = true
		}
		if a == "https://192.168.10.25:8444" {
			foundIP = true
		}
		if strings.Contains(a, "localhost") || strings.Contains(a, "127.0.0.1") {
			t.Fatalf("loopback address %q appeared before non-loopback entries: %v", a, addrs)
		}
	}
	if !foundHost || !foundIP {
		t.Fatalf("expected explicit host and LAN IP on port 8444, got %v", addrs)
	}
}
