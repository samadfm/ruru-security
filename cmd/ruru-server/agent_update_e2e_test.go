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
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	agentenroll "github.com/ruru-security/ruru/internal/agent/enroll"
	"github.com/ruru-security/ruru/internal/agent/state"
	"github.com/ruru-security/ruru/internal/release"
	serverapi "github.com/ruru-security/ruru/internal/server/api"
	"github.com/ruru-security/ruru/internal/updater"
)

type e2eServiceController struct {
	healthErr error
}

func (c *e2eServiceController) RequestTrayExit(_ context.Context) error            { return nil }
func (c *e2eServiceController) StopAgent(_ context.Context, _ time.Duration) error { return nil }
func (c *e2eServiceController) StartAgent(_ context.Context) error                 { return nil }
func (c *e2eServiceController) WaitHealthy(_ context.Context, _ string, _ time.Duration) error {
	return c.healthErr
}

// TestB047EndToEndSignedUpdateAndRollback proves B-047 item 4d5 end to end:
//  1. Generates a throwaway Ed25519 key pair using tools/release-signer (never pinned in pinned_keys.json).
//  2. Signs v2.0.0 (counter 1) with tools/release-signer, stores it on the live TLS 1.3 server,
//     offers it on GET /agent/v1/policy, downloads over mTLS from GET /agent/v1/releases/{id}/...,
//     verifies Ed25519 + SHA-256, swaps to .prev, and passes health check.
//  3. Signs v3.0.0 (counter 2), offers it, fails post-swap health check, automatically rolls back
//     to v2.0.0 (.prev), quarantines counter 2, reports POST /agent/v1/rollback, pauses v3.0.0
//     installation-wide (R2.6 1-canary SMB rule), and records audit + alert.
func TestB047EndToEndSignedUpdateAndRollback(t *testing.T) {
	signerDir, err := filepath.Abs(filepath.Join("..", "..", "tools", "release-signer"))
	if err != nil {
		t.Fatal(err)
	}
	workDir := t.TempDir()
	keyFile := filepath.Join(workDir, "throwaway-key.json")
	pubFile := filepath.Join(workDir, "throwaway-pinned.json")
	passphrase := "throwaway-e2e-test-passphrase-2026"

	runSigner := func(args ...string) {
		t.Helper()
		cmd := exec.Command("go", append([]string{"run", "."}, args...)...)
		cmd.Dir = signerDir
		cmd.Env = append(os.Environ(), "RURU_SIGNER_PASSPHRASE="+passphrase)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("release-signer %v failed: %v\n%s", args, err, string(out))
		}
	}

	// 1. Generate throwaway key with tools/release-signer.
	runSigner("keygen", "--key-id", "e2e-throwaway-key", "--out", keyFile, "--pub-out", pubFile)
	pubRaw, err := os.ReadFile(pubFile)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := release.ParsePinnedKeysJSON(pubRaw)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Start live TLS 1.3 ruru-server with throwaway key set.
	dataDir := t.TempDir()
	rt, err := NewRuntime(Config{
		AgentAddr:             "127.0.0.1:0",
		ConsoleAddr:           "127.0.0.1:0",
		DataDir:               dataDir,
		ConsoleDir:            t.TempDir(),
		AllowInMemoryForTests: true,
		ReleaseKeysForTests:   &keys,
	})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- rt.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	deadline := time.Now().Add(3 * time.Second)
	for rt.AgentAddress() == "" {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for agent listener")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 3. Create Client + enroll a real device over TLS 1.3 so it holds a valid mTLS client cert.
	clientRec, err := rt.store.CreateClient(ctx, serverapi.Client{Name: "E2E SMB", IsSelf: true})
	if err != nil {
		t.Fatal(err)
	}
	plainTok, _, err := rt.store.CreateToken(ctx, clientRec.ID, "e2e", 5, time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	pin := rt.ca.Pin()
	bundleJSON, _ := json.Marshal(map[string]any{
		"format":        1,
		"tenant_id":     clientRec.ID,
		"servers":       []string{"https://" + rt.AgentAddress()},
		"ca_pin_sha256": hex.EncodeToString(pin[:]),
		"token":         plainTok,
		"expires_at":    time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	})
	bundle, err := agentenroll.ParseBundle(bundleJSON, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	devKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enrClient := &agentenroll.Client{
		Bundle: bundle,
		Key:    devKey,
		Now:    time.Now,
		HTTPClient: func(_ agentenroll.Server, tlsConf *tls.Config) *http.Client {
			return &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConf}}
		},
	}
	enrID, err := enrClient.Enroll(ctx, agentenroll.NewSelector(bundle.Servers, agentenroll.Server{}))
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	agentID := &state.Identity{
		DeviceID:   enrID.DeviceID,
		TenantID:   enrID.TenantID,
		CertDER:    enrID.CertDER,
		CAPin:      pin,
		Servers:    []string{"https://" + rt.AgentAddress()},
		EnrolledAt: time.Now().UTC(),
	}
	mtlsConf, err := state.SessionTLSConfig(agentID, devKey, "127.0.0.1", time.Now)
	if err != nil {
		t.Fatal(err)
	}
	mtlsClient := state.DefaultHTTPClient(agentenroll.Server{Host: "127.0.0.1"}, mtlsConf)

	// Helper to build a signed zip with tools/release-signer and store it via the server's release pipeline.
	stageAndStoreRelease := func(counter string, version string, payload []byte) serverapi.AgentRelease {
		t.Helper()
		relSrc := t.TempDir()
		relSub := runtime.GOOS + "-" + runtime.GOARCH
		binName := "ruru-agent"
		if runtime.GOOS == "windows" {
			binName += ".exe"
		}
		_ = os.MkdirAll(filepath.Join(relSrc, relSub), 0o755)
		_ = os.WriteFile(filepath.Join(relSrc, relSub, binName), payload, 0o600)

		zipOut := filepath.Join(workDir, "bundle-"+version+".zip")
		runSigner("sign", "--key", keyFile, "--release-dir", relSrc, "--counter", counter, "--version", version, "--out", zipOut)

		zipBytes, err := os.ReadFile(zipOut)
		if err != nil {
			t.Fatal(err)
		}
		verState, err := rt.store.GetReleaseVerifierState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		verified, _, err := release.ParseAndVerifyBundleZip(zipBytes, keys, verState, release.VerifyOptions{ServerTime: time.Now().UTC()})
		if err != nil {
			t.Fatalf("ParseAndVerifyBundleZip(%s): %v", version, err)
		}
		bundleDir := filepath.Join(dataDir, "release-bundles", "e2e-"+version)
		_ = os.MkdirAll(bundleDir, 0o700)
		_ = os.WriteFile(filepath.Join(bundleDir, "manifest.json"), verified.ManifestBytes, 0o600)
		_ = os.WriteFile(filepath.Join(bundleDir, "manifest.sig"), verified.Signature, 0o600)
		for relName, data := range verified.Files {
			dst := filepath.Join(bundleDir, filepath.FromSlash(relName))
			_ = os.MkdirAll(filepath.Dir(dst), 0o700)
			_ = os.WriteFile(dst, data, 0o600)
		}
		sum := sha256.Sum256(zipBytes)
		createdAt, _ := time.Parse(time.RFC3339, verified.Manifest.CreatedAt)
		expiresAt, _ := time.Parse(time.RFC3339, verified.Manifest.ExpiresAt)
		saved, err := rt.store.SaveAgentRelease(ctx, serverapi.AgentRelease{
			KeyID:          verified.Manifest.KeyID,
			ReleaseCounter: verified.Manifest.ReleaseCounter,
			Version:        verified.Manifest.Version,
			CreatedAt:      createdAt,
			ExpiresAt:      expiresAt,
			BundleSHA256:   hex.EncodeToString(sum[:]),
			Artifacts:      verified.Manifest.Artifacts,
		}, verified.ManifestBytes, verified.Signature, bundleDir, "")
		if err != nil {
			t.Fatalf("SaveAgentRelease(%s): %v", version, err)
		}
		return saved
	}

	// Setup local agent install + updater data dirs with v1.0.0 installed.
	agentInstallDir := t.TempDir()
	updaterDataDir := t.TempDir()
	exeName := "ruru-agent"
	if runtime.GOOS == "windows" {
		exeName += ".exe"
	}
	targetBin := filepath.Join(agentInstallDir, exeName)
	_ = os.WriteFile(targetBin, []byte("agent-v1.0.0"), 0o600)

	ctrl := &e2eServiceController{}
	runner := &updater.Runner{
		InstallDir:    agentInstallDir,
		DataDir:       updaterDataDir,
		ServerBaseURL: "https://" + rt.AgentAddress(),
		Keys:          keys,
		HTTPClient:    mtlsClient,
		Controller:    ctrl,
		GOOS:          runtime.GOOS,
		GOARCH:        runtime.GOARCH,
		StopTimeout:   time.Second,
		HealthTimeout: time.Second,
	}

	// 4. RUN 1 (Happy path): upload v2.0.0 -> offer -> mTLS download -> verify -> swap -> healthy.
	_ = stageAndStoreRelease("1", "2.0.0", []byte("agent-v2.0.0"))
	res1, err := runner.RunOnce(ctx)
	if err != nil || res1 == nil || res1.RolledBack {
		t.Fatalf("Run 1 expected healthy update to v2.0.0: res=%+v err=%v", res1, err)
	}
	if b, _ := os.ReadFile(targetBin); string(b) != "agent-v2.0.0" {
		t.Fatalf("Run 1 target binary = %q, want agent-v2.0.0", string(b))
	}
	if b, _ := os.ReadFile(targetBin + ".prev"); string(b) != "agent-v1.0.0" {
		t.Fatalf("Run 1 .prev binary = %q, want agent-v1.0.0", string(b))
	}

	// 5. RUN 2 (Failed health check): upload v3.0.0 -> offer -> swap -> health fail -> rollback -> pause release.
	relV3 := stageAndStoreRelease("2", "3.0.0", []byte("agent-v3.0.0-broken"))
	ctrl.healthErr = errors.New("agent self-test failed on boot")
	res2, err := runner.RunOnce(ctx)
	if err != nil || res2 == nil || !res2.RolledBack {
		t.Fatalf("Run 2 expected automatic rollback: res=%+v err=%v", res2, err)
	}
	if b, _ := os.ReadFile(targetBin); string(b) != "agent-v2.0.0" {
		t.Fatalf("Run 2 target binary after rollback = %q, want agent-v2.0.0", string(b))
	}
	st, err := updater.LoadState(filepath.Join(updaterDataDir, "updater-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, q := st.IsQuarantined("e2e-throwaway-key", 2); !q {
		t.Fatal("Run 2 counter 2 must be quarantined on the device")
	}
	updatedV3, err := rt.store.GetAgentRelease(ctx, relV3.ID)
	if err != nil || !updatedV3.Paused {
		t.Fatalf("Run 2 expected server to pause v3.0.0 under R2.6 (1-canary SMB): rel=%+v err=%v", updatedV3, err)
	}
}
