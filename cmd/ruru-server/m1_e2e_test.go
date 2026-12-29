// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	agentenroll "github.com/ruru-security/ruru/internal/agent/enroll"
	"github.com/ruru-security/ruru/internal/agent/report"
	"github.com/ruru-security/ruru/internal/agent/state"
	serverapi "github.com/ruru-security/ruru/internal/server/api"
)

// TestMilestoneM1LiveServerAgentEnrollReportPolicyAndRevocation verifies the
// complete Milestone M1 server + agent lifecycle over real TLS 1.3:
// 1. Unauthenticated /agent/v1/policy and /agent/v1/report return 401.
//  2. state.Starter enrolls against port 8443 using pinned Agent CA, saves
//     agent-identity.json, and deletes enrollment-bundle.json.
//  3. report.Loop posts real telemetry (Defender, C:/D: disks, software, score,
//     alert) over mTLS and pulls server-authoritative module toggles.
//  4. Revoking the device immediately causes GET /agent/v1/policy to reject (403).
func TestMilestoneM1LiveServerAgentEnrollReportPolicyAndRevocation(t *testing.T) {
	t.Parallel()

	rt, err := NewRuntime(Config{
		AgentAddr:             "127.0.0.1:0",
		ConsoleAddr:           "127.0.0.1:0",
		ConsoleDir:            t.TempDir(),
		DataDir:               t.TempDir(),
		AllowInMemoryForTests: true,
	})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- rt.Start(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for rt.AgentAddress() == "" || rt.ConsoleAddress() == "" {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for TLS listeners")
		}
		time.Sleep(10 * time.Millisecond)
	}

	agentBaseURL := "https://" + rt.AgentAddress()
	pin := rt.ca.Pin()

	// 1. Unauthenticated requests WITHOUT client cert MUST return 401.
	noCertHTTP := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: agentenroll.PinnedTLSConfig(pin, "127.0.0.1", time.Now),
		},
		Timeout: 5 * time.Second,
	}
	r1, err := noCertHTTP.Get(agentBaseURL + "/agent/v1/policy")
	if err != nil {
		t.Fatalf("GET policy no cert: %v", err)
	}
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on GET /agent/v1/policy without cert, got %d", r1.StatusCode)
	}
	r2, err := noCertHTTP.Post(agentBaseURL+"/agent/v1/report", "application/json", bytes.NewReader([]byte(`{"hostname":"evil"}`)))
	if err != nil {
		t.Fatalf("POST report no cert: %v", err)
	}
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on POST /agent/v1/report without cert, got %d", r2.StatusCode)
	}

	// 2. Create Client (is_self=true) + enrollment token, write enrollment-bundle.json.
	client, err := rt.store.CreateClient(ctx, serverapi.Client{
		Name:         "Sam Home Lab",
		ContactEmail: "sam@ruru.nz",
		IsSelf:       true,
	})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	tok, _, err := rt.store.CreateToken(ctx, client.ID, "Sam PC", 2, time.Hour, false)
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	agentDir := t.TempDir()
	bundleJSON, _ := json.Marshal(map[string]any{
		"format":        1,
		"tenant_id":     client.ID,
		"servers":       []string{agentBaseURL},
		"ca_pin_sha256": hex.EncodeToString(pin[:]),
		"token":         tok,
		"expires_at":    time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	})
	if err := os.WriteFile(filepath.Join(agentDir, state.BundleFileName), bundleJSON, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}

	agentKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	starter := &state.Starter{
		Dir:      agentDir,
		Key:      agentKey,
		Hostname: "SAM-WIN11-PC",
		Now:      time.Now,
	}
	id, err := starter.Ensure(ctx)
	if err != nil {
		t.Fatalf("Starter.Ensure: %v", err)
	}
	if _, err := os.Stat(filepath.Join(agentDir, state.BundleFileName)); !os.IsNotExist(err) {
		t.Fatal("enrollment-bundle.json must be deleted after enrollment")
	}

	// 3. Build mTLS session client and run 1 live report/policy cycle.
	mtlsConf, err := state.SessionTLSConfig(id, agentKey, "127.0.0.1", time.Now)
	if err != nil {
		t.Fatalf("SessionTLSConfig: %v", err)
	}
	repClient := &report.Client{
		HTTP: state.DefaultHTTPClient(agentenroll.Server{}, mtlsConf),
		Base: agentBaseURL,
	}
	var gotPolicy report.Policy
	loop := &report.Loop{
		Client: repClient,
		Apply: func(_ context.Context, p report.Policy) error {
			gotPolicy = p
			return nil
		},
		Collect: func(_ context.Context) (report.Report, error) {
			return report.Report{
				Hostname:     "SAM-WIN11-PC",
				OSName:       "Windows 11 Pro",
				OSVersion:    "10.0.26100",
				PostureScore: 91,
				Defender: report.Defender{
					RealTimeProtection: true,
					TamperProtected:    true,
					SignatureAgeDays:   0,
				},
				Disks: []report.Disk{
					{Mount: "C:", FileSystem: "NTFS", SizeGB: 1000, FreeGB: 450, FreePercent: 45},
					{Mount: "D:", FileSystem: "NTFS", SizeGB: 2000, FreeGB: 1500, FreePercent: 75},
				},
				Software: []report.Software{
					{Name: "Mozilla Firefox", Version: "132.0", Publisher: "Mozilla"},
				},
				PendingUpdates: 1,
				Alerts: []report.Alert{
					{Severity: "medium", Category: "patching", Title: "1 Windows update pending", Detail: "Security update available."},
				},
			}, nil
		},
	}
	if err := loop.Once(ctx); err != nil {
		t.Fatalf("report.Loop.Once: %v", err)
	}
	if !gotPolicy.Modules["antivirus"] || !gotPolicy.Modules["posture"] {
		t.Fatalf("expected default opt-out modules ON, got %+v", gotPolicy.Modules)
	}

	// Verify Server store + heartbeat store + alerts updated cleanly.
	dev, err := rt.store.GetDevice(ctx, client.ID, id.DeviceID)
	if err != nil {
		t.Fatalf("GetDevice: %v", err)
	}
	if dev.PostureScore != 91 || !dev.Defender.RealTimeProtection || len(dev.Disks) != 2 || len(dev.Software) != 1 || dev.PendingUpdates != 1 {
		t.Fatalf("unexpected device after report: %+v", dev)
	}
	if rt.heartbeats.Count() != 1 {
		t.Fatalf("expected 1 online heartbeat, got %d", rt.heartbeats.Count())
	}
	alerts, err := rt.store.ListAlerts(ctx, client.ID)
	if err != nil || len(alerts) != 1 {
		t.Fatalf("expected 1 reported alert, got len=%d err=%v", len(alerts), err)
	}

	// 4. Toggle patching OFF -> next policy pull reflects patching=false.
	if _, err := rt.store.UpdateDeviceModules(ctx, client.ID, id.DeviceID, map[string]bool{"patching": false}); err != nil {
		t.Fatalf("UpdateDeviceModules: %v", err)
	}
	pol2, err := repClient.Policy(ctx)
	if err != nil {
		t.Fatalf("Policy after opt-out: %v", err)
	}
	if pol2.Modules["patching"] || !pol2.Modules["antivirus"] {
		t.Fatalf("expected patching=false antivirus=true, got %+v", pol2.Modules)
	}

	// 5. Revoke device -> next Policy call returns report.ErrRejected (403).
	dev.Status = "revoked"
	if err := rt.store.UpsertDevice(ctx, dev); err != nil {
		t.Fatalf("revoke device: %v", err)
	}
	if _, err := repClient.Policy(ctx); !errors.Is(err, report.ErrRejected) {
		t.Fatalf("expected ErrRejected for revoked device, got %v", err)
	}

	noCertHTTP.CloseIdleConnections()
	repClient.HTTP.CloseIdleConnections()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("shutdown error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not shut down cleanly")
	}
}
