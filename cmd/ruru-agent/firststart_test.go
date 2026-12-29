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
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/agent/ai_posture"
	"github.com/ruru-security/ruru/internal/agent/inventory"
	"github.com/ruru-security/ruru/internal/agent/modules"
	"github.com/ruru-security/ruru/internal/agent/report"
	"github.com/ruru-security/ruru/internal/agent/state"
	"github.com/ruru-security/ruru/internal/posture"
	serverapi "github.com/ruru-security/ruru/internal/server/api"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
	"github.com/ruru-security/ruru/internal/shield"
)

type fakeInvProvider struct{}

func (fakeInvProvider) CollectSnapshot() (inventory.Snapshot, error) {
	return inventory.Snapshot{
		CollectedAt: time.Now().UTC(),
		System: inventory.SystemInfo{
			Hostname:  "SAM-LAPTOP-01",
			OSName:    "Windows 11 Pro",
			OSVersion: "10.0.26100",
		},
		Disks: []inventory.DiskInfo{
			{Mount: "C:", FileSystem: "NTFS", SizeBytes: 512 << 30, FreeBytes: 256 << 30, FreePercent: 50},
		},
		Software: []inventory.SoftwareItem{
			{Name: "Git", Version: "2.47.0", Publisher: "The Git Development Community"},
		},
	}, nil
}

func (fakeInvProvider) CollectHealth() (inventory.HealthSummary, error) {
	return inventory.HealthSummary{Hostname: "SAM-LAPTOP-01", WithinBudget: true}, nil
}

type stubSyncDefender struct{}

func (stubSyncDefender) ReadStatus(_ context.Context) (shield.DefenderStatus, error) {
	return shield.DefenderStatus{
		RealTimeProtectionEnabled: true,
		IsTamperProtected:         true,
		AntivirusSignatureAge:     0,
	}, nil
}

func TestBootstrapAndStartSyncEnrollsReconcilesModulesAndReports(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Now().UTC()
	ca, err := serverenroll.NewCA("Test", now)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	memStore := serverapi.NewMemStore()
	cli, err := memStore.CreateClient(ctx, serverapi.Client{Name: "Sam", ContactEmail: "sam@ruru.nz", IsSelf: true})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	tok, _, err := memStore.CreateToken(ctx, cli.ID, "Laptop", 2, time.Hour, false)
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	var mu sync.Mutex
	var received report.Report
	gotReport := false

	enr := &serverenroll.Enroller{CA: ca, Store: memStore, Now: func() time.Time { return now }}
	mux := http.NewServeMux()
	mux.Handle("POST /agent/v1/enroll", enr.Handler(nil))
	mux.HandleFunc("GET /agent/v1/policy", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(report.Policy{
			DeviceID: "dev-1",
			Status:   "active",
			Modules:  map[string]bool{"inventory": true, "health": false},
		})
	})
	mux.HandleFunc("POST /agent/v1/report", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var rep report.Report
		if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = rep
		gotReport = true
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvCert, _ := ca.IssueServer(&srvKey.PublicKey, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, now)
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)

	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientCAs:  pool,
		ClientAuth: tls.VerifyClientCertIfGiven,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{srvCert.Raw, ca.Cert.Raw},
			PrivateKey:  srvKey,
			Leaf:        srvCert,
		}},
	}
	ts.StartTLS()
	defer ts.Close()

	dataDir := t.TempDir()
	pin := ca.Pin()
	bundleJSON, _ := json.Marshal(map[string]any{
		"format":        1,
		"tenant_id":     cli.ID,
		"servers":       []string{ts.URL},
		"ca_pin_sha256": hex.EncodeToString(pin[:]),
		"token":         tok,
		"expires_at":    now.Add(time.Hour).Format(time.RFC3339),
	})
	if err := os.WriteFile(filepath.Join(dataDir, state.BundleFileName), bundleJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	runner, err := BootstrapAndStartSync(ctx, SyncConfig{
		DataDir: dataDir,
		Key:     key,
		Collector: &Collector{
			Checks:         []posture.Check{},
			DefenderReader: stubSyncDefender{},
			HostnameFn:     func() (string, error) { return "SAM-LAPTOP-01", nil },
		},
		InventoryProvider: fakeInvProvider{},
	})
	if err != nil {
		t.Fatalf("BootstrapAndStartSync: %v", err)
	}
	defer runner.Close()

	if err := runner.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	// Verify policy reconciled inventory=ON and health=OFF in modules.Manager.
	statuses := runner.manager.Status()
	stateByMod := map[string]modules.State{}
	for _, st := range statuses {
		stateByMod[st.Name] = st.State
	}
	if stateByMod["inventory"] != modules.StateOn || stateByMod["health"] != modules.StateOff {
		t.Fatalf("expected inventory=on health=off, got %+v", stateByMod)
	}

	// Verify report payload reached Server.
	mu.Lock()
	defer mu.Unlock()
	if !gotReport || received.Hostname != "SAM-LAPTOP-01" || len(received.Disks) != 1 || len(received.Software) != 1 || !received.Defender.RealTimeProtection {
		t.Fatalf("unexpected report sent by agent: got=%v rep=%+v", gotReport, received)
	}
	if received.Hardware == nil || received.Health == nil || !received.Health.WithinBudget {
		t.Fatalf("expected hardware and health telemetry in report: hw=%+v health=%+v", received.Hardware, received.Health)
	}
}

// TestBuildPostureDeductionsDeterministicSum proves W1.b: per-control point
// deductions sum deterministically to 100 - TotalScore and carry human titles/reasons.
func TestBuildPostureDeductionsDeterministicSum(t *testing.T) {
	t.Parallel()

	checks := []posture.Check{
		{ID: "win.defender.realtime", Title: "Microsoft Defender real-time protection", Reason: "Enable Defender real-time protection."},
		{ID: "win.bitlocker.os", Title: "BitLocker OS disk encryption", Reason: "Turn on BitLocker for the OS volume."},
		{ID: "win.firewall.domain", Title: "Windows Firewall", Reason: "Enable all Windows Firewall profiles."},
		{ID: "win.rdp.nla", Title: "RDP Network Level Authentication", Reason: "Require NLA when RDP is enabled."},
	}
	results := []posture.Result{
		{CheckID: "win.defender.realtime", Group: posture.GroupProtection, State: posture.StatePass, Weight: 30},
		{CheckID: "win.bitlocker.os", Group: posture.GroupData, State: posture.StateFail, Weight: 25},
		{CheckID: "win.firewall.domain", Group: posture.GroupNetwork, State: posture.StatePass, Weight: 20},
		{CheckID: "win.rdp.nla", Group: posture.GroupAccounts, State: posture.StateFail, Weight: 10},
	}
	score := posture.CalculateScore(results)
	deductions := buildPostureDeductions(PostureSnapshot{
		Results: results,
		Score:   score,
	}, checks)

	if len(deductions) != len(results) {
		t.Fatalf("len(deductions) = %d, want %d", len(deductions), len(results))
	}
	sum := 0
	for _, d := range deductions {
		if d.Title == "" || d.Title == d.ID {
			t.Fatalf("expected human title for %s, got %q", d.ID, d.Title)
		}
		if d.State == "fail" {
			if d.Deduction <= 0 || d.Reason == "" {
				t.Fatalf("failed control %s missing deduction/reason: %+v", d.ID, d)
			}
		} else if d.Deduction != 0 {
			t.Fatalf("passing control %s should have 0 deduction, got %d", d.ID, d.Deduction)
		}
		sum += d.Deduction
	}
	if 100-sum != score.TotalScore {
		t.Fatalf("100 - sum(deductions) = %d, want TotalScore %d (deductions=%+v)", 100-sum, score.TotalScore, deductions)
	}
}

type mutableInvProvider struct {
	mu       sync.Mutex
	software []inventory.SoftwareItem
}

func (m *mutableInvProvider) CollectSnapshot() (inventory.Snapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return inventory.Snapshot{
		System:   inventory.SystemInfo{Hostname: "SAM-PC", OSName: "Windows 11", OSVersion: "24H2"},
		Disks:    []inventory.DiskInfo{{Mount: "C:", FileSystem: "NTFS", SizeBytes: 100 << 30, FreeBytes: 50 << 30, FreePercent: 50}},
		Software: append([]inventory.SoftwareItem(nil), m.software...),
	}, nil
}

func (m *mutableInvProvider) CollectHealth() (inventory.HealthSummary, error) {
	return inventory.HealthSummary{WithinBudget: true}, nil
}

// TestSoftwareResentUntil2xxThenSuppressedUntilChanged proves B-002:
//   - If POST /agent/v1/report fails (503), software is NOT marked sent and IS
//     resent on the next cycle.
//   - Once POST /agent/v1/report returns 2xx, unchanged software is omitted on
//     subsequent cycles.
//   - When software changes in-place (even with the same item count), the
//     content hash changes and the updated software list is sent again.
func TestSoftwareResentUntil2xxThenSuppressedUntilChanged(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Now().UTC()
	curNow := now
	ca, err := serverenroll.NewCA("Ruru Test CA", now)
	if err != nil {
		t.Fatal(err)
	}
	store := serverapi.NewMemStore()
	cli, _ := store.CreateClient(ctx, serverapi.Client{Name: "Test Co", Country: "NZ"})
	tok, _, _ := store.CreateToken(ctx, cli.ID, "PC", 2, time.Hour, false)
	enroller := &serverenroll.Enroller{CA: ca, Store: store, Now: func() time.Time { return curNow }}

	var mu sync.Mutex
	failNext := true
	var reports []report.Report

	mux := http.NewServeMux()
	mux.Handle("POST /agent/v1/enroll", enroller.Handler(nil))
	mux.HandleFunc("GET /agent/v1/policy", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(report.Policy{Status: "active", Modules: map[string]bool{"inventory": true}})
	})
	mux.HandleFunc("POST /agent/v1/report", func(w http.ResponseWriter, r *http.Request) {
		var rep report.Report
		_ = json.NewDecoder(r.Body).Decode(&rep)
		mu.Lock()
		reports = append(reports, rep)
		shouldFail := failNext
		failNext = false
		mu.Unlock()
		if shouldFail {
			http.Error(w, "upgrading", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvCert, _ := ca.IssueServer(&srvKey.PublicKey, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, now)
	clientPool := x509.NewCertPool()
	clientPool.AddCert(ca.Cert)
	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    clientPool,
		Certificates: []tls.Certificate{{Certificate: [][]byte{srvCert.Raw, ca.Cert.Raw}, PrivateKey: srvKey}},
	}
	ts.StartTLS()
	defer ts.Close()

	dataDir := t.TempDir()
	pin := ca.Pin()
	bundleJSON, _ := json.Marshal(map[string]any{
		"format": 1, "tenant_id": cli.ID, "servers": []string{ts.URL},
		"ca_pin_sha256": hex.EncodeToString(pin[:]), "token": tok,
		"expires_at": now.Add(time.Hour).Format(time.RFC3339),
	})
	_ = os.WriteFile(filepath.Join(dataDir, state.BundleFileName), bundleJSON, 0o600)

	prov := &mutableInvProvider{
		software: []inventory.SoftwareItem{{Name: "7-Zip", Version: "24.08", Publisher: "Igor Pavlov"}},
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	runner, err := BootstrapAndStartSync(ctx, SyncConfig{
		DataDir: dataDir,
		Key:     key,
		Now:     func() time.Time { return curNow },
		Collector: &Collector{
			Checks:         []posture.Check{},
			DefenderReader: stubSyncDefender{},
			HostnameFn:     func() (string, error) { return "SAM-PC", nil },
		},
		InventoryProvider: prov,
	})
	if err != nil {
		t.Fatalf("BootstrapAndStartSync: %v", err)
	}
	defer runner.Close()

	// 1. First report gets 503 -> must error and NOT mark software sent!
	if err := runner.RunOnce(ctx); err == nil {
		t.Fatal("expected error on 503 report response")
	}
	// 2. Second report gets 200 -> MUST still include the 1 software entry!
	if err := runner.RunOnce(ctx); err != nil {
		t.Fatalf("second RunOnce: %v", err)
	}
	// 3. Third report (unchanged) -> MUST omit software (nil)!
	if err := runner.RunOnce(ctx); err != nil {
		t.Fatalf("third RunOnce: %v", err)
	}
	// 4. Advance past inventoryScanInterval and upgrade 7-Zip in place (same count=1, new version!) -> MUST resend!
	prov.mu.Lock()
	prov.software = []inventory.SoftwareItem{{Name: "7-Zip", Version: "24.09", Publisher: "Igor Pavlov"}}
	prov.mu.Unlock()
	curNow = curNow.Add(inventoryScanInterval + time.Second)
	if err := runner.RunOnce(ctx); err != nil {
		t.Fatalf("fourth RunOnce: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(reports) != 4 {
		t.Fatalf("got %d reports, want 4", len(reports))
	}
	if len(reports[0].Software) != 1 || len(reports[1].Software) != 1 {
		t.Fatalf("software must be sent on failed attempt AND resent on retry: r0=%d r1=%d", len(reports[0].Software), len(reports[1].Software))
	}
	if reports[2].Software != nil {
		t.Fatalf("unchanged software after 2xx must be nil, got %+v", reports[2].Software)
	}
	if len(reports[3].Software) != 1 || reports[3].Software[0].Version != "24.09" {
		t.Fatalf("in-place version upgrade (same count) must resend software, got %+v", reports[3].Software)
	}
}

func TestCollectReportAttachesAIPostureChecks(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Now().UTC()
	ca, err := serverenroll.NewCA("Test", now)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	memStore := serverapi.NewMemStore()
	cli, err := memStore.CreateClient(ctx, serverapi.Client{Name: "Sam AI", ContactEmail: "sam@ruru.nz", IsSelf: true})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	tok, _, err := memStore.CreateToken(ctx, cli.ID, "AI-PC", 2, time.Hour, false)
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	var mu sync.Mutex
	var received report.Report
	gotReport := false

	enr := &serverenroll.Enroller{CA: ca, Store: memStore, Now: func() time.Time { return now }}
	mux := http.NewServeMux()
	mux.Handle("POST /agent/v1/enroll", enr.Handler(nil))
	mux.HandleFunc("GET /agent/v1/policy", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(report.Policy{
			DeviceID: "dev-ai-1",
			Status:   "active",
			Modules:  map[string]bool{"inventory": false, "health": false},
		})
	})
	mux.HandleFunc("POST /agent/v1/report", func(w http.ResponseWriter, r *http.Request) {
		var rep report.Report
		if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = rep
		gotReport = true
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvCert, _ := ca.IssueServer(&srvKey.PublicKey, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, now)
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)

	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientCAs:  pool,
		ClientAuth: tls.VerifyClientCertIfGiven,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{srvCert.Raw, ca.Cert.Raw},
			PrivateKey:  srvKey,
			Leaf:        srvCert,
		}},
	}
	ts.StartTLS()
	defer ts.Close()

	dataDir := t.TempDir()
	pin := ca.Pin()
	bundleJSON, _ := json.Marshal(map[string]any{
		"format":        1,
		"tenant_id":     cli.ID,
		"servers":       []string{ts.URL},
		"ca_pin_sha256": hex.EncodeToString(pin[:]),
		"token":         tok,
		"expires_at":    now.Add(time.Hour).Format(time.RFC3339),
	})
	if err := os.WriteFile(filepath.Join(dataDir, state.BundleFileName), bundleJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	detector := &ai_posture.Detector{
		ListProcesses: func() ([]ai_posture.Process, error) {
			return []ai_posture.Process{{PID: 4242, Name: "ollama.exe", Image: `C:\Program Files\Ollama\ollama.exe`}}, nil
		},
		InstallPaths: func() ([]string, error) { return nil, nil },
		ListListeners: func() ([]ai_posture.TCPListener, error) {
			return []ai_posture.TCPListener{{LocalIP: "0.0.0.0", Port: 11434, PID: 4242}}, nil
		},
	}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	runner, err := BootstrapAndStartSync(ctx, SyncConfig{
		DataDir:    dataDir,
		Key:        key,
		AIDetector: detector,
		Collector: &Collector{
			Checks:         []posture.Check{},
			DefenderReader: stubSyncDefender{},
			HostnameFn:     func() (string, error) { return "AI-HOST-01", nil },
		},
		InventoryProvider: fakeInvProvider{},
	})
	if err != nil {
		t.Fatalf("BootstrapAndStartSync: %v", err)
	}
	defer runner.Close()

	if err := runner.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if !gotReport {
		t.Fatal("expected report to be delivered")
	}
	byID := make(map[string]report.PostureCheck, len(received.PostureChecks))
	for _, chk := range received.PostureChecks {
		byID[chk.ID] = chk
	}
	gov, ok := byID[ai_posture.GOV01CheckID]
	if !ok || gov.State != "fail" || !strings.Contains(gov.Reason, "ollama") {
		t.Fatalf("expected GOV-01 fail with ollama in report.PostureChecks, got ok=%v chk=%+v", ok, gov)
	}
	acc, ok := byID[ai_posture.ACC06CheckID]
	if !ok || acc.State != "fail" || !strings.Contains(acc.Reason, "0.0.0.0:11434") {
		t.Fatalf("expected ACC-06 fail with 0.0.0.0:11434 in report.PostureChecks, got ok=%v chk=%+v", ok, acc)
	}
}
