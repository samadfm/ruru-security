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
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/agent/report"
	"github.com/ruru-security/ruru/internal/server/api"
	srvenroll "github.com/ruru-security/ruru/internal/server/enroll"
	"github.com/ruru-security/ruru/internal/server/sync"
	"github.com/ruru-security/ruru/internal/serverdb"
)

type scopeKey struct{}

// Needs RURU_TEST_API_DSN (ruru_app on a database with migrations 0001 to 0004).
func setup(t *testing.T) (*api.PgStore, context.Context) {
	t.Helper()
	dsn := os.Getenv("RURU_TEST_API_DSN")
	if dsn == "" {
		t.Skip("RURU_TEST_API_DSN not set")
	}
	db, err := serverdb.Open(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	s := &api.PgStore{DB: db, Resolve: func(ctx context.Context) ([]string, bool, error) {
		if ctx.Value(scopeKey{}) == nil {
			return nil, false, api.ErrNoScope
		}
		return nil, true, nil
	}}
	return s, context.WithValue(context.Background(), scopeKey{}, true)
}

type rig struct {
	url      string
	ca       *srvenroll.CA
	deviceID string
	tenantID string
	agent    *http.Client
	key      *ecdsa.PrivateKey
	certDER  []byte
}

func newRig(t *testing.T, s *api.PgStore, msp context.Context) *rig {
	t.Helper()
	c, err := s.CreateClient(msp, api.Client{Name: "Agent API Test", DefaultModules: api.DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}
	plain, _, err := s.CreateToken(msp, c.ID, "t", 5, time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := srvenroll.NewCA("Test MSP", time.Now())
	en := &srvenroll.Enroller{CA: ca, Store: s, Now: time.Now}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	res, err := en.Enroll(context.Background(), srvenroll.Request{Token: plain, CSRPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), Hostname: "SAM-PC"})
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(res.CertPEM)

	skey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	scert, _ := ca.IssueServer(&skey.PublicKey, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Now())
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	mux := http.NewServeMux()
	(&Handler{Store: s}).Routes(mux)
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool,
		Certificates: []tls.Certificate{{Certificate: [][]byte{scert.Raw, ca.Cert.Raw}, PrivateKey: skey}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	agent := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "127.0.0.1",
		Certificates: []tls.Certificate{{Certificate: [][]byte{blk.Bytes}, PrivateKey: key}}}}}
	return &rig{url: srv.URL, ca: ca, deviceID: res.DeviceID, tenantID: c.ID, agent: agent, key: key, certDER: blk.Bytes}
}

func collect(ctx context.Context) (report.Report, error) {
	return report.Report{
		Hostname: "SAM-PC\u202egnp.exe", OSName: "Windows 11 Pro", OSVersion: "24H2", PostureScore: 72,
		Defender:       report.Defender{RealTimeProtection: true, SignatureAgeDays: 0},
		Disks:          []report.Disk{{Mount: "C:", FileSystem: "NTFS", SizeGB: 512, FreeGB: 210, FreePercent: 41}, {Mount: "D:", FileSystem: "NTFS", SizeGB: 1000, FreeGB: 900, FreePercent: 90}},
		Software:       []report.Software{{Name: "Google Chrome", Version: "131.0", Publisher: "Google LLC"}},
		PendingUpdates: 3,
		Alerts:         []report.Alert{{Severity: "high", Category: "posture", Title: "Tamper Protection is off", Detail: "Turn it on in Windows Security"}},
	}, nil
}

func TestReportPolicyEndToEnd(t *testing.T) {
	s, msp := setup(t)
	r := newRig(t, s, msp)
	var applied report.Policy
	loop := &report.Loop{Client: &report.Client{HTTP: r.agent, Base: r.url}, Collect: collect,
		Apply: func(_ context.Context, p report.Policy) error { applied = p; return nil }}
	if err := loop.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if applied.Status != "active" || !applied.Modules["antivirus"] {
		t.Fatalf("policy %+v", applied)
	}
	d, err := s.GetDevice(msp, r.tenantID, r.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	if d.Hostname != "SAM-PCgnp.exe" || d.PostureScore != 72 || len(d.Disks) != 2 || d.Disks[0].Mount != "C:" ||
		len(d.Software) != 1 || d.PendingUpdates != 3 || !d.Online {
		t.Fatalf("device after report %+v", d)
	}
	alerts, _ := s.ListAlerts(msp, r.tenantID)
	if len(alerts) != 1 || alerts[0].Title != "Tamper Protection is off" || alerts[0].DeviceName != "SAM-PCgnp.exe" {
		t.Fatalf("alerts %+v", alerts)
	}

	// Too soon: rate limited.
	if err := loop.Once(context.Background()); err == nil || !strings.Contains(err.Error(), "429") {
		t.Errorf("second report within 10 s: %v", err)
	}

	// Body trying to pick a tenant or device is refused outright.
	resp, err := r.agent.Post(r.url+"/agent/v1/report", "application/json", strings.NewReader(`{"tenant_id":"x","hostname":"y"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("unknown field: %d", resp.StatusCode)
	}

	// No client certificate.
	pool := x509.NewCertPool()
	pool.AddCert(r.ca.Cert)
	bare := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}}}
	resp, err = bare.Get(r.url + "/agent/v1/policy")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no client cert: %d", resp.StatusCode)
	}

	// Certificate from another installation is refused by TLS itself.
	evilCA, _ := srvenroll.NewCA("Evil", time.Now())
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	evilCert, _ := evilCA.IssueServer(&ek.PublicKey, []string{"x"}, nil, time.Now())
	evil := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1",
		Certificates: []tls.Certificate{{Certificate: [][]byte{evilCert.Raw}, PrivateKey: ek}}}}}
	if resp, err := evil.Get(r.url + "/agent/v1/policy"); err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("foreign certificate accepted")
		}
	}

	// Revoke the certificate: TLS still accepts it, the database check does not.
	if dsn := os.Getenv("RURU_TEST_SUPER_DSN"); dsn != "" {
		out, err := exec.Command("psql", dsn, "-qc", "UPDATE device_certs SET revoked_at = now() WHERE device_id = '"+r.deviceID+"'").CombinedOutput()
		if err != nil {
			t.Fatalf("revoke: %v %s", err, out)
		}
		if _, err := (&report.Client{HTTP: r.agent, Base: r.url}).Policy(context.Background()); !errors.Is(err, report.ErrRejected) {
			t.Errorf("revoked certificate still accepted: %v", err)
		}
	}
}

func TestClean(t *testing.T) {
	if got := clean("a\u202eb\x00c\u200dd", 100); got != "abcd" {
		t.Fatalf("clean %q", got)
	}
	if got := clean("ééé", 5); got != "éé" {
		t.Fatalf("cut %q", got)
	}
}

func TestAlertOSFilterAndReportCap(t *testing.T) {
	if !acceptAgentAlert("Windows 11 Pro", "antivirus") || acceptAgentAlert("Ubuntu 24.04", "antivirus") {
		t.Fatal("antivirus alerts must be accepted only for Windows devices")
	}
	if !acceptAgentAlert("Ubuntu 24.04", "posture") {
		t.Fatal("non-antivirus alerts should remain valid on Linux")
	}
	if err := validateReportLimits(Report{Alerts: make([]ReportAlert, MaxAlertsPerPost)}); err != nil {
		t.Fatalf("20 alerts rejected: %v", err)
	}
	if err := validateReportLimits(Report{Alerts: make([]ReportAlert, MaxAlertsPerPost+1)}); err == nil {
		t.Fatal("report with more than 20 alerts was accepted")
	}
}

// TestLegacyRoutesReturnGone verifies that routes removed in this release
// return 410 Gone so old agents back off cleanly.
func TestLegacyRoutesReturnGone(t *testing.T) {
	s, msp := setup(t)
	r := newRig(t, s, msp)

	// POST /agent/v1/shell/poll should return 410 Gone
	resp, err := r.agent.Post(r.url+"/agent/v1/shell/poll", "application/json", strings.NewReader(`{"session_token":"test"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusGone {
		t.Errorf("shell/poll: expected 410 Gone, got %d", resp.StatusCode)
	}

	// POST /agent/v1/shell/command/{id}/result should return 410 Gone
	resp, err = r.agent.Post(r.url+"/agent/v1/shell/command/12345678-1234-1234-1234-123456789012/result", "application/json", strings.NewReader(`{"exit_code":0,"stdout":"ok"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusGone {
		t.Errorf("shell/command/result: expected 410 Gone, got %d", resp.StatusCode)
	}
}

// TestOldAgentReportAccepted verifies that reports from older agents
// (missing new fields like firewall, hardware, health) are accepted.
func TestOldAgentReportAccepted(t *testing.T) {
	s, msp := setup(t)
	r := newRig(t, s, msp)

	// Minimal report with only required fields (simulating old agent)
	oldReport := Report{
		AgentVersion: "0.0.9",
		Hostname:     "OLD-PC",
		OSName:       "Windows 10",
		OSVersion:    "19045",
		PostureScore: 85,
		Defender:     api.DefenderSummary{RealTimeProtection: true, TamperProtected: true, SignatureAgeDays: 5},
		Disks:        []api.DiskSummary{{Mount: "C:", FileSystem: "NTFS", SizeGB: 256, FreeGB: 100, FreePercent: 39}},
		Software:     []api.SoftwareSummary{{Name: "Notepad++", Version: "8.5", Publisher: "Don Ho"}},
		Alerts:       []ReportAlert{{Severity: "low", Category: "posture", Title: "Old check", Detail: "Detail"}},
	}

	body, err := json.Marshal(oldReport)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := r.agent.Post(r.url+"/agent/v1/report", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("old agent report: expected 200 OK, got %d", resp.StatusCode)
	}
}

// TestOldAgentHeartbeatAccepted verifies that heartbeats from older agents are accepted.
func TestOldAgentHeartbeatAccepted(t *testing.T) {
	s, msp := setup(t)
	r := newRig(t, s, msp)

	// Minimal heartbeat (no agent_version, policy_version, posture_score)
	hb := sync.Heartbeat{
		TenantID:   r.tenantID,
		DeviceID:   r.deviceID,
		LastSeen:   time.Now().UTC(),
		RemoteAddr: "192.168.1.100:12345",
	}

	body, err := json.Marshal(hb)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := r.agent.Post(r.url+"/agent/v1/heartbeat", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("old agent heartbeat: expected 200 OK, got %d", resp.StatusCode)
	}
}

// TestPreviewFeaturesFilteredForOldAgents verifies that preview feature flags
// (vault, ransomware_restore, software_install, application_control) are not
// sent to agents older than MinAgentVersionForPreviewFeatures.
func TestPreviewFeaturesFilteredForOldAgents(t *testing.T) {
	s, msp := setup(t)
	r := newRig(t, s, msp)

	// Enable all preview features
	for _, flag := range []string{"vault", "ransomware_restore", "software_install", "application_control", "mac_agent_enrollment"} {
		if _, err := s.SetFeatureFlag(msp, flag, true, "test"); err != nil {
			t.Fatal(err)
		}
	}

	// First, update device with old agent version
	_ = s.UpsertDevice(msp, api.Device{
		ID: r.deviceID, TenantID: r.tenantID,
		Hostname: "OLD-PC", OSName: "Windows 10", OSVersion: "19045",
		AgentVersion: "0.0.9", // Older than MinAgentVersionForPreviewFeatures
		Status:       "active", PostureScore: 85,
		Defender: api.DefenderSummary{RealTimeProtection: true, TamperProtected: true, SignatureAgeDays: 5},
	})

	// Fetch policy as old agent
	var pol Policy
	req, _ := http.NewRequest(http.MethodGet, r.url+"/agent/v1/policy", nil)
	resp, err := r.agent.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("policy fetch failed: %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&pol); err != nil {
		t.Fatal(err)
	}

	// Preview features should be disabled for old agent
	if pol.FeatureFlags.Vault {
		t.Error("Vault feature flag should be false for old agent")
	}
	if pol.FeatureFlags.RansomwareRestore {
		t.Error("RansomwareRestore feature flag should be false for old agent")
	}
	if pol.FeatureFlags.SoftwareInstall {
		t.Error("SoftwareInstall feature flag should be false for old agent")
	}
	if pol.FeatureFlags.ApplicationControl {
		t.Error("ApplicationControl feature flag should be false for old agent")
	}

	// Extension IDs should not be sent to old agents
	if pol.ChromeExtensionID != "" {
		t.Errorf("ChromeExtensionID should be empty for old agent, got %q", pol.ChromeExtensionID)
	}
	if pol.EdgeExtensionID != "" {
		t.Errorf("EdgeExtensionID should be empty for old agent, got %q", pol.EdgeExtensionID)
	}
}

// TestNewAgentReceivesPreviewFeatures verifies that agents at or above
// MinAgentVersionForPreviewFeatures receive preview feature flags.
func TestNewAgentReceivesPreviewFeatures(t *testing.T) {
	s, msp := setup(t)
	r := newRig(t, s, msp)

	// Enable all preview features
	for _, flag := range []string{"vault", "ransomware_restore", "software_install", "application_control", "mac_agent_enrollment"} {
		if _, err := s.SetFeatureFlag(msp, flag, true, "test"); err != nil {
			t.Fatal(err)
		}
	}

	// Update device with new agent version
	_ = s.UpsertDevice(msp, api.Device{
		ID: r.deviceID, TenantID: r.tenantID,
		Hostname: "NEW-PC", OSName: "Windows 11", OSVersion: "24H2",
		AgentVersion: "0.1.0", // At MinAgentVersionForPreviewFeatures
		Status:       "active", PostureScore: 90,
		Defender: api.DefenderSummary{RealTimeProtection: true, TamperProtected: true, SignatureAgeDays: 2},
	})

	// Fetch policy as new agent
	var pol Policy
	req, _ := http.NewRequest(http.MethodGet, r.url+"/agent/v1/policy", nil)
	resp, err := r.agent.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("policy fetch failed: %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&pol); err != nil {
		t.Fatal(err)
	}

	// Preview features should be enabled for new agent
	if !pol.FeatureFlags.Vault {
		t.Error("Vault feature flag should be true for new agent")
	}
	if !pol.FeatureFlags.RansomwareRestore {
		t.Error("RansomwareRestore feature flag should be true for new agent")
	}
	if !pol.FeatureFlags.SoftwareInstall {
		t.Error("SoftwareInstall feature flag should be true for new agent")
	}
	if !pol.FeatureFlags.ApplicationControl {
		t.Error("ApplicationControl feature flag should be true for new agent")
	}
}

// TestPolicyETagConditionalFetch verifies ETag-based conditional fetch for policy.
func TestPolicyETagConditionalFetch(t *testing.T) {
	s, msp := setup(t)
	r := newRig(t, s, msp)

	// First request: should return 200 with ETag
	var pol Policy
	req, _ := http.NewRequest(http.MethodGet, r.url+"/agent/v1/policy", nil)
	resp, err := r.agent.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first policy fetch: expected 200, got %d", resp.StatusCode)
	}
	etag := resp.Header.Get("ETag")
	if etag == "" {
		t.Fatal("first response missing ETag header")
	}
	if err := json.NewDecoder(resp.Body).Decode(&pol); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	// Second request with If-None-Match: should return 304
	req, _ = http.NewRequest(http.MethodGet, r.url+"/agent/v1/policy", nil)
	req.Header.Set("If-None-Match", etag)
	resp, err = r.agent.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNotModified {
		t.Fatalf("second policy fetch with matching ETag: expected 304, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Third request with bad ETag: should return 200
	req, _ = http.NewRequest(http.MethodGet, r.url+"/agent/v1/policy", nil)
	req.Header.Set("If-None-Match", "\"bad-etag\"")
	resp, err = r.agent.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("policy fetch with bad ETag: expected 200, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Change policy (update device modules) and verify 200 with new ETag
	_, _ = s.UpdateDeviceModules(msp, r.tenantID, r.deviceID, map[string]bool{"antivirus": false})
	req, _ = http.NewRequest(http.MethodGet, r.url+"/agent/v1/policy", nil)
	req.Header.Set("If-None-Match", etag)
	resp, err = r.agent.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("policy fetch after change with old ETag: expected 200, got %d", resp.StatusCode)
	}
	newETag := resp.Header.Get("ETag")
	if newETag == "" {
		t.Fatal("response after policy change missing ETag header")
	}
	if newETag == etag {
		t.Error("ETag should change when policy changes")
	}
	resp.Body.Close()
}

// TestPolicyETagExcludesServerUTC verifies that ServerUTC changes don't affect ETag.
func TestPolicyETagExcludesServerUTC(t *testing.T) {
	s, msp := setup(t)
	r := newRig(t, s, msp)

	// First request
	req, _ := http.NewRequest(http.MethodGet, r.url+"/agent/v1/policy", nil)
	resp, err := r.agent.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	etag1 := resp.Header.Get("ETag")
	resp.Body.Close()

	// Small delay to ensure ServerUTC would be different
	time.Sleep(10 * time.Millisecond)

	// Second request without If-None-Match - ETag should be the same
	req, _ = http.NewRequest(http.MethodGet, r.url+"/agent/v1/policy", nil)
	resp, err = r.agent.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	etag2 := resp.Header.Get("ETag")
	resp.Body.Close()

	if etag1 != etag2 {
		t.Errorf("ETag changed without policy change: %s vs %s", etag1, etag2)
	}
}
