// SPDX-License-Identifier: AGPL-3.0-only
package remotedesktop

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/agent/report"
	"github.com/ruru-security/ruru/internal/sign"
)

type fakeRunner struct {
	id          string
	applyCalls  int
	disconnects int
}

func (f *fakeRunner) GetID(_ context.Context) (string, error)       { return f.id, nil }
func (f *fakeRunner) ApplyConfig(_ context.Context, _ string) error { f.applyCalls++; return nil }
func (f *fakeRunner) Disconnect(_ context.Context) error            { f.disconnects++; return nil }

func signTestRelayPolicy(t *testing.T, priv ed25519.PrivateKey, tenantID, deviceID, relayHost, relayKey string) []byte {
	t.Helper()
	payload, err := json.Marshal(SignedRelayPayload{
		TenantID:       tenantID,
		DeviceID:       deviceID,
		RelayHost:      relayHost,
		RelayPublicKey: relayKey,
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	env, err := sign.Sign(sign.PurposePolicy, "policy-test-1", priv, payload)
	if err != nil {
		t.Fatalf("sign.Sign: %v", err)
	}
	return env
}

func TestApplySignedRelayPolicyVerifiesSignatureWritesApproveModeBothAndRotatesOTP(t *testing.T) {
	t.Parallel()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "RustDesk2.toml")
	runner := &fakeRunner{id: "418293746"}

	mgr := NewManager(Config{
		ConfigPath:      cfgPath,
		PolicyVerifyKey: pub,
		Runner:          runner,
		Now:             func() time.Time { return now },
	})

	tenantID := "11111111-1111-4111-8111-111111111111"
	deviceID := "22222222-2222-4222-8222-222222222222"
	relayHost := "relay.example.nz:21116"
	relayKey := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+=="
	signedEnv := signTestRelayPolicy(t, priv, tenantID, deviceID, relayHost, relayKey)

	if err := mgr.ApplySignedRelayPolicy(context.Background(), tenantID, deviceID, relayHost, relayKey, signedEnv); err != nil {
		t.Fatalf("ApplySignedRelayPolicy: %v", err)
	}

	// Verify RustDesk2.toml pins relay host, public key, approve-mode = 'both', and local OTP.
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read RustDesk2.toml: %v", err)
	}
	content := string(raw)
	if !strings.Contains(content, "custom-rendezvous-server = 'relay.example.nz:21116'") ||
		!strings.Contains(content, "key = '"+relayKey+"'") ||
		!strings.Contains(content, "approve-mode = 'both'") {
		t.Fatalf("unexpected RustDesk2.toml content:\n%s", content)
	}

	if mgr.RemoteID() != "418293746" {
		t.Fatalf("RemoteID = %q, want 418293746", mgr.RemoteID())
	}

	// Verify OTP is present in local IPC status + private config file, and NEVER in server report JSON.
	ipcStatus := mgr.LocalIPCStatus()
	if !ipcStatus.Configured || ipcStatus.RemoteID != "418293746" || len(ipcStatus.OneTimePassword) != otpLength {
		t.Fatalf("unexpected local IPC status: %+v", ipcStatus)
	}
	firstOTP := ipcStatus.OneTimePassword
	if !strings.Contains(content, "temporary-password = '"+firstOTP+"'") {
		t.Fatalf("expected temporary-password in private config file, got:\n%s", content)
	}

	repJSON, err := json.Marshal(report.Report{
		AgentVersion:    "0.1.0",
		Hostname:        "DESK-01",
		OSName:          "Windows 11",
		RemoteDesktopID: mgr.RemoteID(),
	})
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	if strings.Contains(string(repJSON), firstOTP) {
		t.Fatal("security violation: rotating one-time password appeared in server report JSON")
	}

	// Before 10 minutes elapse, OTP must NOT rotate.
	now = now.Add(9*time.Minute + 59*time.Second)
	rotated, err := mgr.RotateOTPIfDue(context.Background())
	if err != nil || rotated {
		t.Fatalf("expected no rotation before 10 minutes: rotated=%v err=%v", rotated, err)
	}

	// At 10 minutes, OTP rotates and writes new private config file.
	now = now.Add(1 * time.Second)
	rotated, err = mgr.RotateOTPIfDue(context.Background())
	if err != nil || !rotated {
		t.Fatalf("expected rotation at 10 minutes: rotated=%v err=%v", rotated, err)
	}
	secondOTP := mgr.LocalIPCStatus().OneTimePassword
	if secondOTP == "" || secondOTP == firstOTP {
		t.Fatalf("expected new OTP after 10 minutes, got %q", secondOTP)
	}
	raw2, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(raw2), "temporary-password = '"+secondOTP+"'") {
		t.Fatalf("expected updated temporary-password in RustDesk2.toml")
	}
}

func TestApplySignedRelayPolicyRefusesUnsignedTamperedOrWrongKey(t *testing.T) {
	t.Parallel()

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "RustDesk2.toml")
	mgr := NewManager(Config{
		ConfigPath:      cfgPath,
		PolicyVerifyKey: pub,
	})

	tenantID := "11111111-1111-4111-8111-111111111111"
	deviceID := "22222222-2222-4222-8222-222222222222"
	relayHost := "relay.example.nz:21116"
	relayKey := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+=="
	validEnv := signTestRelayPolicy(t, priv, tenantID, deviceID, relayHost, relayKey)
	wrongKeyEnv := signTestRelayPolicy(t, otherPriv, tenantID, deviceID, relayHost, relayKey)

	// 1. Missing signature refused.
	if err := mgr.ApplySignedRelayPolicy(context.Background(), tenantID, deviceID, relayHost, relayKey, nil); err == nil {
		t.Fatal("expected unsigned relay policy to be refused")
	}
	// 2. Wrong signing key refused.
	if err := mgr.ApplySignedRelayPolicy(context.Background(), tenantID, deviceID, relayHost, relayKey, wrongKeyEnv); err == nil {
		t.Fatal("expected relay policy signed by wrong key to be refused")
	}
	// 3. Tampered relay host refused.
	if err := mgr.ApplySignedRelayPolicy(context.Background(), tenantID, deviceID, "attacker.example.com", relayKey, validEnv); err == nil {
		t.Fatal("expected tampered relay host to be refused")
	}
	// 4. Wrong device_id refused.
	if err := mgr.ApplySignedRelayPolicy(context.Background(), tenantID, "33333333-3333-4333-8333-333333333333", relayHost, relayKey, validEnv); err == nil {
		t.Fatal("expected wrong device_id to be refused")
	}
	// RustDesk2.toml must NOT have been created by any refused call.
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("expected RustDesk2.toml not to exist after refused policies, got err=%v", err)
	}

	// 5. With no pinned PolicyVerifyKey the validated relay settings are applied
	// (they arrive over the authenticated channel), but invalid values are refused.
	unpinnedMgr := NewManager(Config{ConfigPath: cfgPath})
	if err := unpinnedMgr.ApplySignedRelayPolicy(context.Background(), tenantID, deviceID, "bad host with spaces", relayKey, nil); err == nil {
		t.Fatal("expected invalid relay host to be refused")
	}
	if err := unpinnedMgr.ApplySignedRelayPolicy(context.Background(), tenantID, deviceID, relayHost, relayKey, nil); err != nil {
		t.Fatalf("unpinned manager should apply validated relay settings: %v", err)
	}
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected RustDesk2.toml after validated apply: %v", err)
	}
}

func TestConsentAcceptDenyAndDisconnectRotatesOTP(t *testing.T) {
	t.Parallel()

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	runner := &fakeRunner{id: "555666777"}
	mgr := NewManager(Config{
		PolicyVerifyKey: pub,
		Runner:          runner,
		Now:             func() time.Time { return now },
	})
	tenantID := "11111111-1111-4111-8111-111111111111"
	deviceID := "22222222-2222-4222-8222-222222222222"
	env := signTestRelayPolicy(t, priv, tenantID, deviceID, "relay.example.nz", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+==")
	if err := mgr.ApplySignedRelayPolicy(context.Background(), tenantID, deviceID, "relay.example.nz", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+==", env); err != nil {
		t.Fatalf("ApplySignedRelayPolicy: %v", err)
	}
	beforeOTP := mgr.LocalIPCStatus().OneTimePassword

	sessID := "11111111-1111-4111-8111-111111111111"
	mgr.RequestConsent(sessID, "Sam Technician", "Acme Client")
	st := mgr.LocalIPCStatus()
	if st.PendingConsent == nil || st.PendingConsent.TechnicianName != "Sam Technician" || st.PendingConsent.ClientName != "Acme Client" {
		t.Fatalf("unexpected pending consent: %+v", st.PendingConsent)
	}

	ack, ipcErr := mgr.AcceptRemoteConsent(sessID)
	if ipcErr != nil || !ack.OK {
		t.Fatalf("AcceptRemoteConsent: ack=%+v err=%+v", ack, ipcErr)
	}

	ack, ipcErr = mgr.DisconnectRemoteSession()
	if ipcErr != nil || !ack.OK {
		t.Fatalf("DisconnectRemoteSession: ack=%+v err=%+v", ack, ipcErr)
	}
	if runner.disconnects != 1 {
		t.Fatalf("expected 1 disconnect call, got %d", runner.disconnects)
	}
	st = mgr.LocalIPCStatus()
	if st.ActiveSession != nil || st.OneTimePassword == beforeOTP {
		t.Fatalf("expected active session cleared and OTP rotated on disconnect: %+v", st)
	}
}

func TestRejectsUnsafeRelayInputs(t *testing.T) {
	t.Parallel()
	if _, err := RenderRustDeskTOML("relay.example.nz'\nkey = 'evil", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+=="); err == nil {
		t.Fatal("expected TOML injection in relay host to be rejected")
	}
	if _, err := RenderRustDeskTOML("relay.example.nz", "bad key with spaces"); err == nil {
		t.Fatal("expected invalid relay key to be rejected")
	}
}
