// SPDX-License-Identifier: AGPL-3.0-only
package settings

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/agent/modules"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/shield"
)

type memRegStore struct {
	mu      sync.Mutex
	dwords  map[string]uint32
	strings map[string]string
}

func newMemRegStore() *memRegStore {
	return &memRegStore{
		dwords:  make(map[string]uint32),
		strings: make(map[string]string),
	}
}

func boolPtr(b bool) *bool {
	return &b
}

func strPtr(s string) *string {
	return &s
}

func rkey(path, name string) string {
	return strings.ToLower(path + `\` + name)
}

func (m *memRegStore) ReadDWORD(path, name string) (uint32, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.dwords[rkey(path, name)]
	return v, ok, nil
}

func (m *memRegStore) WriteDWORD(path, name string, value uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dwords[rkey(path, name)] = value
	return nil
}

func (m *memRegStore) WriteString(path, name, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.strings[rkey(path, name)] = value
	return nil
}

func (m *memRegStore) DeleteValue(path, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.dwords, rkey(path, name))
	delete(m.strings, rkey(path, name))
	return nil
}

func (m *memRegStore) ReadString(path, name string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.strings[rkey(path, name)]
	return v, ok, nil
}

func (m *memRegStore) ReadStrings(path string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prefix := strings.ToLower(path + `\`)
	var values []string
	for k, v := range m.strings {
		if strings.HasPrefix(k, prefix) {
			values = append(values, v)
		}
	}
	return values, nil
}

type fakeShield struct {
	st shield.DefenderStatus
}

func (f fakeShield) ReadStatus(context.Context) (shield.DefenderStatus, error) {
	return f.st, nil
}

type testAdminKey struct {
	key  approval.Key
	priv ed25519.PrivateKey
}

func mustNewAdminKey(t *testing.T, adminID, credID string) testAdminKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return testAdminKey{
		key: approval.Key{
			AdminID:      adminID,
			CredentialID: []byte(credID),
			Alg:          approval.AlgEdDSA,
			PublicKey:    pub,
		},
		priv: priv,
	}
}

func mustSignAssertion(t *testing.T, ak testAdminKey, cmdPayload []byte, rp approval.RelyingParty) approval.Assertion {
	t.Helper()
	challenge := approval.CommandChallenge(cmdPayload)
	cdJSON, err := json.Marshal(struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}{
		Type:        "webauthn.get",
		Challenge:   base64.RawURLEncoding.EncodeToString(challenge),
		Origin:      rp.Origin,
		CrossOrigin: false,
	})
	if err != nil {
		t.Fatalf("marshal clientDataJSON: %v", err)
	}

	rpHash := sha256.Sum256([]byte(rp.ID))
	authData := make([]byte, 37)
	copy(authData[:32], rpHash[:])
	authData[32] = 0x01 | 0x04 // UP + UV
	authData[36] = 1           // sign counter = 1

	cdHash := sha256.Sum256(cdJSON)
	signed := append(append([]byte(nil), authData...), cdHash[:]...)
	sig := ed25519.Sign(ak.priv, signed)

	return approval.Assertion{
		CredentialID:      ak.key.CredentialID,
		AuthenticatorData: authData,
		ClientDataJSON:    cdJSON,
		Signature:         sig,
	}
}

func TestHardcodedWeakeningFloorCryptographicWebAuthnVerification(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "ruru.example.co.nz", Origin: "https://ruru.example.co.nz"}

	adminA := mustNewAdminKey(t, "admin-a", "cred-a1")
	adminB1 := mustNewAdminKey(t, "admin-b", "cred-b1")
	adminB2 := mustNewAdminKey(t, "admin-b", "cred-b2") // 2nd key of same admin-b
	adminC := mustNewAdminKey(t, "admin-c", "cred-c1")

	manifest := &approval.Manifest{
		TenantID: "tenant-1",
		Version:  1,
		Keys:     []approval.Key{adminA.key, adminB1.key, adminB2.key, adminC.key},
	}

	// 1. CRITICAL TEST: Forged JSON with "verified": true and "approved_by" and NO assertions MUST be refused.
	forgedJSON := []byte(`{
		"defender": {"managed": true, "real_time_protection": false},
		"weakening_approval": {
			"approval_id": "forged-1",
			"device_id": "device-A",
			"setting_key": "defender.real_time_protection",
			"desired_value": false,
			"issued_by": "admin-a",
			"approved_by": ["admin-b", "admin-c"],
			"verified": true,
			"issued_at": "2026-12-01T10:00:00Z",
			"expires_at": "2026-12-02T10:00:00Z"
		}
	}`)
	var forgedPolicy DesiredPolicy
	if err := json.Unmarshal(forgedJSON, &forgedPolicy); err != nil {
		t.Fatalf("unmarshal forged policy: %v", err)
	}
	if forgedPolicy.WeakeningApproval.IsVerified() {
		t.Fatal("CRITICAL: JSON unmarshaling must NEVER set verified=true")
	}
	effForged, vForged, _ := EnforceWeakeningFloor(forgedPolicy, "device-A", manifest, rp, t0.Add(time.Minute))
	if !effForged.Defender.RealTimeProtection || len(vForged) == 0 {
		t.Fatalf("forged JSON approval without assertions MUST be refused: eff=%+v v=%+v", effForged, vForged)
	}

	// 2. TEST: 1 admin (admin-b) signing with 2 different hardware keys MUST be refused.
	oneAdminTwoKeys := WeakeningApproval{
		ApprovalID:   "apr-2keys",
		DeviceID:     "device-A",
		SettingKey:   "defender.real_time_protection",
		DesiredValue: false,
		IssuedBy:     "admin-a",
		IssuedAt:     t0,
		ExpiresAt:    t0.Add(DefaultWeakeningDuration),
	}
	payload2k, err := WeakeningCommandPayload(oneAdminTwoKeys)
	if err != nil {
		t.Fatalf("WeakeningCommandPayload: %v", err)
	}
	oneAdminTwoKeys.Assertions = []approval.Assertion{
		mustSignAssertion(t, adminB1, payload2k, rp),
		mustSignAssertion(t, adminB2, payload2k, rp),
	}
	pol2k := DesiredPolicy{
		Defender:          DefenderSettings{Managed: true, RealTimeProtection: false},
		WeakeningApproval: &oneAdminTwoKeys,
	}
	eff2k, v2k, _ := EnforceWeakeningFloor(pol2k, "device-A", manifest, rp, t0.Add(time.Minute))
	if !eff2k.Defender.RealTimeProtection || len(v2k) == 0 {
		t.Fatalf("1 admin with 2 keys MUST be refused: eff=%+v v=%+v", eff2k, v2k)
	}

	// 3. Issuer (admin-a) + 1 other admin (admin-b) MUST be refused (issuer cannot count).
	issuerSelf := oneAdminTwoKeys
	issuerSelf.Assertions = []approval.Assertion{
		mustSignAssertion(t, adminA, payload2k, rp),
		mustSignAssertion(t, adminB1, payload2k, rp),
	}
	polSelf := DesiredPolicy{
		Defender:          DefenderSettings{Managed: true, RealTimeProtection: false},
		WeakeningApproval: &issuerSelf,
	}
	effSelf, vSelf, _ := EnforceWeakeningFloor(polSelf, "device-A", manifest, rp, t0.Add(time.Minute))
	if !effSelf.Defender.RealTimeProtection || len(vSelf) == 0 {
		t.Fatalf("issuer self-approval MUST be refused: eff=%+v v=%+v", effSelf, vSelf)
	}

	// 4. Valid 2 distinct non-issuer admins (admin-b + admin-c) for device-A + defender.real_time_protection=false.
	validRaw := WeakeningApproval{
		ApprovalID:   "apr-valid",
		DeviceID:     "device-A",
		SettingKey:   "defender.real_time_protection",
		DesiredValue: false,
		IssuedBy:     "admin-a",
		IssuedAt:     t0,
		ExpiresAt:    t0.Add(DefaultWeakeningDuration),
		Reason:       "Approved troubleshooting window",
	}
	validPayload, err := WeakeningCommandPayload(validRaw)
	if err != nil {
		t.Fatalf("WeakeningCommandPayload: %v", err)
	}
	validRaw.Assertions = []approval.Assertion{
		mustSignAssertion(t, adminB1, validPayload, rp),
		mustSignAssertion(t, adminC, validPayload, rp),
	}
	validPolicy := DesiredPolicy{
		Defender:          DefenderSettings{Managed: true, RealTimeProtection: false},
		SMBv1:             SMBv1Settings{Managed: true, Disabled: false}, // NOT covered by this approval!
		WeakeningApproval: &validRaw,
	}

	// 4a. TEST: Approval for device-A replayed on device-B MUST be refused.
	effDevB, vDevB, _ := EnforceWeakeningFloor(validPolicy, "device-B", manifest, rp, t0.Add(time.Hour))
	if !effDevB.Defender.RealTimeProtection || len(vDevB) == 0 {
		t.Fatalf("approval for device-A MUST be refused on device-B: eff=%+v v=%+v", effDevB, vDevB)
	}

	// 4b. Tampering expires_at to extend window breaks the WebAuthn challenge and MUST be refused.
	tamperedExp := validRaw
	tamperedExp.ExpiresAt = t0.Add(48 * time.Hour)
	polTamperedExp := DesiredPolicy{
		Defender:          DefenderSettings{Managed: true, RealTimeProtection: false},
		WeakeningApproval: &tamperedExp,
	}
	effTampered, vTampered, _ := EnforceWeakeningFloor(polTamperedExp, "device-A", manifest, rp, t0.Add(time.Hour))
	if !effTampered.Defender.RealTimeProtection || len(vTampered) == 0 {
		t.Fatalf("tampered expires_at MUST be refused: eff=%+v v=%+v", effTampered, vTampered)
	}

	// 4c. On device-A during window: Defender RTP=false is allowed, while unapproved SMBv1=enabled is STILL refused!
	effA, vA, expA := EnforceWeakeningFloor(validPolicy, "device-A", manifest, rp, t0.Add(2*time.Hour))
	if expA || effA.Defender.RealTimeProtection {
		t.Fatalf("valid 2-admin approval should allow Defender RTP=false on device-A: eff=%+v v=%+v", effA, vA)
	}
	if !effA.SMBv1.Disabled {
		t.Fatal("approval bound to defender.real_time_protection must NOT allow enabling SMBv1")
	}

	// 4d. After 24h expiry: automatically reverts Defender RTP back to true!
	effExp, vExp, isExpired := EnforceWeakeningFloor(validPolicy, "device-A", manifest, rp, t0.Add(DefaultWeakeningDuration+time.Second))
	if !isExpired || !effExp.Defender.RealTimeProtection || len(vExp) == 0 {
		t.Fatalf("expired approval must auto-revert to safe floor: expired=%v eff=%+v v=%+v", isExpired, effExp, vExp)
	}
}

func TestDriftDetectionRepairUSBClassGUIDsAndTamperProtection(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	store := newMemRegStore()
	_ = store.WriteDWORD(regFirewallDomainPath, "EnableFirewall", 1)
	_ = store.WriteDWORD(regFirewallPrivatePath, "EnableFirewall", 1)
	_ = store.WriteDWORD(regFirewallPublicPath, "EnableFirewall", 0)
	_ = store.WriteDWORD(regUACPath, "EnableLUA", 1)
	_ = store.WriteDWORD(regUACPath, "ConsentPromptBehaviorAdmin", 0)
	_ = store.WriteDWORD(regSMBv1ServerPath, "SMB1", 1)

	eng := NewEngine(store, fakeShield{
		st: shield.DefenderStatus{
			RealTimeProtectionEnabled: false,
			IsTamperProtected:         true,
		},
	})
	eng.DeviceID = "device-A"
	eng.Now = func() time.Time { return now }

	desired := DesiredPolicy{
		Defender: DefenderSettings{Managed: true, RealTimeProtection: true, PUABlocking: true, NetworkProtection: true},
		Firewall: FirewallSettings{
			Managed: true,
			Domain:  FirewallProfileState{Enabled: true, DefaultInbound: "block", DefaultOutbound: "allow"},
			Private: FirewallProfileState{Enabled: true, DefaultInbound: "block", DefaultOutbound: "allow"},
			Public:  FirewallProfileState{Enabled: true, DefaultInbound: "block", DefaultOutbound: "allow"},
		},
		UAC:   UACSettings{Managed: true, Level: "prompting_secure_desktop"},
		SMBv1: SMBv1Settings{Managed: true, Disabled: true},
		USB:   USBSettings{Managed: true, Mode: "block"},
	}

	resOut := eng.Reconcile(context.Background(), desired)
	if !resOut.TamperProtected {
		t.Fatal("expected TamperProtected=true")
	}
	if v, ok, _ := store.ReadDWORD(regFirewallPublicPath, "EnableFirewall"); !ok || v != 1 {
		t.Fatalf("firewall public not repaired: ok=%v v=%d", ok, v)
	}
	if v, ok, _ := store.ReadDWORD(regUACPath, "ConsentPromptBehaviorAdmin"); !ok || v != 5 {
		t.Fatalf("UAC not repaired: ok=%v v=%d", ok, v)
	}
	if v, ok, _ := store.ReadDWORD(regSMBv1ServerPath, "SMB1"); !ok || v != 0 {
		t.Fatalf("SMBv1 not repaired: ok=%v v=%d", ok, v)
	}
	if v, ok, _ := store.ReadDWORD(regDevInstallRestrict, "DenyDeviceClasses"); !ok || v != 1 {
		t.Fatalf("DeviceInstall DenyDeviceClasses not set: ok=%v v=%d", ok, v)
	}
	if store.strings[rkey(regDevInstallDenyClasses, "2")] != ClassGUIDWPD {
		t.Fatalf("WPD class GUID not written: %+v", store.strings)
	}
	for k := range store.dwords {
		if strings.Contains(k, "usbstor") {
			t.Fatalf("ADR-029 violation: engine touched USBSTOR key %q", k)
		}
	}
}

func TestSettingsModulePublishesDriftAlerts(t *testing.T) {
	t.Parallel()

	store := newMemRegStore()
	// Set USB to allow initially, then policy wants block -> drift
	_ = store.WriteDWORD(regDevInstallRestrict, "DenyDeviceClasses", 0)
	_ = store.WriteDWORD(regRemovableAllPath, "Deny_All", 0)
	_ = store.WriteDWORD(regRemovableDiskPath, "Deny_Write", 0)
	_ = store.WriteDWORD(regRemovableWPDPath, "Deny_Write", 0)

	eng := NewEngine(store, fakeShield{})
	eng.DeviceID = "dev-001"
	bus := modules.NewEventBus()
	mgr := modules.NewManager(bus)
	if err := mgr.Register(NewSettingsModule(eng, "dev-001")); err != nil {
		t.Fatalf("Register settings: %v", err)
	}

	ch, unsub := bus.Subscribe("settings.drift", 8)
	defer unsub()

	polBytes, _ := json.Marshal(ModulePolicy{
		IntervalSeconds: 600,
		Desired: DesiredPolicyV2{
			USB: USBSettings{Managed: true, Mode: "block"},
		},
	})

	ctx := context.Background()
	rep := mgr.Reconcile(ctx, map[string]json.RawMessage{ModuleName: polBytes})
	t.Logf("Reconcile report: Started=%v, Applied=%v, Stopped=%v, Errors=%v", rep.Started, rep.Applied, rep.Stopped, rep.Errors)
	if len(rep.Errors) != 0 {
		t.Fatalf("Reconcile errors: %+v", rep.Errors)
	}

	// Check module health
	health := mgr.Status()
	t.Logf("Module health: %+v", health)

	// Give the module loop time to run
	time.Sleep(500 * time.Millisecond)

	// Trigger an immediate reconciliation
	_ = mgr.Reconcile(ctx, map[string]json.RawMessage{ModuleName: polBytes})

	select {
	case ev := <-ch:
		env, ok := ev.Payload.(DriftEnvelope)
		if !ok || env.Alert.Key != "usb.mode" || env.Alert.Action != "drift_repaired" {
			t.Fatalf("unexpected drift event: %+v", ev.Payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for settings.drift event")
	}

	mgr.StopAll(ctx)
}

func TestReconcileV2CloudProtectionAndSampleSubmission(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	store := newMemRegStore()

	eng := NewEngine(store, fakeShield{
		st: shield.DefenderStatus{
			RealTimeProtectionEnabled: true,
			BehaviorMonitorEnabled:    true,
			IsTamperProtected:         false,
		},
	})
	eng.DeviceID = "device-A"
	eng.Now = func() time.Time { return now }

	policy := DesiredPolicyV2{
		Defender: DefenderSettingsV2{
			Managed:                   true,
			RealTimeProtection:        true,
			BehaviorMonitoring:        true,
			PUABlocking:               true,
			NetworkProtection:         true,
			CloudBlockLevel:           CloudBlockHigh,
			CloudProtection:           CloudProtectionAdvanced,
			AutomaticSampleSubmission: SampleSubmissionAlways,
		},
	}

	statuses, _, _, _, err := eng.ReconcileV2(context.Background(), policy)
	if err != nil {
		t.Fatalf("ReconcileV2 failed: %v", err)
	}

	// Check that all settings were applied
	foundCloudProtection := false
	foundSampleSubmission := false
	foundCloudBlockLevel := false

	for _, st := range statuses {
		switch st.Key {
		case "defender.cloud_protection":
			foundCloudProtection = true
			if st.State != StateApplied {
				t.Errorf("cloud_protection state: got %s, want %s", st.State, StateApplied)
			}
			if st.Desired != CloudProtectionAdvanced {
				t.Errorf("cloud_protection desired: got %v, want %v", st.Desired, CloudProtectionAdvanced)
			}
		case "defender.automatic_sample_submission":
			foundSampleSubmission = true
			if st.State != StateApplied {
				t.Errorf("automatic_sample_submission state: got %s, want %s", st.State, StateApplied)
			}
			if st.Desired != SampleSubmissionAlways {
				t.Errorf("automatic_sample_submission desired: got %v, want %v", st.Desired, SampleSubmissionAlways)
			}
		case "defender.cloud_block_level":
			foundCloudBlockLevel = true
			t.Logf("cloud_block_level state: %s, ownedByGP: %v, ownedByIntune: %v, effectiveValue: %v", st.State, st.OwnedByGP, st.OwnedByIntune, st.EffectiveValue)
			if st.State != StateApplied {
				t.Errorf("cloud_block_level state: got %s, want %s", st.State, StateApplied)
			}
			if st.Desired != CloudBlockHigh {
				t.Errorf("cloud_block_level desired: got %v, want %v", st.Desired, CloudBlockHigh)
			}
		}
	}

	if !foundCloudProtection {
		t.Error("cloud_protection setting not found in statuses")
	}
	if !foundSampleSubmission {
		t.Error("automatic_sample_submission setting not found in statuses")
	}
	if !foundCloudBlockLevel {
		t.Error("cloud_block_level setting not found in statuses")
	}

	// Verify registry values were written
	if v, ok, _ := store.ReadDWORD(regDefenderSpynetPath, "SpynetReporting"); !ok || v != 2 {
		t.Errorf("SpynetReporting not set to 2 (advanced): ok=%v v=%d", ok, v)
	}
	if v, ok, _ := store.ReadDWORD(regDefenderSpynetPath, "SubmitSamplesConsent"); !ok || v != 1 {
		t.Errorf("SubmitSamplesConsent not set to 1 (always): ok=%v v=%d", ok, v)
	}
	// CloudBlockLevel is written to SOFTWARE\Policies\Microsoft\Windows Defender\CloudBlockLevel
	if v, ok, _ := store.ReadDWORD(`SOFTWARE\Policies\Microsoft\Windows Defender`, "CloudBlockLevel"); !ok || v != 1 {
		t.Errorf("CloudBlockLevel not set to 1 (high): ok=%v v=%d", ok, v)
	}
}

func TestReconcileV2SmartScreenSettings(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	store := newMemRegStore()

	eng := NewEngine(store, fakeShield{
		st: shield.DefenderStatus{
			RealTimeProtectionEnabled: true,
			IsTamperProtected:         false,
		},
	})
	eng.DeviceID = "device-A"
	eng.Now = func() time.Time { return now }

	policy := DesiredPolicyV2{
		Defender: DefenderSettingsV2{
			Managed:                          true,
			RealTimeProtection:               true,
			BehaviorMonitoring:               true,
			NetworkProtection:                true,
			SmartScreenEnabled:               true,
			PreventSmartScreenPromptOverride: true,
			EnableSmartScreenInShell:         true,
		},
	}

	statuses, _, _, _, err := eng.ReconcileV2(context.Background(), policy)
	if err != nil {
		t.Fatalf("ReconcileV2 failed: %v", err)
	}

	foundSmartScreen := false
	foundPreventOverride := false
	foundShell := false

	for _, st := range statuses {
		switch st.Key {
		case "defender.smart_screen_enabled":
			foundSmartScreen = true
			if st.State != StateApplied {
				t.Errorf("smart_screen_enabled state: got %s, want %s", st.State, StateApplied)
			}
		case "defender.prevent_smart_screen_override_f":
			foundPreventOverride = true
			if st.State != StateApplied {
				t.Errorf("prevent_smart_screen_override_f state: got %s, want %s", st.State, StateApplied)
			}
		case "defender.enable_smart_screen_in_shell":
			foundShell = true
			if st.State != StateApplied {
				t.Errorf("enable_smart_screen_in_shell state: got %s, want %s", st.State, StateApplied)
			}
		}
	}

	if !foundSmartScreen {
		t.Error("smart_screen_enabled setting not found in statuses")
	}
	if !foundPreventOverride {
		t.Error("prevent_smart_screen_override_f setting not found in statuses")
	}
	if !foundShell {
		t.Error("enable_smart_screen_in_shell setting not found in statuses")
	}

	// Verify registry values were written
	if v, ok, _ := store.ReadDWORD(regEdgePolicyPath, "SmartScreenEnabled"); !ok || v != 1 {
		t.Errorf("SmartScreenEnabled not set: ok=%v v=%d", ok, v)
	}
	if v, ok, _ := store.ReadDWORD(regEdgePolicyPath, "PreventSmartScreenPromptOverrideForFiles"); !ok || v != 1 {
		t.Errorf("PreventSmartScreenPromptOverrideForFiles not set: ok=%v v=%d", ok, v)
	}
	if v, ok, _ := store.ReadDWORD(regSystemPolicyPath, "EnableSmartScreenInShell"); !ok || v != 1 {
		t.Errorf("EnableSmartScreenInShell not set: ok=%v v=%d", ok, v)
	}
}

func TestReconcileV2ScheduledScan(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	store := newMemRegStore()

	eng := NewEngine(store, fakeShield{
		st: shield.DefenderStatus{
			RealTimeProtectionEnabled: true,
			IsTamperProtected:         false,
		},
	})
	eng.DeviceID = "device-A"
	eng.Now = func() time.Time { return now }

	policy := DesiredPolicyV2{
		Defender: DefenderSettingsV2{
			Managed:            true,
			RealTimeProtection: true,
			ScheduledScan: &ScanSchedule{
				Type:      "quick",
				Frequency: "daily",
				Time:      "02:00",
			},
			SignatureUpdateIntervalHours: 4,
		},
	}

	statuses, _, _, _, err := eng.ReconcileV2(context.Background(), policy)
	if err != nil {
		t.Fatalf("ReconcileV2 failed: %v", err)
	}

	foundScheduledScan := false
	foundSigUpdate := false

	for _, st := range statuses {
		switch st.Key {
		case "defender.scheduled_scan":
			foundScheduledScan = true
			if st.State != StateApplied {
				t.Errorf("scheduled_scan state: got %s, want %s", st.State, StateApplied)
			}
		case "defender.signature_update_interval":
			foundSigUpdate = true
			if st.State != StateApplied {
				t.Errorf("signature_update_interval state: got %s, want %s", st.State, StateApplied)
			}
			if st.Desired != 4 {
				t.Errorf("signature_update_interval desired: got %v, want 4", st.Desired)
			}
		}
	}

	if !foundScheduledScan {
		t.Error("scheduled_scan setting not found in statuses")
	}
	if !foundSigUpdate {
		t.Error("signature_update_interval setting not found in statuses")
	}

	// Verify registry values for scheduled scan
	if v, ok, _ := store.ReadDWORD(`SOFTWARE\Policies\Microsoft\Windows Defender\Scan`, "ScanScheduleDay"); !ok || v != 8 {
		t.Errorf("ScanScheduleDay not set to 8 (daily): ok=%v v=%d", ok, v)
	}
	if v, ok, _ := store.ReadDWORD(`SOFTWARE\Policies\Microsoft\Windows Defender\Scan`, "ScanScheduleTime"); !ok || v != 120 {
		t.Errorf("ScanScheduleTime not set to 120 (02:00): ok=%v v=%d", ok, v)
	}
	if v, ok, _ := store.ReadDWORD(`SOFTWARE\Policies\Microsoft\Windows Defender\Scan`, "ScanParameters"); !ok || v != 1 {
		t.Errorf("ScanParameters not set to 1 (quick): ok=%v v=%d", ok, v)
	}

	// Verify signature update interval
	if v, ok, _ := store.ReadDWORD(`SOFTWARE\Policies\Microsoft\Windows Defender\Signature Updates`, "SignatureUpdateInterval"); !ok || v != 4 {
		t.Errorf("SignatureUpdateInterval not set to 4: ok=%v v=%d", ok, v)
	}
}

func TestReconcileV2ExclusionsWithFloorAndExpiry(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	store := newMemRegStore()

	eng := NewEngine(store, fakeShield{
		st: shield.DefenderStatus{
			RealTimeProtectionEnabled: true,
			IsTamperProtected:         false,
		},
	})
	eng.DeviceID = "device-A"
	eng.Now = func() time.Time { return now }

	policy := DesiredPolicyV2{
		Defender: DefenderSettingsV2{
			Managed:            true,
			RealTimeProtection: true,
		},
		Exclusions: ExclusionConfig{
			Paths: []ExclusionEntry{
				{Value: `C:\Safe\Path`, Reason: "Legacy app", ExpiresAt: now.Add(30 * 24 * time.Hour)},
				{Value: `C:\Dangerous\*.exe`, Reason: "Should be blocked by floor", ExpiresAt: now.Add(30 * 24 * time.Hour)},
				{Value: `C:\Expired\Path`, Reason: "Expired", ExpiresAt: now.Add(-24 * time.Hour)},
			},
			Extensions: []ExclusionEntry{
				{Value: ".safeext", Reason: "Safe extension", ExpiresAt: now.Add(30 * 24 * time.Hour)},
			},
			Processes: []ExclusionEntry{
				{Value: `C:\Windows\System32\notepad.exe`, Reason: "Full path process", ExpiresAt: now.Add(30 * 24 * time.Hour)},
				{Value: "notepad.exe", Reason: "No full path - should be blocked", ExpiresAt: now.Add(30 * 24 * time.Hour)},
			},
		},
	}

	statuses, _, _, _, err := eng.ReconcileV2(context.Background(), policy)
	if err != nil {
		t.Fatalf("ReconcileV2 failed: %v", err)
	}

	foundExclusions := false
	for _, st := range statuses {
		if st.Key == "defender.exclusions" {
			foundExclusions = true
			if st.State != StateApplied {
				t.Errorf("exclusions state: got %s, want %s", st.State, StateApplied)
			}
		}
	}

	if !foundExclusions {
		t.Error("exclusions setting not found in statuses")
	}

	// Verify only safe paths were written (floor violations and expired should be skipped)
	pathsPath := `SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths`
	if v, ok, _ := store.ReadString(pathsPath, "1"); !ok || v != `C:\Safe\Path` {
		t.Errorf("Safe path not written: ok=%v v=%q", ok, v)
	}
	// Dangerous path should not be written
	if v, ok, _ := store.ReadString(pathsPath, "2"); ok && v == `C:\Dangerous\*.exe` {
		t.Errorf("Dangerous path should not be written: %q", v)
	}
	// Expired path should not be written
	if v, ok, _ := store.ReadString(pathsPath, "3"); ok && v == `C:\Expired\Path` {
		t.Errorf("Expired path should not be written: %q", v)
	}

	// Extensions
	extPath := `SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Extensions`
	if v, ok, _ := store.ReadString(extPath, "1"); !ok || v != `.safeext` {
		t.Errorf("Safe extension not written: ok=%v v=%q", ok, v)
	}

	// Processes - only full path should be written
	procPath := `SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes`
	if v, ok, _ := store.ReadString(procPath, "1"); !ok || v != `C:\Windows\System32\notepad.exe` {
		t.Errorf("Full path process not written: ok=%v v=%q", ok, v)
	}
	// Process without full path should not be written
	if v, ok, _ := store.ReadString(procPath, "2"); ok && v == `notepad.exe` {
		t.Errorf("Process without full path should not be written: %q", v)
	}
}

func TestReconcileV2ASRRulesWithExactGUIDs(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	store := newMemRegStore()

	eng := NewEngine(store, fakeShield{
		st: shield.DefenderStatus{
			RealTimeProtectionEnabled: true,
			IsTamperProtected:         false,
		},
	})
	eng.DeviceID = "device-A"
	eng.Now = func() time.Time { return now }

	policy := DesiredPolicyV2{
		Defender: DefenderSettingsV2{
			Managed:            true,
			RealTimeProtection: true,
		},
		ASR: ASRSettings{
			ASRGuidLSASSCredentialTheft:    ASRBlock,
			ASRGuidVulnerableSignedDrivers: ASRBlock,
			ASRGuidWMIEventSubscription:    ASRBlock,
			ASRGuidEmailExecutableContent:  ASRAudit,
			ASRGuidOfficeChildProcesses:    ASRAudit,
		},
	}

	statuses, _, _, _, err := eng.ReconcileV2(context.Background(), policy)
	if err != nil {
		t.Fatalf("ReconcileV2 failed: %v", err)
	}

	expectedStates := map[string]ASRRuleState{
		ASRGuidLSASSCredentialTheft:    ASRBlock,
		ASRGuidVulnerableSignedDrivers: ASRBlock,
		ASRGuidWMIEventSubscription:    ASRBlock,
		ASRGuidEmailExecutableContent:  ASRAudit,
		ASRGuidOfficeChildProcesses:    ASRAudit,
	}

	for guid, expectedState := range expectedStates {
		found := false
		for _, st := range statuses {
			if st.Key == "asr."+guid {
				found = true
				if st.State != StateApplied {
					t.Errorf("ASR %s state: got %s, want %s", guid, st.State, StateApplied)
				}
				if st.Desired != expectedState {
					t.Errorf("ASR %s desired: got %v, want %v", guid, st.Desired, expectedState)
				}
				break
			}
		}
		if !found {
			t.Errorf("ASR rule %s not found in statuses", guid)
		}
	}

	// Verify registry values were written to ASR Rules path
	asrPath := regDefenderASRPath
	for guid, expectedState := range expectedStates {
		var expectedVal uint32
		switch expectedState {
		case ASROff:
			expectedVal = 0
		case ASRBlock:
			expectedVal = 1
		case ASRAudit:
			expectedVal = 2
		}
		normalizedGuid := strings.ToLower(strings.Trim(guid, "{}"))
		if v, ok, _ := store.ReadDWORD(asrPath, normalizedGuid); !ok || v != expectedVal {
			t.Errorf("ASR %s not set to %d: ok=%v v=%d", guid, expectedVal, ok, v)
		}
	}
}

func TestReconcileV2ControlledFolderAccess(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	store := newMemRegStore()

	eng := NewEngine(store, fakeShield{
		st: shield.DefenderStatus{
			RealTimeProtectionEnabled: true,
			IsTamperProtected:         false,
		},
	})
	eng.DeviceID = "device-A"
	eng.Now = func() time.Time { return now }

	// Test Audit mode
	policy := DesiredPolicyV2{
		Defender: DefenderSettingsV2{
			Managed:                true,
			RealTimeProtection:     true,
			ControlledFolderAccess: CFAAudit,
		},
	}

	statuses, _, _, _, err := eng.ReconcileV2(context.Background(), policy)
	if err != nil {
		t.Fatalf("ReconcileV2 failed: %v", err)
	}

	foundCFA := false
	for _, st := range statuses {
		if st.Key == "defender.controlled_folder_access" {
			foundCFA = true
			if st.State != StateApplied {
				t.Errorf("CFA state: got %s, want %s", st.State, StateApplied)
			}
			if st.Desired != CFAAudit {
				t.Errorf("CFA desired: got %v, want %v", st.Desired, CFAAudit)
			}
		}
	}

	if !foundCFA {
		t.Error("CFA setting not found in statuses")
	}

	// Verify registry value for Audit mode (1)
	if v, ok, _ := store.ReadDWORD(regDefenderCFAPath, "EnableControlledFolderAccess"); !ok || v != 1 {
		t.Errorf("EnableControlledFolderAccess not set to 1 (audit): ok=%v v=%d", ok, v)
	}

	// Test Block mode
	store = newMemRegStore()
	eng = NewEngine(store, fakeShield{
		st: shield.DefenderStatus{
			RealTimeProtectionEnabled: true,
			IsTamperProtected:         false,
		},
	})
	eng.DeviceID = "device-A"
	eng.Now = func() time.Time { return now }

	policy = DesiredPolicyV2{
		Defender: DefenderSettingsV2{
			Managed:                true,
			RealTimeProtection:     true,
			ControlledFolderAccess: CFABlock,
		},
	}

	statuses, _, _, _, err = eng.ReconcileV2(context.Background(), policy)
	if err != nil {
		t.Fatalf("ReconcileV2 failed: %v", err)
	}

	foundCFA = false
	for _, st := range statuses {
		if st.Key == "defender.controlled_folder_access" {
			foundCFA = true
			if st.State != StateApplied {
				t.Errorf("CFA state: got %s, want %s", st.State, StateApplied)
			}
			if st.Desired != CFABlock {
				t.Errorf("CFA desired: got %v, want %v", st.Desired, CFABlock)
			}
		}
	}

	if !foundCFA {
		t.Error("CFA setting not found in statuses")
	}

	// Verify registry value for Block mode (2)
	if v, ok, _ := store.ReadDWORD(regDefenderCFAPath, "EnableControlledFolderAccess"); !ok || v != 2 {
		t.Errorf("EnableControlledFolderAccess not set to 2 (block): ok=%v v=%d", ok, v)
	}
}

func TestReconcileV2AgentSettings(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	store := newMemRegStore()

	eng := NewEngine(store, fakeShield{
		st: shield.DefenderStatus{
			RealTimeProtectionEnabled: true,
			IsTamperProtected:         false,
		},
	})
	eng.DeviceID = "device-A"
	eng.Now = func() time.Time { return now }

	policy := DesiredPolicyV2{
		Defender: DefenderSettingsV2{
			Managed:            true,
			RealTimeProtection: true,
		},
		Agent: AgentSettings{
			TrayVisible:     boolPtr(true),
			ScanPermissions: strPtr("admin_only"),
			UpdateChannel:   strPtr("stable"),
		},
	}

	statuses, _, _, _, err := eng.ReconcileV2(context.Background(), policy)
	if err != nil {
		t.Fatalf("ReconcileV2 failed: %v", err)
	}

	foundTray := false
	foundScanPerm := false
	foundUpdateChan := false

	for _, st := range statuses {
		switch st.Key {
		case "agent.tray_visible":
			foundTray = true
			if st.State != StateApplied {
				t.Errorf("tray_visible state: got %s, want %s", st.State, StateApplied)
			}
			if st.Desired != true {
				t.Errorf("tray_visible desired: got %v, want true", st.Desired)
			}
		case "agent.scan_permissions":
			foundScanPerm = true
			if st.State != StateApplied {
				t.Errorf("scan_permissions state: got %s, want %s", st.State, StateApplied)
			}
			if st.Desired != "admin_only" {
				t.Errorf("scan_permissions desired: got %v, want admin_only", st.Desired)
			}
		case "agent.update_channel":
			foundUpdateChan = true
			if st.State != StateApplied {
				t.Errorf("update_channel state: got %s, want %s", st.State, StateApplied)
			}
			if st.Desired != "stable" {
				t.Errorf("update_channel desired: got %v, want stable", st.Desired)
			}
		}
	}

	if !foundTray {
		t.Error("tray_visible setting not found in statuses")
	}
	if !foundScanPerm {
		t.Error("scan_permissions setting not found in statuses")
	}
	if !foundUpdateChan {
		t.Error("update_channel setting not found in statuses")
	}
}

func TestAppControlEnforceModeRejected(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	store := newMemRegStore()

	eng := NewEngine(store, fakeShield{
		st: shield.DefenderStatus{
			RealTimeProtectionEnabled: true,
			IsTamperProtected:         false,
		},
	})
	eng.DeviceID = "device-A"
	eng.Now = func() time.Time { return now }
	eng.SkipWDACFileOps = true

	// Test enforce mode is rejected
	policy := DesiredPolicyV2{
		Defender: DefenderSettingsV2{
			Managed:            true,
			RealTimeProtection: true,
		},
		AppControl: AppControlSettings{
			Managed: true,
			Mode:    AppControlEnforce,
		},
	}

	statuses, _, _, _, err := eng.ReconcileV2(context.Background(), policy)
	if err != nil {
		t.Fatalf("ReconcileV2 failed: %v", err)
	}

	foundAppControl := false
	for _, st := range statuses {
		if st.Key == "app_control.mode" {
			foundAppControl = true
			if !st.FloorClamped {
				t.Errorf("app_control.mode FloorClamped: got %v, want true", st.FloorClamped)
			}
			if !strings.Contains(st.Error, "enforce mode is not supported") {
				t.Errorf("app_control.mode error: got %q, want enforce mode rejection message", st.Error)
			}
			if st.ActualAfter != AppControlAudit {
				t.Errorf("app_control.mode ActualAfter: got %v, want %v (audit)", st.ActualAfter, AppControlAudit)
			}
			break
		}
	}
	if !foundAppControl {
		t.Error("app_control.mode setting not found in statuses")
	}

	// Verify audit mode still works
	store = newMemRegStore()
	eng = NewEngine(store, fakeShield{
		st: shield.DefenderStatus{
			RealTimeProtectionEnabled: true,
			IsTamperProtected:         false,
		},
	})
	eng.DeviceID = "device-A"
	eng.Now = func() time.Time { return now }
	eng.SkipWDACFileOps = true

	policy = DesiredPolicyV2{
		Defender: DefenderSettingsV2{
			Managed:            true,
			RealTimeProtection: true,
		},
		AppControl: AppControlSettings{
			Managed: true,
			Mode:    AppControlAudit,
		},
	}

	statuses, _, _, _, err = eng.ReconcileV2(context.Background(), policy)
	if err != nil {
		t.Fatalf("ReconcileV2 failed: %v", err)
	}

	foundAppControl = false
	for _, st := range statuses {
		if st.Key == "app_control.mode" {
			foundAppControl = true
			if st.FloorClamped {
				t.Errorf("app_control.mode FloorClamped (audit): got %v, want false", st.FloorClamped)
			}
			if st.Error != "" {
				t.Errorf("app_control.mode error (audit): got %q, want empty", st.Error)
			}
			break
		}
	}
	if !foundAppControl {
		t.Error("app_control.mode setting not found in statuses (audit)")
	}
}

func TestIsDangerousExclusionFloor(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		path      string
		dangerous bool
	}{
		{"drive root C:", `C:\`, true},
		{"drive root D:", `D:\`, true},
		{"wildcard star", `C:\*`, true},
		{"wildcard question", `C:\?.exe`, true},
		{"system drive env", `%systemdrive%`, true},
		{"system drive env with slash", `%systemdrive%\`, true},
		{"windir env", `%windir%`, true},
		{"systemroot env", `%systemroot%`, true},
		{"users folder", `C:\Users`, false},
		{"program files", `C:\Program Files`, false},
		{"safe path", `C:\Safe\App`, false},
		{"full path process", `C:\Windows\System32\notepad.exe`, false},
		{"process name only", `notepad.exe`, false}, // Not a path, but process check happens elsewhere
		{"UNC path", `\\server\share`, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := IsDangerousExclusion(tt.path)
			if result != tt.dangerous {
				t.Errorf("IsDangerousExclusion(%q) = %v, want %v", tt.path, result, tt.dangerous)
			}
		})
	}
}

func TestValidateExtensionID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		id    string
		valid bool
	}{
		{"valid 32 chars a-p", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true},
		{"valid mixed a-p", "abcdefghijklmnopabcdefghijklmnop", true},
		{"too short", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", false},
		{"too long", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", false},
		{"contains q", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaqa", false},
		{"contains z", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaz", false},
		{"contains 0", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0", false},
		{"contains 9", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa9", false},
		{"contains A", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaAa", false},
		{"empty", "", false},
		{"nil-like", "nil", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ValidateExtensionID(tt.id)
			if result != tt.valid {
				t.Errorf("ValidateExtensionID(%q) = %v, want %v", tt.id, result, tt.valid)
			}
		})
	}
}

func TestReconcileVaultExtensionChrome(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	store := newMemRegStore()

	eng := NewEngine(store, fakeShield{
		st: shield.DefenderStatus{
			RealTimeProtectionEnabled: true,
			IsTamperProtected:         false,
		},
	})
	eng.DeviceID = "device-A"
	eng.Now = func() time.Time { return now }

	policy := DesiredPolicyV2{
		Vault: VaultSettings{
			Managed:           true,
			DeployExtension:   true,
			ChromeExtensionID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			EdgeExtensionID:   "",
		},
	}

	statuses, _, _, _, err := eng.ReconcileV2(context.Background(), policy)
	if err != nil {
		t.Fatalf("ReconcileV2 failed: %v", err)
	}

	found := false
	for _, st := range statuses {
		if st.Key == "vault.chrome_extension" {
			found = true
			if st.State != StateApplied {
				t.Errorf("vault.chrome_extension state: got %s, want %s", st.State, StateApplied)
			}
			if st.ActualAfter != true {
				t.Errorf("vault.chrome_extension ActualAfter: got %v, want true", st.ActualAfter)
			}
			// Verify registry was written
			val, ok, _ := store.ReadString(regChromeExtensionForcelist, "1")
			expected := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;https://clients2.google.com/service/update2/crx"
			if !ok || val != expected {
				t.Errorf("Chrome extension not written correctly: ok=%v val=%q expected=%q", ok, val, expected)
			}
			break
		}
	}
	if !found {
		t.Error("vault.chrome_extension setting not found in statuses")
	}
}

func TestReconcileVaultExtensionEdge(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	store := newMemRegStore()

	eng := NewEngine(store, fakeShield{
		st: shield.DefenderStatus{
			RealTimeProtectionEnabled: true,
			IsTamperProtected:         false,
		},
	})
	eng.DeviceID = "device-A"
	eng.Now = func() time.Time { return now }

	policy := DesiredPolicyV2{
		Vault: VaultSettings{
			Managed:           true,
			DeployExtension:   true,
			ChromeExtensionID: "",
			EdgeExtensionID:   "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		},
	}

	statuses, _, _, _, err := eng.ReconcileV2(context.Background(), policy)
	if err != nil {
		t.Fatalf("ReconcileV2 failed: %v", err)
	}

	found := false
	for _, st := range statuses {
		if st.Key == "vault.edge_extension" {
			found = true
			if st.State != StateApplied {
				t.Errorf("vault.edge_extension state: got %s, want %s", st.State, StateApplied)
			}
			if st.ActualAfter != true {
				t.Errorf("vault.edge_extension ActualAfter: got %v, want true", st.ActualAfter)
			}
			// Verify registry was written
			val, ok, _ := store.ReadString(regEdgeExtensionForcelist, "1")
			expected := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;https://edge.microsoft.com/extensionwebstorebase/v1/crx"
			if !ok || val != expected {
				t.Errorf("Edge extension not written correctly: ok=%v val=%q expected=%q", ok, val, expected)
			}
			break
		}
	}
	if !found {
		t.Error("vault.edge_extension setting not found in statuses")
	}
}

func TestReconcileVaultExtensionRemoval(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	store := newMemRegStore()

	// Pre-populate with existing extension entries
	_ = store.WriteString(regChromeExtensionForcelist, "1", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;https://clients2.google.com/service/update2/crx")
	_ = store.WriteString(regChromeExtensionForcelist, "2", "cccccccccccccccccccccccccccccccc;https://clients2.google.com/service/update2/crx")

	eng := NewEngine(store, fakeShield{
		st: shield.DefenderStatus{
			RealTimeProtectionEnabled: true,
			IsTamperProtected:         false,
		},
	})
	eng.DeviceID = "device-A"
	eng.Now = func() time.Time { return now }

	// DeployExtension = false should remove only our extension
	policy := DesiredPolicyV2{
		Vault: VaultSettings{
			Managed:           true,
			DeployExtension:   false,
			ChromeExtensionID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			EdgeExtensionID:   "",
		},
	}

	statuses, _, _, _, err := eng.ReconcileV2(context.Background(), policy)
	if err != nil {
		t.Fatalf("ReconcileV2 failed: %v", err)
	}

	found := false
	for _, st := range statuses {
		if st.Key == "vault.chrome_extension" {
			found = true
			if st.State != StateApplied {
				t.Errorf("vault.chrome_extension state: got %s, want %s", st.State, StateApplied)
			}
			if st.Drifted != true {
				t.Errorf("vault.chrome_extension Drifted: got %v, want true", st.Drifted)
			}
			// Verify our extension was removed but the other remains
			val1, ok1, _ := store.ReadString(regChromeExtensionForcelist, "1")
			val2, ok2, _ := store.ReadString(regChromeExtensionForcelist, "2")
			// Our extension (aaaa...) should be gone, the other (cccc...) should remain
			if ok1 && val1 == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;https://clients2.google.com/service/update2/crx" {
				t.Errorf("Our extension should have been removed: %q", val1)
			}
			if !ok2 || val2 != "cccccccccccccccccccccccccccccccc;https://clients2.google.com/service/update2/crx" {
				t.Errorf("Other extension should remain: ok=%v val=%q", ok2, val2)
			}
			break
		}
	}
	if !found {
		t.Error("vault.chrome_extension setting not found in statuses")
	}
}

func TestReconcileVaultExtensionInvalidID(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	store := newMemRegStore()

	eng := NewEngine(store, fakeShield{
		st: shield.DefenderStatus{
			RealTimeProtectionEnabled: true,
			IsTamperProtected:         false,
		},
	})
	eng.DeviceID = "device-A"
	eng.Now = func() time.Time { return now }

	policy := DesiredPolicyV2{
		Vault: VaultSettings{
			Managed:           true,
			DeployExtension:   true,
			ChromeExtensionID: "invalid-id-with-dashes",
			EdgeExtensionID:   "",
		},
	}

	statuses, _, _, _, err := eng.ReconcileV2(context.Background(), policy)
	if err != nil {
		t.Fatalf("ReconcileV2 failed: %v", err)
	}

	found := false
	for _, st := range statuses {
		if st.Key == "vault.chrome_extension" {
			found = true
			if st.State != StateFailed {
				t.Errorf("vault.chrome_extension state: got %s, want %s", st.State, StateFailed)
			}
			if !strings.Contains(st.Error, "invalid extension ID format") {
				t.Errorf("vault.chrome_extension error: got %q, want invalid extension ID format message", st.Error)
			}
			break
		}
	}
	if !found {
		t.Error("vault.chrome_extension setting not found in statuses")
	}
}

func TestReconcileVaultExtensionNotConfigured(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	store := newMemRegStore()

	eng := NewEngine(store, fakeShield{
		st: shield.DefenderStatus{
			RealTimeProtectionEnabled: true,
			IsTamperProtected:         false,
		},
	})
	eng.DeviceID = "device-A"
	eng.Now = func() time.Time { return now }

	policy := DesiredPolicyV2{
		Vault: VaultSettings{
			Managed:           true,
			DeployExtension:   true,
			ChromeExtensionID: "",
			EdgeExtensionID:   "",
		},
	}

	statuses, _, _, _, err := eng.ReconcileV2(context.Background(), policy)
	if err != nil {
		t.Fatalf("ReconcileV2 failed: %v", err)
	}

	foundChrome := false
	foundEdge := false
	for _, st := range statuses {
		if st.Key == "vault.chrome_extension" {
			foundChrome = true
			if st.State != StateNotEffective {
				t.Errorf("vault.chrome_extension state: got %s, want %s", st.State, StateNotEffective)
			}
			if !strings.Contains(st.NotEffectiveReason, "Chrome extension ID not configured") {
				t.Errorf("vault.chrome_extension NotEffectiveReason: got %q", st.NotEffectiveReason)
			}
		}
		if st.Key == "vault.edge_extension" {
			foundEdge = true
			if st.State != StateNotEffective {
				t.Errorf("vault.edge_extension state: got %s, want %s", st.State, StateNotEffective)
			}
			if !strings.Contains(st.NotEffectiveReason, "Edge extension ID not configured") {
				t.Errorf("vault.edge_extension NotEffectiveReason: got %q", st.NotEffectiveReason)
			}
		}
	}
	if !foundChrome {
		t.Error("vault.chrome_extension setting not found in statuses")
	}
	if !foundEdge {
		t.Error("vault.edge_extension setting not found in statuses")
	}
}
