// SPDX-License-Identifier: AGPL-3.0-only
package posture

import (
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeRegistry struct {
	values map[string]any
	errs   map[string]error
}

func regKey(path, name string) string {
	return strings.ToLower(path + `\` + name)
}

func (f *fakeRegistry) ReadValue(path, name string) (any, error) {
	k := regKey(path, name)
	if err, ok := f.errs[k]; ok {
		return nil, err
	}
	if v, ok := f.values[k]; ok {
		return v, nil
	}
	return nil, ErrNotFound
}

type fakeWMI struct {
	rows map[string][]map[string]any
	errs map[string]error
}

func wmiKey(namespace, wql string) string {
	return strings.ToLower(namespace + "|" + wql)
}

func (f *fakeWMI) QueryRows(namespace, wql string, _ []string) ([]map[string]any, error) {
	k := wmiKey(namespace, wql)
	if err, ok := f.errs[k]; ok {
		return nil, err
	}
	if rows, ok := f.rows[k]; ok {
		return rows, nil
	}
	if err, ok := f.errs[strings.ToLower(namespace)]; ok {
		return nil, err
	}
	return nil, nil
}

type fakeHostInspector struct {
	encryption string
	encErr     error
	isAdmin    bool
	adminErr   error
}

func (f *fakeHostInspector) SystemDriveEncryption() (string, error) {
	return f.encryption, f.encErr
}

func (f *fakeHostInspector) InteractiveUserIsAdmin() (bool, error) {
	return f.isAdmin, f.adminErr
}

func TestBuiltinUACState(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		values  map[string]any
		want    string
		wantErr bool
	}{
		{
			name: "prompting_secure_desktop",
			values: map[string]any{
				regKey(uacPolicyPath, "EnableLUA"):                  uint32(1),
				regKey(uacPolicyPath, "ConsentPromptBehaviorAdmin"): uint32(5),
				regKey(uacPolicyPath, "PromptOnSecureDesktop"):      uint32(1),
			},
			want: "prompting_secure_desktop",
		},
		{
			name: "prompting_without_secure_desktop",
			values: map[string]any{
				regKey(uacPolicyPath, "EnableLUA"):                  uint32(1),
				regKey(uacPolicyPath, "ConsentPromptBehaviorAdmin"): uint32(5),
				regKey(uacPolicyPath, "PromptOnSecureDesktop"):      uint32(0),
			},
			want: "prompting",
		},
		{
			name: "prompting_when_secure_desktop_missing",
			values: map[string]any{
				regKey(uacPolicyPath, "EnableLUA"):                  uint32(1),
				regKey(uacPolicyPath, "ConsentPromptBehaviorAdmin"): uint32(2),
			},
			want: "prompting",
		},
		{
			name: "never_notify",
			values: map[string]any{
				regKey(uacPolicyPath, "EnableLUA"):                  uint32(1),
				regKey(uacPolicyPath, "ConsentPromptBehaviorAdmin"): uint32(0),
				regKey(uacPolicyPath, "PromptOnSecureDesktop"):      uint32(0),
			},
			want: "never_notify",
		},
		{
			name: "disabled",
			values: map[string]any{
				regKey(uacPolicyPath, "EnableLUA"):                  uint32(0),
				regKey(uacPolicyPath, "ConsentPromptBehaviorAdmin"): uint32(5),
				regKey(uacPolicyPath, "PromptOnSecureDesktop"):      uint32(1),
			},
			want: "disabled",
		},
		{
			name:    "missing_enable_lua_errors",
			values:  map[string]any{},
			wantErr: true,
		},
		{
			name: "missing_consent_prompt_errors",
			values: map[string]any{
				regKey(uacPolicyPath, "EnableLUA"): uint32(1),
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reader := NewSystemProbeReader(&fakeRegistry{values: tc.values}, nil, nil)
			got, err := reader.Read(Probe{Type: ProbeBuiltin, Name: "uac_state"})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %v, want %q", got, tc.want)
			}
		})
	}
}

func TestNewWindowsProtectionBuiltins(t *testing.T) {
	t.Run("network protection values", func(t *testing.T) {
		for _, tc := range []struct {
			value   any
			want    int64
			wantErr bool
		}{
			{uint32(0), 0, false}, {uint32(1), 1, false}, {uint32(2), 2, false}, {uint32(3), 0, true},
		} {
			wmi := &fakeWMI{rows: map[string][]map[string]any{wmiKey(defenderNamespace, "SELECT EnableNetworkProtection FROM MSFT_MpPreference"): {{networkProtectionProp: tc.value}}}}
			got, err := NewSystemProbeReader(nil, wmi, nil).Read(Probe{Type: ProbeBuiltin, Name: "defender_network_protection"})
			if (err != nil) != tc.wantErr {
				t.Fatalf("value %v error = %v", tc.value, err)
			}
			if err == nil && got != tc.want {
				t.Errorf("value %v = %v, want %v", tc.value, got, tc.want)
			}
		}
		got, err := NewSystemProbeReader(nil, &fakeWMI{}, nil).Read(Probe{Type: ProbeBuiltin, Name: "defender_network_protection"})
		if err == nil {
			t.Errorf("missing WMI value = %v, %v", got, err)
		}
	})

	t.Run("SmartScreen registry precedence and values", func(t *testing.T) {
		cases := []struct {
			name    string
			values  map[string]any
			want    bool
			wantErr bool
		}{
			{"policy on wins", map[string]any{regKey(smartScreenPolicyPath, "EnableSmartScreen"): uint32(1), regKey(smartScreenExplorerPath, "SmartScreenEnabled"): "Off"}, true, false},
			{"policy off", map[string]any{regKey(smartScreenPolicyPath, "EnableSmartScreen"): uint32(0), regKey(smartScreenExplorerPath, "SmartScreenEnabled"): "Warn"}, false, false},
			{"explorer require admin", map[string]any{regKey(smartScreenExplorerPath, "SmartScreenEnabled"): "RequireAdmin"}, true, false},
			{"explorer warn", map[string]any{regKey(smartScreenExplorerPath, "SmartScreenEnabled"): "Warn"}, true, false},
			{"explorer off", map[string]any{regKey(smartScreenExplorerPath, "SmartScreenEnabled"): "Off"}, false, false},
			{"invalid policy", map[string]any{regKey(smartScreenPolicyPath, "EnableSmartScreen"): uint32(2)}, false, true},
			{"not set means Windows default on", map[string]any{}, true, false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, err := NewSystemProbeReader(&fakeRegistry{values: tc.values}, nil, nil).Read(Probe{Type: ProbeBuiltin, Name: "smartscreen_enabled"})
				if (err != nil) != tc.wantErr {
					t.Fatalf("error = %v", err)
				}
				if err == nil && got != tc.want {
					t.Errorf("got %v, want %v", got, tc.want)
				}
			})
		}
	})
}

func TestBuiltinSMBv1State(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		values map[string]any
		want   string
	}{
		{
			name:   "missing_keys_means_disabled",
			values: map[string]any{},
			want:   "disabled",
		},
		{
			name: "explicitly_disabled",
			values: map[string]any{
				regKey(smbv1ClientPath, "Start"): uint32(4),
				regKey(smbv1ServerPath, "SMB1"):  uint32(0),
			},
			want: "disabled",
		},
		{
			name: "client_enabled_only",
			values: map[string]any{
				regKey(smbv1ClientPath, "Start"): uint32(3),
				regKey(smbv1ServerPath, "SMB1"):  uint32(0),
			},
			want: "client_enabled",
		},
		{
			name: "server_enabled_only",
			values: map[string]any{
				regKey(smbv1ClientPath, "Start"): uint32(4),
				regKey(smbv1ServerPath, "SMB1"):  uint32(1),
			},
			want: "server_enabled",
		},
		{
			name: "both_enabled",
			values: map[string]any{
				regKey(smbv1ClientPath, "Start"): uint32(2),
				regKey(smbv1ServerPath, "SMB1"):  uint32(1),
			},
			want: "both_enabled",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reader := NewSystemProbeReader(&fakeRegistry{values: tc.values}, nil, nil)
			got, err := reader.Read(Probe{Type: ProbeBuiltin, Name: "smbv1_state"})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %v, want %q", got, tc.want)
			}
		})
	}
}

func TestBuiltinRemoteDesktopState(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		values map[string]any
		want   string
	}{
		{
			name:   "missing_means_disabled",
			values: map[string]any{},
			want:   "disabled",
		},
		{
			name: "local_disabled",
			values: map[string]any{
				regKey(rdpLocalPath, "fDenyTSConnections"): uint32(1),
			},
			want: "disabled",
		},
		{
			name: "enabled_with_nla",
			values: map[string]any{
				regKey(rdpLocalPath, "fDenyTSConnections"):   uint32(0),
				regKey(rdpStationPath, "UserAuthentication"): uint32(1),
			},
			want: "enabled_with_nla",
		},
		{
			name: "enabled_without_nla",
			values: map[string]any{
				regKey(rdpLocalPath, "fDenyTSConnections"):   uint32(0),
				regKey(rdpStationPath, "UserAuthentication"): uint32(0),
			},
			want: "enabled_without_nla",
		},
		{
			name: "gpo_overrides_local_deny",
			values: map[string]any{
				regKey(rdpLocalPath, "fDenyTSConnections"):  uint32(0),
				regKey(rdpPolicyPath, "fDenyTSConnections"): uint32(1),
			},
			want: "disabled",
		},
		{
			name: "gpo_overrides_local_nla",
			values: map[string]any{
				regKey(rdpLocalPath, "fDenyTSConnections"):   uint32(0),
				regKey(rdpStationPath, "UserAuthentication"): uint32(0),
				regKey(rdpPolicyPath, "UserAuthentication"):  uint32(1),
			},
			want: "enabled_with_nla",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reader := NewSystemProbeReader(&fakeRegistry{values: tc.values}, nil, nil)
			got, err := reader.Read(Probe{Type: ProbeBuiltin, Name: "remote_desktop_state"})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %v, want %q", got, tc.want)
			}
		})
	}
}

func TestBuiltinDaysSinceLastQualityUpdate(t *testing.T) {
	t.Parallel()

	fixedNow := func() time.Time {
		return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	}
	qfeWQL := "SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering"

	t.Run("picks_most_recent_hotfix", func(t *testing.T) {
		t.Parallel()
		wmi := &fakeWMI{
			rows: map[string][]map[string]any{
				wmiKey(cimv2Namespace, qfeWQL): {
					{"HotFixID": "KB5000001", "InstalledOn": "9/10/2026"},
					{"HotFixID": "KB5000002", "InstalledOn": "11/21/2026"},
					{"HotFixID": "KB5000003", "InstalledOn": ""},
				},
			},
		}
		reader := NewSystemProbeReader(&fakeRegistry{}, wmi, nil)
		reader.Now = fixedNow

		got, err := reader.Read(Probe{Type: ProbeBuiltin, Name: "days_since_last_quality_update"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != 10 {
			t.Fatalf("got %v, want 10", got)
		}
	})

	t.Run("falls_back_to_registry_when_qfe_empty", func(t *testing.T) {
		t.Parallel()
		reg := &fakeRegistry{
			values: map[string]any{
				regKey(wuLastInstallPath, "LastSuccessTime"): "2026-11-11 08:00:00",
			},
		}
		reader := NewSystemProbeReader(reg, &fakeWMI{}, nil)
		reader.Now = fixedNow

		got, err := reader.Read(Probe{Type: ProbeBuiltin, Name: "days_since_last_quality_update"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != 20 {
			t.Fatalf("got %v, want 20", got)
		}
	})

	t.Run("clamps_future_timezone_date_to_zero", func(t *testing.T) {
		t.Parallel()
		wmi := &fakeWMI{
			rows: map[string][]map[string]any{
				wmiKey(cimv2Namespace, qfeWQL): {
					{"HotFixID": "KB5000099", "InstalledOn": "12/2/2026"},
				},
			},
		}
		reader := NewSystemProbeReader(&fakeRegistry{}, wmi, nil)
		reader.Now = fixedNow

		got, err := reader.Read(Probe{Type: ProbeBuiltin, Name: "days_since_last_quality_update"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != 0 {
			t.Fatalf("got %v, want 0", got)
		}
	})

	t.Run("errors_when_no_dates_found", func(t *testing.T) {
		t.Parallel()
		reader := NewSystemProbeReader(&fakeRegistry{}, &fakeWMI{}, nil)
		reader.Now = fixedNow

		if _, err := reader.Read(Probe{Type: ProbeBuiltin, Name: "days_since_last_quality_update"}); err == nil {
			t.Fatal("expected error when no update date exists")
		}
	})
}

func TestParseUpdateDateFormats(t *testing.T) {
	t.Parallel()

	// 2026-11-11 00:00:00 UTC in Windows FILETIME hex: 0x01dd7195397e0000
	cases := []struct {
		raw  string
		want string
		ok   bool
	}{
		{"11/15/2026", "2026-11-15", true},
		{"2026-11-15", "2026-11-15", true},
		{"2026-11-15 09:30:00", "2026-11-15", true},
		{"01dd7195397e0000", "2026-11-11", true},
		{"not-a-date", "", false},
		{"", "", false},
	}

	for _, tc := range cases {
		got, ok := parseUpdateDate(tc.raw)
		if ok != tc.ok {
			t.Errorf("parseUpdateDate(%q) ok=%v, want %v", tc.raw, ok, tc.ok)
			continue
		}
		if ok && got.Format("2006-01-02") != tc.want {
			t.Errorf("parseUpdateDate(%q) = %s, want %s", tc.raw, got.Format("2006-01-02"), tc.want)
		}
	}
}

func TestCheckRequirementDefenderIsActiveAV(t *testing.T) {
	t.Parallel()

	scWQL := "SELECT displayName, productState FROM AntiVirusProduct"
	defWQL := "SELECT AMServiceEnabled FROM MSFT_MpComputerStatus"

	cases := []struct {
		name    string
		wmi     *fakeWMI
		want    bool
		wantErr bool
	}{
		{
			name: "defender_active_alone",
			wmi: &fakeWMI{
				rows: map[string][]map[string]any{
					wmiKey(securityCenterNS, scWQL): {
						{"displayName": "Windows Defender", "productState": uint64(0x61000)},
					},
				},
			},
			want: true,
		},
		{
			name: "defender_disabled_no_replacement_still_true_to_prevent_bypass",
			wmi: &fakeWMI{
				rows: map[string][]map[string]any{
					wmiKey(securityCenterNS, scWQL): {
						{"displayName": "Windows Defender", "productState": uint64(0x60100)},
					},
				},
			},
			want: true,
		},
		{
			name: "third_party_av_active_defender_passive_returns_false",
			wmi: &fakeWMI{
				rows: map[string][]map[string]any{
					wmiKey(securityCenterNS, scWQL): {
						{"displayName": "Windows Defender", "productState": uint64(0x60100)},
						{"displayName": "ThirdParty AV", "productState": uint64(0x41000)},
					},
				},
			},
			want: false,
		},
		{
			name: "third_party_av_installed_but_disabled_defender_still_checked",
			wmi: &fakeWMI{
				rows: map[string][]map[string]any{
					wmiKey(securityCenterNS, scWQL): {
						{"displayName": "Windows Defender", "productState": uint64(0x60100)},
						{"displayName": "Old ThirdParty AV", "productState": uint64(0x40000)},
					},
				},
			},
			want: true,
		},
		{
			name: "windows_server_without_securitycenter2_falls_back_to_defender_wmi",
			wmi: &fakeWMI{
				errs: map[string]error{
					wmiKey(securityCenterNS, scWQL): errors.New("invalid namespace"),
				},
				rows: map[string][]map[string]any{
					wmiKey(defenderNamespace, defWQL): {
						{"AMServiceEnabled": true},
					},
				},
			},
			want: true,
		},
		{
			name: "both_securitycenter2_and_defender_fail_returns_error",
			wmi: &fakeWMI{
				errs: map[string]error{
					wmiKey(securityCenterNS, scWQL):   errors.New("invalid namespace"),
					wmiKey(defenderNamespace, defWQL): errors.New("service stopped"),
				},
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reader := NewSystemProbeReader(nil, tc.wmi, nil)
			got, err := reader.CheckRequirement(RequirementDefenderActive)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestBuiltinHostInspectorDelegation(t *testing.T) {
	t.Parallel()

	host := &fakeHostInspector{
		encryption: "bitlocker_on",
		isAdmin:    false,
	}
	reader := NewSystemProbeReader(nil, nil, host)

	enc, err := reader.Read(Probe{Type: ProbeBuiltin, Name: "system_drive_encryption"})
	if err != nil || enc != "bitlocker_on" {
		t.Fatalf("system_drive_encryption = (%v, %v), want (bitlocker_on, nil)", enc, err)
	}

	adm, err := reader.Read(Probe{Type: ProbeBuiltin, Name: "interactive_user_is_admin"})
	if err != nil || adm != false {
		t.Fatalf("interactive_user_is_admin = (%v, %v), want (false, nil)", adm, err)
	}
}

func TestRegistryValueMissingSentinel(t *testing.T) {
	t.Parallel()

	reader := NewSystemProbeReader(&fakeRegistry{}, nil, nil)
	got, err := reader.Read(Probe{
		Type: ProbeRegistryValue,
		Hive: "HKLM",
		Path: `SOFTWARE\Example`,
		Name: "MissingValue",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != Missing {
		t.Fatalf("got %v, want Missing sentinel", got)
	}
}

func TestBuildWQLSelectSafetyAndDeterminism(t *testing.T) {
	t.Parallel()

	q, err := BuildWQLSelect("MSFT_NetFirewallProfile", "Enabled", map[string]string{
		"Name":   "Public' OR '1'='1",
		"Active": `C:\test`,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := `SELECT Enabled FROM MSFT_NetFirewallProfile WHERE Active = 'C:\\test' AND Name = 'Public\' OR \'1\'=\'1'`
	if q != want {
		t.Fatalf("got %q, want %q", q, want)
	}

	if _, err := BuildWQLSelect("Bad Class", "Enabled", nil); err == nil {
		t.Fatal("expected error for invalid WMI class")
	}
	if _, err := BuildWQLSelect("GoodClass", "Bad;Prop", nil); err == nil {
		t.Fatal("expected error for invalid WMI property")
	}
}

func TestEndToEndEmbeddedChecksWithFakeHost(t *testing.T) {
	t.Parallel()

	checks, err := LoadEmbeddedChecks()
	if err != nil {
		t.Fatalf("LoadEmbeddedChecks failed: %v", err)
	}

	reg := &fakeRegistry{
		values: map[string]any{
			regKey(uacPolicyPath, "EnableLUA"):                  uint32(1),
			regKey(uacPolicyPath, "ConsentPromptBehaviorAdmin"): uint32(5),
			regKey(uacPolicyPath, "PromptOnSecureDesktop"):      uint32(1),
			regKey(rdpLocalPath, "fDenyTSConnections"):          uint32(1),
			regKey(smartScreenPolicyPath, "EnableSmartScreen"):  uint32(1),
		},
	}
	wmi := &fakeWMI{
		rows: map[string][]map[string]any{
			wmiKey(securityCenterNS, "SELECT displayName, productState FROM AntiVirusProduct"): {
				{"displayName": "Windows Defender", "productState": uint64(0x61000)},
			},
			wmiKey(defenderNamespace, "SELECT RealTimeProtectionEnabled FROM MSFT_MpComputerStatus"): {
				{"RealTimeProtectionEnabled": true},
			},
			wmiKey(defenderNamespace, "SELECT AntivirusSignatureAge FROM MSFT_MpComputerStatus"): {
				{"AntivirusSignatureAge": uint64(1)},
			},
			wmiKey(defenderNamespace, "SELECT IsTamperProtected FROM MSFT_MpComputerStatus"): {
				{"IsTamperProtected": true},
			},
			wmiKey(defenderNamespace, "SELECT EnableNetworkProtection FROM MSFT_MpPreference"): {
				{networkProtectionProp: uint32(1)},
			},
			wmiKey(`ROOT\StandardCimv2`, "SELECT Enabled FROM MSFT_NetFirewallProfile"): {
				{"Enabled": uint64(1)},
				{"Enabled": uint64(1)},
				{"Enabled": uint64(1)},
			},
			wmiKey(cimv2Namespace, "SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering"): {
				{"HotFixID": "KB5049999", "InstalledOn": "11/25/2026"},
			},
		},
	}
	host := &fakeHostInspector{
		encryption: "bitlocker_on",
		isAdmin:    false,
	}

	reader := NewSystemProbeReader(reg, wmi, host)
	reader.Now = func() time.Time {
		return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	}

	results := make([]Result, 0, len(checks))
	for _, c := range checks {
		if !checkSupportsPlatform(c, "windows10") {
			continue
		}
		res := EvaluateCheck(c, reader)
		if res.State != StatePass {
			t.Errorf("%s (%s): state=%s actual=%v err=%s; want pass", c.ID, c.Title, res.State, res.Actual, res.Error)
		}
		results = append(results, res)
	}

	score := CalculateScore(results)
	if !score.HasTotalScore || score.TotalScore != 100 || score.Passed != 12 || score.Failed != 0 || score.Unknown != 0 {
		t.Fatalf("unexpected score summary: %+v", score)
	}
}
