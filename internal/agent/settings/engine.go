// SPDX-License-Identifier: AGPL-3.0-only
package settings

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/agent"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/guard"
	"github.com/ruru-security/ruru/internal/res"
	"github.com/ruru-security/ruru/internal/shield"
)

// Windows registry paths managed natively by the desired-state engine.
const (
	regDefenderRTPath           = `SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`
	regDefenderRootPath         = `SOFTWARE\Policies\Microsoft\Windows Defender`
	regDefenderSpynetPath       = `SOFTWARE\Policies\Microsoft\Windows Defender\Spynet`
	regDefenderNetProtPath      = `SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection`
	regDefenderCFAPath          = `SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access`
	regDefenderASRPath          = `SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules`
	regEdgePolicyPath           = `SOFTWARE\Policies\Microsoft\Edge`
	regEdgeExtensionForcelist   = `SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist`
	regChromePolicyPath         = `SOFTWARE\Policies\Google\Chrome`
	regChromeExtensionForcelist = `SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist`
	regSystemPolicyPath         = `SOFTWARE\Policies\Microsoft\Windows\System`
	regFirewallDomainPath       = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile`
	regFirewallPrivatePath      = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile`
	regFirewallPublicPath       = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile`
	regUACPath                  = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	regSMBv1ClientPath          = `SYSTEM\CurrentControlSet\Services\mrxsmb10`
	regSMBv1ServerPath          = `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`
	regDevInstallRestrict       = `SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`
	regDevInstallDenyClasses    = `SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions\DenyDeviceClasses`
	regRemovableAllPath         = `SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`
	regRemovableDiskPath        = `SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\` + ClassGUIDRemovable
	regRemovableWPDPath         = `SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\` + ClassGUIDWPD
)

const (
	WDACSupplementalPolicyPath = `C:\ProgramData\Ruru\wdac_supplemental.xml`
)

// ValidateExtensionID validates that the extension ID is 32 lowercase characters a-p.
func ValidateExtensionID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := 0; i < 32; i++ {
		c := id[i]
		if c < 'a' || c > 'p' {
			return false
		}
	}
	return true
}

// USBException is a time-bounded USB/removable storage exception from the server.
type USBException struct {
	ID        string `json:"id"`
	Mode      string `json:"mode"`
	ExpiresAt string `json:"expires_at"`
}

// Engine reconciles managed Windows settings against DesiredPolicy, repairing
// local drift via native registry APIs and emitting drift alerts.
type Engine struct {
	Store            RegStore
	Defender         shield.StatusReader
	DeviceID         string
	ApprovalManifest *approval.Manifest
	ApprovalRP       approval.RelyingParty
	Now              func() time.Time
	USBExceptions    []USBException
	SkipWDACFileOps  bool // test-only: skip writing/installing WDAC policy files
}

// NewEngine creates a settings Engine backed by store and defender reader.
func NewEngine(store RegStore, defender shield.StatusReader) *Engine {
	if store == nil {
		store = NewOSRegStore()
	}
	if defender == nil {
		defender = shield.NewWMIStatusReader()
	}
	return &Engine{
		Store:    store,
		Defender: defender,
		Now:      time.Now,
	}
}

// Reconcile enforces the hardcoded weakening floor, inspects actual state,
// repairs drifted settings natively, and returns statuses plus drift alerts.
func (e *Engine) Reconcile(ctx context.Context, policy DesiredPolicy) ReconcileResult {
	nowFn := e.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	effective, violations, expired := EnforceWeakeningFloor(policy, e.DeviceID, e.ApprovalManifest, e.ApprovalRP, now)
	result := ReconcileResult{
		CheckedAt:       now,
		OverrideExpired: expired,
	}

	for _, v := range violations {
		act := "floor_refused"
		if expired {
			act = "override_expired"
		}
		result.Alerts = append(result.Alerts, DriftAlert{
			Key:       v.Key,
			Area:      v.Area,
			Action:    act,
			Detail:    v.Detail,
			Timestamp: now,
		})
	}

	// Read Tamper Protection state first (read-only; never toggled by Ruru).
	var defStatus shield.DefenderStatus
	var hasDefStatus bool
	if e.Defender != nil {
		if st, err := e.Defender.ReadStatus(ctx); err == nil {
			defStatus = st
			hasDefStatus = true
			result.TamperProtected = st.IsTamperProtected
		}
	}

	if effective.Defender.Managed {
		e.reconcileDefender(effective.Defender, defStatus, hasDefStatus, now, &result)
	}
	if effective.Firewall.Managed {
		e.reconcileFirewall(effective.Firewall, now, &result)
	}
	if effective.UAC.Managed {
		e.reconcileUAC(effective.UAC, now, &result)
	}
	if effective.SMBv1.Managed {
		e.reconcileSMBv1(effective.SMBv1, now, &result)
	}
	if effective.USB.Managed {
		e.reconcileUSB(effective.USB, now, &result)
	}
	if effective.AppControl.Managed {
		e.reconcileAppControl(effective.AppControl, now, &result)
	}

	return result
}

func (e *Engine) reconcileDefender(want DefenderSettings, actual shield.DefenderStatus, hasActual bool, now time.Time, resOut *ReconcileResult) {
	// 1. Real-time protection (DisableRealtimeMonitoring = 0 when enabled, 1 when disabled).
	actualRTP := false
	if hasActual {
		actualRTP = actual.RealTimeProtectionEnabled
	} else if v, found, err := e.Store.ReadDWORD(regDefenderRTPath, "DisableRealtimeMonitoring"); err == nil {
		actualRTP = !found || v == 0
	}
	st := SettingStatus{
		Key:          "defender.real_time_protection",
		Area:         "defender",
		Desired:      want.RealTimeProtection,
		ActualBefore: actualRTP,
		ActualAfter:  actualRTP,
		Drifted:      actualRTP != want.RealTimeProtection,
		CheckedAt:    now,
	}
	if st.Drifted {
		if resOut.TamperProtected {
			st.TamperBlocked = true
			resOut.Alerts = append(resOut.Alerts, DriftAlert{
				Key:       st.Key,
				Area:      st.Area,
				Action:    "drift_blocked",
				Desired:   want.RealTimeProtection,
				Observed:  actualRTP,
				Detail:    "Tamper Protection is on; Defender protected setting must be changed in Windows Security or Intune",
				Timestamp: now,
			})
		} else {
			var regVal uint32 = 1
			if want.RealTimeProtection {
				regVal = 0
			}
			if err := e.Store.WriteDWORD(regDefenderRTPath, "DisableRealtimeMonitoring", regVal); err != nil {
				st.Error = err.Error()
			} else {
				st.Repaired = true
				st.ActualAfter = want.RealTimeProtection
				resOut.Alerts = append(resOut.Alerts, DriftAlert{
					Key:       st.Key,
					Area:      st.Area,
					Action:    "drift_repaired",
					Desired:   want.RealTimeProtection,
					Observed:  actualRTP,
					Detail:    "Restored Defender real-time protection policy to desired state",
					Timestamp: now,
				})
			}
		}
	}
	resOut.Statuses = append(resOut.Statuses, st)

	// 2. PUA blocking (PUAProtection = 1 enabled, 0 disabled).
	e.reconcileBoolDWORD(
		"defender.pua_blocking", "defender",
		regDefenderRootPath, "PUAProtection",
		want.PUABlocking, 1, 0,
		resOut.TamperProtected, now, resOut,
	)

	// 3. Network protection (EnableNetworkProtection = 1 enabled, 0 disabled).
	e.reconcileBoolDWORD(
		"defender.network_protection", "defender",
		regDefenderNetProtPath, "EnableNetworkProtection",
		want.NetworkProtection, 1, 0,
		resOut.TamperProtected, now, resOut,
	)
}

func (e *Engine) reconcileFirewall(want FirewallSettings, now time.Time, resOut *ReconcileResult) {
	profiles := []struct {
		key      string
		path     string
		enabled  bool
		inbound  string
		outbound string
	}{
		{"firewall.domain", regFirewallDomainPath, want.Domain.Enabled, want.Domain.DefaultInbound, want.Domain.DefaultOutbound},
		{"firewall.private", regFirewallPrivatePath, want.Private.Enabled, want.Private.DefaultInbound, want.Private.DefaultOutbound},
		{"firewall.public", regFirewallPublicPath, want.Public.Enabled, want.Public.DefaultInbound, want.Public.DefaultOutbound},
	}
	for _, p := range profiles {
		e.reconcileBoolDWORD(p.key, "firewall", p.path, "EnableFirewall", p.enabled, 1, 0, false, now, resOut)
		if p.inbound != "" {
			e.reconcileFirewallProfileDefault(p.key+".inbound", "firewall", p.path, "DefaultInboundAction", p.inbound, now, resOut)
		}
		if p.outbound != "" {
			e.reconcileFirewallProfileDefault(p.key+".outbound", "firewall", p.path, "DefaultOutboundAction", p.outbound, now, resOut)
		}
	}

	// Reconcile Ruru-owned firewall rules
	if len(want.Rules) > 0 {
		e.reconcileFirewallRules(want.Rules, now, resOut)
	}
}

// reconcileFirewallProfileDefault sets the default inbound/outbound action for a firewall profile.
func (e *Engine) reconcileFirewallProfileDefault(key, area, path, name, want string, now time.Time, resOut *ReconcileResult) {
	// DefaultInboundAction: 0=Allow, 1=Block; DefaultOutboundAction: 0=Allow, 1=Block
	var wantVal uint32
	if want == "block" {
		wantVal = 1
	}
	cur, found, err := e.Store.ReadDWORD(path, name)
	actual := "allow"
	if found && cur == 1 {
		actual = "block"
	}
	st := SettingStatus{
		Key:          key,
		Area:         area,
		Desired:      want,
		ActualBefore: actual,
		ActualAfter:  actual,
		Drifted:      actual != want,
		CheckedAt:    now,
	}
	if err != nil {
		st.Error = err.Error()
		resOut.Statuses = append(resOut.Statuses, st)
		return
	}
	if st.Drifted {
		if err := e.Store.WriteDWORD(path, name, wantVal); err != nil {
			st.Error = err.Error()
		} else {
			st.Repaired = true
			st.ActualAfter = want
			resOut.Alerts = append(resOut.Alerts, DriftAlert{
				Key:       key,
				Area:      area,
				Action:    "drift_repaired",
				Desired:   want,
				Observed:  actual,
				Detail:    fmt.Sprintf("Restored firewall profile default %s from %s to %s", name, actual, want),
				Timestamp: now,
			})
		}
	}
	resOut.Statuses = append(resOut.Statuses, st)
}

func (e *Engine) reconcileUAC(want UACSettings, now time.Time, resOut *ReconcileResult) {
	actual := e.readUACLevel()
	st := SettingStatus{
		Key:          "uac.level",
		Area:         "uac",
		Desired:      want.Level,
		ActualBefore: actual,
		ActualAfter:  actual,
		Drifted:      actual != want.Level,
		CheckedAt:    now,
	}
	if st.Drifted {
		var lua, consent, secure uint32
		switch want.Level {
		case "prompting_secure_desktop":
			lua, consent, secure = 1, 5, 1
		case "prompting":
			lua, consent, secure = 1, 5, 0
		case "never_notify":
			lua, consent, secure = 1, 0, 0
		case "disabled":
			lua, consent, secure = 0, 0, 0
		default:
			st.Error = fmt.Sprintf("unsupported UAC level %q", want.Level)
			resOut.Statuses = append(resOut.Statuses, st)
			return
		}
		if err := e.Store.WriteDWORD(regUACPath, "EnableLUA", lua); err != nil {
			st.Error = err.Error()
		} else if err := e.Store.WriteDWORD(regUACPath, "ConsentPromptBehaviorAdmin", consent); err != nil {
			st.Error = err.Error()
		} else if err := e.Store.WriteDWORD(regUACPath, "PromptOnSecureDesktop", secure); err != nil {
			st.Error = err.Error()
		} else {
			st.Repaired = true
			st.ActualAfter = want.Level
			resOut.Alerts = append(resOut.Alerts, DriftAlert{
				Key:       st.Key,
				Area:      st.Area,
				Action:    "drift_repaired",
				Desired:   want.Level,
				Observed:  actual,
				Detail:    fmt.Sprintf("Restored UAC level from %s to %s", actual, want.Level),
				Timestamp: now,
			})
		}
	}
	resOut.Statuses = append(resOut.Statuses, st)
}

func (e *Engine) readUACLevel() string {
	lua, foundLUA, err := e.Store.ReadDWORD(regUACPath, "EnableLUA")
	if err != nil || !foundLUA {
		return "unknown"
	}
	if lua == 0 {
		return "disabled"
	}
	consent, foundC, err := e.Store.ReadDWORD(regUACPath, "ConsentPromptBehaviorAdmin")
	if err != nil || !foundC {
		return "unknown"
	}
	if consent == 0 {
		return "never_notify"
	}
	sec, foundS, _ := e.Store.ReadDWORD(regUACPath, "PromptOnSecureDesktop")
	if foundS && sec == 1 {
		return "prompting_secure_desktop"
	}
	return "prompting"
}

func (e *Engine) reconcileSMBv1(want SMBv1Settings, now time.Time, resOut *ReconcileResult) {
	clientStart, foundClient, _ := e.Store.ReadDWORD(regSMBv1ClientPath, "Start")
	serverSMB1, foundServer, _ := e.Store.ReadDWORD(regSMBv1ServerPath, "SMB1")
	clientDisabled := !foundClient || clientStart == 4
	serverDisabled := !foundServer || serverSMB1 == 0
	actualDisabled := clientDisabled && serverDisabled

	st := SettingStatus{
		Key:          "smbv1.disabled",
		Area:         "smbv1",
		Desired:      want.Disabled,
		ActualBefore: actualDisabled,
		ActualAfter:  actualDisabled,
		Drifted:      actualDisabled != want.Disabled,
		CheckedAt:    now,
	}
	if st.Drifted {
		if want.Disabled {
			var writeErr error
			if foundClient && clientStart != 4 {
				writeErr = e.Store.WriteDWORD(regSMBv1ClientPath, "Start", 4)
			}
			if writeErr == nil {
				writeErr = e.Store.WriteDWORD(regSMBv1ServerPath, "SMB1", 0)
			}
			if writeErr != nil {
				st.Error = writeErr.Error()
			} else {
				st.Repaired = true
				st.ActualAfter = true
				resOut.Alerts = append(resOut.Alerts, DriftAlert{
					Key:       st.Key,
					Area:      st.Area,
					Action:    "drift_repaired",
					Desired:   true,
					Observed:  false,
					Detail:    "Disabled legacy SMBv1 protocol via mrxsmb10 and LanmanServer registry policy",
					Timestamp: now,
				})
			}
		} else {
			if err := e.Store.WriteDWORD(regSMBv1ServerPath, "SMB1", 1); err != nil {
				st.Error = err.Error()
			} else {
				st.Repaired = true
				st.ActualAfter = false
			}
		}
	}
	resOut.Statuses = append(resOut.Statuses, st)
}

// reconcileUSB manages removable storage and WPD class restrictions through
// DeviceInstall\Restrictions and RemovableStorageDevices (ADR-029; NEVER USBSTOR).
func (e *Engine) reconcileUSB(want USBSettings, now time.Time, resOut *ReconcileResult) {
	actual := e.readUSBMode()
	st := SettingStatus{
		Key:          "usb.mode",
		Area:         "usb",
		Desired:      want.Mode,
		ActualBefore: actual,
		ActualAfter:  actual,
		Drifted:      actual != want.Mode,
		CheckedAt:    now,
	}
	if st.Drifted {
		var err error
		switch want.Mode {
		case "block":
			err = e.applyUSBBlock()
		case "read_only":
			err = e.applyUSBReadOnly()
		case "allow":
			err = e.applyUSBAllow()
		default:
			err = fmt.Errorf("unsupported USB mode %q", want.Mode)
		}
		if err != nil {
			st.Error = err.Error()
		} else {
			st.Repaired = true
			st.ActualAfter = want.Mode
			resOut.Alerts = append(resOut.Alerts, DriftAlert{
				Key:       st.Key,
				Area:      st.Area,
				Action:    "drift_repaired",
				Desired:   want.Mode,
				Observed:  actual,
				Detail:    fmt.Sprintf("Restored USB DeviceInstall/RemovableStorage policy from %s to %s", actual, want.Mode),
				Timestamp: now,
			})
		}
	}
	resOut.Statuses = append(resOut.Statuses, st)
}

func (e *Engine) readUSBMode() string {
	denyClasses, foundDC, _ := e.Store.ReadDWORD(regDevInstallRestrict, "DenyDeviceClasses")
	denyAll, foundDA, _ := e.Store.ReadDWORD(regRemovableAllPath, "Deny_All")
	if (foundDC && denyClasses == 1) || (foundDA && denyAll == 1) {
		return "block"
	}
	denyWrite, foundDW, _ := e.Store.ReadDWORD(regRemovableDiskPath, "Deny_Write")
	if foundDW && denyWrite == 1 {
		return "read_only"
	}
	return "allow"
}

func (e *Engine) applyUSBBlock() error {
	if err := e.Store.WriteDWORD(regDevInstallRestrict, "DenyDeviceClasses", 1); err != nil {
		return err
	}
	if err := e.Store.WriteDWORD(regDevInstallRestrict, "DenyDeviceClassesRetroactive", 1); err != nil {
		return err
	}
	if err := e.Store.WriteString(regDevInstallDenyClasses, "1", ClassGUIDDiskDrive); err != nil {
		return err
	}
	if err := e.Store.WriteString(regDevInstallDenyClasses, "2", ClassGUIDWPD); err != nil {
		return err
	}
	if err := e.Store.WriteString(regDevInstallDenyClasses, "3", ClassGUIDWPDVolume); err != nil {
		return err
	}
	return e.Store.WriteDWORD(regRemovableAllPath, "Deny_All", 1)
}

func (e *Engine) applyUSBReadOnly() error {
	if err := e.Store.WriteDWORD(regDevInstallRestrict, "DenyDeviceClasses", 0); err != nil {
		return err
	}
	if err := e.Store.WriteDWORD(regRemovableAllPath, "Deny_All", 0); err != nil {
		return err
	}
	if err := e.Store.WriteDWORD(regRemovableDiskPath, "Deny_Write", 1); err != nil {
		return err
	}
	return e.Store.WriteDWORD(regRemovableWPDPath, "Deny_Write", 1)
}

func (e *Engine) applyUSBAllow() error {
	if err := e.Store.WriteDWORD(regDevInstallRestrict, "DenyDeviceClasses", 0); err != nil {
		return err
	}
	if err := e.Store.WriteDWORD(regRemovableAllPath, "Deny_All", 0); err != nil {
		return err
	}
	if err := e.Store.WriteDWORD(regRemovableDiskPath, "Deny_Write", 0); err != nil {
		return err
	}
	return e.Store.WriteDWORD(regRemovableWPDPath, "Deny_Write", 0)
}

func (e *Engine) reconcileDefenderV2(want DefenderSettingsV2, actual shield.DefenderStatus, hasActual, tamperProtected bool, now time.Time) []SettingStatusV2 {
	var statuses []SettingStatusV2

	// Real-time protection
	actualRTP := false
	if hasActual {
		actualRTP = actual.RealTimeProtectionEnabled
	} else if v, found, err := e.Store.ReadDWORD(regDefenderRTPath, "DisableRealtimeMonitoring"); err == nil {
		actualRTP = !found || v == 0
	}
	ownership := CheckOwnership(e.Store, "defender", "defender.real_time_protection")
	state := e.determineState("defender.real_time_protection", "defender", want.RealTimeProtection, actualRTP, ownership, tamperProtected, nil)
	statuses = append(statuses, SettingStatusV2{
		SettingStatus: SettingStatus{
			Key:          "defender.real_time_protection",
			Area:         "defender",
			Desired:      want.RealTimeProtection,
			ActualBefore: actualRTP,
			ActualAfter:  actualRTP,
			Drifted:      actualRTP != want.RealTimeProtection,
			CheckedAt:    now,
		},
		State:              state,
		OwnedByGP:          ownership.OwnedByGP,
		OwnedByIntune:      ownership.OwnedByIntune,
		EffectiveValue:     ownership.EffectiveValue,
		NotEffectiveReason: e.notEffectiveReason(state, ownership),
	})

	// Behavior monitoring
	actualBM := false
	if hasActual {
		actualBM = actual.BehaviorMonitorEnabled
	} else if v, found, err := e.Store.ReadDWORD(regDefenderRootPath, "DisableBehaviorMonitoring"); err == nil {
		actualBM = !found || v == 0
	}
	ownership = CheckOwnership(e.Store, "defender", "defender.behavior_monitoring")
	state = e.determineState("defender.behavior_monitoring", "defender", want.BehaviorMonitoring, actualBM, ownership, tamperProtected, nil)
	statuses = append(statuses, SettingStatusV2{
		SettingStatus: SettingStatus{
			Key:          "defender.behavior_monitoring",
			Area:         "defender",
			Desired:      want.BehaviorMonitoring,
			ActualBefore: actualBM,
			ActualAfter:  actualBM,
			Drifted:      actualBM != want.BehaviorMonitoring,
			CheckedAt:    now,
		},
		State:              state,
		OwnedByGP:          ownership.OwnedByGP,
		OwnedByIntune:      ownership.OwnedByIntune,
		EffectiveValue:     ownership.EffectiveValue,
		NotEffectiveReason: e.notEffectiveReason(state, ownership),
	})

	// PUA blocking
	ownership = CheckOwnership(e.Store, "defender", "defender.pua_blocking")
	_ = e.reconcileBoolDWORDV2("defender.pua_blocking", "defender", regDefenderRootPath, "PUAProtection", want.PUABlocking, 1, 0, tamperProtected, ownership, now, &statuses)

	// Network protection
	ownership = CheckOwnership(e.Store, "defender", "defender.network_protection")
	_ = e.reconcileBoolDWORDV2("defender.network_protection", "defender", regDefenderNetProtPath, "EnableNetworkProtection", want.NetworkProtection, 1, 0, tamperProtected, ownership, now, &statuses)

	// Cloud block level
	ownership = CheckOwnership(e.Store, "defender", "defender.cloud_block_level")
	e.reconcileCloudBlockLevelV2(want.CloudBlockLevel, tamperProtected, ownership, now, &statuses)

	// Cloud protection (MAPS membership): 0=off, 1=basic, 2=advanced
	ownership = CheckOwnership(e.Store, "defender", "defender.cloud_protection")
	e.reconcileCloudProtectionV2(want.CloudProtection, tamperProtected, ownership, now, &statuses)

	// Automatic sample submission: 0=safe, 1=always, 2=never
	ownership = CheckOwnership(e.Store, "defender", "defender.automatic_sample_submission")
	e.reconcileSampleSubmissionV2(want.AutomaticSampleSubmission, tamperProtected, ownership, now, &statuses)

	// SmartScreen for Edge
	ownership = CheckOwnership(e.Store, "defender", "defender.smart_screen_enabled")
	e.reconcileBoolDWORDV2("defender.smart_screen_enabled", "defender", regEdgePolicyPath, "SmartScreenEnabled", want.SmartScreenEnabled, 1, 0, tamperProtected, ownership, now, &statuses)

	// Prevent SmartScreen prompt override for files
	// Both PreventSmartScreenPromptOverrideForFiles and PreventSmartScreenPromptOverride
	// intentionally use the same desired value (PreventSmartScreenPromptOverride) per Microsoft policy design.
	ownership = CheckOwnership(e.Store, "defender", "defender.prevent_smart_screen_override_f")
	e.reconcileBoolDWORDV2("defender.prevent_smart_screen_override_f", "defender", regEdgePolicyPath, "PreventSmartScreenPromptOverrideForFiles", want.PreventSmartScreenPromptOverride, 1, 0, tamperProtected, ownership, now, &statuses)

	// Prevent SmartScreen prompt override (general)
	ownership = CheckOwnership(e.Store, "defender", "defender.prevent_smart_screen_override")
	e.reconcileBoolDWORDV2("defender.prevent_smart_screen_override", "defender", regEdgePolicyPath, "PreventSmartScreenPromptOverride", want.PreventSmartScreenPromptOverride, 1, 0, tamperProtected, ownership, now, &statuses)

	// Enable SmartScreen in Shell (for apps and files)
	ownership = CheckOwnership(e.Store, "defender", "defender.enable_smart_screen_in_shell")
	e.reconcileBoolDWORDV2("defender.enable_smart_screen_in_shell", "defender", regSystemPolicyPath, "EnableSmartScreenInShell", want.EnableSmartScreenInShell, 1, 0, tamperProtected, ownership, now, &statuses)

	// Scheduled scan
	if want.ScheduledScan != nil {
		ownership = CheckOwnership(e.Store, "defender", "defender.scheduled_scan")
		e.reconcileScheduledScan(want.ScheduledScan, ownership, now, &statuses)
	}

	// Signature update interval
	if want.SignatureUpdateIntervalHours > 0 {
		ownership = CheckOwnership(e.Store, "defender", "defender.signature_update_interval")
		e.reconcileSignatureUpdateInterval(want.SignatureUpdateIntervalHours, ownership, now, &statuses)
	}

	return statuses
}

func (e *Engine) reconcileFirewallV2(want FirewallSettings, now time.Time) []SettingStatusV2 {
	var statuses []SettingStatusV2
	ownerships := FirewallOwnership(e.Store)

	profiles := []struct {
		key      string
		path     string
		enabled  bool
		inbound  string
		outbound string
	}{
		{"firewall.domain", regFirewallDomainPath, want.Domain.Enabled, want.Domain.DefaultInbound, want.Domain.DefaultOutbound},
		{"firewall.private", regFirewallPrivatePath, want.Private.Enabled, want.Private.DefaultInbound, want.Private.DefaultOutbound},
		{"firewall.public", regFirewallPublicPath, want.Public.Enabled, want.Public.DefaultInbound, want.Public.DefaultOutbound},
	}

	for _, p := range profiles {
		ownership := ownerships[p.key]
		e.reconcileBoolDWORDV2(p.key, "firewall", p.path, "EnableFirewall", p.enabled, 1, 0, false, ownership, now, &statuses)
		if p.inbound != "" {
			e.reconcileFirewallProfileDefaultV2(p.key+".inbound", "firewall", p.path, "DefaultInboundAction", p.inbound, false, ownership, now, &statuses)
		}
		if p.outbound != "" {
			e.reconcileFirewallProfileDefaultV2(p.key+".outbound", "firewall", p.path, "DefaultOutboundAction", p.outbound, false, ownership, now, &statuses)
		}
	}

	// Reconcile Ruru-owned firewall rules
	if len(want.Rules) > 0 {
		statuses = append(statuses, e.reconcileFirewallRulesV2(want.Rules, now)...)
	}

	return statuses
}

// reconcileFirewallProfileDefaultV2 sets the default inbound/outbound action for a firewall profile with ownership detection.
func (e *Engine) reconcileFirewallProfileDefaultV2(key, area, path, name, want string, tamperBlocked bool, ownership OwnershipInfo, now time.Time, statuses *[]SettingStatusV2) SettingState {
	var wantVal uint32
	if want == "block" {
		wantVal = 1
	}
	cur, found, _ := e.Store.ReadDWORD(path, name)
	actual := "allow"
	if found && cur == 1 {
		actual = "block"
	}
	drifted := actual != want
	actualAfter := actual

	var state SettingState
	if ownership.OwnedByGP || ownership.OwnedByIntune {
		if ownership.OwnedByGP {
			state = StateManagedByGroupPolicy
		} else {
			state = StateManagedByIntune
		}
	} else if drifted {
		if tamperBlocked {
			state = StateBlockedByTamperProtection
		} else {
			if wErr := e.Store.WriteDWORD(path, name, wantVal); wErr != nil {
				state = StateFailed
			} else {
				state = StateApplied
				// Re-read to get actual value after write
				if cur2, found2, err := e.Store.ReadDWORD(path, name); err == nil && found2 {
					if cur2 == 1 {
						actualAfter = "block"
					} else {
						actualAfter = "allow"
					}
				} else {
					actualAfter = want
				}
			}
		}
	} else {
		state = StateApplied
		actualAfter = actual
	}

	*statuses = append(*statuses, SettingStatusV2{
		SettingStatus: SettingStatus{
			Key:          key,
			Area:         area,
			Desired:      want,
			ActualBefore: actual,
			ActualAfter:  actualAfter,
			Drifted:      drifted,
			CheckedAt:    now,
		},
		State:              state,
		OwnedByGP:          ownership.OwnedByGP,
		OwnedByIntune:      ownership.OwnedByIntune,
		EffectiveValue:     ownership.EffectiveValue,
		NotEffectiveReason: e.notEffectiveReason(state, ownership),
	})
	return state
}

// reconcileFirewallRules manages Ruru-owned Windows Firewall rules via netsh advfirewall.
// Only creates/updates/deletes rules where RuruOwned=true. Never touches rules Ruru did not create.
func (e *Engine) reconcileFirewallRules(rules []FirewallRule, now time.Time, resOut *ReconcileResult) {
	// Get current Ruru-owned rules from the system
	currentRules, err := e.getCurrentFirewallRules()
	if err != nil {
		for _, rule := range rules {
			st := SettingStatus{
				Key:          "firewall.rule." + rule.ID,
				Area:         "firewall",
				Desired:      rule,
				ActualBefore: nil,
				ActualAfter:  nil,
				Drifted:      true,
				Error:        fmt.Sprintf("failed to read current firewall rules: %v", err),
				CheckedAt:    now,
			}
			resOut.Statuses = append(resOut.Statuses, st)
		}
		return
	}

	// Build map of desired rules by ID
	desiredByID := make(map[string]FirewallRule)
	for _, rule := range rules {
		if rule.RuruOwned {
			desiredByID[rule.ID] = rule
		}
	}

	// Check each desired rule
	for _, desired := range desiredByID {
		current, exists := currentRules[desired.ID]
		st := SettingStatus{
			Key:          "firewall.rule." + desired.ID,
			Area:         "firewall",
			Desired:      desired,
			ActualBefore: current,
			ActualAfter:  current,
			Drifted:      !exists || !rulesEqual(desired, current),
			CheckedAt:    now,
		}
		if !exists || !rulesEqual(desired, current) {
			if err := e.applyFirewallRule(desired); err != nil {
				st.Error = err.Error()
			} else {
				st.Repaired = true
				st.ActualAfter = desired
				resOut.Alerts = append(resOut.Alerts, DriftAlert{
					Key:       st.Key,
					Area:      "firewall",
					Action:    "drift_repaired",
					Desired:   desired,
					Observed:  current,
					Detail:    fmt.Sprintf("Restored firewall rule %s (%s)", desired.Name, desired.ID),
					Timestamp: now,
				})
			}
		}
		resOut.Statuses = append(resOut.Statuses, st)
	}

	// Remove Ruru-owned rules that are no longer desired
	for id, current := range currentRules {
		if _, desired := desiredByID[id]; !desired {
			if err := e.deleteFirewallRule(id); err != nil {
				st := SettingStatus{
					Key:          "firewall.rule." + id,
					Area:         "firewall",
					Desired:      nil,
					ActualBefore: current,
					ActualAfter:  current,
					Drifted:      true,
					Error:        fmt.Sprintf("failed to delete firewall rule: %v", err),
					CheckedAt:    now,
				}
				resOut.Statuses = append(resOut.Statuses, st)
			} else {
				st := SettingStatus{
					Key:          "firewall.rule." + id,
					Area:         "firewall",
					Desired:      nil,
					ActualBefore: current,
					ActualAfter:  nil,
					Drifted:      true,
					Repaired:     true,
					CheckedAt:    now,
				}
				resOut.Alerts = append(resOut.Alerts, DriftAlert{
					Key:       st.Key,
					Area:      "firewall",
					Action:    "drift_repaired",
					Desired:   nil,
					Observed:  current,
					Detail:    fmt.Sprintf("Removed obsolete firewall rule %s", id),
					Timestamp: now,
				})
				resOut.Statuses = append(resOut.Statuses, st)
			}
		}
	}
}

// rulesEqual compares two firewall rules for equality (excluding ID).
func rulesEqual(a, b FirewallRule) bool {
	return a.Profile == b.Profile &&
		a.Direction == b.Direction &&
		a.Action == b.Action &&
		a.Name == b.Name &&
		a.Description == b.Description &&
		a.LocalAddress == b.LocalAddress &&
		a.RemoteAddress == b.RemoteAddress &&
		a.Protocol == b.Protocol &&
		a.LocalPort == b.LocalPort &&
		a.RemotePort == b.RemotePort &&
		a.InterfaceTypes == b.InterfaceTypes &&
		a.Enabled == b.Enabled &&
		a.RuruOwned == b.RuruOwned
}

// reconcileFirewallRulesV2 manages Ruru-owned Windows Firewall rules with ownership detection.
func (e *Engine) reconcileFirewallRulesV2(rules []FirewallRule, now time.Time) []SettingStatusV2 {
	var statuses []SettingStatusV2
	currentRules, err := e.getCurrentFirewallRules()
	if err != nil {
		for _, rule := range rules {
			if rule.RuruOwned {
				statuses = append(statuses, SettingStatusV2{
					SettingStatus: SettingStatus{
						Key:          "firewall.rule." + rule.ID,
						Area:         "firewall",
						Desired:      rule,
						ActualBefore: nil,
						ActualAfter:  nil,
						Drifted:      true,
						Error:        fmt.Sprintf("failed to read current firewall rules: %v", err),
						CheckedAt:    now,
					},
					State: StateFailed,
				})
			}
		}
		return statuses
	}

	desiredByID := make(map[string]FirewallRule)
	for _, rule := range rules {
		if rule.RuruOwned {
			desiredByID[rule.ID] = rule
		}
	}

	for _, desired := range desiredByID {
		current, exists := currentRules[desired.ID]
		drifted := !exists || !rulesEqual(desired, current)

		var state SettingState
		if drifted {
			if err := e.applyFirewallRule(desired); err != nil {
				state = StateFailed
			} else {
				state = StateApplied
			}
		} else {
			state = StateApplied
		}

		statuses = append(statuses, SettingStatusV2{
			SettingStatus: SettingStatus{
				Key:          "firewall.rule." + desired.ID,
				Area:         "firewall",
				Desired:      desired,
				ActualBefore: current,
				ActualAfter:  current,
				Drifted:      drifted,
				CheckedAt:    now,
			},
			State: state,
		})
	}

	// Remove Ruru-owned rules that are no longer desired
	for id, current := range currentRules {
		if _, desired := desiredByID[id]; !desired {
			if err := e.deleteFirewallRule(id); err != nil {
				statuses = append(statuses, SettingStatusV2{
					SettingStatus: SettingStatus{
						Key:          "firewall.rule." + id,
						Area:         "firewall",
						Desired:      nil,
						ActualBefore: current,
						ActualAfter:  current,
						Drifted:      true,
						Error:        fmt.Sprintf("failed to delete firewall rule: %v", err),
						CheckedAt:    now,
					},
					State: StateFailed,
				})
			} else {
				statuses = append(statuses, SettingStatusV2{
					SettingStatus: SettingStatus{
						Key:          "firewall.rule." + id,
						Area:         "firewall",
						Desired:      nil,
						ActualBefore: current,
						ActualAfter:  nil,
						Drifted:      true,
						Repaired:     true,
						CheckedAt:    now,
					},
					State: StateApplied,
				})
			}
		}
	}

	return statuses
}

const windowsNetshPath = `C:\Windows\System32\netsh.exe`

// firewallRuleKeyPrefix is the prefix used to identify Ruru-owned firewall rules.
const firewallRuleKeyPrefix = "Ruru_"

// Agent-side validation limits matching server constants (internal/server/api/firewall.go).
const (
	firewallRuleNameMaxLen        = 256
	firewallRuleDescriptionMaxLen = 1000
	firewallRuleAddressMaxLen     = 256
	firewallRulePortMaxLen        = 64
	firewallRuleInterfaceMaxLen   = 64
)

// interfaceTypeMap maps console values to netsh expected values.
var interfaceTypeMap = map[string]string{
	"any":      "All",
	"lan":      "LAN",
	"wireless": "Wireless",
	"ras":      "RAS",
}

// sanitizeNetshArg validates and sanitizes a string field for use in netsh command arguments.
// netsh uses space as delimiter and key=value pairs; values with special chars can cause issues.
func sanitizeNetshArg(s, field string, maxLen int) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) > maxLen {
		return "", fmt.Errorf("%s exceeds max length %d", field, maxLen)
	}
	if strings.ContainsAny(s, "\"'`") {
		return "", fmt.Errorf("%s contains invalid characters", field)
	}
	return s, nil
}

// getCurrentFirewallRules reads all Ruru-owned firewall rules from the system using netsh.
func (e *Engine) getCurrentFirewallRules() (map[string]FirewallRule, error) {
	run := func(exe string, args ...string) ([]byte, error) {
		// #nosec G204 -- exe is windowsNetshPath constant, args are hardcoded netsh parameters.
		return exec.CommandContext(context.Background(), exe, args...).CombinedOutput()
	}

	// Query all rules with the Ruru_ prefix
	out, err := run(windowsNetshPath, "advfirewall", "firewall", "show", "rule", "name="+firewallRuleKeyPrefix+"*", "verbose")
	if err != nil {
		// If no rules found, netsh returns an error - treat as empty
		if strings.Contains(string(out), "No rules match") {
			return make(map[string]FirewallRule), nil
		}
		return nil, fmt.Errorf("netsh show rule failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	return parseFirewallRulesOutput(string(out)), nil
}

// parseFirewallRulesOutput parses the verbose netsh output into a map of FirewallRule by ID.
func parseFirewallRulesOutput(output string) map[string]FirewallRule {
	rules := make(map[string]FirewallRule)
	lines := strings.Split(output, "\n")
	var currentRule *FirewallRule
	var inRule bool

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Rule header: "Rule Name: Ruru_xxxxx"
		if strings.HasPrefix(line, "Rule Name:") {
			if currentRule != nil && inRule {
				rules[currentRule.ID] = *currentRule
			}
			name := strings.TrimPrefix(line, "Rule Name:")
			name = strings.TrimSpace(name)
			if strings.HasPrefix(name, firewallRuleKeyPrefix) {
				inRule = true
				id := strings.TrimPrefix(name, firewallRuleKeyPrefix)
				currentRule = &FirewallRule{
					ID:        id,
					Name:      name,
					RuruOwned: true,
				}
			} else {
				inRule = false
				currentRule = nil
			}
			continue
		}

		if !inRule || currentRule == nil {
			continue
		}

		// Parse rule properties
		switch {
		case strings.HasPrefix(line, "Enabled:"):
			val := strings.TrimSpace(strings.TrimPrefix(line, "Enabled:"))
			currentRule.Enabled = strings.EqualFold(val, "Yes")
		case strings.HasPrefix(line, "Direction:"):
			val := strings.TrimSpace(strings.TrimPrefix(line, "Direction:"))
			currentRule.Direction = strings.ToLower(val)
		case strings.HasPrefix(line, "Action:"):
			val := strings.TrimSpace(strings.TrimPrefix(line, "Action:"))
			currentRule.Action = strings.ToLower(val)
		case strings.HasPrefix(line, "Profile:"):
			val := strings.TrimSpace(strings.TrimPrefix(line, "Profile:"))
			// Profile can be "Domain, Private, Public" - take first
			profiles := strings.Split(val, ",")
			currentRule.Profile = strings.ToLower(strings.TrimSpace(profiles[0]))
		case strings.HasPrefix(line, "LocalIP:"):
			val := strings.TrimSpace(strings.TrimPrefix(line, "LocalIP:"))
			currentRule.LocalAddress = val
		case strings.HasPrefix(line, "RemoteIP:"):
			val := strings.TrimSpace(strings.TrimPrefix(line, "RemoteIP:"))
			currentRule.RemoteAddress = val
		case strings.HasPrefix(line, "Protocol:"):
			val := strings.TrimSpace(strings.TrimPrefix(line, "Protocol:"))
			currentRule.Protocol = strings.ToLower(val)
		case strings.HasPrefix(line, "LocalPort:"):
			val := strings.TrimSpace(strings.TrimPrefix(line, "LocalPort:"))
			currentRule.LocalPort = val
		case strings.HasPrefix(line, "RemotePort:"):
			val := strings.TrimSpace(strings.TrimPrefix(line, "RemotePort:"))
			currentRule.RemotePort = val
		case strings.HasPrefix(line, "InterfaceTypes:"):
			val := strings.TrimSpace(strings.TrimPrefix(line, "InterfaceTypes:"))
			currentRule.InterfaceTypes = strings.ToLower(val)
		case strings.HasPrefix(line, "Description:"):
			val := strings.TrimSpace(strings.TrimPrefix(line, "Description:"))
			currentRule.Description = val
		}
	}

	if currentRule != nil && inRule {
		rules[currentRule.ID] = *currentRule
	}

	return rules
}

// applyFirewallRule creates or updates a firewall rule using netsh advfirewall.
// Uses "set rule" for updates to avoid delete-then-add race condition.
func (e *Engine) applyFirewallRule(rule FirewallRule) error {
	run := func(exe string, args ...string) ([]byte, error) {
		// #nosec G204 -- exe is windowsNetshPath constant, args are validated firewall rule parameters.
		return exec.CommandContext(context.Background(), exe, args...).CombinedOutput()
	}

	if err := validateFirewallRule(rule); err != nil {
		return err
	}

	ruleName := firewallRuleKeyPrefix + rule.ID

	// Check if rule exists to decide between add and set.
	exists := ruleExists(run, ruleName)

	args := []string{
		"advfirewall", "firewall",
	}
	if exists {
		args = append(args, "set", "rule", "name="+ruleName, "new")
	} else {
		args = append(args, "add", "rule")
	}

	args = append(args,
		"name="+ruleName,
		"dir="+rule.Direction,
		"action="+rule.Action,
		"profile="+rule.Profile,
		"enable="+boolToYesNo(rule.Enabled),
	)

	if rule.Description != "" {
		args = append(args, "description="+rule.Description)
	}
	if rule.LocalAddress != "" && rule.LocalAddress != "Any" {
		args = append(args, "localip="+rule.LocalAddress)
	}
	if rule.RemoteAddress != "" && rule.RemoteAddress != "Any" {
		args = append(args, "remoteip="+rule.RemoteAddress)
	}
	if rule.Protocol != "" && rule.Protocol != "any" {
		args = append(args, "protocol="+rule.Protocol)
	}
	if rule.LocalPort != "" && rule.LocalPort != "Any" {
		args = append(args, "localport="+rule.LocalPort)
	}
	if rule.RemotePort != "" && rule.RemotePort != "Any" {
		args = append(args, "remoteport="+rule.RemotePort)
	}
	if rule.InterfaceTypes != "" && rule.InterfaceTypes != "any" {
		if mapped, ok := interfaceTypeMap[strings.ToLower(rule.InterfaceTypes)]; ok {
			args = append(args, "interfacetype="+mapped)
		}
	}

	_, err := run(windowsNetshPath, args...)
	if err != nil {
		return sanitizeNetshError(err)
	}
	return nil
}

// validateFirewallRule validates all fields of a firewall rule against agent-side limits.
func validateFirewallRule(rule FirewallRule) error {
	if rule.ID == "" {
		return errors.New("firewall rule ID is required")
	}
	if rule.Profile != "domain" && rule.Profile != "private" && rule.Profile != "public" {
		return errors.New("profile must be domain, private, or public")
	}
	if rule.Direction != "inbound" && rule.Direction != "outbound" {
		return errors.New("direction must be inbound or outbound")
	}
	if rule.Action != "allow" && rule.Action != "block" {
		return errors.New("action must be allow or block")
	}
	if _, err := sanitizeNetshArg(rule.Name, "name", firewallRuleNameMaxLen); err != nil {
		return err
	}
	if _, err := sanitizeNetshArg(rule.Description, "description", firewallRuleDescriptionMaxLen); err != nil {
		return err
	}
	if _, err := sanitizeNetshArg(rule.LocalAddress, "local_address", firewallRuleAddressMaxLen); err != nil {
		return err
	}
	if _, err := sanitizeNetshArg(rule.RemoteAddress, "remote_address", firewallRuleAddressMaxLen); err != nil {
		return err
	}
	if _, err := sanitizeNetshArg(rule.LocalPort, "local_port", firewallRulePortMaxLen); err != nil {
		return err
	}
	if _, err := sanitizeNetshArg(rule.RemotePort, "remote_port", firewallRulePortMaxLen); err != nil {
		return err
	}
	if rule.InterfaceTypes != "" {
		if _, err := sanitizeNetshArg(rule.InterfaceTypes, "interface_types", firewallRuleInterfaceMaxLen); err != nil {
			return err
		}
		// Validate interface type is known
		if _, ok := interfaceTypeMap[strings.ToLower(rule.InterfaceTypes)]; !ok && strings.ToLower(rule.InterfaceTypes) != "any" {
			return errors.New("interface_types must be any, lan, wireless, or ras")
		}
	}
	if rule.Protocol != "" && rule.Protocol != "any" && rule.Protocol != "tcp" && rule.Protocol != "udp" && rule.Protocol != "icmpv4" && rule.Protocol != "icmpv6" {
		return errors.New("protocol must be tcp, udp, any, icmpv4, or icmpv6")
	}
	return nil
}

// ruleExists checks if a firewall rule with the given name exists.
func ruleExists(run func(string, ...string) ([]byte, error), name string) bool {
	out, err := run(windowsNetshPath, "advfirewall", "firewall", "show", "rule", "name="+name)
	if err != nil {
		return false
	}
	return !strings.Contains(string(out), "No rules match")
}

// sanitizeNetshError removes internal details from netsh error messages.
func sanitizeNetshError(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	// Remove file paths, IPs, and internal command details
	_ = strings.ReplaceAll(msg, windowsNetshPath, "netsh")
	// Generic message for any netsh failure
	return fmt.Errorf("netsh operation failed")
}

// deleteFirewallRule deletes a Ruru-owned firewall rule by ID.
func (e *Engine) deleteFirewallRule(id string) error {
	run := func(exe string, args ...string) ([]byte, error) {
		// #nosec G204 -- exe is windowsNetshPath constant, args are hardcoded netsh parameters.
		return exec.CommandContext(context.Background(), exe, args...).CombinedOutput()
	}
	_, err := run(windowsNetshPath, "advfirewall", "firewall", "delete", "rule", "name="+firewallRuleKeyPrefix+id)
	if err != nil {
		return sanitizeNetshError(err)
	}
	return nil
}

func boolToYesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

func (e *Engine) reconcileASR(asr ASRSettings, now time.Time) []SettingStatusV2 {
	var statuses []SettingStatusV2
	for guid, desiredState := range asr {
		currentState, ownership := ReadASRRule(e.Store, guid)
		drifted := currentState != desiredState
		actualAfter := currentState

		var state SettingState
		if ownership.OwnedByGP || ownership.OwnedByIntune {
			if ownership.OwnedByGP {
				state = StateManagedByGroupPolicy
			} else {
				state = StateManagedByIntune
			}
		} else if drifted {
			// Try to apply
			if err := WriteASRRule(e.Store, guid, desiredState); err != nil {
				state = StateFailed
			} else {
				state = StateApplied
				// Re-read to get actual value after write
				if newState, _ := ReadASRRule(e.Store, guid); newState != currentState {
					actualAfter = newState
				} else {
					actualAfter = desiredState
				}
			}
		} else {
			state = StateApplied
			actualAfter = currentState
		}

		statuses = append(statuses, SettingStatusV2{
			SettingStatus: SettingStatus{
				Key:          "asr." + guid,
				Area:         "asr",
				Desired:      desiredState,
				ActualBefore: currentState,
				ActualAfter:  actualAfter,
				Drifted:      drifted,
				CheckedAt:    now,
			},
			State:              state,
			OwnedByGP:          ownership.OwnedByGP,
			OwnedByIntune:      ownership.OwnedByIntune,
			EffectiveValue:     ownership.EffectiveValue,
			NotEffectiveReason: e.notEffectiveReason(state, ownership),
		})
	}
	return statuses
}

func (e *Engine) reconcileControlledFolderAccess(desired ControlledFolderAccessState, tamperProtected bool, now time.Time) []SettingStatusV2 {
	currentState, ownership := ReadControlledFolderAccess(e.Store)
	drifted := currentState != desired
	actualAfter := currentState

	var state SettingState
	if ownership.OwnedByGP || ownership.OwnedByIntune {
		if ownership.OwnedByGP {
			state = StateManagedByGroupPolicy
		} else {
			state = StateManagedByIntune
		}
	} else if drifted {
		if tamperProtected {
			state = StateBlockedByTamperProtection
		} else {
			if err := WriteControlledFolderAccess(e.Store, desired); err != nil {
				state = StateFailed
			} else {
				state = StateApplied
				// Re-read to get actual value after write
				if newState, _ := ReadControlledFolderAccess(e.Store); newState != currentState {
					actualAfter = newState
				} else {
					actualAfter = desired
				}
			}
		}
	} else {
		state = StateApplied
		actualAfter = currentState
	}

	return []SettingStatusV2{{
		SettingStatus: SettingStatus{
			Key:          "defender.controlled_folder_access",
			Area:         "defender",
			Desired:      desired,
			ActualBefore: currentState,
			ActualAfter:  actualAfter,
			Drifted:      drifted,
			CheckedAt:    now,
		},
		State:              state,
		OwnedByGP:          ownership.OwnedByGP,
		OwnedByIntune:      ownership.OwnedByIntune,
		EffectiveValue:     ownership.EffectiveValue,
		NotEffectiveReason: e.notEffectiveReason(state, ownership),
	}}
}

func (e *Engine) reconcileCloudBlockLevelV2(desired CloudBlockLevel, tamperProtected bool, ownership OwnershipInfo, now time.Time, statuses *[]SettingStatusV2) SettingState {
	currentLevel, _ := ReadCloudBlockLevel(e.Store)
	drifted := currentLevel != desired
	actualAfter := currentLevel

	var state SettingState
	if ownership.OwnedByGP || ownership.OwnedByIntune {
		if ownership.OwnedByGP {
			state = StateManagedByGroupPolicy
		} else {
			state = StateManagedByIntune
		}
	} else if drifted {
		if tamperProtected {
			state = StateBlockedByTamperProtection
		} else {
			if err := WriteCloudBlockLevel(e.Store, desired); err != nil {
				state = StateFailed
			} else {
				state = StateApplied
				// Re-read to get actual value after write
				if newLevel, _ := ReadCloudBlockLevel(e.Store); newLevel != currentLevel {
					actualAfter = newLevel
				} else {
					actualAfter = desired
				}
			}
		}
	} else {
		state = StateApplied
		actualAfter = currentLevel
	}

	*statuses = append(*statuses, SettingStatusV2{
		SettingStatus: SettingStatus{
			Key:          "defender.cloud_block_level",
			Area:         "defender",
			Desired:      desired,
			ActualBefore: currentLevel,
			ActualAfter:  actualAfter,
			Drifted:      drifted,
			CheckedAt:    now,
		},
		State:              state,
		OwnedByGP:          ownership.OwnedByGP,
		OwnedByIntune:      ownership.OwnedByIntune,
		EffectiveValue:     ownership.EffectiveValue,
		NotEffectiveReason: e.notEffectiveReason(state, ownership),
	})
	return state
}

// reconcileCloudProtectionV2 configures MAPS membership level (0=off, 1=basic, 2=advanced).
func (e *Engine) reconcileCloudProtectionV2(want CloudProtectionLevel, tamperBlocked bool, ownership OwnershipInfo, now time.Time, statuses *[]SettingStatusV2) SettingState {
	var wantVal uint32
	switch want {
	case CloudProtectionOff:
		wantVal = 0
	case CloudProtectionBasic:
		wantVal = 1
	case CloudProtectionAdvanced:
		wantVal = 2
	default:
		wantVal = 0
	}

	cur, found, _ := e.Store.ReadDWORD(regDefenderSpynetPath, "SpynetReporting")
	actualVal := uint32(0)
	if found {
		actualVal = cur
	}
	drifted := actualVal != wantVal
	actualAfter := actualVal

	var state SettingState
	if ownership.OwnedByGP || ownership.OwnedByIntune {
		if ownership.OwnedByGP {
			state = StateManagedByGroupPolicy
		} else {
			state = StateManagedByIntune
		}
	} else if drifted {
		if tamperBlocked {
			state = StateBlockedByTamperProtection
		} else {
			if wErr := e.Store.WriteDWORD(regDefenderSpynetPath, "SpynetReporting", wantVal); wErr != nil {
				state = StateFailed
			} else {
				state = StateApplied
				if cur2, found2, err := e.Store.ReadDWORD(regDefenderSpynetPath, "SpynetReporting"); err == nil && found2 {
					actualAfter = cur2
				} else {
					actualAfter = wantVal
				}
			}
		}
	} else {
		state = StateApplied
		actualAfter = actualVal
	}

	*statuses = append(*statuses, SettingStatusV2{
		SettingStatus: SettingStatus{
			Key:          "defender.cloud_protection",
			Area:         "defender",
			Desired:      want,
			ActualBefore: actualVal,
			ActualAfter:  actualAfter,
			Drifted:      drifted,
			CheckedAt:    now,
		},
		State:              state,
		OwnedByGP:          ownership.OwnedByGP,
		OwnedByIntune:      ownership.OwnedByIntune,
		EffectiveValue:     ownership.EffectiveValue,
		NotEffectiveReason: e.notEffectiveReason(state, ownership),
	})
	return state
}

// reconcileSampleSubmissionV2 configures automatic sample submission (0=safe, 1=always, 2=never).
func (e *Engine) reconcileSampleSubmissionV2(want SampleSubmissionLevel, tamperBlocked bool, ownership OwnershipInfo, now time.Time, statuses *[]SettingStatusV2) SettingState {
	var wantVal uint32
	switch want {
	case SampleSubmissionSafe:
		wantVal = 0
	case SampleSubmissionAlways:
		wantVal = 1
	case SampleSubmissionNever:
		wantVal = 2
	default:
		wantVal = 0
	}

	cur, found, _ := e.Store.ReadDWORD(regDefenderSpynetPath, "SubmitSamplesConsent")
	actualVal := uint32(0)
	if found {
		actualVal = cur
	}
	drifted := actualVal != wantVal
	actualAfter := actualVal

	var state SettingState
	if ownership.OwnedByGP || ownership.OwnedByIntune {
		if ownership.OwnedByGP {
			state = StateManagedByGroupPolicy
		} else {
			state = StateManagedByIntune
		}
	} else if drifted {
		if tamperBlocked {
			state = StateBlockedByTamperProtection
		} else {
			if wErr := e.Store.WriteDWORD(regDefenderSpynetPath, "SubmitSamplesConsent", wantVal); wErr != nil {
				state = StateFailed
			} else {
				state = StateApplied
				if cur2, found2, err := e.Store.ReadDWORD(regDefenderSpynetPath, "SubmitSamplesConsent"); err == nil && found2 {
					actualAfter = cur2
				} else {
					actualAfter = wantVal
				}
			}
		}
	} else {
		state = StateApplied
		actualAfter = actualVal
	}

	*statuses = append(*statuses, SettingStatusV2{
		SettingStatus: SettingStatus{
			Key:          "defender.automatic_sample_submission",
			Area:         "defender",
			Desired:      want,
			ActualBefore: actualVal,
			ActualAfter:  actualAfter,
			Drifted:      drifted,
			CheckedAt:    now,
		},
		State:              state,
		OwnedByGP:          ownership.OwnedByGP,
		OwnedByIntune:      ownership.OwnedByIntune,
		EffectiveValue:     ownership.EffectiveValue,
		NotEffectiveReason: e.notEffectiveReason(state, ownership),
	})
	return state
}

func (e *Engine) reconcileBoolDWORDV2(key, area, path, name string, want bool, trueVal, falseVal uint32, tamperBlocked bool, ownership OwnershipInfo, now time.Time, statuses *[]SettingStatusV2) SettingState {
	cur, found, _ := e.Store.ReadDWORD(path, name)
	actual := found && cur == trueVal
	drifted := actual != want
	actualAfter := actual

	var state SettingState
	if ownership.OwnedByGP || ownership.OwnedByIntune {
		if ownership.OwnedByGP {
			state = StateManagedByGroupPolicy
		} else {
			state = StateManagedByIntune
		}
	} else if drifted {
		if tamperBlocked {
			state = StateBlockedByTamperProtection
		} else {
			val := falseVal
			if want {
				val = trueVal
			}
			if wErr := e.Store.WriteDWORD(path, name, val); wErr != nil {
				state = StateFailed
			} else {
				state = StateApplied
				// Re-read to get actual value after write
				if cur2, found2, err := e.Store.ReadDWORD(path, name); err == nil && found2 {
					actualAfter = cur2 == trueVal
				} else {
					actualAfter = want
				}
			}
		}
	} else {
		state = StateApplied
		actualAfter = actual
	}

	*statuses = append(*statuses, SettingStatusV2{
		SettingStatus: SettingStatus{
			Key:          key,
			Area:         area,
			Desired:      want,
			ActualBefore: actual,
			ActualAfter:  actualAfter,
			Drifted:      drifted,
			CheckedAt:    now,
		},
		State:              state,
		OwnedByGP:          ownership.OwnedByGP,
		OwnedByIntune:      ownership.OwnedByIntune,
		EffectiveValue:     ownership.EffectiveValue,
		NotEffectiveReason: e.notEffectiveReason(state, ownership),
	})
	return state
}

// reconcileScheduledScan configures Windows Defender scheduled scans via Task Scheduler.
// Uses the Schedule.Service COM interface to create/update the scan task.
func (e *Engine) reconcileScheduledScan(want *ScanSchedule, ownership OwnershipInfo, now time.Time, statuses *[]SettingStatusV2) SettingState {
	var state SettingState
	if ownership.OwnedByGP || ownership.OwnedByIntune {
		if ownership.OwnedByGP {
			state = StateManagedByGroupPolicy
		} else {
			state = StateManagedByIntune
		}
	} else {
		if err := e.applyScheduledScan(want); err != nil {
			state = StateFailed
		} else {
			state = StateApplied
		}
	}

	*statuses = append(*statuses, SettingStatusV2{
		SettingStatus: SettingStatus{
			Key:          "defender.scheduled_scan",
			Area:         "defender",
			Desired:      want,
			ActualBefore: nil,
			ActualAfter:  want,
			Drifted:      state != StateApplied,
			CheckedAt:    now,
		},
		State:              state,
		OwnedByGP:          ownership.OwnedByGP,
		OwnedByIntune:      ownership.OwnedByIntune,
		EffectiveValue:     ownership.EffectiveValue,
		NotEffectiveReason: e.notEffectiveReason(state, ownership),
	})
	return state
}

// applyScheduledScan creates or updates the Windows Defender scheduled scan task.
func (e *Engine) applyScheduledScan(want *ScanSchedule) error {
	// We write the registry values that Defender reads
	scanPath := `SOFTWARE\Policies\Microsoft\Windows Defender\Scan`
	var scheduleDay uint32
	switch want.Frequency {
	case "daily":
		scheduleDay = 8 // Every day
	case "weekly":
		if want.DayOfWeek != nil && *want.DayOfWeek >= 0 && *want.DayOfWeek <= 6 {
			scheduleDay = uint32(*want.DayOfWeek)
		} else {
			scheduleDay = 0 // Default to Sunday
		}
	default:
		scheduleDay = 8
	}
	// Parse time HH:MM with validation
	var scheduleTime uint32
	if want.Time != "" {
		var h, m int
		if n, _ := fmt.Sscanf(want.Time, "%d:%d", &h, &m); n == 2 {
			if h >= 0 && h <= 23 && m >= 0 && m <= 59 {
				scheduleTime = uint32(h*60 + m)
			} else {
				return fmt.Errorf("invalid scheduled scan time %q: hour must be 0-23, minute must be 0-59", want.Time)
			}
		} else {
			return fmt.Errorf("invalid scheduled scan time format %q: expected HH:MM", want.Time)
		}
	}
	if err := e.Store.WriteDWORD(scanPath, "ScanScheduleDay", scheduleDay); err != nil {
		return err
	}
	if err := e.Store.WriteDWORD(scanPath, "ScanScheduleTime", scheduleTime); err != nil {
		return err
	}
	// Scan type: 1=quick, 2=full
	scanType := uint32(1)
	switch want.Type {
	case "quick":
		scanType = 1
	case "full":
		scanType = 2
	case "":
		scanType = 1 // default to quick
	default:
		return fmt.Errorf("invalid scan type %q: must be 'quick' or 'full'", want.Type)
	}
	return e.Store.WriteDWORD(scanPath, "ScanParameters", scanType)
}

// reconcileSignatureUpdateInterval configures the Defender signature update interval.
func (e *Engine) reconcileSignatureUpdateInterval(wantHours int, ownership OwnershipInfo, now time.Time, statuses *[]SettingStatusV2) SettingState {
	var state SettingState
	if ownership.OwnedByGP || ownership.OwnedByIntune {
		if ownership.OwnedByGP {
			state = StateManagedByGroupPolicy
		} else {
			state = StateManagedByIntune
		}
	} else {
		if err := e.applySignatureUpdateInterval(wantHours); err != nil {
			state = StateFailed
		} else {
			state = StateApplied
		}
	}

	*statuses = append(*statuses, SettingStatusV2{
		SettingStatus: SettingStatus{
			Key:          "defender.signature_update_interval",
			Area:         "defender",
			Desired:      wantHours,
			ActualBefore: nil,
			ActualAfter:  wantHours,
			Drifted:      state != StateApplied,
			CheckedAt:    now,
		},
		State:              state,
		OwnedByGP:          ownership.OwnedByGP,
		OwnedByIntune:      ownership.OwnedByIntune,
		EffectiveValue:     ownership.EffectiveValue,
		NotEffectiveReason: e.notEffectiveReason(state, ownership),
	})
	return state
}

// applySignatureUpdateInterval sets the signature update interval in hours.
func (e *Engine) applySignatureUpdateInterval(hours int) error {
	if hours < 0 || hours > 24 {
		return fmt.Errorf("signature update interval must be 0-24 hours, got %d", hours)
	}
	updatePath := `SOFTWARE\Policies\Microsoft\Windows Defender\Signature Updates`
	// SignatureUpdateInterval is in hours (0 = default, 1-24)
	return e.Store.WriteDWORD(updatePath, "SignatureUpdateInterval", uint32(hours))
}

// reconcileExclusions applies Defender exclusions with agent-side floor and expiry.
func (e *Engine) reconcileExclusions(want ExclusionConfig, ownership OwnershipInfo, now time.Time, statuses *[]SettingStatusV2) SettingState {
	var state SettingState
	if ownership.OwnedByGP || ownership.OwnedByIntune {
		if ownership.OwnedByGP {
			state = StateManagedByGroupPolicy
		} else {
			state = StateManagedByIntune
		}
	} else {
		if err := e.applyExclusions(want, now); err != nil {
			state = StateFailed
		} else {
			state = StateApplied
		}
	}

	*statuses = append(*statuses, SettingStatusV2{
		SettingStatus: SettingStatus{
			Key:          "defender.exclusions",
			Area:         "defender",
			Desired:      want,
			ActualBefore: nil,
			ActualAfter:  want,
			Drifted:      state != StateApplied,
			CheckedAt:    now,
		},
		State:              state,
		OwnedByGP:          ownership.OwnedByGP,
		OwnedByIntune:      ownership.OwnedByIntune,
		EffectiveValue:     ownership.EffectiveValue,
		NotEffectiveReason: e.notEffectiveReason(state, ownership),
	})
	return state
}

// applyExclusions writes Defender exclusions to registry, enforcing agent-side floor and removing expired entries.
func (e *Engine) applyExclusions(want ExclusionConfig, now time.Time) error {
	exclPath := `SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions`

	// Process paths
	if err := e.writeExclusionList(exclPath, "Paths", want.Paths, now); err != nil {
		return err
	}
	// Process extensions
	if err := e.writeExclusionList(exclPath, "Extensions", want.Extensions, now); err != nil {
		return err
	}
	// Process processes
	if err := e.writeExclusionList(exclPath, "Processes", want.Processes, now); err != nil {
		return err
	}
	return nil
}

// writeExclusionList writes a list of exclusions to the registry, skipping expired and floor-violating entries.
// It also cleans up any existing values beyond the new count to prevent stale exclusions.
func (e *Engine) writeExclusionList(basePath, subKey string, entries []ExclusionEntry, now time.Time) error {
	path := basePath + `\` + subKey

	// Read existing values to know which ones to clean up
	existing, err := e.Store.ReadStrings(path)
	if err != nil {
		return err
	}

	index := 1
	for _, entry := range entries {
		// Skip expired exclusions (agent-side offline expiry)
		if !entry.ExpiresAt.IsZero() && now.After(entry.ExpiresAt) {
			continue
		}
		// Skip floor-violating exclusions
		if IsDangerousExclusion(entry.Value) {
			continue
		}
		// For processes, require full path
		if subKey == "Processes" && !isFullPath(entry.Value) {
			continue
		}
		// Validate path length (MAX_PATH = 260, registry limit = 32767)
		if len(entry.Value) > 32767 {
			continue
		}
		// Validate reason length (if ever persisted to registry)
		if len(entry.Reason) > MaxExclusionReasonLength {
			continue
		}
		valName := fmt.Sprintf("%d", index)
		if err := e.Store.WriteString(path, valName, entry.Value); err != nil {
			return err
		}
		index++
	}

	// Clean up any remaining values beyond the written count
	writtenCount := index - 1
	for i := writtenCount + 1; i <= len(existing); i++ {
		valName := fmt.Sprintf("%d", i)
		if err := e.Store.DeleteValue(path, valName); err != nil {
			return err
		}
	}

	return nil
}

// isFullPath checks if a string is an absolute path (Windows).
// Accepts environment variable paths like %windir%\system32\notepad.exe.
func isFullPath(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 3 {
		return false
	}
	// Check for environment variable prefix (%VAR%\...)
	if strings.HasPrefix(s, `%`) {
		// Find closing %
		end := strings.Index(s[1:], `%`)
		if end > 0 {
			// Has %VAR% prefix, check if followed by path separator
			afterVar := s[end+2:]
			if strings.HasPrefix(afterVar, `\`) || strings.HasPrefix(afterVar, `/`) {
				return true
			}
			// Just %VAR% alone is also valid for process exclusions
			if afterVar == "" {
				return true
			}
		}
	}
	// Check for drive letter path (C:\...)
	if s[1] == ':' && (s[2] == '\\' || s[2] == '/') {
		return true
	}
	// Check for UNC path (\\server\share)
	if strings.HasPrefix(s, `\\`) {
		return true
	}
	return false
}

// reconcileAgentSettings reports agent UI and update settings (informational only).
// Only includes settings that are explicitly set (non-nil pointers).
func (e *Engine) reconcileAgentSettings(want AgentSettings, now time.Time) []SettingStatusV2 {
	var statuses []SettingStatusV2

	// Tray visibility
	if want.TrayVisible != nil {
		statuses = append(statuses, SettingStatusV2{
			SettingStatus: SettingStatus{
				Key:          "agent.tray_visible",
				Area:         "agent",
				Desired:      *want.TrayVisible,
				ActualBefore: nil,
				ActualAfter:  *want.TrayVisible,
				Drifted:      false,
				CheckedAt:    now,
			},
			State:         StateApplied,
			OwnedByGP:     false,
			OwnedByIntune: false,
		})
	}

	// Scan permissions
	if want.ScanPermissions != nil {
		statuses = append(statuses, SettingStatusV2{
			SettingStatus: SettingStatus{
				Key:          "agent.scan_permissions",
				Area:         "agent",
				Desired:      *want.ScanPermissions,
				ActualBefore: nil,
				ActualAfter:  *want.ScanPermissions,
				Drifted:      false,
				CheckedAt:    now,
			},
			State:         StateApplied,
			OwnedByGP:     false,
			OwnedByIntune: false,
		})
	}

	// Update channel
	if want.UpdateChannel != nil {
		statuses = append(statuses, SettingStatusV2{
			SettingStatus: SettingStatus{
				Key:          "agent.update_channel",
				Area:         "agent",
				Desired:      *want.UpdateChannel,
				ActualBefore: nil,
				ActualAfter:  *want.UpdateChannel,
				Drifted:      false,
				CheckedAt:    now,
			},
			State:         StateApplied,
			OwnedByGP:     false,
			OwnedByIntune: false,
		})
	}

	return statuses
}

func (e *Engine) determineState(key, area string, desired, actual bool, ownership OwnershipInfo, tamperProtected bool, err error) SettingState {
	if ownership.OwnedByGP || ownership.OwnedByIntune {
		if ownership.OwnedByGP {
			return StateManagedByGroupPolicy
		}
		return StateManagedByIntune
	}
	if desired != actual {
		if tamperProtected {
			return StateBlockedByTamperProtection
		}
		if err != nil {
			return StateFailed
		}
		return StatePending // Will be repaired
	}
	return StateApplied
}

func (e *Engine) notEffectiveReason(state SettingState, ownership OwnershipInfo) string {
	switch state {
	case StateManagedByGroupPolicy:
		return "Managed by Group Policy"
	case StateManagedByIntune:
		return "Managed by Intune"
	case StateBlockedByTamperProtection:
		return "Blocked by Tamper Protection"
	case StateNotEffective:
		return "Prerequisite not met"
	case StateFailed:
		return "Failed to apply"
	default:
		return ""
	}
}

func (e *Engine) reconcileBoolDWORD(key, area, path, name string, want bool, trueVal, falseVal uint32, tamperBlocked bool, now time.Time, resOut *ReconcileResult) {
	cur, found, err := e.Store.ReadDWORD(path, name)
	actual := found && cur == trueVal
	st := SettingStatus{
		Key:          key,
		Area:         area,
		Desired:      want,
		ActualBefore: actual,
		ActualAfter:  actual,
		Drifted:      actual != want,
		CheckedAt:    now,
	}
	if err != nil {
		st.Error = err.Error()
		resOut.Statuses = append(resOut.Statuses, st)
		return
	}
	if st.Drifted {
		if tamperBlocked {
			st.TamperBlocked = true
			resOut.Alerts = append(resOut.Alerts, DriftAlert{
				Key:       key,
				Area:      area,
				Action:    "drift_blocked",
				Desired:   want,
				Observed:  actual,
				Detail:    "Tamper Protection is on; protected Defender setting cannot be changed externally",
				Timestamp: now,
			})
		} else {
			val := falseVal
			if want {
				val = trueVal
			}
			if wErr := e.Store.WriteDWORD(path, name, val); wErr != nil {
				st.Error = wErr.Error()
			} else {
				st.Repaired = true
				st.ActualAfter = want
				resOut.Alerts = append(resOut.Alerts, DriftAlert{
					Key:       key,
					Area:      area,
					Action:    "drift_repaired",
					Desired:   want,
					Observed:  actual,
					Detail:    fmt.Sprintf("Restored %s from %v to %v", key, actual, want),
					Timestamp: now,
				})
			}
		}
	}
	resOut.Statuses = append(resOut.Statuses, st)
}

// ReconcileV2 performs the same reconciliation as Reconcile but returns
// detailed SettingStatusV2 with per-setting states and ownership information.
func (e *Engine) ReconcileV2(ctx context.Context, policy DesiredPolicyV2) ([]SettingStatusV2, []DriftAlert, bool, []USBEnforcementEvent, error) {
	nowFn := e.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	// Enforce weakening floor on full V2 policy (covers all V2 settings)
	_, violations, expired := EnforceWeakeningFloorV2(policy, e.DeviceID, e.ApprovalManifest, e.ApprovalRP, now)

	var statuses []SettingStatusV2
	var alerts []DriftAlert

	for _, v := range violations {
		act := "floor_refused"
		if expired {
			act = "override_expired"
		}
		alerts = append(alerts, DriftAlert{
			Key:       v.Key,
			Area:      v.Area,
			Action:    act,
			Detail:    v.Detail,
			Timestamp: now,
		})
	}

	// Read Tamper Protection state
	var defStatus shield.DefenderStatus
	var hasDefStatus bool
	if e.Defender != nil {
		if st, err := e.Defender.ReadStatus(ctx); err == nil {
			defStatus = st
			hasDefStatus = true
		}
	}
	tamperProtected := hasDefStatus && defStatus.IsTamperProtected

	// Reconcile each setting with ownership detection
	if policy.Defender.Managed {
		statuses = append(statuses, e.reconcileDefenderV2(policy.Defender, defStatus, hasDefStatus, tamperProtected, now)...)
	}
	if policy.Firewall.Managed {
		statuses = append(statuses, e.reconcileFirewallV2(policy.Firewall, now)...)
	}
	if len(policy.ASR) > 0 {
		statuses = append(statuses, e.reconcileASR(policy.ASR, now)...)
	}
	if policy.Defender.ControlledFolderAccess != "" {
		statuses = append(statuses, e.reconcileControlledFolderAccess(policy.Defender.ControlledFolderAccess, tamperProtected, now)...)
	}
	// CloudBlockLevel is handled inside reconcileDefenderV2
	// Exclusions with agent-side floor and offline expiry
	// Always reconcile when Defender is managed to allow clearing exclusions with empty arrays
	if policy.Defender.Managed {
		ownership := CheckOwnership(e.Store, "defender", "defender.exclusions")
		e.reconcileExclusions(policy.Exclusions, ownership, now, &statuses)
	}
	// Agent settings (informational only - reported but not enforced)
	// Check if any agent setting is explicitly set (non-nil pointer)
	agentHasSettings := policy.Agent.TrayVisible != nil || policy.Agent.ScanPermissions != nil || policy.Agent.UpdateChannel != nil
	if agentHasSettings {
		statuses = append(statuses, e.reconcileAgentSettings(policy.Agent, now)...)
	}
	// USB device control
	var usbEvents []USBEnforcementEvent
	if policy.USB.Managed {
		var events []USBEnforcementEvent
		var driftAlert *DriftAlert
		statuses, events, driftAlert = e.reconcileUSBV2(policy.USB, now)
		usbEvents = append(usbEvents, events...)
		if driftAlert != nil {
			alerts = append(alerts, *driftAlert)
		}
	}

	// Application control (audit only in this release)
	if policy.AppControl.Managed {
		statuses = append(statuses, e.reconcileAppControlV2(policy.AppControl, now)...)
	}

	// Vault browser extension deployment
	if policy.Vault.Managed {
		statuses = append(statuses, e.reconcileVaultExtension(policy.Vault, now)...)
	}

	return statuses, alerts, expired, usbEvents, nil
}

// reconcileUSBV2 manages removable storage and WPD class restrictions through
// DeviceInstall\Restrictions and RemovableStorageDevices with ownership detection.
func (e *Engine) reconcileUSBV2(want USBSettings, now time.Time) ([]SettingStatusV2, []USBEnforcementEvent, *DriftAlert) {
	// Check for active USB exceptions that override the policy mode
	effectiveMode := want.Mode
	var activeException *USBException
	if want.Managed {
		for _, ex := range e.USBExceptions {
			if exExpiresAt, err := time.Parse(time.RFC3339, ex.ExpiresAt); err == nil {
				if now.Before(exExpiresAt) {
					effectiveMode = ex.Mode
					activeException = &ex
					break
				}
			}
		}
	}

	actual := e.readUSBMode()
	ownership := CheckOwnership(e.Store, "usb", "usb.mode")
	drifted := actual != effectiveMode

	var state SettingState
	var enforcementEvents []USBEnforcementEvent
	if ownership.OwnedByGP || ownership.OwnedByIntune {
		if ownership.OwnedByGP {
			state = StateManagedByGroupPolicy
		} else {
			state = StateManagedByIntune
		}
	} else if drifted {
		var err error
		switch effectiveMode {
		case "block":
			err = e.applyUSBBlock()
			if err == nil {
				exceptionID := ""
				exceptionMode := ""
				if activeException != nil {
					exceptionID = activeException.ID
					if len(exceptionID) > 64 {
						exceptionID = exceptionID[:64]
					}
					exceptionMode = activeException.Mode
					if len(exceptionMode) > 16 {
						exceptionMode = exceptionMode[:16]
					}
				}
				enforcementEvents = append(enforcementEvents, USBEnforcementEvent{
					Action:        "blocked",
					Mode:          "block",
					Detail:        "USB removable storage access blocked by policy",
					Timestamp:     now,
					ExceptionID:   exceptionID,
					ExceptionMode: exceptionMode,
				})
			}
		case "read_only":
			err = e.applyUSBReadOnly()
			if err == nil {
				exceptionID := ""
				exceptionMode := ""
				if activeException != nil {
					exceptionID = activeException.ID
					if len(exceptionID) > 64 {
						exceptionID = exceptionID[:64]
					}
					exceptionMode = activeException.Mode
					if len(exceptionMode) > 16 {
						exceptionMode = exceptionMode[:16]
					}
				}
				enforcementEvents = append(enforcementEvents, USBEnforcementEvent{
					Action:        "restricted",
					Mode:          "read_only",
					Detail:        "USB removable storage restricted to read-only by policy",
					Timestamp:     now,
					ExceptionID:   exceptionID,
					ExceptionMode: exceptionMode,
				})
			}
		case "allow":
			err = e.applyUSBAllow()
		default:
			err = fmt.Errorf("unsupported USB mode %q", effectiveMode)
		}
		if err != nil {
			state = StateFailed
		} else {
			state = StateApplied
		}
	} else {
		state = StateApplied
	}

	status := SettingStatusV2{
		SettingStatus: SettingStatus{
			Key:          "usb.mode",
			Area:         "usb",
			Desired:      want.Mode,
			ActualBefore: actual,
			ActualAfter:  actual,
			Drifted:      drifted,
			CheckedAt:    now,
		},
		State:              state,
		OwnedByGP:          ownership.OwnedByGP,
		OwnedByIntune:      ownership.OwnedByIntune,
		EffectiveValue:     ownership.EffectiveValue,
		NotEffectiveReason: e.notEffectiveReason(state, ownership),
	}

	if activeException != nil {
		status.NotEffectiveReason = "Overridden by time-limited USB exception (mode: " + effectiveMode + ")"
		status.EffectiveValue = effectiveMode
	}

	var driftAlert *DriftAlert
	if drifted && state == StateApplied {
		status.ActualAfter = effectiveMode
		status.Repaired = true
		driftAlert = &DriftAlert{
			Key:       "usb.mode",
			Area:      "usb",
			Action:    "drift_repaired",
			Desired:   want.Mode,
			Observed:  actual,
			Detail:    fmt.Sprintf("Restored USB DeviceInstall/RemovableStorage policy from %s to %s", actual, effectiveMode),
			Timestamp: now,
		}
	}

	return []SettingStatusV2{status}, enforcementEvents, driftAlert
}

// reconcileAppControl manages WDAC supplemental policies for application control.
func (e *Engine) reconcileAppControl(want AppControlSettings, now time.Time, resOut *ReconcileResult) {
	if !want.Managed {
		return
	}

	// Hard clamp: enforce mode is not accepted in this release.
	// Only audit mode is allowed; enforce is rejected and reported as refused.
	if want.Mode == AppControlEnforce {
		st := SettingStatus{
			Key:          "app_control.mode",
			Area:         "app_control",
			Desired:      want.Mode,
			ActualBefore: want.Mode,
			ActualAfter:  AppControlAudit,
			Drifted:      true,
			Error:        "application control enforce mode is not supported in this release; only audit mode is accepted",
			FloorClamped: true,
			CheckedAt:    now,
		}
		resOut.Statuses = append(resOut.Statuses, st)
		resOut.Alerts = append(resOut.Alerts, DriftAlert{
			Key:       "app_control.mode",
			Area:      "app_control",
			Action:    "floor_refused",
			Desired:   want.Mode,
			Observed:  AppControlAudit,
			Detail:    "Application control enforce mode rejected; clamped to audit mode",
			Timestamp: now,
		})
		return
	}

	// Build WDAC policy
	builder := guard.NewWDACPolicyBuilder()

	// Add allow list entries
	for _, entry := range want.AllowList {
		allowEntry := guard.AllowListEntry{
			Type:         guard.AllowListType(entry.Type),
			Value:        entry.Value,
			FriendlyName: entry.FriendlyName,
		}
		if err := builder.AddAllow(allowEntry); err != nil {
			st := SettingStatus{
				Key:          "app_control.allow_list." + entry.Type + "." + entry.Value,
				Area:         "app_control",
				Desired:      entry,
				ActualBefore: nil,
				ActualAfter:  nil,
				Drifted:      true,
				Error:        fmt.Sprintf("invalid allow list entry: %v", err),
				CheckedAt:    now,
			}
			resOut.Statuses = append(resOut.Statuses, st)
		}
	}

	// Generate WDAC policy XML with explicit audit mode rule option
	// when mode is audit, instead of relying on the base policy.
	auditMode := want.Mode == AppControlAudit
	policyXML, err := builder.RenderXML(auditMode)
	if err != nil {
		st := SettingStatus{
			Key:          "app_control.wdac_policy",
			Area:         "app_control",
			Desired:      want.Mode,
			ActualBefore: nil,
			ActualAfter:  nil,
			Drifted:      true,
			Error:        fmt.Sprintf("failed to generate WDAC policy: %v", err),
			CheckedAt:    now,
		}
		resOut.Statuses = append(resOut.Statuses, st)
		return
	}

	// Apply WDAC policy based on mode
	var state SettingState
	var detail string
	switch want.Mode {
	case AppControlAudit:
		// In audit mode, the policy XML includes Enabled:Audit Mode rule options
		// to explicitly set audit mode instead of relying on the base policy.
		// Here we apply the policy and report what would be blocked.
		state = StateApplied
		detail = "WDAC supplemental policy deployed in audit mode"
	case AppControlEnforce:
		state = StateApplied
		detail = "WDAC supplemental policy deployed in enforce mode"
	default:
		state = StateApplied
		detail = "WDAC supplemental policy removed (mode off)"
	}

	// Write policy to a temporary file and install via PowerShell
	policyPath := WDACSupplementalPolicyPath
	if err := e.writeFile(policyPath, string(policyXML)); err != nil {
		state = StateFailed
		detail = fmt.Sprintf("Failed to write WDAC policy: %v", err)
	} else {
		// Install the supplemental policy
		if want.Mode != AppControlOff {
			if err := e.installWDACPolicy(policyPath); err != nil {
				state = StateFailed
				detail = fmt.Sprintf("Failed to install WDAC policy: %v", err)
			}
		} else {
			// Remove the policy
			if err := e.removeWDACPolicy(); err != nil {
				state = StateFailed
				detail = fmt.Sprintf("Failed to remove WDAC policy: %v", err)
			}
		}
	}

	st := SettingStatus{
		Key:          "app_control.mode",
		Area:         "app_control",
		Desired:      want.Mode,
		ActualBefore: want.Mode,
		ActualAfter:  want.Mode,
		Drifted:      state == StateFailed,
		Error:        "",
		CheckedAt:    now,
	}
	if state == StateFailed {
		st.Error = detail
	} else {
		st.Repaired = true
		resOut.Alerts = append(resOut.Alerts, DriftAlert{
			Key:       "app_control.mode",
			Area:      "app_control",
			Action:    "drift_repaired",
			Desired:   want.Mode,
			Observed:  want.Mode,
			Detail:    detail,
			Timestamp: now,
		})
	}
	resOut.Statuses = append(resOut.Statuses, st)

	// Report allow list status
	for _, entry := range want.AllowList {
		st := SettingStatus{
			Key:          "app_control.allow_list." + string(entry.Type),
			Area:         "app_control",
			Desired:      entry,
			ActualBefore: entry,
			ActualAfter:  entry,
			Drifted:      false,
			CheckedAt:    now,
		}
		resOut.Statuses = append(resOut.Statuses, st)
	}
}

// reconcileAppControlV2 manages WDAC supplemental policies for application control in V2 policy.
func (e *Engine) reconcileAppControlV2(want AppControlSettings, now time.Time) []SettingStatusV2 {
	var statuses []SettingStatusV2

	// Hard clamp: enforce mode is not accepted in this release.
	// Only audit mode is allowed; enforce is rejected and reported as refused.
	if want.Mode == AppControlEnforce {
		st := SettingStatusV2{
			SettingStatus: SettingStatus{
				Key:          "app_control.mode",
				Area:         "app_control",
				Desired:      want.Mode,
				ActualBefore: want.Mode,
				ActualAfter:  AppControlAudit,
				Drifted:      true,
				Error:        "application control enforce mode is not supported in this release; only audit mode is accepted",
				FloorClamped: true,
				CheckedAt:    now,
			},
			State:              StateFailed,
			NotEffectiveReason: "enforce mode rejected: hard clamp to audit mode",
		}
		statuses = append(statuses, st)
		return statuses
	}

	// Build WDAC policy
	builder := guard.NewWDACPolicyBuilder()

	// Add allow list entries
	for _, entry := range want.AllowList {
		allowEntry := guard.AllowListEntry{
			Type:         guard.AllowListType(entry.Type),
			Value:        entry.Value,
			FriendlyName: entry.FriendlyName,
		}
		if err := builder.AddAllow(allowEntry); err != nil {
			st := SettingStatusV2{
				SettingStatus: SettingStatus{
					Key:          "app_control.allow_list." + entry.Type + "." + entry.Value,
					Area:         "app_control",
					Desired:      entry,
					ActualBefore: nil,
					ActualAfter:  nil,
					Drifted:      true,
					Error:        fmt.Sprintf("invalid allow list entry: %v", err),
					CheckedAt:    now,
				},
				State: StateFailed,
			}
			statuses = append(statuses, st)
		}
	}

	// Generate WDAC policy XML with explicit audit mode rule option
	// when mode is audit, instead of relying on the base policy.
	auditMode := want.Mode == AppControlAudit
	policyXML, err := builder.RenderXML(auditMode)
	if err != nil {
		st := SettingStatusV2{
			SettingStatus: SettingStatus{
				Key:          "app_control.wdac_policy",
				Area:         "app_control",
				Desired:      want.Mode,
				ActualBefore: nil,
				ActualAfter:  nil,
				Drifted:      true,
				Error:        fmt.Sprintf("failed to generate WDAC policy: %v", err),
				CheckedAt:    now,
			},
			State: StateFailed,
		}
		statuses = append(statuses, st)
		return statuses
	}

	// Apply WDAC policy based on mode
	var state SettingState
	var detail string
	switch want.Mode {
	case AppControlAudit:
		state = StateApplied
		detail = "WDAC supplemental policy deployed in audit mode with explicit audit rule options"
	default:
		state = StateApplied
		detail = "WDAC supplemental policy removed (mode off)"
	}

	// Write policy to a temporary file and install via PowerShell
	if !e.SkipWDACFileOps {
		policyPath := WDACSupplementalPolicyPath
		if err := e.writeFile(policyPath, string(policyXML)); err != nil {
			state = StateFailed
			detail = fmt.Sprintf("Failed to write WDAC policy: %v", err)
		} else {
			// Install the supplemental policy
			if want.Mode != AppControlOff {
				if err := e.installWDACPolicy(policyPath); err != nil {
					state = StateFailed
					detail = fmt.Sprintf("Failed to install WDAC policy: %v", err)
				}
			} else {
				// Remove the policy
				if err := e.removeWDACPolicy(); err != nil {
					state = StateFailed
					detail = fmt.Sprintf("Failed to remove WDAC policy: %v", err)
				}
			}
		}
	}

	st := SettingStatusV2{
		SettingStatus: SettingStatus{
			Key:          "app_control.mode",
			Area:         "app_control",
			Desired:      want.Mode,
			ActualBefore: want.Mode,
			ActualAfter:  want.Mode,
			Drifted:      state == StateFailed,
			Error:        "",
			CheckedAt:    now,
		},
		State: state,
	}
	if state == StateFailed {
		st.Error = detail
	} else {
		st.Repaired = true
	}

	statuses = append(statuses, st)

	// Report allow list status
	for _, entry := range want.AllowList {
		st := SettingStatusV2{
			SettingStatus: SettingStatus{
				Key:          "app_control.allow_list." + string(entry.Type),
				Area:         "app_control",
				Desired:      entry,
				ActualBefore: entry,
				ActualAfter:  entry,
				Drifted:      false,
				CheckedAt:    now,
			},
			State: StateApplied,
		}
		statuses = append(statuses, st)
	}

	return statuses
}

// reconcileVaultExtension manages the Ruru browser extension deployment via
// Chrome and Edge enterprise policy ExtensionInstallForcelist.
func (e *Engine) reconcileVaultExtension(want VaultSettings, now time.Time) []SettingStatusV2 {
	var statuses []SettingStatusV2

	// Only proceed if vault feature flag is enabled (checked by agent before calling)
	if !want.Managed {
		return statuses
	}

	// Reconcile Chrome extension
	if want.ChromeExtensionID != "" {
		statuses = append(statuses, e.reconcileExtensionForcelist(
			"vault.chrome_extension", "vault",
			regChromeExtensionForcelist,
			want.ChromeExtensionID,
			want.DeployExtension,
			now,
		)...)
	} else {
		statuses = append(statuses, SettingStatusV2{
			SettingStatus: SettingStatus{
				Key:          "vault.chrome_extension",
				Area:         "vault",
				Desired:      want.DeployExtension,
				ActualBefore: false,
				ActualAfter:  false,
				Drifted:      false,
				CheckedAt:    now,
			},
			State:              StateNotEffective,
			NotEffectiveReason: "Chrome extension ID not configured in server settings",
		})
	}

	// Reconcile Edge extension
	if want.EdgeExtensionID != "" {
		statuses = append(statuses, e.reconcileExtensionForcelist(
			"vault.edge_extension", "vault",
			regEdgeExtensionForcelist,
			want.EdgeExtensionID,
			want.DeployExtension,
			now,
		)...)
	} else {
		statuses = append(statuses, SettingStatusV2{
			SettingStatus: SettingStatus{
				Key:          "vault.edge_extension",
				Area:         "vault",
				Desired:      want.DeployExtension,
				ActualBefore: false,
				ActualAfter:  false,
				Drifted:      false,
				CheckedAt:    now,
			},
			State:              StateNotEffective,
			NotEffectiveReason: "Edge extension ID not configured in server settings",
		})
	}

	return statuses
}

// reconcileExtensionForcelist manages a single browser's ExtensionInstallForcelist.
// When deploy is true, it adds the extension ID with the store update URL.
// When deploy is false, it removes only the entry matching the extension ID.
func (e *Engine) reconcileExtensionForcelist(key, area, regPath, extensionID string, deploy bool, now time.Time) []SettingStatusV2 {
	// Validate extension ID format
	if !ValidateExtensionID(extensionID) {
		return []SettingStatusV2{{
			SettingStatus: SettingStatus{
				Key:          key,
				Area:         area,
				Desired:      deploy,
				ActualBefore: false,
				ActualAfter:  false,
				Drifted:      false,
				Error:        "invalid extension ID format (must be 32 lowercase chars a-p)",
				CheckedAt:    now,
			},
			State: StateFailed,
		}}
	}

	ownership := CheckOwnership(e.Store, area, key)
	drifted := false
	actualBefore := false
	actualAfter := false
	var state SettingState

	// Read existing entries
	existingEntries, err := e.Store.ReadStrings(regPath)
	if err != nil {
		return []SettingStatusV2{{
			SettingStatus: SettingStatus{
				Key:          key,
				Area:         area,
				Desired:      deploy,
				ActualBefore: false,
				ActualAfter:  false,
				Drifted:      false,
				Error:        fmt.Sprintf("failed to read registry: %v", err),
				CheckedAt:    now,
			},
			State: StateFailed,
		}}
	}

	// Check if our extension ID is already present
	found := false
	for _, entry := range existingEntries {
		if strings.HasPrefix(entry, extensionID+";") {
			found = true
			actualBefore = true
			break
		}
	}

	if ownership.OwnedByGP || ownership.OwnedByIntune {
		if ownership.OwnedByGP {
			state = StateManagedByGroupPolicy
		} else {
			state = StateManagedByIntune
		}
	} else if deploy {
		if !found {
			// Add the extension entry with the next free numbered value
			nextIndex := len(existingEntries) + 1
			valueName := fmt.Sprintf("%d", nextIndex)
			// Format: extension_id;update_url
			// For Chrome Web Store: https://clients2.google.com/service/update2/crx
			// For Edge Add-ons: https://edge.microsoft.com/extensionwebstorebase/v1/crx
			var updateURL string
			if strings.Contains(key, "chrome") {
				updateURL = "https://clients2.google.com/service/update2/crx"
			} else {
				updateURL = "https://edge.microsoft.com/extensionwebstorebase/v1/crx"
			}
			entryValue := extensionID + ";" + updateURL
			if err := e.Store.WriteString(regPath, valueName, entryValue); err != nil {
				state = StateFailed
			} else {
				state = StateApplied
				actualAfter = true
				drifted = true
			}
		} else {
			state = StateApplied
			actualAfter = true
		}
	} else {
		// deploy == false: remove only our entry
		if found {
			// Find and delete our entry
			for _, entry := range existingEntries {
				if strings.HasPrefix(entry, extensionID+";") {
					// We need to find the value name for this entry
					// Since we don't track which value name corresponds to which entry,
					// we read all strings and find the matching one
					// This is a limitation of the RegStore interface - we need to iterate
					// For now, we'll delete by re-reading the key and finding the matching value
					if err := e.removeExtensionForcelistEntry(regPath, extensionID); err != nil {
						state = StateFailed
					} else {
						state = StateApplied
						drifted = true
					}
					break
				}
			}
		} else {
			state = StateApplied
		}
		actualAfter = false
	}

	return []SettingStatusV2{{
		SettingStatus: SettingStatus{
			Key:          key,
			Area:         area,
			Desired:      deploy,
			ActualBefore: actualBefore,
			ActualAfter:  actualAfter,
			Drifted:      drifted,
			CheckedAt:    now,
		},
		State:              state,
		OwnedByGP:          ownership.OwnedByGP,
		OwnedByIntune:      ownership.OwnedByIntune,
		EffectiveValue:     ownership.EffectiveValue,
		NotEffectiveReason: e.notEffectiveReason(state, ownership),
	}}
}

// removeExtensionForcelistEntry removes the entry matching the extension ID from the forcelist.
func (e *Engine) removeExtensionForcelistEntry(regPath, extensionID string) error {
	// Read all value names and values to find the matching entry
	// We need to open the key and enumerate values
	// For the fake store and real store, we can use ReadStrings to get values
	// but we need to find the value name. Let's use a different approach:
	// Read the key directly using the registry package.
	// Since RegStore doesn't expose value name enumeration, we'll need to
	// iterate through likely value names (1, 2, 3, ...) and check each.
	for i := 1; i <= 1000; i++ {
		valueName := fmt.Sprintf("%d", i)
		val, found, err := e.Store.ReadString(regPath, valueName)
		if err != nil {
			return err
		}
		if !found {
			// No more values
			break
		}
		if strings.HasPrefix(val, extensionID+";") {
			return e.Store.DeleteValue(regPath, valueName)
		}
	}
	return nil
}

// writeFile writes content to a file, creating directories as needed.
func (e *Engine) writeFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return fmt.Errorf("create directory for WDAC policy: %w", err)
	}
	// #nosec G306 -- 0600 permissions for security (WDAC policy file).
	return os.WriteFile(path, []byte(content), 0600)
}

// installWDACPolicy installs the WDAC supplemental policy using PowerShell.
func (e *Engine) installWDACPolicy(policyPath string) error {
	psPath, err := agent.ResolveSystemBinary("powershell")
	if err != nil {
		return fmt.Errorf("resolve powershell path: %w", err)
	}
	// #nosec G204 -- powershell path resolved via systemBinary, policyPath is a constant path.
	cmd := exec.Command(psPath, "-NoProfile", "-Command",
		fmt.Sprintf("Add-SignerRule -FilePath '%s' -User -Enable", policyPath))
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("install WDAC policy: %w, output: %s", err, string(output))
	}
	return nil
}

// removeWDACPolicy removes the WDAC supplemental policy.
func (e *Engine) removeWDACPolicy() error {
	psPath, err := agent.ResolveSystemBinary("powershell")
	if err != nil {
		return fmt.Errorf("resolve powershell path: %w", err)
	}
	// #nosec G204 -- powershell path resolved via systemBinary, WDACSupplementalPolicyPath is a constant.
	cmd := exec.Command(psPath, "-NoProfile", "-Command",
		fmt.Sprintf("Remove-SignerRule -FilePath '%s'", WDACSupplementalPolicyPath))
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("remove WDAC policy: %w, output: %s", err, string(output))
	}
	return nil
}

// DriftAlertToRES converts a DriftAlert into a normalized RES event.
func DriftAlertToRES(hostID, hostname string, a DriftAlert) res.Event {
	ts := a.Timestamp.UTC().Format(time.RFC3339)
	ev := res.Event{
		RESVersion: res.Version,
		EventID:    fmt.Sprintf("set-%s-%d", a.Area, a.Timestamp.UTC().UnixNano()),
		Time:       ts,
		IngestTime: ts,
		Category:   res.CategoryRuru,
		Action:     "settings." + a.Action,
		Outcome:    res.OutcomeSuccess,
		Host: res.Host{
			ID:   hostID,
			Name: hostname,
		},
		Source: res.Source{
			Collector: ModuleName,
			Provider:  "ruru-agent",
		},
		Ruru: &res.RuruInfo{
			Component: ModuleName,
			Detail:    fmt.Sprintf("%s: %s", a.Key, a.Detail),
		},
		Tags: []string{"settings", a.Area, a.Action},
	}
	if a.Action == "drift_blocked" || a.Action == "floor_refused" {
		ev.Outcome = res.OutcomeFailure
	}
	res.NormalizeEvent(&ev)
	return ev
}
