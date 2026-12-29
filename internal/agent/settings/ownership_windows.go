// SPDX-License-Identifier: AGPL-3.0-only
package settings

import (
	"fmt"
	"strings"
)

// Group Policy and Intune (MDM) registry hives for Defender and ASR settings.
// If either sets a value, Ruru does not apply it and reports the ownership.

// GPDefenderPaths maps setting keys to their Group Policy registry locations.
var GPDefenderPaths = map[string]struct {
	Path string
	Name string
}{
	"defender.real_time_protection":            {Path: `SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`, Name: "DisableRealtimeMonitoring"},
	"defender.behavior_monitoring":             {Path: `SOFTWARE\Policies\Microsoft\Windows Defender`, Name: "DisableBehaviorMonitoring"},
	"defender.pua_blocking":                    {Path: `SOFTWARE\Policies\Microsoft\Windows Defender`, Name: "PUAProtection"},
	"defender.network_protection":              {Path: `SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection`, Name: "EnableNetworkProtection"},
	"defender.cloud_block_level":               {Path: `SOFTWARE\Policies\Microsoft\Windows Defender`, Name: "CloudBlockLevel"},
	"defender.cloud_protection":                {Path: `SOFTWARE\Policies\Microsoft\Windows Defender\Spynet`, Name: "SpynetReporting"},
	"defender.automatic_sample_submission":     {Path: `SOFTWARE\Policies\Microsoft\Windows Defender\Spynet`, Name: "SubmitSamplesConsent"},
	"defender.smart_screen_enabled":            {Path: `SOFTWARE\Policies\Microsoft\Edge`, Name: "SmartScreenEnabled"},
	"defender.prevent_smart_screen_override":   {Path: `SOFTWARE\Policies\Microsoft\Edge`, Name: "PreventSmartScreenPromptOverride"},
	"defender.prevent_smart_screen_override_f": {Path: `SOFTWARE\Policies\Microsoft\Edge`, Name: "PreventSmartScreenPromptOverrideForFiles"},
	"defender.enable_smart_screen_in_shell":    {Path: `SOFTWARE\Policies\Microsoft\Windows\System`, Name: "EnableSmartScreenInShell"},
	"defender.controlled_folder_access":        {Path: `SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access`, Name: "EnableControlledFolderAccess"},
}

// GPIntuneDefenderPaths maps setting keys to their MDM/Intune registry locations.
var MDMDefenderPaths = map[string]struct {
	Path string
	Name string
}{
	"defender.real_time_protection":            {Path: `SOFTWARE\Microsoft\PolicyManager\current\device\Defender`, Name: "AllowRealTimeMonitoring"},
	"defender.behavior_monitoring":             {Path: `SOFTWARE\Microsoft\PolicyManager\current\device\Defender`, Name: "AllowBehaviorMonitoring"},
	"defender.pua_blocking":                    {Path: `SOFTWARE\Microsoft\PolicyManager\current\device\Defender`, Name: "AllowPUAProtection"},
	"defender.network_protection":              {Path: `SOFTWARE\Microsoft\PolicyManager\current\device\Defender`, Name: "AllowNetworkProtection"},
	"defender.cloud_block_level":               {Path: `SOFTWARE\Microsoft\PolicyManager\current\device\Defender`, Name: "CloudBlockLevel"},
	"defender.cloud_protection":                {Path: `SOFTWARE\Microsoft\PolicyManager\current\device\Defender`, Name: "AllowCloudProtection"},
	"defender.automatic_sample_submission":     {Path: `SOFTWARE\Microsoft\PolicyManager\current\device\Defender`, Name: "AllowSampleSubmission"},
	"defender.smart_screen_enabled":            {Path: `SOFTWARE\Microsoft\PolicyManager\current\device\Browser`, Name: "AllowSmartScreen"},
	"defender.prevent_smart_screen_override":   {Path: `SOFTWARE\Microsoft\PolicyManager\current\device\Browser`, Name: "PreventSmartScreenPromptOverride"},
	"defender.prevent_smart_screen_override_f": {Path: `SOFTWARE\Microsoft\PolicyManager\current\device\Browser`, Name: "PreventSmartScreenPromptOverrideForFiles"},
	"defender.enable_smart_screen_in_shell":    {Path: `SOFTWARE\Microsoft\PolicyManager\current\device\System`, Name: "EnableSmartScreenInShell"},
	"defender.controlled_folder_access":        {Path: `SOFTWARE\Microsoft\PolicyManager\current\device\Defender`, Name: "AllowControlledFolderAccess"},
}

// GPFirewallPaths maps firewall settings to Group Policy paths.
var GPFirewallPaths = map[string]struct {
	Path string
	Name string
}{
	"firewall.domain_enabled":  {Path: `SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile`, Name: "EnableFirewall"},
	"firewall.private_enabled": {Path: `SOFTWARE\Policies\Microsoft\WindowsFirewall\StandardProfile`, Name: "EnableFirewall"},
	"firewall.public_enabled":  {Path: `SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile`, Name: "EnableFirewall"},
}

// MDMFirewallPaths maps firewall settings to MDM/Intune paths.
var MDMFirewallPaths = map[string]struct {
	Path string
	Name string
}{
	"firewall.domain_enabled":  {Path: `SOFTWARE\Microsoft\PolicyManager\current\device\Firewall`, Name: "EnableFirewallDomain"},
	"firewall.private_enabled": {Path: `SOFTWARE\Microsoft\PolicyManager\current\device\Firewall`, Name: "EnableFirewallPrivate"},
	"firewall.public_enabled":  {Path: `SOFTWARE\Microsoft\PolicyManager\current\device\Firewall`, Name: "EnableFirewallPublic"},
}

// GPASRPaths maps ASR rule GUIDs to Group Policy paths.
var GPASRPaths = map[string]struct {
	Path string
	Name string
}{
	// Base path: SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules
	"": {Path: `SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules`, Name: ""},
}

// MDMASRPaths maps ASR rule GUIDs to MDM/Intune paths.
var MDMASRPaths = map[string]struct {
	Path string
	Name string
}{
	// MDM path: SOFTWARE\Microsoft\PolicyManager\current\device\Defender
	// ASR rules are under a subkey per GUID
	"": {Path: `SOFTWARE\Microsoft\PolicyManager\current\device\Defender`, Name: ""},
}

// CheckOwnership checks if a setting is managed by Group Policy or Intune (MDM).
// Returns OwnershipInfo with the effective value if owned.
func CheckOwnership(store RegStore, area, key string) OwnershipInfo {
	info := OwnershipInfo{}

	switch area {
	case "defender":
		if gp, ok := GPDefenderPaths[key]; ok {
			if val, found, err := store.ReadDWORD(gp.Path, gp.Name); err == nil && found {
				info.OwnedByGP = true
				info.EffectiveValue = convertGPDefenderValue(key, val)
				return info
			}
		}
		if mdm, ok := MDMDefenderPaths[key]; ok {
			if val, found, err := store.ReadDWORD(mdm.Path, mdm.Name); err == nil && found {
				info.OwnedByIntune = true
				info.EffectiveValue = convertMDMDefenderValue(key, val)
				return info
			}
		}
	case "firewall":
		if gp, ok := GPFirewallPaths[key]; ok {
			if val, found, err := store.ReadDWORD(gp.Path, gp.Name); err == nil && found {
				info.OwnedByGP = true
				info.EffectiveValue = val == 1
				return info
			}
		}
		if mdm, ok := MDMFirewallPaths[key]; ok {
			if val, found, err := store.ReadDWORD(mdm.Path, mdm.Name); err == nil && found {
				info.OwnedByIntune = true
				info.EffectiveValue = val == 1
				return info
			}
		}
	case "asr":
		// Check GP ASR rules
		if val, found, err := store.ReadDWORD(GPASRPaths[""].Path, key); err == nil && found {
			info.OwnedByGP = true
			info.EffectiveValue = convertASRValue(val)
			return info
		}
		// Check MDM ASR rules - they're under per-GUID subkeys
		mdmPath := MDMASRPaths[""].Path + `\` + key
		if val, found, err := store.ReadDWORD(mdmPath, "Configuration"); err == nil && found {
			info.OwnedByIntune = true
			info.EffectiveValue = convertASRValue(val)
			return info
		}
	case "controlled_folder_access":
		// GP path
		if val, found, err := store.ReadDWORD(GPDefenderPaths["defender.controlled_folder_access"].Path, GPDefenderPaths["defender.controlled_folder_access"].Name); err == nil && found {
			info.OwnedByGP = true
			info.EffectiveValue = convertCFAValue(val)
			return info
		}
		// MDM path
		if val, found, err := store.ReadDWORD(MDMDefenderPaths["defender.controlled_folder_access"].Path, MDMDefenderPaths["defender.controlled_folder_access"].Name); err == nil && found {
			info.OwnedByIntune = true
			// MDM: AllowControlledFolderAccess = 1 means enabled (block), 0 means disabled (off)
			var state ControlledFolderAccessState
			if val == 1 {
				state = CFABlock
			} else {
				state = CFAOff
			}
			info.EffectiveValue = state
			return info
		}
	case "usb":
		return USBOwnership(store)
	}

	return info
}

// convertGPDefenderValue converts a Group Policy DWORD to the appropriate Go type.
func convertGPDefenderValue(key string, val uint32) any {
	switch key {
	case "defender.real_time_protection", "defender.behavior_monitoring":
		// GP uses Disable* = 1 for disabled, 0 for enabled
		return val == 0
	case "defender.pua_blocking":
		// PUAProtection: 0=off, 1=enabled
		return val == 1
	case "defender.network_protection":
		// EnableNetworkProtection: 0=off, 1=enabled
		return val == 1
	case "defender.cloud_block_level":
		// CloudBlockLevel: 0=default, 1=high, 2=high_plus, 3=zero_tolerance
		switch val {
		case 0:
			return CloudBlockDefault
		case 1:
			return CloudBlockHigh
		case 2:
			return CloudBlockHighPlus
		case 3:
			return CloudBlockZeroTolerance
		default:
			return CloudBlockDefault
		}
	case "defender.cloud_protection":
		// SpynetReporting: 0=disabled, 1=basic, 2=advanced
		return val != 0
	case "defender.automatic_sample_submission":
		// SubmitSamplesConsent: 0=safe, 1=always, 2=never
		return val == 0 // safe samples only
	case "defender.smart_screen_enabled", "defender.prevent_smart_screen_override", "defender.prevent_smart_screen_override_f", "defender.enable_smart_screen_in_shell":
		// 0=disabled, 1=enabled
		return val == 1
	case "defender.controlled_folder_access":
		// EnableControlledFolderAccess: 0=off, 1=audit, 2=block
		return convertCFAValue(val)
	default:
		return val
	}
}

// convertMDMDefenderValue converts an MDM/Intune DWORD to the appropriate Go type.
func convertMDMDefenderValue(key string, val uint32) any {
	switch key {
	case "defender.real_time_protection", "defender.behavior_monitoring", "defender.pua_blocking", "defender.network_protection", "defender.controlled_folder_access", "defender.cloud_protection", "defender.smart_screen_enabled", "defender.prevent_smart_screen_override", "defender.prevent_smart_screen_override_f", "defender.enable_smart_screen_in_shell":
		// MDM uses Allow* = 1 for enabled, 0 for disabled
		return val == 1
	case "defender.automatic_sample_submission":
		// AllowSampleSubmission: 1=safe samples, 0=none
		return val == 1
	case "defender.cloud_block_level":
		// Same as GP
		switch val {
		case 0:
			return CloudBlockDefault
		case 1:
			return CloudBlockHigh
		case 2:
			return CloudBlockHighPlus
		case 3:
			return CloudBlockZeroTolerance
		default:
			return CloudBlockDefault
		}
	default:
		return val
	}
}

// convertASRValue converts ASR rule DWORD to ASRRuleState.
// 0=off, 1=block, 2=audit (per Microsoft docs)
func convertASRValue(val uint32) ASRRuleState {
	switch val {
	case 0:
		return ASROff
	case 1:
		return ASRBlock
	case 2:
		return ASRAudit
	default:
		return ASROff
	}
}

// convertCFAValue converts Controlled Folder Access DWORD to state.
// GP: 0=off, 1=audit, 2=block
// MDM: 0=off, 1=enabled(block)
func convertCFAValue(val uint32) ControlledFolderAccessState {
	switch val {
	case 0:
		return CFAOff
	case 1:
		// Could be audit (GP) or block (MDM) - we'll treat as audit for GP, block for MDM
		// The caller knows which hive it came from
		return CFAAudit
	case 2:
		return CFABlock
	default:
		return CFAOff
	}
}

// ReadASRRule reads a single ASR rule state from both GP and MDM hives.
// Returns the state and whether it's owned by GP or Intune.
func ReadASRRule(store RegStore, ruleGUID string) (ASRRuleState, OwnershipInfo) {
	// Normalize GUID to lowercase for registry lookup
	guid := strings.ToLower(strings.Trim(ruleGUID, "{}"))

	// Check Group Policy
	gpPath := GPASRPaths[""].Path
	if val, found, err := store.ReadDWORD(gpPath, guid); err == nil && found {
		return convertASRValue(val), OwnershipInfo{OwnedByGP: true, EffectiveValue: convertASRValue(val)}
	}

	// Check MDM/Intune
	mdmPath := fmt.Sprintf(`%s\%s`, MDMASRPaths[""].Path, guid)
	if val, found, err := store.ReadDWORD(mdmPath, "Configuration"); err == nil && found {
		return convertASRValue(val), OwnershipInfo{OwnedByIntune: true, EffectiveValue: convertASRValue(val)}
	}

	return ASROff, OwnershipInfo{}
}

// WriteASRRule writes an ASR rule to the Group Policy hive (never MDM).
func WriteASRRule(store RegStore, ruleGUID string, state ASRRuleState) error {
	guid := strings.ToLower(strings.Trim(ruleGUID, "{}"))
	var val uint32
	switch state {
	case ASROff:
		val = 0
	case ASRBlock:
		val = 1
	case ASRAudit:
		val = 2
	}
	gpPath := GPASRPaths[""].Path
	return store.WriteDWORD(gpPath, guid, val)
}

// ReadControlledFolderAccess reads CFA state from both GP and MDM.
func ReadControlledFolderAccess(store RegStore) (ControlledFolderAccessState, OwnershipInfo) {
	// Check GP first
	gp := GPDefenderPaths["defender.controlled_folder_access"]
	if val, found, err := store.ReadDWORD(gp.Path, gp.Name); err == nil && found {
		return convertCFAValue(val), OwnershipInfo{OwnedByGP: true, EffectiveValue: convertCFAValue(val)}
	}

	// Check MDM
	mdm := MDMDefenderPaths["defender.controlled_folder_access"]
	if val, found, err := store.ReadDWORD(mdm.Path, mdm.Name); err == nil && found {
		// MDM: 1 = enabled (block), 0 = disabled
		var state ControlledFolderAccessState
		if val == 1 {
			state = CFABlock
		} else {
			state = CFAOff
		}
		return state, OwnershipInfo{OwnedByIntune: true, EffectiveValue: state}
	}

	return CFAOff, OwnershipInfo{}
}

// WriteControlledFolderAccess writes CFA to Group Policy hive.
func WriteControlledFolderAccess(store RegStore, state ControlledFolderAccessState) error {
	gp := GPDefenderPaths["defender.controlled_folder_access"]
	var val uint32
	switch state {
	case CFAOff:
		val = 0
	case CFAAudit:
		val = 1
	case CFABlock:
		val = 2
	}
	return store.WriteDWORD(gp.Path, gp.Name, val)
}

// ReadCloudBlockLevel reads cloud block level from GP or MDM.
func ReadCloudBlockLevel(store RegStore) (CloudBlockLevel, OwnershipInfo) {
	// GP
	if val, found, err := store.ReadDWORD(GPDefenderPaths["defender.cloud_block_level"].Path, GPDefenderPaths["defender.cloud_block_level"].Name); err == nil && found {
		return convertGPDefenderValue("defender.cloud_block_level", val).(CloudBlockLevel), OwnershipInfo{OwnedByGP: true, EffectiveValue: convertGPDefenderValue("defender.cloud_block_level", val)}
	}
	// MDM
	if val, found, err := store.ReadDWORD(MDMDefenderPaths["defender.cloud_block_level"].Path, MDMDefenderPaths["defender.cloud_block_level"].Name); err == nil && found {
		return convertMDMDefenderValue("defender.cloud_block_level", val).(CloudBlockLevel), OwnershipInfo{OwnedByIntune: true, EffectiveValue: convertMDMDefenderValue("defender.cloud_block_level", val)}
	}
	return CloudBlockDefault, OwnershipInfo{}
}

// WriteCloudBlockLevel writes cloud block level to GP hive.
func WriteCloudBlockLevel(store RegStore, level CloudBlockLevel) error {
	gp := GPDefenderPaths["defender.cloud_block_level"]
	var val uint32
	switch level {
	case CloudBlockDefault:
		val = 0
	case CloudBlockHigh:
		val = 1
	case CloudBlockHighPlus:
		val = 2
	case CloudBlockZeroTolerance:
		val = 3
	}
	return store.WriteDWORD(gp.Path, gp.Name, val)
}

// FirewallOwnership checks if firewall profiles are managed by GP or MDM.
func FirewallOwnership(store RegStore) map[string]OwnershipInfo {
	result := make(map[string]OwnershipInfo)
	profiles := []struct {
		key     string
		gpPath  string
		gpName  string
		mdmPath string
		mdmName string
	}{
		{"firewall.domain_enabled", GPFirewallPaths["firewall.domain_enabled"].Path, GPFirewallPaths["firewall.domain_enabled"].Name, MDMFirewallPaths["firewall.domain_enabled"].Path, MDMFirewallPaths["firewall.domain_enabled"].Name},
		{"firewall.private_enabled", GPFirewallPaths["firewall.private_enabled"].Path, GPFirewallPaths["firewall.private_enabled"].Name, MDMFirewallPaths["firewall.private_enabled"].Path, MDMFirewallPaths["firewall.private_enabled"].Name},
		{"firewall.public_enabled", GPFirewallPaths["firewall.public_enabled"].Path, GPFirewallPaths["firewall.public_enabled"].Name, MDMFirewallPaths["firewall.public_enabled"].Path, MDMFirewallPaths["firewall.public_enabled"].Name},
	}

	for _, p := range profiles {
		if val, found, err := store.ReadDWORD(p.gpPath, p.gpName); err == nil && found {
			result[p.key] = OwnershipInfo{OwnedByGP: true, EffectiveValue: val == 1}
			continue
		}
		if val, found, err := store.ReadDWORD(p.mdmPath, p.mdmName); err == nil && found {
			result[p.key] = OwnershipInfo{OwnedByIntune: true, EffectiveValue: val == 1}
			continue
		}
		result[p.key] = OwnershipInfo{}
	}
	return result
}

// USBOwnership checks if USB/DeviceInstall is managed by Group Policy.
// Only returns OwnedByGP=true when GP actively enforces a restriction (block or read_only).
// Default/unconfigured state (allow) is not considered GP management.
// Note: This cannot distinguish between GP explicit allow (keys exist with 0) and Ruru's
// own allow writes, since both use the same registry keys. GP explicit allow is a known
// limitation where Ruru may override GP's allow setting.
func USBOwnership(store RegStore) OwnershipInfo {
	// Check GP DeviceInstall Restrictions
	path := `SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`
	denyClasses, foundDC, _ := store.ReadDWORD(path, "DenyDeviceClasses")
	denyAll, foundDA, _ := store.ReadDWORD(`SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`, "Deny_All")
	denyWrite, foundDW, _ := store.ReadDWORD(`SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\`+ClassGUIDRemovable, "Deny_Write")

	// GP only "manages" USB if it enforces a restriction (block or read_only).
	// Default allow (all zeros) is not active management.
	gpEnforcesRestriction := (foundDC && denyClasses == 1) || (foundDA && denyAll == 1) || (foundDW && denyWrite == 1)
	if gpEnforcesRestriction {
		var mode string
		if (foundDC && denyClasses == 1) || (foundDA && denyAll == 1) {
			mode = "block"
		} else {
			mode = "read_only"
		}
		return OwnershipInfo{OwnedByGP: true, EffectiveValue: mode}
	}
	return OwnershipInfo{}
}
