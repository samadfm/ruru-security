//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package settings

// CheckOwnership returns empty OwnershipInfo on non-Windows platforms.
// Group Policy and Intune ownership detection is Windows-specific.
func CheckOwnership(store RegStore, area, key string) OwnershipInfo {
	return OwnershipInfo{}
}

// FirewallOwnership returns empty ownership info for all profiles on non-Windows.
func FirewallOwnership(store RegStore) map[string]OwnershipInfo {
	return map[string]OwnershipInfo{
		"firewall.domain_enabled":  {},
		"firewall.private_enabled": {},
		"firewall.public_enabled":  {},
	}
}

// ReadASRRule returns ASROff and empty ownership on non-Windows.
func ReadASRRule(store RegStore, ruleGUID string) (ASRRuleState, OwnershipInfo) {
	return ASROff, OwnershipInfo{}
}

// WriteASRRule is a no-op on non-Windows.
func WriteASRRule(store RegStore, ruleGUID string, state ASRRuleState) error {
	return nil
}

// ReadControlledFolderAccess returns CFAOff and empty ownership on non-Windows.
func ReadControlledFolderAccess(store RegStore) (ControlledFolderAccessState, OwnershipInfo) {
	return CFAOff, OwnershipInfo{}
}

// WriteControlledFolderAccess is a no-op on non-Windows.
func WriteControlledFolderAccess(store RegStore, state ControlledFolderAccessState) error {
	return nil
}

// ReadCloudBlockLevel returns CloudBlockDefault and empty ownership on non-Windows.
func ReadCloudBlockLevel(store RegStore) (CloudBlockLevel, OwnershipInfo) {
	return CloudBlockDefault, OwnershipInfo{}
}

// WriteCloudBlockLevel is a no-op on non-Windows.
func WriteCloudBlockLevel(store RegStore, level CloudBlockLevel) error {
	return nil
}

// USBOwnership returns empty ownership on non-Windows.
func USBOwnership(store RegStore) OwnershipInfo {
	return OwnershipInfo{}
}
