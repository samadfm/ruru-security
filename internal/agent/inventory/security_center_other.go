//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package inventory

// ReadWindowsUninstallEntries returns nil on non-Windows platforms.
func ReadWindowsUninstallEntries() []RawUninstallEntry {
	return nil
}

// QuerySecurityCenterProducts returns nil on non-Windows platforms.
func QuerySecurityCenterProducts() ([]string, error) {
	return nil, nil
}
