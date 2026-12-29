// SPDX-License-Identifier: AGPL-3.0-only
package inventory

import (
	"strings"

	"github.com/ruru-security/ruru/internal/softwarepolicy"
)

// WindowsUninstallPaths are the HKLM Uninstall registry roots scanned by the
// agent for inventory reporting and uninstall verification.
var WindowsUninstallPaths = []string{
	`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
	`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
}

// RawUninstallEntry holds the raw values read from a single Windows Uninstall
// registry subkey before parsing and sanitization.
type RawUninstallEntry struct {
	BasePath             string
	SubKey               string
	DisplayName          string
	DisplayVersion       string
	Publisher            string
	InstallDate          string
	UninstallString      string
	QuietUninstallString string
	WindowsInstaller     uint64
	HasWindowsInstaller  bool
	SystemComponent      uint64
	HasSystemComponent   bool
}

// ParseWindowsUninstallEntry converts a raw Windows Uninstall registry entry
// into a SoftwareItem with registry_key, msi_product_code, install_source, and
// system_component populated. It returns ok=false when DisplayName is blank.
func ParseWindowsUninstallEntry(raw RawUninstallEntry) (SoftwareItem, bool) {
	name := strings.TrimSpace(raw.DisplayName)
	if name == "" {
		return SoftwareItem{}, false
	}

	subKey := strings.TrimSpace(raw.SubKey)
	regKey := subKey
	if base := strings.TrimSpace(raw.BasePath); base != "" && subKey != "" {
		regKey = base + `\` + subKey
	}

	msiCode, installSource := classifyWindowsUninstall(raw)
	sysComp := raw.HasSystemComponent && raw.SystemComponent == 1

	return SoftwareItem{
		Name:            name,
		Version:         strings.TrimSpace(raw.DisplayVersion),
		Publisher:       strings.TrimSpace(raw.Publisher),
		InstallDate:     strings.TrimSpace(raw.InstallDate),
		RegistryKey:     regKey,
		MSIProductCode:  msiCode,
		InstallSource:   installSource,
		SystemComponent: sysComp,
	}, true
}

func classifyWindowsUninstall(raw RawUninstallEntry) (msiCode string, source string) {
	if guid, ok := softwarepolicy.NormalizeMSIGUID(raw.SubKey); ok {
		if (raw.HasWindowsInstaller && raw.WindowsInstaller == 1) ||
			containsMSIExec(raw.UninstallString) ||
			containsMSIExec(raw.QuietUninstallString) {
			return guid, softwarepolicy.SourceMSI
		}
	}
	if containsMSIExec(raw.QuietUninstallString) {
		if guid := softwarepolicy.ExtractMSIGUID(raw.QuietUninstallString); guid != "" {
			return guid, softwarepolicy.SourceMSI
		}
	}
	if containsMSIExec(raw.UninstallString) {
		if guid := softwarepolicy.ExtractMSIGUID(raw.UninstallString); guid != "" {
			return guid, softwarepolicy.SourceMSI
		}
	}
	if isWingetUninstall(raw.QuietUninstallString) || isWingetUninstall(raw.UninstallString) {
		return "", softwarepolicy.SourceWinget
	}
	if strings.TrimSpace(raw.UninstallString) != "" || strings.TrimSpace(raw.QuietUninstallString) != "" {
		return "", softwarepolicy.SourceEXE
	}
	return "", softwarepolicy.SourceUnknown
}

func containsMSIExec(s string) bool {
	return strings.Contains(strings.ToLower(s), "msiexec")
}

func isWingetUninstall(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	if lower == "" {
		return false
	}
	return strings.HasPrefix(lower, "winget ") ||
		strings.HasPrefix(lower, "winget.exe ") ||
		strings.Contains(lower, `\winget.exe`)
}
