// SPDX-License-Identifier: AGPL-3.0-only

// Package softwarepolicy provides shared validation and uninstall deny-list
// rules enforced by both the Ruru server and the Ruru endpoint agent.
package softwarepolicy

import (
	"regexp"
	"strings"
)

// InstallSource values reported in software inventory and carried in signed
// software.uninstall commands.
const (
	SourceMSI     = "msi"
	SourceWinget  = "winget"
	SourceEXE     = "exe"
	SourceUnknown = "unknown"
)

var (
	msiGUIDExactPattern = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)
	msiGUIDFindPattern  = regexp.MustCompile(`\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}`)
	wingetIDPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}(\.[A-Za-z0-9][A-Za-z0-9.+_-]{0,127})+$`)
)

// IsValidMSIGUID reports whether s is a strict braced MSI product code GUID.
func IsValidMSIGUID(s string) bool {
	return msiGUIDExactPattern.MatchString(s)
}

// NormalizeMSIGUID trims s, validates it as a strict braced MSI GUID, and
// returns its canonical uppercase form.
func NormalizeMSIGUID(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if !msiGUIDExactPattern.MatchString(trimmed) {
		return "", false
	}
	return strings.ToUpper(trimmed), true
}

// ExtractMSIGUID finds the first braced MSI product code GUID in s and returns
// its canonical uppercase form (including braces), or empty string if none.
func ExtractMSIGUID(s string) string {
	match := msiGUIDFindPattern.FindString(s)
	if match == "" {
		return ""
	}
	return strings.ToUpper(match)
}

// IsValidWingetID reports whether s matches the allowed winget package ID
// format (dot-separated safe segments).
func IsValidWingetID(s string) bool {
	return wingetIDPattern.MatchString(s)
}

// IsValidInstallSource reports whether s is one of the known install sources.
func IsValidInstallSource(s string) bool {
	switch s {
	case SourceMSI, SourceWinget, SourceEXE, SourceUnknown:
		return true
	default:
		return false
	}
}

// ProgramIdentity describes an installed program being checked against the
// uninstall deny list.
type ProgramIdentity struct {
	DisplayName     string
	Publisher       string
	PackageID       string
	RegistryKey     string
	SystemComponent bool
}

type denyRule struct {
	reason   string
	patterns []string
}

var denyRules = []denyRule{
	{
		reason: "Ruru agent, tray, and updater components cannot be uninstalled remotely",
		patterns: []string{
			"ruru agent",
			"ruru tray",
			"ruru updater",
			"ruru security",
			"ruru-agent",
			"ruru-tray",
			"ruru-updater",
			"ruru.agent",
			"ruru.tray",
			"ruru.updater",
		},
	},
	{
		reason: "Microsoft Defender and Windows Security components cannot be uninstalled remotely",
		patterns: []string{
			"microsoft defender",
			"windows defender",
			"defender for endpoint",
			"microsoft security essentials",
			"microsoft antimalware",
			"windows security",
			"mdatp",
		},
	},
	{
		reason: "Antivirus and EDR products cannot be uninstalled remotely",
		patterns: []string{
			"crowdstrike",
			"falcon sensor",
			"sentinelone",
			"sentinel agent",
			"carbon black",
			"cb defense",
			"sophos",
			"eset",
			"nod32",
			"bitdefender",
			"malwarebytes",
			"kaspersky",
			"norton",
			"symantec",
			"mcafee",
			"trellix",
			"trend micro",
			"apex one",
			"avast",
			"avg antivirus",
			"avg internet security",
			"webroot",
			"huntress",
			"cortex xdr",
			"cylance",
			"blackberry protect",
			"cybereason",
			"elastic agent",
			"elastic endpoint",
			"threatlocker",
			"f-secure",
			"withsecure",
			"check point endpoint",
			"harmony endpoint",
			"heimdal",
			"comodo",
			"avira",
			"clamav",
			"clamwin",
			"wazuh",
		},
	},
	{
		reason: "Firewall and VPN tunnel software cannot be uninstalled remotely",
		patterns: []string{
			"wireguard",
			"openvpn",
			"tailscale",
			"zerotier",
			"netbird",
			"cloudflare warp",
			"anyconnect",
			"cisco secure client",
			"forticlient",
			"globalprotect",
			"netextender",
			"sonicwall",
			"watchguard",
			"nordvpn",
			"mullvad",
			"expressvpn",
			"proton vpn",
			"protonvpn",
			"pulse secure",
			"ivanti secure access",
			"zscaler",
			"perimeter 81",
			"cato client",
			"glasswire",
			"tinywall",
			"simplewall",
			"zonealarm",
		},
	},
	{
		reason: "Visual C++ and .NET runtimes cannot be uninstalled remotely",
		patterns: []string{
			"microsoft visual c++",
			"visual c++ redistributable",
			"visual c++ runtime",
			"microsoft .net",
			".net runtime",
			".net desktop runtime",
			".net core",
			".net framework",
			"asp.net core",
			"windows desktop runtime",
			"microsoft.vcredist",
			"microsoft.dotnet",
		},
	},
}

// CheckUninstallDenied checks whether the program is protected by the local
// hard-coded deny list or by the list of products registered in Windows
// Security Center (ROOT\SecurityCenter2 AntiVirusProduct and FirewallProduct).
// It returns (true, reason) when uninstall must be refused.
func CheckUninstallDenied(prog ProgramIdentity, securityCenterProducts []string) (bool, string) {
	if prog.SystemComponent {
		return true, "system component cannot be uninstalled remotely"
	}

	name := strings.ToLower(strings.TrimSpace(prog.DisplayName))
	pub := strings.ToLower(strings.TrimSpace(prog.Publisher))
	pkg := strings.ToLower(strings.TrimSpace(prog.PackageID))
	regKey := strings.ToLower(strings.TrimSpace(prog.RegistryKey))

	if pub == "ruru" || strings.Contains(pub, "ruru security") {
		return true, "Ruru agent, tray, and updater components cannot be uninstalled remotely"
	}

	fields := []string{name, pub, pkg, regKey}
	for _, rule := range denyRules {
		for _, pat := range rule.patterns {
			for _, f := range fields {
				if f != "" && strings.Contains(f, pat) {
					return true, rule.reason
				}
			}
		}
	}

	for _, scProd := range securityCenterProducts {
		norm := strings.ToLower(strings.TrimSpace(scProd))
		if norm == "" {
			continue
		}
		if name != "" && (name == norm || strings.Contains(name, norm) || strings.Contains(norm, name)) {
			return true, "product registered in Windows Security Center cannot be uninstalled remotely"
		}
	}

	return false, ""
}
