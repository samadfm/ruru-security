// SPDX-License-Identifier: AGPL-3.0-only
package softwarepolicy

import "testing"

func TestIsValidMSIGUIDAndNormalize(t *testing.T) {
	t.Parallel()

	valid := "{23170f69-40c1-2702-2408-000001000000}"
	if !IsValidMSIGUID(valid) {
		t.Fatalf("expected %q to be a valid MSI GUID", valid)
	}
	norm, ok := NormalizeMSIGUID("  " + valid + " ")
	if !ok || norm != "{23170F69-40C1-2702-2408-000001000000}" {
		t.Fatalf("NormalizeMSIGUID = (%q, %v), want uppercase braced GUID", norm, ok)
	}

	bad := []string{
		"",
		"23170f69-40c1-2702-2408-000001000000", // missing braces
		"{23170f6940c127022408000001000000}",   // missing dashes
		"{23170f69-40c1-2702-2408-00000100000}",
		"{23170f69-40c1-2702-2408-000001000000} & calc.exe",
		"{23170f69-40c1-2702-2408-000001000000};calc.exe",
		"{23170f69-40c1-2702-2408-000001000000} calc.exe",
		"calc.exe {23170f69-40c1-2702-2408-000001000000}",
		"{ZZZZZZZZ-40C1-2702-2408-000001000000}",
	}
	for _, s := range bad {
		if IsValidMSIGUID(s) {
			t.Errorf("expected %q to be rejected as MSI GUID", s)
		}
		if _, ok := NormalizeMSIGUID(s); ok {
			t.Errorf("expected NormalizeMSIGUID(%q) to fail", s)
		}
	}

	lower := "{23170f69-40c1-2702-2408-000001000000}"
	if !IsValidMSIGUID(lower) {
		t.Errorf("expected %q to be a valid lowercase MSI GUID", lower)
	}
	norm, ok = NormalizeMSIGUID(lower)
	if !ok || norm != "{23170F69-40C1-2702-2408-000001000000}" {
		t.Errorf("NormalizeMSIGUID(%q) = (%q, %v), want uppercase braced GUID", lower, norm, ok)
	}
}

func TestExtractMSIGUID(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   string
		want string
	}{
		{"{23170f69-40c1-2702-2408-000001000000}", "{23170F69-40C1-2702-2408-000001000000}"},
		{"product {23170f69-40c1-2702-2408-000001000000} installed", "{23170F69-40C1-2702-2408-000001000000}"},
		{"{23170F69-40C1-2702-2408-000001000000}", "{23170F69-40C1-2702-2408-000001000000}"},
		{"{23170f69-40c1-2702-2408-000001000000} and {6B544D72-4E30-4F9A-8E00-000001000000}", "{23170F69-40C1-2702-2408-000001000000}"},
		{"no guid here", ""},
		{"", ""},
		{"{23170f69-40c1-2702-2408-00000100}", ""},
	}
	for _, tc := range cases {
		if got := ExtractMSIGUID(tc.in); got != tc.want {
			t.Errorf("ExtractMSIGUID(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestIsValidWingetID(t *testing.T) {
	t.Parallel()

	for _, okID := range []string{"7zip.7zip", "Mozilla.Firefox", "Google.Chrome.EXE", "Notepad++.Notepad++"} {
		if !IsValidWingetID(okID) {
			t.Errorf("expected %q to be valid winget ID", okID)
		}
	}
	for _, badID := range []string{"", "nodot", "bad id", "foo;calc", "../etc", ".leading.dot"} {
		if IsValidWingetID(badID) {
			t.Errorf("expected %q to be rejected as winget ID", badID)
		}
	}
}

func TestCheckUninstallDenied(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		prog       ProgramIdentity
		wsc        []string
		wantDenied bool
	}{
		{
			name:       "regular MSI app allowed",
			prog:       ProgramIdentity{DisplayName: "7-Zip 24.08 (x64 edition)", Publisher: "Igor Pavlov"},
			wantDenied: false,
		},
		{
			name:       "system component denied",
			prog:       ProgramIdentity{DisplayName: "Some App", Publisher: "Acme", SystemComponent: true},
			wantDenied: true,
		},
		{
			name:       "Ruru agent denied",
			prog:       ProgramIdentity{DisplayName: "Ruru Agent", Publisher: "Ruru Security"},
			wantDenied: true,
		},
		{
			name:       "Ruru tray denied",
			prog:       ProgramIdentity{DisplayName: "Ruru Tray", Publisher: "Ruru"},
			wantDenied: true,
		},
		{
			name:       "Ruru updater denied",
			prog:       ProgramIdentity{DisplayName: "Ruru Updater", Publisher: "Example"},
			wantDenied: true,
		},
		{
			name:       "Microsoft Defender denied",
			prog:       ProgramIdentity{DisplayName: "Microsoft Defender", Publisher: "Microsoft Corporation"},
			wantDenied: true,
		},
		{
			name:       "CrowdStrike EDR denied",
			prog:       ProgramIdentity{DisplayName: "CrowdStrike Windows Sensor", Publisher: "CrowdStrike, Inc."},
			wantDenied: true,
		},
		{
			name:       "Sophos AV denied",
			prog:       ProgramIdentity{DisplayName: "Sophos Endpoint Agent", Publisher: "Sophos Limited"},
			wantDenied: true,
		},
		{
			name:       "WireGuard VPN denied",
			prog:       ProgramIdentity{DisplayName: "WireGuard", Publisher: "WireGuard LLC"},
			wantDenied: true,
		},
		{
			name:       "Tailscale VPN denied",
			prog:       ProgramIdentity{DisplayName: "Tailscale", Publisher: "Tailscale Inc."},
			wantDenied: true,
		},
		{
			name:       "NetBird VPN denied",
			prog:       ProgramIdentity{DisplayName: "NetBird", Publisher: "NetBird GmbH"},
			wantDenied: true,
		},
		{
			name:       "Visual C++ runtime denied",
			prog:       ProgramIdentity{DisplayName: "Microsoft Visual C++ 2015-2022 Redistributable (x64)", Publisher: "Microsoft Corporation"},
			wantDenied: true,
		},
		{
			name:       ".NET runtime denied",
			prog:       ProgramIdentity{DisplayName: "Microsoft Windows Desktop Runtime - 8.0.10 (x64)", Publisher: "Microsoft Corporation"},
			wantDenied: true,
		},
		{
			name:       "Windows Security Center registered product denied",
			prog:       ProgramIdentity{DisplayName: "Acme Endpoint Shield", Publisher: "Acme Corp"},
			wsc:        []string{"Acme Endpoint Shield"},
			wantDenied: true,
		},
		{
			name:       "Unrelated app not denied when WSC has another product",
			prog:       ProgramIdentity{DisplayName: "Notepad++ (64-bit x64)", Publisher: "Notepad++ Team"},
			wsc:        []string{"Windows Defender", "Acme Endpoint Shield"},
			wantDenied: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			denied, reason := CheckUninstallDenied(tc.prog, tc.wsc)
			if denied != tc.wantDenied {
				t.Fatalf("CheckUninstallDenied(%+v) = (%v, %q), want %v", tc.prog, denied, reason, tc.wantDenied)
			}
			if denied && reason == "" {
				t.Fatalf("expected non-empty reason when denied")
			}
		})
	}
}

// fakeSecurityCenterProducts simulates the display names returned by the
// Windows Security Center query (ROOT\SecurityCenter2 AntiVirusProduct and
// FirewallProduct). None of these names appear in the static deny list in
// denylist.go, so any denial for one of them must come from the Security
// Center check itself.
var fakeSecurityCenterProducts = []string{
	"Contoso Endpoint Protection",
	"Fabrikam Antivirus",
	"Example Security Suite",
}

func TestCheckUninstallDeniedSecurityCenterProductDeniedEvenWhenNotInStaticList(t *testing.T) {
	t.Parallel()

	for _, product := range fakeSecurityCenterProducts {
		prog := ProgramIdentity{DisplayName: product, Publisher: "Example Vendor"}

		denied, reason := CheckUninstallDenied(prog, []string{product})
		if !denied {
			t.Errorf("CheckUninstallDenied(%q, [%q]) = (%v, %q), want denied", product, product, denied, reason)
		}
		if reason == "" {
			t.Errorf("expected non-empty reason for Security Center product %q", product)
		}

		denied, _ = CheckUninstallDenied(prog, []string{})
		if denied {
			t.Errorf("CheckUninstallDenied(%q, []) = denied, want allowed: product is not in the static deny list", product)
		}
	}
}

// CheckUninstallDenied lowercases every identity field before matching, so the
// deny list must catch programs regardless of letter case. Registry keys carry
// backslash path separators, so a deny pattern must match as a contiguous
// substring and must not match across a separator.
func TestCheckUninstallDeniedCaseAndSeparators(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		prog       ProgramIdentity
		wantDenied bool
	}{
		{
			name:       "uppercase display name is denied",
			prog:       ProgramIdentity{DisplayName: "RURU AGENT", Publisher: "Example"},
			wantDenied: true,
		},
		{
			name:       "mixed case display name is denied",
			prog:       ProgramIdentity{DisplayName: "rUrU aGeNt", Publisher: "Example"},
			wantDenied: true,
		},
		{
			name:       "uppercase dotted pattern is denied",
			prog:       ProgramIdentity{DisplayName: "RURU.AGENT", Publisher: "Example"},
			wantDenied: true,
		},
		{
			name:       "uppercase publisher is denied",
			prog:       ProgramIdentity{DisplayName: "Other Tool", Publisher: "RURU"},
			wantDenied: true,
		},
		{
			name:       "uppercase defender is denied",
			prog:       ProgramIdentity{DisplayName: "MICROSOFT DEFENDER", Publisher: "Microsoft Corporation"},
			wantDenied: true,
		},
		{
			name:       "uppercase package id is denied",
			prog:       ProgramIdentity{DisplayName: "Other", Publisher: "Example", PackageID: "RURU-AGENT"},
			wantDenied: true,
		},
		{
			name:       "uppercase crowdstrike is denied",
			prog:       ProgramIdentity{DisplayName: "CROWDSTRIKE FALCON SENSOR", Publisher: "CrowdStrike, Inc."},
			wantDenied: true,
		},
		{
			name:       "registry key with backslashes is denied",
			prog:       ProgramIdentity{DisplayName: "Other", Publisher: "Example", RegistryKey: `HKEY_LOCAL_MACHINE\SOFTWARE\Ruru Agent\Uninstall`},
			wantDenied: true,
		},
		{
			name:       "registry key with forward slashes is denied",
			prog:       ProgramIdentity{DisplayName: "Other", Publisher: "Example", RegistryKey: `HKEY_LOCAL_MACHINE/SOFTWARE/Ruru Agent/Uninstall`},
			wantDenied: true,
		},
		{
			name:       "registry key dotted segment is denied",
			prog:       ProgramIdentity{DisplayName: "Other", Publisher: "Example", RegistryKey: `HKEY_LOCAL_MACHINE\SOFTWARE\Ruru.Agent\Uninstall`},
			wantDenied: true,
		},
		{
			name:       "backslash between words is not a match",
			prog:       ProgramIdentity{DisplayName: "Other", Publisher: "Example", RegistryKey: `HKEY_LOCAL_MACHINE\SOFTWARE\Ruru\Agent\Uninstall`},
			wantDenied: false,
		},
		{
			name:       "unrelated app with backslashes is allowed",
			prog:       ProgramIdentity{DisplayName: "7-Zip", Publisher: "Igor Pavlov", RegistryKey: `HKEY_LOCAL_MACHINE\SOFTWARE\7-Zip`},
			wantDenied: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			denied, reason := CheckUninstallDenied(tc.prog, nil)
			if denied != tc.wantDenied {
				t.Fatalf("CheckUninstallDenied(%+v) = (%v, %q), want %v", tc.prog, denied, reason, tc.wantDenied)
			}
			if denied && reason == "" {
				t.Fatalf("expected non-empty reason when denied")
			}
		})
	}
}

func TestCheckUninstallDeniedEmptySecurityCenterLeavesStaticList(t *testing.T) {
	t.Parallel()

	staticDenied := ProgramIdentity{DisplayName: "CrowdStrike Windows Sensor", Publisher: "CrowdStrike, Inc."}
	staticAllowed := ProgramIdentity{DisplayName: "7-Zip 24.08 (x64 edition)", Publisher: "Igor Pavlov"}

	for _, wsc := range [][]string{nil, {}} {
		denied, reason := CheckUninstallDenied(staticDenied, wsc)
		if !denied {
			t.Errorf("CheckUninstallDenied(static product, %v) = (%v, %q), want denied", wsc, denied, reason)
		}

		denied, _ = CheckUninstallDenied(staticAllowed, wsc)
		if denied {
			t.Errorf("CheckUninstallDenied(allowed product, %v) = denied, want allowed", wsc)
		}
	}
}
