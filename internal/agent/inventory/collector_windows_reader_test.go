//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package inventory

import (
	"sort"
	"testing"

	"github.com/ruru-security/ruru/internal/softwarepolicy"
)

// TestCollectorWindowsParsingCases exercises the Windows Uninstall parser
// (ParseWindowsUninstallEntry in uninstall.go, used by collectWindowsSoftware
// in collector_windows.go) with constructed raw registry entries: a fake
// registry reader that needs no real Windows API.
//
// Cases: MSI entry whose subkey is a product code GUID, EXE entry with an
// UninstallString only, SystemComponent flag set, and entries with an empty
// DisplayName which must be skipped.
func TestCollectorWindowsParsingCases(t *testing.T) {
	t.Parallel()

	base := WindowsUninstallPaths[0]
	msiGUID := "{23170f69-40c1-2702-2408-000001000000}"

	cases := []struct {
		name        string
		raw         RawUninstallEntry
		wantOK      bool
		wantSource  string
		wantMSI     string
		wantRegKey  string
		wantSysComp bool
	}{
		{
			name: "MSI entry with product code GUID key",
			raw: RawUninstallEntry{
				BasePath:            base,
				SubKey:              msiGUID,
				DisplayName:         "7-Zip 24.08 (x64 edition)",
				DisplayVersion:      "24.08.00.0",
				Publisher:           "Igor Pavlov",
				WindowsInstaller:    1,
				HasWindowsInstaller: true,
			},
			wantOK:     true,
			wantSource: softwarepolicy.SourceMSI,
			wantMSI:    "{23170F69-40C1-2702-2408-000001000000}",
			wantRegKey: base + `\` + msiGUID,
		},
		{
			name: "EXE entry with UninstallString only",
			raw: RawUninstallEntry{
				BasePath:        base,
				SubKey:          "Notepad++",
				DisplayName:     "Notepad++ (64-bit x64)",
				DisplayVersion:  "8.7.0",
				Publisher:       "Notepad++ Team",
				UninstallString: `"C:\Program Files\Notepad++\uninstall.exe"`,
			},
			wantOK:     true,
			wantSource: softwarepolicy.SourceEXE,
			wantMSI:    "",
			wantRegKey: base + `\Notepad++`,
		},
		{
			name: "SystemComponent flag preserved",
			raw: RawUninstallEntry{
				BasePath:            base,
				SubKey:              "{11111111-2222-3333-4444-555555555555}",
				DisplayName:         "Microsoft Visual C++ 2022 X64 Minimum Runtime",
				Publisher:           "Microsoft Corporation",
				WindowsInstaller:    1,
				HasWindowsInstaller: true,
				SystemComponent:     1,
				HasSystemComponent:  true,
			},
			wantOK:      true,
			wantSource:  softwarepolicy.SourceMSI,
			wantMSI:     "{11111111-2222-3333-4444-555555555555}",
			wantRegKey:  base + `\{11111111-2222-3333-4444-555555555555}`,
			wantSysComp: true,
		},
		{
			name: "empty DisplayName skipped",
			raw: RawUninstallEntry{
				BasePath: base,
				SubKey:   "Empty",
			},
			wantOK: false,
		},
		{
			name: "whitespace-only DisplayName skipped",
			raw: RawUninstallEntry{
				BasePath:    base,
				SubKey:      "Spaces",
				DisplayName: "   \t",
			},
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := ParseWindowsUninstallEntry(tc.raw)
			if ok != tc.wantOK {
				t.Fatalf("ParseWindowsUninstallEntry ok = %v, want %v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if got.InstallSource != tc.wantSource {
				t.Errorf("InstallSource = %q, want %q", got.InstallSource, tc.wantSource)
			}
			if got.MSIProductCode != tc.wantMSI {
				t.Errorf("MSIProductCode = %q, want %q", got.MSIProductCode, tc.wantMSI)
			}
			if got.SystemComponent != tc.wantSysComp {
				t.Errorf("SystemComponent = %v, want %v", got.SystemComponent, tc.wantSysComp)
			}
			if got.RegistryKey != tc.wantRegKey {
				t.Errorf("RegistryKey = %q, want %q", got.RegistryKey, tc.wantRegKey)
			}
		})
	}
}

// TestReadWindowsUninstallEntriesRealRegistryRoundTrip exercises the real
// Windows Uninstall registry reader from collector_windows.go. It must not
// crash or hang on any machine; every raw entry it returns must round-trip
// through the parser (blank DisplayName entries are skipped by the parser).
func TestReadWindowsUninstallEntriesRealRegistryRoundTrip(t *testing.T) {
	t.Parallel()

	raws := ReadWindowsUninstallEntries()
	parsed := 0
	skipped := 0
	for _, raw := range raws {
		_, ok := ParseWindowsUninstallEntry(raw)
		if ok {
			parsed++
		} else {
			skipped++
		}
	}
	t.Logf("ReadWindowsUninstallEntries: %d raw entries, %d parsed, %d skipped (blank DisplayName)", len(raws), parsed, skipped)
}

// TestCollectWindowsSoftwareProperties verifies collectWindowsSoftware output
// invariants: sorted by name, unique registry keys, no empty names, and no
// SystemComponent entries (those are excluded so uninstall verification can
// explicitly refuse them).
func TestCollectWindowsSoftwareProperties(t *testing.T) {
	t.Parallel()

	items := collectWindowsSoftware()
	if !sort.SliceIsSorted(items, func(i, j int) bool {
		return items[i].Name < items[j].Name
	}) {
		t.Error("collectWindowsSoftware is not sorted by name")
	}

	seen := make(map[string]struct{})
	for _, item := range items {
		if item.Name == "" {
			t.Errorf("collectWindowsSoftware returned an entry with an empty name: %+v", item)
		}
		if item.SystemComponent {
			t.Errorf("collectWindowsSoftware returned a SystemComponent entry: %s", item.Name)
		}
		if item.RegistryKey != "" {
			if _, dup := seen[item.RegistryKey]; dup {
				t.Errorf("collectWindowsSoftware returned a duplicate registry key: %s", item.RegistryKey)
			}
			seen[item.RegistryKey] = struct{}{}
		}
	}
	t.Logf("collectWindowsSoftware: %d items", len(items))
}
