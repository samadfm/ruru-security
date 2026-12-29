// SPDX-License-Identifier: AGPL-3.0-only
package inventory

import (
	"testing"

	"github.com/ruru-security/ruru/internal/softwarepolicy"
)

func TestParseWindowsUninstallEntry(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		raw         RawUninstallEntry
		wantOK      bool
		wantSource  string
		wantMSI     string
		wantSysComp bool
		wantRegKey  string
	}{
		{
			name: "blank display name skipped",
			raw: RawUninstallEntry{
				BasePath: WindowsUninstallPaths[0],
				SubKey:   "Empty",
			},
			wantOK: false,
		},
		{
			name: "MSI via WindowsInstaller=1 and GUID subkey",
			raw: RawUninstallEntry{
				BasePath:            WindowsUninstallPaths[0],
				SubKey:              "{23170f69-40c1-2702-2408-000001000000}",
				DisplayName:         "7-Zip 24.08 (x64 edition)",
				DisplayVersion:      "24.08.00.0",
				Publisher:           "Igor Pavlov",
				WindowsInstaller:    1,
				HasWindowsInstaller: true,
			},
			wantOK:     true,
			wantSource: softwarepolicy.SourceMSI,
			wantMSI:    "{23170F69-40C1-2702-2408-000001000000}",
			wantRegKey: WindowsUninstallPaths[0] + `\{23170f69-40c1-2702-2408-000001000000}`,
		},
		{
			name: "MSI via MsiExec UninstallString on named subkey",
			raw: RawUninstallEntry{
				BasePath:        WindowsUninstallPaths[1],
				SubKey:          "AcmeTool",
				DisplayName:     "Acme Tool",
				DisplayVersion:  "1.2.3",
				Publisher:       "Acme Corp",
				UninstallString: `MsiExec.exe /I{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}`,
			},
			wantOK:     true,
			wantSource: softwarepolicy.SourceMSI,
			wantMSI:    "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
			wantRegKey: WindowsUninstallPaths[1] + `\AcmeTool`,
		},
		{
			name: "winget uninstall string",
			raw: RawUninstallEntry{
				BasePath:        WindowsUninstallPaths[0],
				SubKey:          "Acme.CLI",
				DisplayName:     "Acme CLI",
				DisplayVersion:  "2.0.0",
				Publisher:       "Acme Corp",
				UninstallString: `winget uninstall --id Acme.CLI --exact`,
			},
			wantOK:     true,
			wantSource: softwarepolicy.SourceWinget,
			wantMSI:    "",
			wantRegKey: WindowsUninstallPaths[0] + `\Acme.CLI`,
		},
		{
			name: "EXE uninstaller",
			raw: RawUninstallEntry{
				BasePath:        WindowsUninstallPaths[0],
				SubKey:          "Notepad++",
				DisplayName:     "Notepad++ (64-bit x64)",
				DisplayVersion:  "8.7.0",
				Publisher:       "Notepad++ Team",
				UninstallString: `"C:\Program Files\Notepad++\uninstall.exe"`,
			},
			wantOK:     true,
			wantSource: softwarepolicy.SourceEXE,
			wantMSI:    "",
			wantRegKey: WindowsUninstallPaths[0] + `\Notepad++`,
		},
		{
			name: "unknown when no uninstall string and not WindowsInstaller",
			raw: RawUninstallEntry{
				BasePath:    WindowsUninstallPaths[0],
				SubKey:      "MysteryApp",
				DisplayName: "Mystery App",
			},
			wantOK:     true,
			wantSource: softwarepolicy.SourceUnknown,
			wantMSI:    "",
			wantRegKey: WindowsUninstallPaths[0] + `\MysteryApp`,
		},
		{
			name: "SystemComponent flag preserved",
			raw: RawUninstallEntry{
				BasePath:            WindowsUninstallPaths[0],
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
			wantSysComp: true,
			wantRegKey:  WindowsUninstallPaths[0] + `\{11111111-2222-3333-4444-555555555555}`,
		},
		{
			name: "quoted exe uninstall path",
			raw: RawUninstallEntry{
				BasePath:        WindowsUninstallPaths[0],
				SubKey:          "Acme Tool",
				DisplayName:     "Acme Tool",
				DisplayVersion:  "1.0.0",
				Publisher:       "Acme Corp",
				UninstallString: `"C:\Program Files\Acme Tool\uninstall.exe"`,
			},
			wantOK:     true,
			wantSource: softwarepolicy.SourceEXE,
			wantMSI:    "",
			wantRegKey: WindowsUninstallPaths[0] + `\Acme Tool`,
		},
		{
			name: "msiexec /X uninstall code on UninstallString",
			raw: RawUninstallEntry{
				BasePath:        WindowsUninstallPaths[1],
				SubKey:          "AcmeTool",
				DisplayName:     "Acme Tool",
				DisplayVersion:  "1.2.3",
				Publisher:       "Acme Corp",
				UninstallString: `MsiExec.exe /X{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}`,
			},
			wantOK:     true,
			wantSource: softwarepolicy.SourceMSI,
			wantMSI:    "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
			wantRegKey: WindowsUninstallPaths[1] + `\AcmeTool`,
		},
		{
			name: "msiexec /X uninstall code on QuietUninstallString",
			raw: RawUninstallEntry{
				BasePath:             WindowsUninstallPaths[0],
				SubKey:               "AcmeTool",
				DisplayName:          "Acme Tool",
				DisplayVersion:       "1.2.3",
				Publisher:            "Acme Corp",
				QuietUninstallString: `msiexec.exe /x {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE} /qn`,
			},
			wantOK:     true,
			wantSource: softwarepolicy.SourceMSI,
			wantMSI:    "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
			wantRegKey: WindowsUninstallPaths[0] + `\AcmeTool`,
		},
		{
			name: "quoted msiexec path with /X code",
			raw: RawUninstallEntry{
				BasePath:        WindowsUninstallPaths[0],
				SubKey:          "AcmeTool",
				DisplayName:     "Acme Tool",
				DisplayVersion:  "1.2.3",
				Publisher:       "Acme Corp",
				UninstallString: `"C:\Windows\system32\msiexec.exe" /X{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}`,
			},
			wantOK:     true,
			wantSource: softwarepolicy.SourceMSI,
			wantMSI:    "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
			wantRegKey: WindowsUninstallPaths[0] + `\AcmeTool`,
		},
		{
			name: "empty uninstall strings",
			raw: RawUninstallEntry{
				BasePath:             WindowsUninstallPaths[0],
				SubKey:               "NoUninstaller",
				DisplayName:          "No Uninstaller",
				UninstallString:      "",
				QuietUninstallString: "",
			},
			wantOK:     true,
			wantSource: softwarepolicy.SourceUnknown,
			wantMSI:    "",
			wantRegKey: WindowsUninstallPaths[0] + `\NoUninstaller`,
		},
		{
			name: "empty UninstallString MSI via QuietUninstallString",
			raw: RawUninstallEntry{
				BasePath:             WindowsUninstallPaths[0],
				SubKey:               "AcmeTool",
				DisplayName:          "Acme Tool",
				DisplayVersion:       "1.2.3",
				Publisher:            "Acme Corp",
				UninstallString:      "",
				QuietUninstallString: `MsiExec.exe /X{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}`,
			},
			wantOK:     true,
			wantSource: softwarepolicy.SourceMSI,
			wantMSI:    "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
			wantRegKey: WindowsUninstallPaths[0] + `\AcmeTool`,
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
