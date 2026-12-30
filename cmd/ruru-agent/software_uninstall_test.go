// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/ruru-security/ruru/internal/agent/inventory"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

func makeUninstallEnvelope(t *testing.T, params map[string]any) signedcmd.Envelope {
	t.Helper()
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	return signedcmd.Envelope{
		Action: signedcmd.ActionSoftwareUninstall,
		Params: raw,
	}
}

func TestExecuteIdentitySoftwareUninstall_MSI(t *testing.T) {
	t.Parallel()

	guid := "{23170F69-40C1-2702-2408-000001000000}"
	var gotBin string
	var gotArgs []string

	deps := softwareUninstallDeps{
		readRegistry: func() []inventory.RawUninstallEntry {
			return []inventory.RawUninstallEntry{
				{
					BasePath:            inventory.WindowsUninstallPaths[0],
					SubKey:              guid,
					DisplayName:         "7-Zip 24.08 (x64 edition)",
					DisplayVersion:      "24.08.00.0",
					Publisher:           "Igor Pavlov",
					WindowsInstaller:    1,
					HasWindowsInstaller: true,
				},
			}
		},
		readSecurityCenter: func() ([]string, error) {
			return []string{"Windows Defender"}, nil
		},
		resolveMSIExec: func() (string, error) {
			return `C:\Windows\System32\msiexec.exe`, nil
		},
		runCommand: func(_ context.Context, binary string, args ...string) ([]byte, error) {
			gotBin = binary
			gotArgs = append([]string(nil), args...)
			return []byte("ok"), nil
		},
	}

	env := makeUninstallEnvelope(t, map[string]any{
		"source":           "msi",
		"msi_product_code": strings.ToLower(guid),
		"display_name":     "7-Zip 24.08 (x64 edition)",
		"publisher":        "Igor Pavlov",
		"version":          "24.08.00.0",
	})

	detail, err := executeSoftwareUninstallWithDeps(context.Background(), nil, "", env, deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(detail, "7-Zip") {
		t.Fatalf("unexpected detail: %q", detail)
	}
	if gotBin != `C:\Windows\System32\msiexec.exe` {
		t.Fatalf("binary = %q, want msiexec.exe", gotBin)
	}
	wantArgs := []string{"/x", guid, "/qn", "/norestart"}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("args = %v, want %v", gotArgs, wantArgs)
	}
}

func TestExecuteIdentitySoftwareUninstall_Winget(t *testing.T) {
	t.Parallel()

	var gotBin string
	var gotArgs []string

	deps := softwareUninstallDeps{
		readRegistry: func() []inventory.RawUninstallEntry {
			return []inventory.RawUninstallEntry{
				{
					BasePath:        inventory.WindowsUninstallPaths[0],
					SubKey:          "Acme.CLI",
					DisplayName:     "Acme CLI",
					DisplayVersion:  "1.2.3",
					Publisher:       "Acme Corp",
					UninstallString: `winget uninstall --id Acme.CLI`,
				},
			}
		},
		readSecurityCenter: func() ([]string, error) {
			return nil, nil
		},
		resolveWinget: func() (string, error) {
			return `C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller\winget.exe`, nil
		},
		runCommand: func(_ context.Context, binary string, args ...string) ([]byte, error) {
			gotBin = binary
			gotArgs = append([]string(nil), args...)
			return []byte("Successfully uninstalled"), nil
		},
	}

	env := makeUninstallEnvelope(t, map[string]any{
		"source":       "winget",
		"package_id":   "Acme.CLI",
		"display_name": "Acme CLI",
		"publisher":    "Acme Corp",
		"version":      "1.2.3",
	})

	detail, err := executeSoftwareUninstallWithDeps(context.Background(), nil, "", env, deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(detail, "Acme CLI") {
		t.Fatalf("unexpected detail: %q", detail)
	}
	if !strings.HasSuffix(gotBin, "winget.exe") {
		t.Fatalf("binary = %q, want winget.exe", gotBin)
	}
	wantArgs := []string{"uninstall", "--id", "Acme.CLI", "--exact", "--silent", "--disable-interactivity"}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("args = %v, want %v", gotArgs, wantArgs)
	}
}

func TestExecuteIdentitySoftwareUninstall_Refusals(t *testing.T) {
	t.Parallel()

	guid := "{23170F69-40C1-2702-2408-000001000000}"
	sysCompGUID := "{11111111-2222-3333-4444-555555555555}"
	wscGUID := "{99999999-8888-7777-6666-555555555555}"

	cases := []struct {
		name    string
		params  map[string]any
		entries []inventory.RawUninstallEntry
		wsc     []string
	}{
		{
			name: "registry mismatch on publisher",
			params: map[string]any{
				"source":           "msi",
				"msi_product_code": guid,
				"display_name":     "7-Zip 24.08 (x64 edition)",
				"publisher":        "Wrong Publisher",
				"version":          "24.08.00.0",
			},
			entries: []inventory.RawUninstallEntry{
				{
					BasePath:            inventory.WindowsUninstallPaths[0],
					SubKey:              guid,
					DisplayName:         "7-Zip 24.08 (x64 edition)",
					Publisher:           "Igor Pavlov",
					WindowsInstaller:    1,
					HasWindowsInstaller: true,
				},
			},
		},
		{
			name: "registry entry missing",
			params: map[string]any{
				"source":           "msi",
				"msi_product_code": guid,
				"display_name":     "7-Zip 24.08 (x64 edition)",
				"publisher":        "Igor Pavlov",
				"version":          "24.08.00.0",
			},
			entries: nil,
		},
		{
			name: "SystemComponent=1 in local registry refused",
			params: map[string]any{
				"source":           "msi",
				"msi_product_code": sysCompGUID,
				"display_name":     "Internal Component",
				"publisher":        "Acme Corp",
				"version":          "1.0",
			},
			entries: []inventory.RawUninstallEntry{
				{
					BasePath:            inventory.WindowsUninstallPaths[0],
					SubKey:              sysCompGUID,
					DisplayName:         "Internal Component",
					Publisher:           "Acme Corp",
					WindowsInstaller:    1,
					HasWindowsInstaller: true,
					SystemComponent:     1,
					HasSystemComponent:  true,
				},
			},
		},
		{
			name: "hard-coded deny list refuses Ruru Agent",
			params: map[string]any{
				"source":           "msi",
				"msi_product_code": guid,
				"display_name":     "Ruru Agent",
				"publisher":        "Ruru Security",
				"version":          "1.0.0",
			},
			entries: []inventory.RawUninstallEntry{
				{
					BasePath:            inventory.WindowsUninstallPaths[0],
					SubKey:              guid,
					DisplayName:         "Ruru Agent",
					Publisher:           "Ruru Security",
					WindowsInstaller:    1,
					HasWindowsInstaller: true,
				},
			},
		},
		{
			name: "Windows Security Center registered product refused",
			params: map[string]any{
				"source":           "msi",
				"msi_product_code": wscGUID,
				"display_name":     "Acme Endpoint Shield",
				"publisher":        "Acme Security",
				"version":          "3.0.0",
			},
			entries: []inventory.RawUninstallEntry{
				{
					BasePath:            inventory.WindowsUninstallPaths[0],
					SubKey:              wscGUID,
					DisplayName:         "Acme Endpoint Shield",
					Publisher:           "Acme Security",
					WindowsInstaller:    1,
					HasWindowsInstaller: true,
				},
			},
			wsc: []string{"Acme Endpoint Shield"},
		},
		{
			name: "invalid MSI GUID refused",
			params: map[string]any{
				"source":           "msi",
				"msi_product_code": "{23170F69-40C1-2702-2408-000001000000} & calc.exe",
				"display_name":     "7-Zip",
				"publisher":        "Igor Pavlov",
				"version":          "24.08",
			},
		},
		{
			name: "uninstall_string rejected on identity path",
			params: map[string]any{
				"source":           "msi",
				"msi_product_code": guid,
				"display_name":     "7-Zip",
				"publisher":        "Igor Pavlov",
				"version":          "24.08",
				"uninstall_string": "msiexec /x " + guid,
			},
		},
		{
			name: "exe source refused",
			params: map[string]any{
				"source":       "exe",
				"display_name": "Notepad++",
				"publisher":    "Notepad++ Team",
				"version":      "8.7",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ran := false
			deps := softwareUninstallDeps{
				readRegistry:       func() []inventory.RawUninstallEntry { return tc.entries },
				readSecurityCenter: func() ([]string, error) { return tc.wsc, nil },
				resolveMSIExec:     func() (string, error) { return "msiexec.exe", nil },
				resolveWinget:      func() (string, error) { return "winget.exe", nil },
				runCommand: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
					ran = true
					return nil, nil
				},
			}
			env := makeUninstallEnvelope(t, tc.params)
			if _, err := executeSoftwareUninstallWithDeps(context.Background(), nil, "", env, deps); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if ran {
				t.Fatalf("runner must never be called when %s is refused", tc.name)
			}
		})
	}
}

func TestUninstallMSIAlreadyRemovedCountsAsSuccess(t *testing.T) {
	t.Parallel()

	guid := "{23170F69-40C1-2702-2408-000001000000}"
	deps := softwareUninstallDeps{
		readRegistry: func() []inventory.RawUninstallEntry {
			return []inventory.RawUninstallEntry{{
				BasePath:            inventory.WindowsUninstallPaths[0],
				SubKey:              guid,
				DisplayName:         "7-Zip 24.08 (x64 edition)",
				DisplayVersion:      "24.08.00.0",
				Publisher:           "Igor Pavlov",
				WindowsInstaller:    1,
				HasWindowsInstaller: true,
			}}
		},
		readSecurityCenter: func() ([]string, error) { return []string{"Windows Defender"}, nil },
		resolveMSIExec:     func() (string, error) { return `C:\Windows\System32\msiexec.exe`, nil },
		runCommand: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte("This action is only valid for products that are currently installed."), errors.New("exit status 1605")
		},
	}
	env := makeUninstallEnvelope(t, map[string]any{
		"source":           "msi",
		"msi_product_code": strings.ToLower(guid),
		"display_name":     "7-Zip 24.08 (x64 edition)",
		"publisher":        "Igor Pavlov",
		"version":          "24.08.00.0",
	})
	detail, err := executeSoftwareUninstallWithDeps(context.Background(), nil, "", env, deps)
	if err != nil {
		t.Fatalf("exit 1605 must count as already uninstalled, got error: %v", err)
	}
	if !strings.Contains(detail, "already uninstalled") {
		t.Fatalf("unexpected detail: %q", detail)
	}
}
