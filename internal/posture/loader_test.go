// SPDX-License-Identifier: AGPL-3.0-only
package posture

import (
	"strings"
	"testing"
	"testing/fstest"
)

func TestLoadEmbeddedChecksMatchesCatalogueMetadata(t *testing.T) {
	t.Parallel()

	checks, err := LoadEmbeddedChecks()
	if err != nil {
		t.Fatalf("LoadEmbeddedChecks failed: %v", err)
	}
	if len(checks) != 26 {
		t.Fatalf("got %d checks, want 26", len(checks))
	}

	type wantMeta struct {
		id       string
		group    Group
		weight   int
		probe    ProbeType
		requires int
	}
	expected := []wantMeta{
		{"RURU-POS-0001", GroupProtection, 10, ProbeWMIProperty, 1},
		{"RURU-POS-0002", GroupUpdates, 7, ProbeWMIProperty, 1},
		{"RURU-POS-0003", GroupProtection, 8, ProbeWMIProperty, 1},
		{"RURU-POS-0004", GroupNetwork, 9, ProbeWMIAll, 0},
		{"RURU-POS-0005", GroupData, 8, ProbeBuiltin, 0},
		{"RURU-POS-0006", GroupAccounts, 9, ProbeBuiltin, 0},
		{"RURU-POS-0007", GroupAccounts, 6, ProbeBuiltin, 0},
		{"RURU-POS-0008", GroupUpdates, 8, ProbeBuiltin, 0},
		{"RURU-POS-0009", GroupNetwork, 7, ProbeBuiltin, 0},
		{"RURU-POS-0010", GroupNetwork, 6, ProbeBuiltin, 0},
		{"RURU-POS-0011", GroupNetwork, 3, ProbeBuiltin, 0},
		{"RURU-POS-0012", GroupProtection, 3, ProbeBuiltin, 0},
		{"RURU-POS-1001", GroupUpdates, 9, ProbeBuiltin, 0},
		{"RURU-POS-1002", GroupUpdates, 8, ProbeBuiltin, 0},
		{"RURU-POS-1003", GroupNetwork, 9, ProbeBuiltin, 0},
		{"RURU-POS-1004", GroupAccounts, 8, ProbeBuiltin, 0},
		{"RURU-POS-1005", GroupAccounts, 7, ProbeBuiltin, 0},
		{"RURU-POS-1006", GroupUpdates, 5, ProbeBuiltin, 0},
		{"RURU-POS-2001", GroupData, 9, ProbeBuiltin, 0},
		{"RURU-POS-2002", GroupNetwork, 8, ProbeBuiltin, 0},
		{"RURU-POS-2003", GroupProtection, 8, ProbeBuiltin, 0},
		{"RURU-POS-2004", GroupProtection, 9, ProbeBuiltin, 0},
		{"RURU-POS-2005", GroupProtection, 7, ProbeBuiltin, 0},
		{"RURU-POS-2006", GroupUpdates, 8, ProbeBuiltin, 0},
		{"RURU-POS-2007", GroupUpdates, 9, ProbeBuiltin, 0},
		{"RURU-POS-2008", GroupAccounts, 7, ProbeBuiltin, 0},
	}

	for i, want := range expected {
		got := checks[i]
		if got.ID != want.id || got.Group != want.group || got.Weight != want.weight ||
			got.Probe.Type != want.probe || len(got.Requires) != want.requires {
			t.Errorf("check[%d] = (%s, %s, w=%d, probe=%s, req=%d), want %+v",
				i, got.ID, got.Group, got.Weight, got.Probe.Type, len(got.Requires), want)
		}
	}

	if failures := RunFixtures(checks); len(failures) > 0 {
		t.Fatalf("embedded check fixtures failed: %+v", failures)
	}
}

func TestEmbeddedCheckGuidanceMatchesPlatforms(t *testing.T) {
	checks, err := LoadEmbeddedChecks()
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range checks {
		guidance := strings.Join(append([]string{check.Title, check.Reason}, check.Fix.Manual...), " ")
		if containsPlatform(check.Platforms, "linux") {
			for _, windowsWord := range []string{"Windows", "Defender", "BitLocker", "PowerShell", "Registry"} {
				if strings.Contains(strings.ToLower(guidance), strings.ToLower(windowsWord)) {
					t.Errorf("Linux check %s guidance contains Windows term %q", check.ID, windowsWord)
				}
			}
			if strings.HasPrefix(check.ID, "RURU-POS-100") {
				var ubuntu, rhel bool
				for _, step := range check.Fix.Manual {
					ubuntu = ubuntu || strings.Contains(step, "Ubuntu:")
					rhel = rhel || strings.Contains(step, "RHEL:")
				}
				if !ubuntu || !rhel {
					t.Errorf("Linux check %s must include Ubuntu and RHEL steps", check.ID)
				}
			}
		}
		if containsPlatform(check.Platforms, "windows") {
			for _, linuxWord := range []string{"Linux", "Ubuntu", "RHEL"} {
				if strings.Contains(strings.ToLower(guidance), strings.ToLower(linuxWord)) {
					t.Errorf("Windows check %s guidance contains Linux term %q", check.ID, linuxWord)
				}
			}
		}
	}
}

func containsPlatform(platforms []string, want string) bool {
	for _, platform := range platforms {
		if platform == want {
			return true
		}
	}
	return false
}

func TestLoadCheckYAMLRejectsAdversarialInputs(t *testing.T) {
	t.Parallel()

	validYAML := `
id: RURU-POS-0099
version: 1
title: Sample check
group: protection
weight: 5
platforms: [windows11]
probe:
  type: builtin
  name: sample_probe
expect:
  operator: "true"
on_probe_error: unknown
reason: Sample plain language reason.
fix:
  manual: [Do step 1]
  automatic: none
  strengthens: true
tests:
  - { given: true, want: pass }
  - { given: false, want: fail }
`

	if _, err := LoadCheckYAML(strings.NewReader(validYAML)); err != nil {
		t.Fatalf("valid YAML failed: %v", err)
	}

	// Unknown top level field rejected by KnownFields(true).
	unknownTop := validYAML + "\nshell_exec: whoami\n"
	if _, err := LoadCheckYAML(strings.NewReader(unknownTop)); err == nil {
		t.Errorf("expected unknown top level field to be rejected")
	}

	// Unknown nested field rejected by KnownFields(true).
	unknownNested := strings.Replace(validYAML, "name: sample_probe", "name: sample_probe\n  script: bad", 1)
	if _, err := LoadCheckYAML(strings.NewReader(unknownNested)); err == nil {
		t.Errorf("expected unknown nested field to be rejected")
	}

	// Exceeding 64 KiB cap rejected.
	huge := validYAML + "\n# " + strings.Repeat("A", MaxYAMLBytes+128) + "\n"
	if _, err := LoadCheckYAML(strings.NewReader(huge)); err == nil {
		t.Errorf("expected YAML over 64 KiB to be rejected")
	}

	// Multi document YAML rejected.
	multiDoc := validYAML + "\n---\nid: RURU-POS-0100\n"
	if _, err := LoadCheckYAML(strings.NewReader(multiDoc)); err == nil {
		t.Errorf("expected multi document YAML to be rejected")
	}

	// Duplicate IDs across files in fs.FS rejected.
	dupFS := fstest.MapFS{
		"checks/a.yaml": &fstest.MapFile{Data: []byte(validYAML)},
		"checks/b.yaml": &fstest.MapFile{Data: []byte(validYAML)},
	}
	if _, err := LoadChecksFS(dupFS, "checks"); err == nil {
		t.Errorf("expected duplicate check ID across files to be rejected")
	}
}
