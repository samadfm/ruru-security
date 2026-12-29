//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package shield

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ruru-security/ruru/internal/agent"
)

// TestValidateCustomScanPathTable verifies path validation on Windows:
// accepts normal file, normal folder, and local drive root; rejects UNC, \\?\,
// \\.\, NTFS junction inside t.TempDir(), very long path, missing path, and ADS.
func TestValidateCustomScanPathTable(t *testing.T) {
	tmp := t.TempDir()
	normalFile := filepath.Join(tmp, "sample.txt")
	if err := os.WriteFile(normalFile, []byte("hello"), 0o600); err != nil {
		t.Fatalf("write sample file: %v", err)
	}
	normalDir := filepath.Join(tmp, "folder")
	if err := os.MkdirAll(normalDir, 0o700); err != nil {
		t.Fatalf("mkdir folder: %v", err)
	}

	// Create an NTFS junction strictly inside t.TempDir() (NEVER in C:\RURU-build).
	jTarget := filepath.Join(tmp, "jtarget")
	jLink := filepath.Join(tmp, "jlink")
	if err := os.MkdirAll(jTarget, 0o700); err != nil {
		t.Fatalf("mkdir jtarget: %v", err)
	}
	cmdPath, err := agent.ResolveSystemBinary("cmd")
	if err != nil {
		t.Fatalf("resolve cmd path: %v", err)
	}
	// #nosec G204 -- creating test junction strictly inside t.TempDir().
	if out, err := exec.Command(cmdPath, "/c", "mklink", "/J", jLink, jTarget).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, string(out))
	}
	t.Cleanup(func() {
		// #nosec G204 -- removing test junction strictly inside t.TempDir().
		_ = exec.Command(cmdPath, "/c", "rmdir", jLink).Run()
	})
	fileInsideJunction := filepath.Join(jLink, "inside.txt")
	_ = os.WriteFile(filepath.Join(jTarget, "inside.txt"), []byte("x"), 0o600)

	driveRoot := filepath.VolumeName(tmp) + `\`

	cases := []struct {
		name   string
		path   string
		wantOK bool
	}{
		{"normal file", normalFile, true},
		{"normal folder", normalDir, true},
		{"local drive root", driveRoot, true},
		{"UNC path", `\\127.0.0.1\c$\Windows`, false},
		{"extended prefix \\\\?\\", `\\?\` + normalFile, false},
		{"device path \\\\.\\", `\\.\PhysicalDrive0`, false},
		{"junction root", jLink, false},
		{"file through junction", fileInsideJunction, false},
		{"very long path", filepath.Join(tmp, strings.Repeat("a", 1030)), false},
		{"missing path", filepath.Join(tmp, "does-not-exist.exe"), false},
		{"alternate data stream", normalFile + ":stream", false},
		{"dotdot traversal", filepath.Join(tmp, "folder") + `\..\sample.txt`, false},
	}

	for _, tc := range cases {
		got, err := ValidateCustomScanPath(tc.path)
		if tc.wantOK && err != nil {
			t.Errorf("%s (%q): unexpected error: %v", tc.name, tc.path, err)
		}
		if !tc.wantOK && err == nil {
			t.Errorf("%s (%q): expected rejection, got accepted (%q)", tc.name, tc.path, got)
		}
	}
}

// TestIsUnderAnyRootRejectsSiblingPrefix verifies F1: a sibling folder
// sharing a prefix (C:\Program Files\Windows Defender Evil) is rejected.
func TestIsUnderAnyRootRejectsSiblingPrefix(t *testing.T) {
	roots := []string{
		`C:\Program Files\Windows Defender`,
		`C:\ProgramData\Microsoft\Windows Defender\Platform`,
	}
	cases := []struct {
		path string
		want bool
	}{
		{`C:\Program Files\Windows Defender\MpCmdRun.exe`, true},
		{`C:\Program Files\Windows Defender`, true},
		{`C:\Program Files\Windows Defender Evil\MpCmdRun.exe`, false},
		{`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.2401\MpCmdRun.exe`, true},
		{`C:\ProgramData\Microsoft\Windows Defender\PlatformEvil\MpCmdRun.exe`, false},
	}
	for _, tc := range cases {
		if got := isUnderAnyRoot(tc.path, roots); got != tc.want {
			t.Errorf("isUnderAnyRoot(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}
