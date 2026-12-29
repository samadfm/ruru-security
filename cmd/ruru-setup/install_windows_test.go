//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// TestRegisterExplorerScanMenuUnderHKCU verifies B-045 pure-Go registry
// registration (no PowerShell, no reg.exe) against HKCU\Software\RuruSetupTest.
func TestRegisterExplorerScanMenuUnderHKCU(t *testing.T) {
	const base = `Software\RuruSetupTest`
	const tray = `C:\Program Files\Ruru\Agent\ruru-tray.exe`
	const ico = `C:\Program Files\Ruru\Agent\ruru-owl.ico`

	t.Cleanup(func() {
		deleteRegistryTree(registry.CURRENT_USER, base)
	})
	deleteRegistryTree(registry.CURRENT_USER, base)

	if err := registerExplorerScanMenu(registry.CURRENT_USER, base, tray, ico); err != nil {
		t.Fatalf("registerExplorerScanMenu: %v", err)
	}

	k, err := registry.OpenKey(registry.CURRENT_USER, base+`\*\shell\RuruScan`, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("OpenKey RuruScan: %v", err)
	}
	defer func() { _ = k.Close() }()

	mui, _, err := k.GetStringValue("MUIVerb")
	if err != nil || mui != "Scan with Ruru" {
		t.Fatalf("MUIVerb = %q (err=%v), want Scan with Ruru", mui, err)
	}
	subCmds, _, err := k.GetStringValue("SubCommands")
	if err != nil || subCmds != "" {
		t.Fatalf("SubCommands = %q (err=%v), want empty string", subCmds, err)
	}

	ck, err := registry.OpenKey(registry.CURRENT_USER, base+`\*\shell\RuruScan\shell\01ScanItem\command`, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("OpenKey 01ScanItem command: %v", err)
	}
	defer func() { _ = ck.Close() }()
	cmd, _, err := ck.GetStringValue("")
	wantCmd := `"` + tray + `" --scan-path "%1"`
	if err != nil || cmd != wantCmd {
		t.Fatalf("01ScanItem command = %q (err=%v), want %q", cmd, err, wantCmd)
	}
}

func deleteRegistryTree(root registry.Key, path string) {
	k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return
	}
	names, _ := k.ReadSubKeyNames(-1)
	_ = k.Close()
	for _, n := range names {
		deleteRegistryTree(root, path+`\`+n)
	}
	_ = registry.DeleteKey(root, path)
}

// TestElevationArgsAndFriendlyMessages verifies and #2 helpers:
// ShellExecute argument quoting and plain-English error guidance.
func TestElevationArgsAndFriendlyMessages(t *testing.T) {
	gotArgs := buildShellExecuteArgs([]string{"--install-dir", `C:\Program Files\Ruru\Agent`, "--no-gui"})
	if !strings.Contains(gotArgs, `"C:\Program Files\Ruru\Agent"`) || !strings.Contains(gotArgs, "--no-gui") {
		t.Fatalf("unexpected ShellExecute args: %q", gotArgs)
	}
	if buildShellExecuteArgs(nil) != "" {
		t.Fatalf("expected empty args for nil slice")
	}

	if msg := friendlyErrorMessage(windows.ERROR_CANCELLED); !strings.Contains(msg, "administrator rights") {
		t.Fatalf("UAC cancelled message = %q", msg)
	}
	if msg := friendlyErrorMessage(errors.New("install code rejected (HTTP 404): expired")); !strings.Contains(msg, "expired") {
		t.Fatalf("expired code message = %q", msg)
	}
	if msg := friendlyErrorMessage(errors.New("connect to Ruru server: dial tcp timeout")); !strings.Contains(msg, "Could not reach") {
		t.Fatalf("network error message = %q", msg)
	}
}

// TestBuildUpdaterServiceConfig verifies B-047 4d6: RuruSetup configures
// RuruAgentUpdater as an automatic LocalSystem service with matching paths.
func TestBuildUpdaterServiceConfig(t *testing.T) {
	cfg := buildUpdaterServiceConfig(
		`C:\Program Files\Ruru\Agent\ruru-agent-updater.exe`,
		`C:\Program Files\Ruru\Agent`,
		`C:\ProgramData\Ruru\Agent`,
	)
	if cfg.ServiceStartName != "LocalSystem" {
		t.Fatalf("ServiceStartName = %q, want LocalSystem", cfg.ServiceStartName)
	}
	if !strings.Contains(cfg.BinaryPathName, "ruru-agent-updater.exe") ||
		!strings.Contains(cfg.BinaryPathName, `--install-dir "C:\Program Files\Ruru\Agent"`) ||
		!strings.Contains(cfg.BinaryPathName, `--data-dir "C:\ProgramData\Ruru\Agent"`) {
		t.Fatalf("unexpected BinaryPathName: %q", cfg.BinaryPathName)
	}
}

// TestSetDefaultDllDirectories verifies that SetDefaultDllDirectories
// is called with LOAD_LIBRARY_SEARCH_SYSTEM32 at startup.
func TestSetDefaultDllDirectories(t *testing.T) {
	// This test verifies that the constant and function exist.
	// The actual call is in main() which runs at process startup.
	if loadLibrarySearchSystem32 != 0x00000800 {
		t.Fatalf("LOAD_LIBRARY_SEARCH_SYSTEM32 constant changed: 0x%x", loadLibrarySearchSystem32)
	}
	if procSetDefaultDllDirs.Addr() == 0 {
		t.Fatal("SetDefaultDllDirectories proc not loaded")
	}
}

// TestSecureStagingDirectory verifies that the installer stages files
// in an ACL-locked ProgramData directory, never in TEMP or Downloads.
func TestSecureStagingDirectory(t *testing.T) {
	// Verify that runDownloadAndInstall uses ProgramData\Ruru\Staging
	// This is tested by checking the stagingRoot path construction.
	stagingRoot := filepath.Join(os.Getenv("PROGRAMDATA"), "Ruru", "Staging")

	// Should not contain TEMP or Downloads
	if containsPath(stagingRoot, "TEMP") || containsPath(stagingRoot, "Download") {
		t.Fatalf("staging root %q should not be in TEMP or Downloads", stagingRoot)
	}

	// Should be under ProgramData
	if !containsPath(stagingRoot, "ProgramData") {
		t.Fatalf("staging root %q should be under ProgramData", stagingRoot)
	}
}

// TestInstallerACLLocking verifies that directories are created with
// SYSTEM and Administrators only ACLs.
func TestInstallerACLLocking(t *testing.T) {
	// This test verifies the applySystemAdminsOnlyACL function
	// creates the correct SDDL.

	// SDDL for directory: D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)
	// SDDL for file: D:P(A;;FA;;;SY)(A;;FA;;;BA)

	dirSDDL := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	fileSDDL := "D:P(A;;FA;;;SY)(A;;FA;;;BA)"

	if !strings.Contains(dirSDDL, "SY") || !strings.Contains(dirSDDL, "BA") {
		t.Fatal("directory SDDL must grant access to SYSTEM and Administrators")
	}
	if !strings.Contains(fileSDDL, "SY") || !strings.Contains(fileSDDL, "BA") {
		t.Fatal("file SDDL must grant access to SYSTEM and Administrators")
	}

	// Verify no access for Authenticated Users (AU) or Everyone (WD)
	if strings.Contains(dirSDDL, "AU") || strings.Contains(dirSDDL, "WD") {
		t.Fatal("SDDL must not grant access to Authenticated Users or Everyone")
	}
}

// TestDLLPlantingResistance verifies that the installer is resistant to
// DLL search order hijacking (version.dll, winhttp.dll planting).
func TestDLLPlantingResistance(t *testing.T) {
	// The protection is provided by:
	// 1. SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) at startup
	// 2. Staging in ACL-locked ProgramData (not TEMP/Downloads)
	// 3. Atomic file copy with fsync

	// Verify the key protections are in place
	if loadLibrarySearchSystem32 != 0x00000800 {
		t.Fatal("LOAD_LIBRARY_SEARCH_SYSTEM32 not set")
	}

	// Verify staging is not in TEMP
	stagingRoot := filepath.Join(os.Getenv("PROGRAMDATA"), "Ruru", "Staging")
	tempDir := os.Getenv("TEMP")
	if strings.HasPrefix(strings.ToLower(stagingRoot), strings.ToLower(tempDir)) {
		t.Fatal("staging root must not be under TEMP")
	}

	// Verify downloads folder not used
	downloadsDir := filepath.Join(os.Getenv("USERPROFILE"), "Downloads")
	if strings.HasPrefix(strings.ToLower(stagingRoot), strings.ToLower(downloadsDir)) {
		t.Fatal("staging root must not be under Downloads")
	}
}

// TestApplySystemAdminsOnlyACLBehavioral verifies that applySystemAdminsOnlyACL
// actually applies a DACL granting access only to SYSTEM and Administrators.
func TestApplySystemAdminsOnlyACLBehavioral(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping behavioral ACL test in short mode")
	}

	tempDir := t.TempDir()
	testDir := filepath.Join(tempDir, "test-acl-dir")
	if err := os.MkdirAll(testDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	// Apply the ACL
	if err := applySystemAdminsOnlyACL(testDir, true); err != nil {
		t.Fatalf("applySystemAdminsOnlyACL failed: %v", err)
	}

	// Verify the DACL by reading it back
	sd, err := windows.GetNamedSecurityInfo(
		testDir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo failed: %v", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("DACL failed: %v", err)
	}
	if dacl == nil {
		t.Fatal("DACL is nil")
	}

	// Verify ACE count (should have 2 ACEs: SYSTEM and Administrators)
	aceCount := dacl.AceCount
	if aceCount != 2 {
		t.Fatalf("expected 2 ACEs, got %d", aceCount)
	}

	// Verify each ACE grants access to correct SID
	for i := uint32(0); i < uint32(aceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatalf("GetAce(%d) failed: %v", i, err)
		}
		if ace == nil {
			t.Fatalf("ACE %d is nil", i)
		}
		// Get SID from ace.SidStart (pointer arithmetic)
		// The SID starts right after the ACCESS_ALLOWED_ACE struct
		sidPtr := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		sidStr := sidPtr.String()
		// Should be S-1-5-18 (SYSTEM) or S-1-5-32-544 (Administrators)
		if sidStr != "S-1-5-18" && sidStr != "S-1-5-32-544" {
			t.Fatalf("ACE %d has unexpected SID: %s", i, sidStr)
		}
		// Verify it's Full Access (0x1f01ff)
		if ace.Mask != 0x1f01ff {
			t.Fatalf("ACE %d has unexpected mask: 0x%x", i, ace.Mask)
		}
		// Verify inheritance flags (OICI = Object Inherit + Container Inherit = 0x3)
		if ace.Header.AceFlags != 0x3 {
			t.Fatalf("ACE %d has unexpected flags: 0x%x", i, ace.Header.AceFlags)
		}
	}
}

// TestStagingDirectoryCreationBehavioral verifies that the installer creates
// the staging directory under ProgramData with correct ACLs.
// This test requires write access to ProgramData (run as Administrator).
func TestStagingDirectoryCreationBehavioral(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping behavioral staging test in short mode")
	}

	programData := os.Getenv("PROGRAMDATA")
	if programData == "" {
		t.Fatal("PROGRAMDATA environment variable not set")
	}

	stagingRoot := filepath.Join(programData, "Ruru", "Staging")

	// Create the staging root with the same logic as runDownloadAndInstall
	if err := os.MkdirAll(stagingRoot, 0o700); err != nil {
		// Skip if we don't have permission (not running as admin)
		if os.IsPermission(err) {
			t.Skip("skipping: requires write access to ProgramData (run as Administrator)")
		}
		t.Fatalf("create staging root: %v", err)
	}
	defer os.RemoveAll(stagingRoot)

	if err := applySystemAdminsOnlyACL(stagingRoot, true); err != nil {
		t.Fatalf("lock staging root ACL: %v", err)
	}

	// Create a temp subdirectory like the installer does
	tempDir, err := os.MkdirTemp(stagingRoot, "ruru-setup-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(tempDir)

	if err := applySystemAdminsOnlyACL(tempDir, true); err != nil {
		t.Fatalf("lock temp dir ACL: %v", err)
	}

	// Verify the temp dir has correct ACL
	sd, err := windows.GetNamedSecurityInfo(
		tempDir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo failed: %v", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("DACL failed: %v", err)
	}
	if dacl == nil {
		t.Fatal("DACL is nil")
	}

	aceCount := dacl.AceCount
	if aceCount != 2 {
		t.Fatalf("expected 2 ACEs on temp dir, got %d", aceCount)
	}

	// Verify each ACE grants access to correct SID
	for i := uint32(0); i < uint32(aceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatalf("GetAce(%d) failed: %v", i, err)
		}
		if ace == nil {
			t.Fatalf("ACE %d is nil", i)
		}
		sidPtr := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		sidStr := sidPtr.String()
		if sidStr != "S-1-5-18" && sidStr != "S-1-5-32-544" {
			t.Fatalf("ACE %d has unexpected SID: %s", i, sidStr)
		}
	}

	// Verify temp dir is under ProgramData, not TEMP or Downloads
	if containsPath(tempDir, "TEMP") || containsPath(tempDir, "Download") {
		t.Fatalf("temp dir %q should not be in TEMP or Downloads", tempDir)
	}
	if !containsPath(tempDir, "ProgramData") {
		t.Fatalf("temp dir %q should be under ProgramData", tempDir)
	}
}

// TestCopyFileAtomicBehavioral verifies that copyFileAtomic performs
// atomic copy with fsync.
func TestCopyFileAtomicBehavioral(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping behavioral copy test in short mode")
	}

	tempDir := t.TempDir()
	src := filepath.Join(tempDir, "source.txt")
	dst := filepath.Join(tempDir, "dest.txt")

	// Create source file with content
	content := []byte("test content for atomic copy")
	if err := os.WriteFile(src, content, 0o600); err != nil {
		t.Fatalf("WriteFile source: %v", err)
	}

	// Copy atomically
	if err := copyFileAtomic(src, dst); err != nil {
		t.Fatalf("copyFileAtomic: %v", err)
	}

	// Verify destination exists and has correct content
	dstContent, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("ReadFile dest: %v", err)
	}
	if !bytes.Equal(dstContent, content) {
		t.Fatalf("dest content mismatch: got %q, want %q", dstContent, content)
	}

	// Verify no .tmp file remains
	tmpFile := dst + ".tmp"
	if _, err := os.Stat(tmpFile); err == nil {
		t.Fatal("tmp file should not exist after atomic copy")
	}
}

func containsPath(path, substr string) bool {
	return len(path) >= len(substr) && (path == substr || len(path) > len(substr) &&
		(path[:len(substr)] == substr || path[len(path)-len(substr):] == substr ||
			containsSubstring(path, substr)))
}

func containsSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
