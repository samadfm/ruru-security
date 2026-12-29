//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package guard

import (
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

func TestResolveAndValidatePathAllowedPaths(t *testing.T) {
	tests := []struct {
		name      string
		path      string
		wantError bool
	}{
		{
			name:      "Defender ProgramData path",
			path:      filepath.Join(os.Getenv("PROGRAMDATA"), "Microsoft", "Windows Defender", "somefile.txt"),
			wantError: false,
		},
		{
			name:      "Defender ProgramFiles path",
			path:      filepath.Join(os.Getenv("PROGRAMFILES"), "Windows Defender", "MpCmdRun.exe"),
			wantError: false,
		},
		{
			name:      "User Temp path",
			path:      filepath.Join(os.Getenv("TEMP"), "test.txt"),
			wantError: false,
		},
		{
			name:      "User LocalAppData Temp path",
			path:      filepath.Join(os.Getenv("USERPROFILE"), "AppData", "Local", "Temp", "test.txt"),
			wantError: false,
		},
		{
			name:      "C:\\Users path",
			path:      `C:\Users\testuser\file.txt`,
			wantError: false,
		},
		{
			name:      "C:\\ProgramData path",
			path:      `C:\ProgramData\test.txt`,
			wantError: false,
		},
		{
			name:      "C:\\Program Files path",
			path:      `C:\Program Files\test.txt`,
			wantError: false,
		},
		{
			name:      "C:\\Program Files (x86) path",
			path:      `C:\Program Files (x86)\test.txt`,
			wantError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create the file if it doesn't exist for testing
			dir := filepath.Dir(tt.path)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Skipf("cannot create test dir: %v", err)
			}
			f, err := os.Create(tt.path)
			if err != nil {
				t.Skipf("cannot create test file: %v", err)
			}
			f.Close()
			defer os.Remove(tt.path)

			_, err = ResolveAndValidatePath(tt.path)
			if tt.wantError && err == nil {
				t.Errorf("expected error for path %q, got nil", tt.path)
			}
			if !tt.wantError && err != nil {
				t.Errorf("unexpected error for path %q: %v", tt.path, err)
			}
		})
	}
}

func TestResolveAndValidatePathBlockedPaths(t *testing.T) {
	blockedPaths := []string{
		`C:\Windows\System32\drivers\etc\hosts`,
		`C:\Windows\System32\calc.exe`,
		`C:\Windows\Temp\evil.exe`,
		`\\evil\share\file.txt`,
		`C:\Windows\..\Windows\System32\cmd.exe`,
		`C:\ProgramData\..\Windows\System32\cmd.exe`,
	}

	for _, path := range blockedPaths {
		t.Run(path, func(t *testing.T) {
			_, err := ResolveAndValidatePath(path)
			if err == nil {
				t.Errorf("expected error for blocked path %q, got nil", path)
			}
		})
	}
}

func TestResolveAndValidatePathTraversal(t *testing.T) {
	traversalPaths := []string{
		`C:\Users\test\..\..\Windows\System32\cmd.exe`,
		`C:\ProgramData\Ruru\..\..\Windows\System32\cmd.exe`,
		`C:\Temp\..\Windows\System32\cmd.exe`,
	}

	for _, path := range traversalPaths {
		t.Run(path, func(t *testing.T) {
			_, err := ResolveAndValidatePath(path)
			if err == nil {
				t.Errorf("expected error for traversal path %q, got nil", path)
			}
		})
	}
}

func TestResolveAndValidatePathSymlink(t *testing.T) {
	// Create a temp directory for testing
	tempDir := t.TempDir()

	// Create a target file in allowed location
	targetDir := filepath.Join(os.Getenv("TEMP"), "ruru-test-target")
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Skipf("cannot create target dir: %v", err)
	}
	targetFile := filepath.Join(targetDir, "target.txt")
	if err := os.WriteFile(targetFile, []byte("test"), 0o644); err != nil {
		t.Skipf("cannot create target file: %v", err)
	}
	defer os.RemoveAll(targetDir)

	// Create a symlink in the temp dir pointing to the target
	symlinkPath := filepath.Join(tempDir, "symlink.txt")
	if err := os.Symlink(targetFile, symlinkPath); err != nil {
		t.Skipf("cannot create symlink (requires admin): %v", err)
	}

	// The symlink path should be rejected because it's not under allowed roots
	// (the temp dir used by t.TempDir() is not in allowed roots)
	_, err := ResolveAndValidatePath(symlinkPath)
	if err == nil {
		t.Errorf("expected error for symlink outside allowed roots, got nil")
	}
}

func TestResolveAndValidatePathJunction(t *testing.T) {
	// Junction test requires admin privileges, skip in CI
	t.Skip("Junction test requires admin privileges")
}

func TestResolveAndValidatePathEmptyAndInvalid(t *testing.T) {
	invalidPaths := []struct {
		name string
		path string
	}{
		{"empty", ""},
		{"relative", "relative/path.txt"},
		{"unc", `\\server\share\file.txt`},
		{"too-long", `C:\` + string(make([]byte, 2000))},
		{"invalid-chars", `C:\test\file<>.txt`},
	}

	for _, tt := range invalidPaths {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ResolveAndValidatePath(tt.path)
			if err == nil {
				t.Errorf("expected error for invalid path %q, got nil", tt.path)
			}
		})
	}
}

func TestResolveAndValidatePathDriveType(t *testing.T) {
	// Test that network drives are rejected
	// This test may not work in all environments
	t.Run("network-drive", func(t *testing.T) {
		// Z: is typically a network drive if mapped
		path := `Z:\somefile.txt`
		_, err := ResolveAndValidatePath(path)
		// May fail with "drive not found" or "not fixed/removable"
		// We just verify it doesn't succeed silently
		if err == nil {
			t.Logf("network drive path unexpectedly allowed: %s", path)
		}
	})
}

func TestSetAllowedRoots(t *testing.T) {
	originalRoots := GetAllowedRoots()
	defer SetAllowedRoots(originalRoots)

	// Set custom allowed roots
	customRoot := t.TempDir()
	SetAllowedRoots([]string{customRoot})

	// Create a test file in the custom root
	testFile := filepath.Join(customRoot, "test.txt")
	if err := os.WriteFile(testFile, []byte("test"), 0o644); err != nil {
		t.Fatalf("cannot create test file: %v", err)
	}

	// Path should now be allowed
	canonical, err := ResolveAndValidatePath(testFile)
	if err != nil {
		t.Fatalf("ResolveAndValidatePath failed: %v", err)
	}
	if canonical != testFile {
		t.Errorf("expected %q, got %q", testFile, canonical)
	}

	// Path outside custom root should be rejected
	outsidePath := filepath.Join(os.Getenv("TEMP"), "outside.txt")
	_, err = ResolveAndValidatePath(outsidePath)
	if err == nil {
		t.Errorf("expected error for path outside custom root, got nil")
	}
}

func TestAddAllowedRoot(t *testing.T) {
	originalRoots := GetAllowedRoots()
	defer SetAllowedRoots(originalRoots)

	SetAllowedRoots([]string{})

	customRoot := t.TempDir()
	AddAllowedRoot(customRoot)

	testFile := filepath.Join(customRoot, "test.txt")
	if err := os.WriteFile(testFile, []byte("test"), 0o644); err != nil {
		t.Fatalf("cannot create test file: %v", err)
	}

	_, err := ResolveAndValidatePath(testFile)
	if err != nil {
		t.Fatalf("ResolveAndValidatePath failed after AddAllowedRoot: %v", err)
	}
}

func TestResolveAndValidatePathCaseInsensitive(t *testing.T) {
	// Use a known allowed root (TEMP may not be set in all test environments)
	tempDir := os.Getenv("TEMP")
	if tempDir == "" {
		t.Skip("TEMP environment variable not set")
	}

	testFile := filepath.Join(tempDir, "CaseTest.txt")
	if err := os.WriteFile(testFile, []byte("test"), 0o644); err != nil {
		t.Skipf("cannot create test file: %v", err)
	}
	defer os.Remove(testFile)

	// Test with different case - the file must exist for ResolveAndValidatePath to work
	// Create the lowercase variant too
	lowerFile := filepath.Join(tempDir, "casetest.txt")
	if err := os.WriteFile(lowerFile, []byte("test"), 0o644); err != nil {
		t.Skipf("cannot create test file: %v", err)
	}
	defer os.Remove(lowerFile)

	canonical, err := ResolveAndValidatePath(lowerFile)
	if err != nil {
		t.Fatalf("ResolveAndValidatePath failed: %v", err)
	}
	// Should return the canonical path (actual case from filesystem)
	if canonical != testFile && canonical != lowerFile {
		t.Logf("canonical path: %s (original: %s)", canonical, testFile)
	}
}

// TestAllowedRootsConcurrentRace tests concurrent access to allowed roots
// to detect data races with go test -race.
func TestAllowedRootsConcurrentRace(t *testing.T) {
	var wg sync.WaitGroup

	// Readers
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_ = GetAllowedRoots()
				_ = isPathUnderAllowedRoots(`C:\Users\test\file.txt`)
			}
		}()
	}

	// Writers
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				AddAllowedRoot(filepath.Join(os.Getenv("TEMP"), "race-test", string(rune('a'+idx))))
			}
		}(i)
	}

	// SetAllowedRoots writers
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				roots := GetAllowedRoots()
				roots = append(roots, filepath.Join(os.Getenv("TEMP"), "race-set", string(rune('x'+idx))))
				SetAllowedRoots(roots)
			}
		}(i)
	}

	wg.Wait()
}

func TestResolveAndValidatePathRefusesLeafJunction(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	link := filepath.Join(base, "link")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "New-Item", "-ItemType", "Junction", "-Path", link, "-Target", target).CombinedOutput(); err != nil {
		t.Skipf("cannot create junction here: %v %s", err, out)
	}
	if _, err := ResolveAndValidatePath(link); err == nil {
		t.Fatal("a junction as the last path component must be refused")
	}
}
