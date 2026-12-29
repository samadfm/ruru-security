// SPDX-License-Identifier: AGPL-3.0-only
//go:build windows
// +build windows

package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/ruru-security/ruru/internal/guard"
)

// systemBinary returns the absolute path to a Windows system binary.
// It uses GetSystemDirectory to locate the System32 directory, avoiding reliance
// on the SystemRoot environment variable which can be tampered with.
// Supported names: "powershell", "cmd", "shutdown", "msiexec", "vssadmin", "schtasks", "netsh".
func systemBinary(name string) (string, error) {
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		return "", fmt.Errorf("GetSystemDirectory failed: %w", err)
	}
	if systemDir == "" {
		return "", errors.New("GetSystemDirectory returned empty path")
	}

	var exeName string
	switch strings.ToLower(name) {
	case "powershell":
		exeName = filepath.Join("WindowsPowerShell", "v1.0", "powershell.exe")
	case "cmd":
		exeName = "cmd.exe"
	case "shutdown":
		exeName = "shutdown.exe"
	case "msiexec":
		exeName = "msiexec.exe"
	case "vssadmin":
		exeName = "vssadmin.exe"
	case "schtasks":
		exeName = "schtasks.exe"
	case "netsh":
		exeName = "netsh.exe"
	case "icacls":
		exeName = "icacls.exe"
	default:
		return "", fmt.Errorf("unsupported system binary: %s", name)
	}

	return filepath.Join(systemDir, exeName), nil
}

// WingetPath resolves the winget.exe path from the installed App Installer package
// under Program Files\WindowsApps and verifies its Authenticode signature is from Microsoft.
// Returns the absolute path on success, or an error if not found or signature invalid.
// Fails closed: any resolution or verification failure returns an error.
func WingetPath() (string, error) {
	// Program Files\WindowsApps is the standard location for MSIX packages.
	programFiles := os.Getenv("ProgramFiles")
	if programFiles == "" {
		programFiles = `C:\Program Files`
	}
	appsDir := filepath.Join(programFiles, "WindowsApps")

	// Open the WindowsApps directory and look for the package family directory.
	// Real directories are named like Microsoft.DesktopAppInstaller_<version>_<arch>__8wekyb3d8bbwe
	entries, err := os.ReadDir(appsDir)
	if err != nil {
		return "", fmt.Errorf("read WindowsApps directory: %w", err)
	}

	var packageDir string
	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), "Microsoft.DesktopAppInstaller_") && strings.HasSuffix(entry.Name(), "__8wekyb3d8bbwe") {
			packageDir = filepath.Join(appsDir, entry.Name())
			break
		}
	}
	if packageDir == "" {
		return "", errors.New("app installer package not found in WindowsApps")
	}

	// winget.exe is typically in the package root or in a subdirectory.
	// Search for winget.exe in the package directory.
	// Clean and validate packageDir stays under appsDir to prevent path traversal.
	cleanPackageDir := filepath.Clean(packageDir)
	cleanAppsDir := filepath.Clean(appsDir)
	if !strings.HasPrefix(cleanPackageDir, cleanAppsDir+string(filepath.Separator)) && cleanPackageDir != cleanAppsDir {
		return "", errors.New("package directory outside WindowsApps")
	}
	var wingetExePath string
	// #nosec G703 -- packageDir is validated to stay under appsDir before WalkDir.
	err = filepath.WalkDir(cleanPackageDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.EqualFold(d.Name(), "winget.exe") {
			wingetExePath = path
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("walk package directory: %w", err)
	}
	if wingetExePath == "" {
		return "", errors.New("winget.exe not found in App Installer package")
	}

	// Verify the Authenticode signature is from Microsoft.
	info, err := guard.VerifyAuthenticodeSignature(wingetExePath)
	if err != nil {
		return "", fmt.Errorf("verify winget signature: %w", err)
	}
	if !info.Valid {
		return "", errors.New("winget signature verification failed")
	}
	// Check publisher is Microsoft Corporation.
	if !strings.Contains(info.Publisher, "Microsoft Corporation") {
		return "", fmt.Errorf("winget publisher is not Microsoft Corporation: %s", info.Publisher)
	}

	// Ensure the path is absolute and clean.
	wingetExePath, err = filepath.EvalSymlinks(wingetExePath)
	if err != nil {
		return "", fmt.Errorf("resolve winget symlinks: %w", err)
	}
	if !filepath.IsAbs(wingetExePath) {
		return "", errors.New("resolved winget path is not absolute")
	}

	return wingetExePath, nil
}

// SystemBinaryForTest allows tests to override systemBinary.
var SystemBinaryForTest func(string) (string, error)

// WingetPathForTest allows tests to override WingetPath.
var WingetPathForTest func() (string, error)

// systemBinaryForTest calls the test override if set, otherwise the real implementation.
func systemBinaryForTest(name string) (string, error) {
	if SystemBinaryForTest != nil {
		return SystemBinaryForTest(name)
	}
	return systemBinary(name)
}

// wingetPathForTest calls the test override if set, otherwise the real implementation.
func wingetPathForTest() (string, error) {
	if WingetPathForTest != nil {
		return WingetPathForTest()
	}
	return WingetPath()
}

// ResolveSystemBinary returns the absolute path for a system binary.
// It uses the test override if set, otherwise the real implementation.
// This is a public helper for tests and other packages.
func ResolveSystemBinary(name string) (string, error) {
	return systemBinaryForTest(name)
}

// ResolveWingetPath returns the absolute path for winget.exe.
// It uses the test override if set, otherwise the real implementation.
// This is a public helper for tests and other packages.
func ResolveWingetPath() (string, error) {
	return wingetPathForTest()
}
