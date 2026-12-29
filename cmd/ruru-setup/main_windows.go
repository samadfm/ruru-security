//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

const (
	// LOAD_LIBRARY_SEARCH_SYSTEM32 restricts DLL search to %SystemRoot%\System32.
	loadLibrarySearchSystem32 = 0x00000800
)

var (
	modKernel32Setup      = windows.NewLazySystemDLL("kernel32.dll")
	procSetDefaultDllDirs = modKernel32Setup.NewProc("SetDefaultDllDirectories")
)

func setDefaultDllDirectories() error {
	r1, _, err := procSetDefaultDllDirs.Call(uintptr(loadLibrarySearchSystem32))
	if r1 == 0 {
		return fmt.Errorf("SetDefaultDllDirectories: %w", err)
	}
	return nil
}

func main() {
	// Restrict DLL search order to System32 only (mitigates DLL search order hijacking).
	if err := setDefaultDllDirectories(); err != nil {
		fmt.Fprintf(os.Stderr, "Ruru Setup: failed to set default DLL directories: %v\n", err)
		os.Exit(1)
	}

	var (
		flagServer     = flag.String("server", "", "Ruru server host:port (overrides sidecar/filename)")
		flagCAPin      = flag.String("ca-pin", "", "Pinned Ruru CA SHA-256 (64-char hex or 43-char base64url)")
		flagCode       = flag.String("code", "", "12-character Crockford Base32 install short code")
		flagInstallDir = flag.String("install-dir", defaultInstallDir, "Agent installation directory")
		flagDataDir    = flag.String("data-dir", defaultDataDir, "Agent data directory")
		flagNoGUI      = flag.Bool("no-gui", false, "Suppress Windows message boxes (for scripted installs)")
	)
	flag.Parse()

	exePath, err := os.Executable()
	if err != nil {
		notifyAndExit(*flagNoGUI, "Ruru Setup", friendlyErrorMessage(err), true)
	}

	// self-elevate via UAC ShellExecute("runas") when double-clicked as a standard user.
	if !isProcessElevated() {
		if err := relaunchElevated(exePath, os.Args[1:]); err != nil {
			notifyAndExit(*flagNoGUI, "Ruru Setup", "Ruru needs administrator rights to install.", true)
		}
		os.Exit(0)
	}

	cfg, err := ResolveConfig(exePath, *flagServer, *flagCAPin, *flagCode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ruru Setup configuration error: %v\n", err)
		notifyAndExit(*flagNoGUI, "Ruru Setup", friendlyErrorMessage(fmt.Errorf("configuration: %w", err)), true)
	}

	if expectedAuthenticodePublisher == "" {
		fmt.Println("Note: running unsigned LAN test build (Authenticode publisher check will activate when signed).")
	}

	if err := runDownloadAndInstall(cfg, *flagInstallDir, *flagDataDir); err != nil {
		fmt.Fprintf(os.Stderr, "Ruru Setup failed: %v\n", err)
		notifyAndExit(*flagNoGUI, "Ruru Setup", friendlyErrorMessage(err), true)
	}

	// #3: never start tray from the elevated process; tell the user clearly.
	notifyAndExit(
		*flagNoGUI,
		"Ruru Setup",
		"Ruru is installed and protecting this computer. The shield icon appears in the taskbar after you sign out and in again.",
		false,
	)
}

// runDownloadAndInstall stages downloads in a secure directory under ProgramData
// (never in TEMP or Downloads) and removes it via defer before returning.
func runDownloadAndInstall(cfg SetupConfig, installDir, dataDir string) error {
	// Use a secure staging directory under ProgramData with SYSTEM/Administrators-only ACL.
	stagingRoot := filepath.Join(os.Getenv("PROGRAMDATA"), "Ruru", "Staging")
	// #nosec G703 -- stagingRoot is built from system PROGRAMDATA env var and fixed subpaths, not user-controlled.
	if err := os.MkdirAll(stagingRoot, 0o700); err != nil {
		return fmt.Errorf("create staging root: %w", err)
	}
	if err := applySystemAdminsOnlyACL(stagingRoot, true); err != nil {
		return fmt.Errorf("lock staging root ACL: %w", err)
	}

	tempDir, err := os.MkdirTemp(stagingRoot, "ruru-setup-*")
	if err != nil {
		return err
	}
	// #nosec G703 -- tempDir is created via MkdirTemp under a secure ProgramData subdirectory, not user-controlled.
	defer func() { _ = os.RemoveAll(tempDir) }()
	_ = applySystemAdminsOnlyACL(tempDir, true)

	fmt.Printf("Connecting to Ruru server %s (pinned TLS 1.3)...\n", cfg.ServerHostPort)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	dl, err := RedeemAndDownload(ctx, cfg, tempDir, time.Now)
	if err != nil {
		return err
	}

	fmt.Println("Installing Ruru Endpoint Security Agent and tray...")
	return installWindowsAgent(dl, installDir, dataDir)
}
