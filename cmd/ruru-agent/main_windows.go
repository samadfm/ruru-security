//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"fmt"

	"golang.org/x/sys/windows"
)

const (
	// LOAD_LIBRARY_SEARCH_SYSTEM32 restricts DLL search to %SystemRoot%\System32.
	loadLibrarySearchSystem32 = 0x00000800
)

var (
	modKernel32Agent      = windows.NewLazySystemDLL("kernel32.dll")
	procSetDefaultDllDirs = modKernel32Agent.NewProc("SetDefaultDllDirectories")
)

func platformInit() error {
	// Restrict DLL search order to System32 only (mitigates DLL search order hijacking).
	return setDefaultDllDirectories()
}

func setDefaultDllDirectories() error {
	r1, _, err := procSetDefaultDllDirs.Call(uintptr(loadLibrarySearchSystem32))
	if r1 == 0 {
		return fmt.Errorf("SetDefaultDllDirectories: %w", err)
	}
	return nil
}
