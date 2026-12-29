//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsSecureLogDACLParse(t *testing.T) {
	sd, dacl, err := parseSecureLogDACL()
	if err != nil {
		t.Fatalf("parseSecureLogDACL failed: %v", err)
	}
	if sd == nil || dacl == nil {
		t.Fatal("expected non-nil SECURITY_DESCRIPTOR and DACL")
	}
	gotSDDL := sd.String()
	if gotSDDL != SecureLogSDDL {
		t.Fatalf("round-trip SDDL = %q, want %q", gotSDDL, SecureLogSDDL)
	}
}

func TestWindowsJobObjectMemoryCapAndPriority(t *testing.T) {
	// Verify resource constants: 150 MiB Job Object hard cap, 30 MiB GOMEMLIMIT, GOGC=50.
	if DefaultJobMemoryCapBytes != 150<<20 {
		t.Fatalf("DefaultJobMemoryCapBytes = %d, want %d", DefaultJobMemoryCapBytes, 150<<20)
	}
	if DefaultGoMemLimitBytes != 30<<20 {
		t.Fatalf("DefaultGoMemLimitBytes = %d, want %d", DefaultGoMemLimitBytes, 30<<20)
	}
	if DefaultGoGCPercent != 50 {
		t.Fatalf("DefaultGoGCPercent = %d, want 50", DefaultGoGCPercent)
	}
	trimWorkingSet()

	// Use a 256 MiB cap in the test runner process so Go's test harness has
	// ample headroom while exercising priority lowering + Job Object assignment live.
	cleanup, err := applyOSResourceLimits(256 << 20)
	if err != nil {
		t.Fatalf("applyOSResourceLimits failed: %v", err)
	}
	defer cleanup()

	prio, err := windows.GetPriorityClass(windows.CurrentProcess())
	if err != nil {
		t.Fatalf("GetPriorityClass failed: %v", err)
	}
	if prio != windows.BELOW_NORMAL_PRIORITY_CLASS {
		t.Fatalf("process priority = 0x%x, want BELOW_NORMAL_PRIORITY_CLASS (0x%x)", prio, windows.BELOW_NORMAL_PRIORITY_CLASS)
	}
}
