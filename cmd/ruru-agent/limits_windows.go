//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// processIoPriorityClass is Windows PROCESSINFOCLASS::ProcessIoPriority (33).
	processIoPriorityClass = 33
	// ioPriorityLow is Windows IO_PRIORITY_HINT::IoPriorityLow (1).
	ioPriorityLow uint32 = 1
)

var (
	ntdll                        = windows.NewLazySystemDLL("ntdll.dll")
	procNtSetInformationProc     = ntdll.NewProc("NtSetInformationProcess")
	kernel32Limits               = windows.NewLazySystemDLL("kernel32.dll")
	procSetProcessWorkingSetSize = kernel32Limits.NewProc("SetProcessWorkingSetSize")
)

// trimWorkingSet returns unused Go heap spans to the OS and asks Windows to
// trim idle pages from the process working set after startup and heavy scans (A5).
func trimWorkingSet() {
	debug.FreeOSMemory()
	const trimSentinel = ^uintptr(0)
	_, _, _ = procSetProcessWorkingSetSize.Call(
		uintptr(windows.CurrentProcess()),
		trimSentinel,
		trimSentinel,
	)
}

// applyOSProcessPriority lowers the service process to BELOW_NORMAL CPU
// priority and Low IO priority per ADR-026 so the agent never slows user work.
func applyOSProcessPriority() error {
	proc := windows.CurrentProcess()
	if err := windows.SetPriorityClass(proc, windows.BELOW_NORMAL_PRIORITY_CLASS); err != nil {
		return fmt.Errorf("SetPriorityClass(BELOW_NORMAL): %w", err)
	}

	prio := ioPriorityLow
	// #nosec G103 -- NtSetInformationProcess requires pointer to uint32 IO_PRIORITY_HINT.
	ntStatus, _, _ := procNtSetInformationProc.Call(
		uintptr(proc),
		processIoPriorityClass,
		uintptr(unsafe.Pointer(&prio)),
		unsafe.Sizeof(prio),
	)
	if (ntStatus & 0x80000000) != 0 {
		return fmt.Errorf("NtSetInformationProcess(ProcessIoPriority) failed: 0x%08x", uint64(ntStatus&0xFFFFFFFF))
	}
	return nil
}

// applyOSResourceLimits creates a Windows Job Object enforcing a hard process
// and job memory cap (ADR-026), sets below normal CPU and low IO priority, and
// assigns the current process to the Job Object.
func applyOSResourceLimits(memCapBytes uintptr) (func(), error) {
	if err := applyOSProcessPriority(); err != nil {
		return nil, err
	}
	if memCapBytes == 0 {
		return func() {}, nil
	}

	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("CreateJobObject: %w", err)
	}

	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY | windows.JOB_OBJECT_LIMIT_JOB_MEMORY
	info.ProcessMemoryLimit = memCapBytes
	info.JobMemoryLimit = memCapBytes

	// #nosec G103 -- SetInformationJobObject requires pointer to JOBOBJECT_EXTENDED_LIMIT_INFORMATION.
	_, err = windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if err != nil {
		_ = windows.CloseHandle(job)
		return nil, fmt.Errorf("SetInformationJobObject: %w", err)
	}

	if err := windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err != nil {
		_ = windows.CloseHandle(job)
		return nil, fmt.Errorf("AssignProcessToJobObject: %w", err)
	}

	cleanup := func() {
		_ = windows.CloseHandle(job)
	}
	return cleanup, nil
}

// parseSecureLogDACL parses SecureLogSDDL into a Windows SecurityDescriptor and DACL.
func parseSecureLogDACL() (*windows.SECURITY_DESCRIPTOR, *windows.ACL, error) {
	sd, err := windows.SecurityDescriptorFromString(SecureLogSDDL)
	if err != nil {
		return nil, nil, fmt.Errorf("SecurityDescriptorFromString: %w", err)
	}
	dacl, defaulted, err := sd.DACL()
	if err != nil {
		return nil, nil, fmt.Errorf("extract DACL: %w", err)
	}
	if dacl == nil || defaulted {
		return nil, nil, fmt.Errorf("expected explicit non-default DACL from SDDL")
	}
	return sd, dacl, nil
}

// ensureSecureLogDir creates dir (and its parent %ProgramData%\Ruru if needed)
// and applies a protected DACL granting access only to SYSTEM and Administrators.
func ensureSecureLogDir(dir string) error {
	cleanDir := filepath.Clean(dir)
	if err := os.MkdirAll(cleanDir, 0o700); err != nil {
		return fmt.Errorf("create log directory %s: %w", cleanDir, err)
	}

	_, dacl, err := parseSecureLogDACL()
	if err != nil {
		return err
	}

	if err := windows.SetNamedSecurityInfo(
		cleanDir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		return fmt.Errorf("set SYSTEM/Administrators ACL on %s: %w", cleanDir, err)
	}
	return nil
}
