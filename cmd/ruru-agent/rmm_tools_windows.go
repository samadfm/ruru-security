// SPDX-License-Identifier: AGPL-3.0-only
//go:build windows
// +build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/ruru-security/ruru/internal/agent"
	"github.com/ruru-security/ruru/internal/agent/state"
	"github.com/ruru-security/ruru/internal/guard"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// processEntry32 mirrors the Windows PROCESSENTRY32W structure.
type processEntry32 struct {
	dwSize              uint32
	cntUsage            uint32
	th32ProcessID       uint32
	th32DefaultHeapID   uintptr
	th32ModuleID        uint32
	cntThreads          uint32
	th32ParentProcessID uint32
	pcPriClassBase      int32
	dwFlags             uint32
	szExeFile           [windows.MAX_PATH]uint16
}

type processInfo struct {
	PID  int
	Name string
}

var (
	modKernel32                  = windows.NewLazySystemDLL("kernel32.dll")
	procCreateToolhelp32Snapshot = modKernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW          = modKernel32.NewProc("Process32FirstW")
	procProcess32NextW           = modKernel32.NewProc("Process32NextW")
	procOpenProcess              = modKernel32.NewProc("OpenProcess")
	procTerminateProcess         = modKernel32.NewProc("TerminateProcess")
	procCloseHandle              = modKernel32.NewProc("CloseHandle")
)

const (
	th32csSnapProcess = 0x00000002
	processTerminate  = 0x0001
)

// listProcessesWindows enumerates running processes via Toolhelp32.
func listProcessesWindows() ([]processInfo, error) {
	snap, _, _ := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0) // #nosec G103 -- snapshot handle closed below.
	if snap == 0 {
		return nil, errors.New("create toolhelp process snapshot failed")
	}
	defer procCloseHandle.Call(snap) // #nosec G103 -- CloseHandle on a valid snapshot handle.

	var entry processEntry32
	entry.dwSize = uint32(unsafe.Sizeof(entry))                                // #nosec G103 -- Process32FirstW writes into the entry struct.
	r, _, _ := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&entry))) // #nosec G103 -- Process32FirstW reads into the entry struct via unsafe pointer.
	var out []processInfo
	for r != 0 {
		out = append(out, processInfo{
			PID:  int(entry.th32ProcessID), // #nosec G115 -- process IDs are non-negative and far below int max.
			Name: windows.UTF16ToString(entry.szExeFile[:]),
		})
		r, _, _ = procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&entry))) // #nosec G103 -- Process32NextW writes into the entry struct.
	}
	return out, nil
}

// runPowerShellCommand runs a PowerShell command and returns its combined
// output, size-capped by runCommandWithOutputLimit.
func runPowerShellCommand(ctx context.Context, script string) (string, error) {
	psPath, err := agent.ResolveSystemBinary("powershell")
	if err != nil {
		return "", fmt.Errorf("resolve powershell: %w", err)
	}
	// #nosec G204 -- powershell path resolved via systemBinary, script is built from escaped, validated parameters.
	cmd := exec.CommandContext(ctx, psPath, "-NoProfile", "-NonInteractive", "-Command", script)
	return runCommandWithOutputLimit(ctx, cmd)
}

// executeProcessList lists running processes on the device.
func executeProcessList(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope) (string, error) {
	var params ProcessListParams
	if err := parseRMMParams(env, &params); err != nil {
		return "", err
	}
	filter := strings.ToLower(strings.TrimSpace(params.ProcessNameFilter))
	procs, err := listProcessesWindows()
	if err != nil {
		return "", fmt.Errorf("list processes: %w", err)
	}
	var b strings.Builder
	count := 0
	for _, p := range procs {
		if filter != "" && !strings.Contains(strings.ToLower(p.Name), filter) {
			continue
		}
		if count >= maxRMMListEntries {
			break
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%d\t%s", p.PID, p.Name)
		count++
	}
	if count >= maxRMMListEntries && count < len(procs) {
		b.WriteString("\n... output capped ...")
	}
	return capOutput(b.String()), nil
}

// executeProcessKill stops processes matching the given name. Protected system
// and security processes are denied by the agent-side denylist.
func executeProcessKill(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope) (string, error) {
	var params ProcessKillParams
	if err := parseRMMParams(env, &params); err != nil {
		return "", err
	}
	name := strings.ToLower(strings.TrimSpace(params.ProcessName))
	if name == "" {
		return "", errors.New("process_name is required")
	}
	if signedcmd.ProcessKillDenylist[name] {
		return "", fmt.Errorf("process %q is protected and cannot be stopped", params.ProcessName)
	}
	procs, err := listProcessesWindows()
	if err != nil {
		return "", fmt.Errorf("list processes: %w", err)
	}
	var killed int
	var failed []string
	for _, p := range procs {
		if strings.ToLower(p.Name) != name {
			continue
		}
		handle, _, _ := procOpenProcess.Call(processTerminate, 0, uintptr(p.PID)) // #nosec G103 -- OpenProcess requires a process id pointer.
		if handle == 0 {
			failed = append(failed, fmt.Sprintf("%d (open failed)", p.PID))
			continue
		}
		ret, _, _ := procTerminateProcess.Call(handle, 1) // #nosec G103 -- TerminateProcess on a handle opened above.
		procCloseHandle.Call(handle)                      // #nosec G103,G104 -- CloseHandle on a valid process handle; return value is not actionable.
		if ret == 0 {
			failed = append(failed, fmt.Sprintf("%d (terminate failed)", p.PID))
			continue
		}
		killed++
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Stopped %d process(es) named %q", killed, params.ProcessName)
	if len(failed) > 0 {
		fmt.Fprintf(&b, "; %d could not be stopped: %s", len(failed), strings.Join(failed, "; "))
	}
	return capOutput(b.String()), nil
}

// executeServiceList lists services on the device.
func executeServiceList(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope) (string, error) {
	var params ServiceListParams
	if err := parseRMMParams(env, &params); err != nil {
		return "", err
	}
	if err := validateRMMName("service_name_filter", params.ServiceNameFilter); err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(params.ServiceNameFilter)
	if trimmed == "" {
		return runPowerShellCommand(ctx, `Get-Service | Select-Object Name, DisplayName, Status | Format-Table -AutoSize | Out-String -Width 200`)
	}
	filter := escapePowerShellArgument(trimmed)
	script := fmt.Sprintf(`Get-Service | Where-Object { $_.Name -like '*%s*' -or $_.DisplayName -like '*%s*' } | Select-Object Name, DisplayName, Status | Format-Table -AutoSize | Out-String -Width 200`, filter, filter)
	return runPowerShellCommand(ctx, script)
}

// executeServiceRestart restarts the named service on the device.
func executeServiceRestart(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope) (string, error) {
	var params ServiceRestartParams
	if err := parseRMMParams(env, &params); err != nil {
		return "", err
	}
	name := strings.TrimSpace(params.ServiceName)
	if name == "" {
		return "", errors.New("service_name is required")
	}
	if err := validateRMMName("service_name", name); err != nil {
		return "", err
	}
	if strings.ContainsAny(name, "*?[]/\\") {
		return "", errors.New("service_name must be one exact service name")
	}
	if signedcmd.ServiceRestartDenylist[strings.ToLower(name)] {
		return "", fmt.Errorf("service %q is protected and cannot be restarted", name)
	}
	safe := escapePowerShellArgument(name)
	script := fmt.Sprintf(`Restart-Service -Name '%s' -Force -ErrorAction Stop; Write-Output ("Restarted service "+'%s')`, safe, safe)
	return runPowerShellCommand(ctx, script)
}

// executeEventLogRead reads the newest events from the named Windows event log.
func executeEventLogRead(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope) (string, error) {
	var params EventLogReadParams
	if err := parseRMMParams(env, &params); err != nil {
		return "", err
	}
	logName := strings.TrimSpace(params.LogName)
	if logName == "" {
		return "", errors.New("log_name is required")
	}
	if params.MaxEntries < 1 || params.MaxEntries > 1000 {
		return "", errors.New("max_entries must be between 1 and 1000")
	}
	if err := validateRMMName("log_name", logName); err != nil {
		return "", err
	}
	if strings.ContainsAny(logName, "*?") {
		return "", errors.New("log_name must be one exact log name")
	}
	safe := escapePowerShellArgument(logName)
	script := fmt.Sprintf(`Get-WinEvent -LogName '%s' -MaxEvents %d -ErrorAction Stop | Select-Object TimeCreated, Id, LevelDisplayName, Message | Format-List | Out-String -Width 200`, safe, params.MaxEntries)
	return runPowerShellCommand(ctx, script)
}

// executeFileBrowse lists the entries of one directory. The path is resolved
// and validated against the agent's allowed roots before any disk access.
func executeFileBrowse(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope) (string, error) {
	var params FileBrowseParams
	if err := parseRMMParams(env, &params); err != nil {
		return "", err
	}
	path := strings.TrimSpace(params.Path)
	if path == "" {
		return "", errors.New("path is required")
	}
	canonical, err := guard.ResolveAndValidatePath(path)
	if err != nil {
		return "", fmt.Errorf("invalid path: %w", err)
	}
	// Refuse symlinks, junctions and other reparse points at the final component.
	if fi, lerr := os.Lstat(canonical); lerr != nil || !fi.IsDir() || fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return "", errors.New("path must be a plain directory")
	}
	entries, err := os.ReadDir(canonical)
	if err != nil {
		return "", fmt.Errorf("read directory: %w", err)
	}
	var b strings.Builder
	count := 0
	for _, e := range entries {
		if count >= maxRMMListEntries {
			break
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		info, err := e.Info()
		size := int64(0)
		if err == nil {
			size = info.Size()
		}
		kind := "file"
		if e.IsDir() {
			kind = "dir"
		}
		fmt.Fprintf(&b, "%s\t%d\t%s", kind, size, e.Name())
		count++
	}
	if len(entries) > count {
		b.WriteString("\n... output capped ...")
	}
	return capOutput(b.String()), nil
}
