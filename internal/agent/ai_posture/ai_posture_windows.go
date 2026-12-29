//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only

package ai_posture

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	// procCreateToolhelp32Snapshot snapshots running processes (read only).
	procCreateToolhelp32Snapshot = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW          = kernel32.NewProc("Process32FirstW")
	procProcess32NextW           = kernel32.NewProc("Process32NextW")
	procOpenProcess              = kernel32.NewProc("OpenProcess")
	procCloseHandle              = kernel32.NewProc("CloseHandle")
	// procQueryFullProcessImageNameW resolves the exe path of a process (read only).
	procQueryFullProcessImageNameW = kernel32.NewProc("QueryFullProcessImageNameW")

	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
)

const (
	th32csSnapProcess        = 0x00000002
	processQueryLimitedInfo  = 0x00001000
	tcpTableOwnerPIDListener = 3 // TCP_TABLE_OWNER_PID_LISTENER
	maxTCPTableBytes         = 8 << 20
)

// processEntry32 mirrors the Win32 PROCESSENTRY32W structure.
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

// NewDetector builds the live Windows backends: Toolhelp32 for processes,
// known default install paths, and GetExtendedTcpTable for listening sockets.
func NewDetector() *Detector {
	return &Detector{
		ListProcesses: listProcessesToolhelp,
		InstallPaths:  installedAIPaths,
		ListListeners: listAllListeners,
		UsersRoot:     defaultUsersRoot(),
	}
}

// defaultUsersRoot returns the Windows user profile root, C:\Users, using the
// system drive when it is set.
func defaultUsersRoot() string {
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = `C:`
	}
	return drive + `\Users`
}

func listProcessesToolhelp() ([]Process, error) {
	snap, _, _ := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if snap == ^uintptr(0) {
		return nil, errors.New("create toolhelp process snapshot failed")
	}
	defer procCloseHandle.Call(snap) // #nosec G103 -- CloseHandle on a valid snapshot handle.

	var entry processEntry32
	entry.dwSize = uint32(unsafe.Sizeof(entry))
	var procs []Process
	r, _, _ := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&entry))) // #nosec G103 -- Process32FirstW writes into the entry struct.
	for r != 0 {
		name := windows.UTF16ToString(entry.szExeFile[:])
		image := ""
		if isAIProcessName(name) {
			// Only open a handle for the few processes we care about.
			image = imageNameForPID(int(entry.th32ProcessID)) // #nosec G115 -- process IDs are non-negative and far below int max.
		}
		procs = append(procs, Process{
			PID:   int(entry.th32ProcessID), // #nosec G115 -- process IDs are non-negative and far below int max.
			Name:  name,
			Image: image,
		})
		r, _, _ = procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&entry))) // #nosec G103 -- Process32NextW writes into the entry struct.
	}
	return procs, nil
}

// imageNameForPID resolves the full exe path of one process. Access denied on
// protected processes is not an error: the image path is best effort.
func imageNameForPID(pid int) string {
	handle, _, _ := procOpenProcess.Call(processQueryLimitedInfo, 0, uintptr(pid)) // #nosec G103 -- OpenProcess requires a process id pointer.
	if handle == 0 {
		return ""
	}
	defer procCloseHandle.Call(handle) // #nosec G103 -- CloseHandle on a valid process handle.

	n := uint32(windows.MAX_PATH)
	buf := make([]uint16, n)
	r, _, _ := procQueryFullProcessImageNameW.Call(handle, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n))) // #nosec G103 -- QueryFullProcessImageNameW writes the image path into buf.
	if r == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// installedAIPaths returns the known default install paths of local AI runtimes
// that exist on disk. Paths are per-user (LOCALAPPDATA) and machine-wide
// (Program Files) defaults; no registry keys are read.
func installedAIPaths() ([]string, error) {
	local := os.Getenv("LOCALAPPDATA")
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	candidates := []string{
		filepath.Join(pf, "Ollama", "ollama.exe"),
		filepath.Join(pf, "LM Studio", "lmstudio.exe"),
		filepath.Join(pf, "llama.cpp", "llama-server.exe"),
	}
	// Per user installs: only use LOCALAPPDATA when it is an absolute local path.
	if filepath.IsAbs(local) && !strings.HasPrefix(local, `\\`) {
		candidates = append(candidates,
			filepath.Join(local, "Programs", "Ollama", "ollama.exe"),
			filepath.Join(local, "LM Studio", "lmstudio.exe"),
			filepath.Join(local, "Programs", "llama.cpp", "llama-server.exe"),
		)
	}
	var out []string
	for _, path := range candidates {
		// #nosec G703 -- path segments are fixed constants under LOCALAPPDATA or
		// ProgramFiles; no user-controlled input reaches os.Stat.
		if _, err := os.Stat(path); err == nil {
			out = append(out, path)
		}
	}
	sort.Strings(out)
	return out, nil
}

func listAllListeners() ([]TCPListener, error) {
	// IPv4 listeners must be returned even when GetExtendedTcpTable fails for
	// AF_INET6 (for example on a machine without IPv6): return what was
	// collected plus no error for the failed family.
	return listListenersAcrossFamilies([]uint32{familyINET, familyINET6}, tcpTableRows)
}

func tcpTableRows(family uint32) ([]TCPListener, error) {
	// A socket can open between the sizing call and the read, so retry a few
	// times on ERROR_INSUFFICIENT_BUFFER.
	var size uint32
	for attempt := 0; attempt < 4; attempt++ {
		var bufPtr uintptr
		var buf []byte
		if size > 0 {
			if size > maxTCPTableBytes {
				return nil, errors.New("tcp table too large")
			}
			buf = make([]byte, int(size))
			bufPtr = uintptr(unsafe.Pointer(&buf[0])) // #nosec G103 -- GetExtendedTcpTable fills the caller allocated buffer.
		}
		r, _, _ := procGetExtendedTcpTable.Call(bufPtr, uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(tcpTableOwnerPIDListener), 0) // #nosec G103 -- size is read and written by the API.
		switch windows.Errno(r) {
		case windows.ERROR_SUCCESS:
			if buf == nil {
				return nil, nil
			}
			return parseTcpTable(buf[:size], family)
		case windows.ERROR_INSUFFICIENT_BUFFER:
			continue
		default:
			return nil, errors.New("get extended tcp table failed")
		}
	}
	return nil, errors.New("tcp table kept changing size")
}

// isAIProcessName reports whether an executable name looks like a local AI runtime.
func isAIProcessName(name string) bool {
	n := strings.ToLower(name)
	for _, k := range aiProcessNames {
		if strings.Contains(n, k) {
			return true
		}
	}
	return false
}
