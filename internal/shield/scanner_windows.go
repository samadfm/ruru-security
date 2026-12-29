//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package shield

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/ruru-security/ruru/internal/ipc"
)

const (
	driveRemovable = 2
	driveFixed     = 3

	defenderThreatsWQL = `SELECT InitialDetectionTime, ThreatID, ActionSuccess, CleaningActionID, Resources FROM MSFT_MpThreatDetection`
	defenderNamesWQL   = `SELECT ThreatID, ThreatName, SeverityID FROM MSFT_MpThreat`
)

var (
	modKernel32Scan            = windows.NewLazySystemDLL("kernel32.dll")
	procGetDriveTypeW          = modKernel32Scan.NewProc("GetDriveTypeW")
	procGetFinalPathNameByHdlW = modKernel32Scan.NewProc("GetFinalPathNameByHandleW")
)

// ResolveMpCmdRunPath resolves Microsoft Defender's MpCmdRun.exe strictly from
// the Windows Defender registry location and trusted Defender platform/install
// folders (SHGetKnownFolderPath), NEVER from PATH.
func ResolveMpCmdRunPath() (string, error) {
	progData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil || progData == "" {
		return "", errors.New("shield: resolve ProgramData known folder")
	}
	progFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil || progFiles == "" {
		return "", errors.New("shield: resolve ProgramFiles known folder")
	}

	trustedRoots := []string{
		filepath.Join(filepath.Clean(progData), "Microsoft", "Windows Defender", "Platform"),
		filepath.Join(filepath.Clean(progFiles), "Windows Defender"),
	}

	var candidates []string

	// 1. Registry HKLM\SOFTWARE\Microsoft\Windows Defender\InstallLocation.
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows Defender`, registry.QUERY_VALUE); err == nil {
		if loc, _, err := k.GetStringValue("InstallLocation"); err == nil && strings.TrimSpace(loc) != "" {
			candidates = append(candidates, filepath.Join(filepath.Clean(loc), "MpCmdRun.exe"))
		}
		_ = k.Close()
	}

	// 2. Latest Defender Platform version directory under %ProgramData%\Microsoft\Windows Defender\Platform.
	platformDir := trustedRoots[0]
	if entries, err := os.ReadDir(platformDir); err == nil {
		var versions []string
		for _, e := range entries {
			if e.IsDir() {
				versions = append(versions, e.Name())
			}
		}
		sort.Sort(sort.Reverse(sort.StringSlice(versions)))
		for _, ver := range versions {
			candidates = append(candidates, filepath.Join(platformDir, ver, "MpCmdRun.exe"))
		}
	}

	// 3. Fallback %ProgramFiles%\Windows Defender\MpCmdRun.exe.
	candidates = append(candidates, filepath.Join(trustedRoots[1], "MpCmdRun.exe"))

	for _, cand := range candidates {
		clean := filepath.Clean(cand)
		if !isUnderAnyRoot(clean, trustedRoots) {
			continue
		}
		if hasReparsePointInChain(clean) {
			continue
		}
		info, err := os.Lstat(clean)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		return clean, nil
	}
	return "", errors.New("shield: MpCmdRun.exe not found in trusted Windows Defender locations")
}

func isUnderAnyRoot(path string, roots []string) bool {
	pFold := strings.ToLower(strings.TrimRight(filepath.Clean(path), `\`))
	for _, r := range roots {
		rFold := strings.ToLower(strings.TrimRight(filepath.Clean(r), `\`))
		if rFold == "" {
			continue
		}
		if pFold == rFold || strings.HasPrefix(pFold, rFold+`\`) {
			return true
		}
	}
	return false
}

// ValidateCustomScanPath strictly validates and canonicalises a target path for
// Tier 1 defender.scan_custom:
//  1. Syntax check via ipc.ValidateScanPathSyntax (rejects UNC, \\?\, \\.\, .., ADS,
//     reserved names, control chars, trailing space/dot, > 1024 chars).
//  2. Local drive check via GetDriveTypeW (allows DRIVE_FIXED and DRIVE_REMOVABLE only).
//  3. Requires the target to exist and have zero reparse points / junctions in its path chain.
//  4. Verifies GetFinalPathNameByHandleW matches the cleaned path (defeats 8.3/junction tricks).
func ValidateCustomScanPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if !ipc.ValidateScanPathSyntax(trimmed) {
		return "", errors.New("shield: invalid scan path syntax")
	}

	driveRoot := strings.ToUpper(trimmed[:2]) + `\`
	drivePtr, err := windows.UTF16PtrFromString(driveRoot)
	if err != nil {
		return "", errors.New("shield: invalid drive root")
	}
	// #nosec G103 -- passing UTF-16 drive root pointer to Win32 GetDriveTypeW.
	dt, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(drivePtr)))
	if dt != driveFixed && dt != driveRemovable {
		return "", errors.New("shield: only local fixed or removable drives may be scanned")
	}

	cleaned := filepath.Clean(trimmed)
	if len(cleaned) == 2 && cleaned[1] == ':' {
		cleaned += `\`
	}

	if _, err := os.Lstat(cleaned); err != nil {
		return "", errors.New("shield: target path does not exist")
	}

	// Walk every path segment from drive root down to target and reject any reparse point.
	if hasReparsePointInChain(cleaned) {
		return "", errors.New("shield: reparse points and junctions are not allowed")
	}

	// Open handle without following reparse points and verify final DOS path matches input.
	finalPath, err := getFinalDOSPath(cleaned)
	if err != nil {
		return "", errors.New("shield: unable to verify canonical target path")
	}
	if !strings.EqualFold(filepath.Clean(finalPath), filepath.Clean(cleaned)) {
		return "", errors.New("shield: target path resolved to a different canonical location")
	}
	return finalPath, nil
}

func hasReparsePointInChain(target string) bool {
	cleaned := filepath.Clean(target)
	if len(cleaned) < 3 || cleaned[1] != ':' || cleaned[2] != '\\' {
		return true
	}
	// Check drive root and each subsequent component.
	cur := cleaned[:3]
	if isPathReparsePoint(cur) {
		return true
	}
	rest := strings.TrimPrefix(cleaned, cur)
	if rest == "" {
		return false
	}
	for _, seg := range strings.Split(rest, `\`) {
		if seg == "" {
			continue
		}
		cur = filepath.Join(cur, seg)
		if isPathReparsePoint(cur) {
			return true
		}
	}
	return false
}

func isPathReparsePoint(p string) bool {
	u16, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return true
	}
	attrs, err := windows.GetFileAttributes(u16)
	if err != nil {
		return true
	}
	return (attrs & windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

func getFinalDOSPath(p string) (string, error) {
	u16, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return "", err
	}
	const (
		fileFlagBackupSemantics  = 0x02000000
		fileFlagOpenReparsePoint = 0x00200000
		fileReadAttributes       = 0x00000080
	)
	h, err := windows.CreateFile(
		u16,
		fileReadAttributes,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		fileFlagBackupSemantics|fileFlagOpenReparsePoint,
		0,
	)
	if err != nil {
		return "", err
	}
	defer func() { _ = windows.CloseHandle(h) }()

	buf := make([]uint16, 1024)
	// #nosec G103 -- passing UTF-16 buffer pointer to Win32 GetFinalPathNameByHandleW.
	n, _, callErr := procGetFinalPathNameByHdlW.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0)
	if n == 0 || int(n) >= len(buf) {
		return "", callErr
	}
	final := windows.UTF16ToString(buf[:n])
	final = strings.TrimPrefix(final, `\\?\`)
	return final, nil
}

// ReadDefenderThreats queries Microsoft Defender WMI (MSFT_MpThreatDetection +
// MSFT_MpThreat) over pure Go COM for recent detections (no PowerShell).
func ReadDefenderThreats(ctx context.Context) ([]ipc.ThreatDetection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type out struct {
		list []ipc.ThreatDetection
		err  error
	}
	ch := make(chan out, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		list, err := queryDefenderThreatsWMI()
		ch <- out{list: list, err: err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		return res.list, res.err
	}
}

func queryDefenderThreatsWMI() ([]ipc.ThreatDetection, error) {
	hr, _, _ := procCoInitializeEx.Call(0, coinitMultithreaded)
	code := hrCode(hr)
	needUninit := code == 0 || code == 1
	if !needUninit && code != rpcEChangedMode {
		return nil, fmt.Errorf("CoInitializeEx failed: 0x%08x", code)
	}
	if needUninit {
		defer func() { _, _, _ = procCoUninitialize.Call() }()
	}

	var locator *comObject
	// #nosec G103 -- COM CoCreateInstance for IWbemLocator.
	hr, _, _ = procCoCreateInst.Call(
		uintptr(unsafe.Pointer(&clsidWbemLocator)),
		0,
		clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidIWbemLocator)),
		uintptr(unsafe.Pointer(&locator)),
	)
	if hrFailed(hr) || locator == nil {
		return nil, fmt.Errorf("CoCreateInstance IWbemLocator: 0x%08x", hrCode(hr))
	}
	defer locator.release()

	nsBSTR, err := allocBSTR(defenderNamespace)
	if err != nil {
		return nil, err
	}
	defer freeBSTR(nsBSTR)

	var services *comObject
	// #nosec G103 -- COM IWbemLocator::ConnectServer vtable call.
	hr, _, _ = syscall.SyscallN(locator.vtable[3], uintptr(unsafe.Pointer(locator)), nsBSTR, 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&services)))
	if hrFailed(hr) || services == nil {
		return nil, fmt.Errorf("ConnectServer: 0x%08x", hrCode(hr))
	}
	defer services.release()

	// #nosec G103 -- COM CoSetProxyBlanket call on IWbemServices proxy.
	_, _, _ = procCoSetProxyBlank.Call(
		uintptr(unsafe.Pointer(services)),
		rpcCAuthnWinNT, rpcCAuthzNone, 0, rpcCAuthnLevelCall, rpcCImpLevelImperson, 0, eoacNone,
	)

	// 1. Read ThreatID -> ThreatName & SeverityID map from MSFT_MpThreat.
	type threatInfo struct {
		name     string
		severity string
	}
	threatNames := make(map[int64]threatInfo)
	if enum, err := execWQL(services, defenderNamesWQL); err == nil {
		defer enum.release()
		for i := 0; i < 200; i++ {
			obj, ok := nextWMIObject(enum)
			if !ok {
				break
			}
			tid := int64(readWMIUint64(obj, "ThreatID")) // #nosec G115 -- Defender ThreatID fits signed 64-bit.
			name := readWMIString(obj, "ThreatName")
			sev := severityLabel(readWMIUint64(obj, "SeverityID"))
			if tid != 0 && name != "" {
				threatNames[tid] = threatInfo{name: name, severity: sev}
			}
			obj.release()
		}
	}

	// 2. Read recent detections from MSFT_MpThreatDetection.
	enum, err := execWQL(services, defenderThreatsWQL)
	if err != nil {
		return nil, nil
	}
	defer enum.release()

	var out []ipc.ThreatDetection
	for i := 0; i < 50; i++ {
		obj, ok := nextWMIObject(enum)
		if !ok {
			break
		}
		tid := int64(readWMIUint64(obj, "ThreatID")) // #nosec G115 -- Defender ThreatID fits signed 64-bit.
		rawTime := readWMIString(obj, "InitialDetectionTime")
		detTime := rawTime
		if ts, err := ParseCIMDateTime(rawTime); err == nil {
			detTime = ts.UTC().Format("2006-01-02T15:04:05Z")
		}
		actionID := readWMIUint64(obj, "CleaningActionID")
		info := threatNames[tid]
		name := info.name
		if name == "" {
			name = fmt.Sprintf("Threat #%d", tid)
		}
		out = append(out, ipc.ThreatDetection{
			DetectedAt:   detTime,
			ThreatName:   name,
			ResourcePath: readWMIString(obj, "Resources"),
			ActionTaken:  cleaningActionLabel(actionID),
			Severity:     info.severity,
		})
		obj.release()
	}
	return out, nil
}

func execWQL(services *comObject, wql string) (*comObject, error) {
	langBSTR, err := allocBSTR("WQL")
	if err != nil {
		return nil, err
	}
	defer freeBSTR(langBSTR)
	qBSTR, err := allocBSTR(wql)
	if err != nil {
		return nil, err
	}
	defer freeBSTR(qBSTR)

	var enum *comObject
	// #nosec G103 -- COM IWbemServices::ExecQuery vtable call.
	hr, _, _ := syscall.SyscallN(
		services.vtable[20],
		uintptr(unsafe.Pointer(services)),
		langBSTR,
		qBSTR,
		wbemFlagForwardOnly|wbemFlagReturnImmed,
		0,
		uintptr(unsafe.Pointer(&enum)),
	)
	if hrFailed(hr) || enum == nil {
		return nil, fmt.Errorf("ExecQuery failed: 0x%08x", hrCode(hr))
	}
	return enum, nil
}

func nextWMIObject(enum *comObject) (*comObject, bool) {
	var obj *comObject
	var returned uint32
	// #nosec G103 -- COM IEnumWbemClassObject::Next vtable call.
	hr, _, _ := syscall.SyscallN(
		enum.vtable[4],
		uintptr(unsafe.Pointer(enum)),
		wmiNextTimeoutMS,
		1,
		uintptr(unsafe.Pointer(&obj)),
		uintptr(unsafe.Pointer(&returned)),
	)
	if hrFailed(hr) || returned == 0 || obj == nil {
		return nil, false
	}
	return obj, true
}

func readWMIString(obj *comObject, prop string) string {
	var v variant
	// #nosec G103 -- COM VariantInit.
	_, _, _ = procVariantInit.Call(uintptr(unsafe.Pointer(&v)))
	// #nosec G103 -- COM VariantClear.
	defer func() { _, _, _ = procVariantClear.Call(uintptr(unsafe.Pointer(&v))) }()

	pU16, err := syscall.UTF16PtrFromString(prop)
	if err != nil {
		return ""
	}
	// #nosec G103 -- COM IWbemClassObject::Get vtable call.
	hr, _, _ := syscall.SyscallN(obj.vtable[4], uintptr(unsafe.Pointer(obj)), uintptr(unsafe.Pointer(pU16)), 0, uintptr(unsafe.Pointer(&v)), 0, 0)
	if hrFailed(hr) || v.vt != vtBSTR {
		return ""
	}
	return bstrToString(v.valPtr)
}

func readWMIUint64(obj *comObject, prop string) uint64 {
	var v variant
	// #nosec G103 -- COM VariantInit.
	_, _, _ = procVariantInit.Call(uintptr(unsafe.Pointer(&v)))
	// #nosec G103 -- COM VariantClear.
	defer func() { _, _, _ = procVariantClear.Call(uintptr(unsafe.Pointer(&v))) }()

	pU16, err := syscall.UTF16PtrFromString(prop)
	if err != nil {
		return 0
	}
	// #nosec G103 -- COM IWbemClassObject::Get vtable call.
	hr, _, _ := syscall.SyscallN(obj.vtable[4], uintptr(unsafe.Pointer(obj)), uintptr(unsafe.Pointer(pU16)), 0, uintptr(unsafe.Pointer(&v)), 0, 0)
	if hrFailed(hr) || v.vt == vtEmpty || v.vt == vtNull {
		return 0
	}
	switch v.vt {
	case vtI1, vtUI1:
		return v.asUint64() & 0xFF
	case vtI2, vtUI2:
		return v.asUint64() & 0xFFFF
	case vtI4, vtUI4, vtInt, vtUInt:
		return v.asUint64() & 0xFFFFFFFF
	case vtI8, vtUI8:
		return v.asUint64()
	default:
		return 0
	}
}

func severityLabel(id uint64) string {
	switch id {
	case 1:
		return "Low"
	case 2:
		return "Moderate"
	case 4:
		return "High"
	case 5:
		return "Severe"
	default:
		return "Unknown"
	}
}

func cleaningActionLabel(id uint64) string {
	switch id {
	case 1:
		return "Cleaned"
	case 2:
		return "Quarantined"
	case 3:
		return "Removed"
	case 6:
		return "Allowed"
	case 8:
		return "User defined"
	case 9:
		return "No action"
	case 10:
		return "Blocked"
	default:
		return "Detected"
	}
}
