//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package inventory

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/ruru-security/ruru/internal/netaddr"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	driveFixed     = 3
	driveRemovable = 2
)

type memoryStatusEx struct {
	length               uint32
	memoryLoad           uint32
	totalPhys            uint64
	availPhys            uint64
	totalPageFile        uint64
	availPageFile        uint64
	totalVirtual         uint64
	availVirtual         uint64
	availExtendedVirtual uint64
}

var (
	kernel32DLL              = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalMemoryStatusEx = kernel32DLL.NewProc("GlobalMemoryStatusEx")
	procGetTickCount64       = kernel32DLL.NewProc("GetTickCount64")
)

// WindowsProvider collects lightweight read-only inventory and health metrics
// using Win32 Registry, kernel32 APIs, and Go stdlib (no PowerShell, no Win32_Product).
type WindowsProvider struct{}

// NewOSProvider returns the native Windows inventory provider.
func NewOSProvider() Provider {
	return WindowsProvider{}
}

// CollectSnapshot reads System, Hardware, Disks, Network and Software inventory.
func (WindowsProvider) CollectSnapshot() (Snapshot, error) {
	now := time.Now().UTC()
	egressIP, physLANIPs, adapters := collectNetworkState()
	return SanitizeSnapshot(Snapshot{
		CollectedAt:     now,
		System:          collectWindowsSystem(),
		Hardware:        collectWindowsHardware(),
		Disks:           collectWindowsDisks(),
		PrimaryEgressIP: egressIP,
		PhysicalLANIPs:  physLANIPs,
		Network:         adapters,
		Software:        collectWindowsSoftware(),
		PendingUpdates:  collectPendingWindowsUpdates(now),
	}), nil
}

// CollectHealth reads lightweight host memory/uptime and agent runtime stats.
func (WindowsProvider) CollectHealth() (HealthSummary, error) {
	host, _ := os.Hostname()
	mem := queryGlobalMemory()

	var rtMem runtime.MemStats
	runtime.ReadMemStats(&rtMem)

	const workingSetBudgetBytes = 30 << 20 // 30 MiB working set budget
	return SanitizeHealth(HealthSummary{
		CollectedAt:            time.Now().UTC().Format(time.RFC3339),
		Hostname:               host,
		MemoryLoadPct:          mem.memoryLoad,
		TotalRAMMB:             mem.totalPhys / (1024 * 1024),
		AvailRAMMB:             mem.availPhys / (1024 * 1024),
		UptimeSeconds:          queryUptimeSeconds(),
		AgentHeapBytes:         rtMem.HeapAlloc,
		AgentSysBytes:          rtMem.Sys,
		AgentGoroutines:        runtime.NumGoroutine(),
		WithinBudget:           rtMem.HeapAlloc < adr026HardMemCapBytes,
		WithinWorkingSetBudget: rtMem.HeapAlloc < workingSetBudgetBytes,
	}), nil
}

func collectWindowsSystem() SystemInfo {
	host, _ := os.Hostname()
	info := SystemInfo{
		Hostname:      host,
		OSName:        "Windows",
		Arch:          runtime.GOARCH,
		UptimeSeconds: queryUptimeSeconds(),
	}

	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err == nil {
		defer func() { _ = k.Close() }()
		if v, _, err := k.GetStringValue("ProductName"); err == nil && v != "" {
			info.OSName = v
		}
		if v, _, err := k.GetStringValue("DisplayVersion"); err == nil && v != "" {
			info.OSVersion = v
		}
		if v, _, err := k.GetStringValue("CurrentBuildNumber"); err == nil && v != "" {
			info.OSBuild = v
		}
		if v, _, err := k.GetStringValue("EditionID"); err == nil && v != "" {
			info.Edition = v
		}
		if sec, _, err := k.GetIntegerValue("InstallDate"); err == nil && sec > 0 && sec <= 1<<62 {
			info.InstallDate = time.Unix(int64(sec), 0).UTC().Format("2006-01-02")
		}
	}
	return info
}

func collectWindowsHardware() HardwareInfo {
	mem := queryGlobalMemory()
	hw := HardwareInfo{
		CPUCores:   runtime.NumCPU(),
		TotalRAMMB: mem.totalPhys / (1024 * 1024),
	}

	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		defer func() { _ = k.Close() }()
		if v, _, err := k.GetStringValue("SystemManufacturer"); err == nil {
			hw.Manufacturer = strings.TrimSpace(v)
		}
		if v, _, err := k.GetStringValue("SystemProductName"); err == nil {
			hw.Model = strings.TrimSpace(v)
		}
	}

	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		defer func() { _ = k.Close() }()
		if v, _, err := k.GetStringValue("ProcessorNameString"); err == nil {
			hw.CPUModel = strings.TrimSpace(v)
		}
	}

	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\SecureBoot\State`, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		defer func() { _ = k.Close() }()
		if v, _, err := k.GetIntegerValue("UEFISecureBootEnabled"); err == nil {
			sb := v == 1
			hw.SecureBoot = &sb
		}
	}

	return hw
}

func collectWindowsDisks() []DiskInfo {
	const driveBufLen uint32 = 256
	buf := make([]uint16, driveBufLen)
	n, err := windows.GetLogicalDriveStrings(driveBufLen, &buf[0])
	if err != nil || n == 0 || n > driveBufLen {
		return nil
	}

	var disks []DiskInfo
	start := uint32(0)
	for i := uint32(0); i < n; i++ {
		if buf[i] != 0 {
			continue
		}
		if i > start {
			root := windows.UTF16ToString(buf[start:i])
			rootPtr, pErr := windows.UTF16PtrFromString(root)
			if pErr == nil {
				driveType := windows.GetDriveType(rootPtr)
				if driveType == driveFixed || driveType == driveRemovable {
					var avail, total, totalFree uint64
					if err := windows.GetDiskFreeSpaceEx(rootPtr, &avail, &total, &totalFree); err == nil && total > 0 {
						var fsBuf [64]uint16
						_ = windows.GetVolumeInformation(rootPtr, nil, 0, nil, nil, nil, &fsBuf[0], 64)
						pct := computeFreePercent(totalFree, total)

						blStatus, blType, blEncMethod, blTPM, blProtectors := collectBitLockerStatus(root)

						disks = append(disks, DiskInfo{
							Mount:               strings.TrimSuffix(root, `\`),
							FileSystem:          windows.UTF16ToString(fsBuf[:]),
							SizeBytes:           total,
							FreeBytes:           totalFree,
							FreePercent:         pct,
							BitLockerStatus:     blStatus,
							BitLockerType:       blType,
							BitLockerEncMethod:  blEncMethod,
							BitLockerTPM:        blTPM,
							BitLockerProtectors: blProtectors,
						})
					}
				}
			}
		}
		start = i + 1
	}
	return disks
}

func collectBitLockerStatus(root string) (status, driveType, encMethod string, tpm bool, protectors []string) {
	driveLetter := strings.TrimSuffix(root, `\`)
	// Validate drive letter format to prevent WQL injection: must be single letter followed by colon
	if len(driveLetter) != 2 || driveLetter[1] != ':' || (driveLetter[0] < 'A' || driveLetter[0] > 'Z') && (driveLetter[0] < 'a' || driveLetter[0] > 'z') {
		return "unknown", driveType, "", false, nil
	}
	// Determine drive type from root path
	if strings.EqualFold(driveLetter, "C:") {
		driveType = "os"
	} else {
		rootPtr, _ := windows.UTF16PtrFromString(root)
		if windows.GetDriveType(rootPtr) == driveRemovable {
			driveType = "removable"
		} else {
			driveType = "fixed"
		}
	}

	// Query Win32_EncryptableVolume WMI for BitLocker status
	// This requires elevation for exact results; non-elevated may return limited info
	wql := fmt.Sprintf("SELECT ProtectionStatus, EncryptionMethod, ConversionStatus, KeyProtectorTypes FROM Win32_EncryptableVolume WHERE DriveLetter = '%s'", EscapeWQLString(driveLetter))
	rows, err := wmiQueryBitLocker(wql)
	if err != nil || len(rows) == 0 {
		// Non-elevated fallback: try shell property for the drive root
		shellStatus, _ := queryShellBitLockerProtection(root)
		if shellStatus > 0 {
			status = bitLockerShellStatusToString(shellStatus)
		} else {
			status = "unknown"
		}
		return status, driveType, "", false, nil
	}

	row := rows[0]
	if ps, ok := toUint64(row["ProtectionStatus"]); ok {
		status = bitLockerProtectionStatusToString(ps)
	}
	if em, ok := toUint64(row["EncryptionMethod"]); ok {
		encMethod = bitLockerEncryptionMethodToString(em)
	}
	if cs, ok := toUint64(row["ConversionStatus"]); ok {
		if cs > 0 && status == "on" {
			// 2 = encrypting, 3 = decrypting
			if cs == 2 {
				status = "encrypting"
			} else if cs == 3 {
				status = "decrypting"
			}
		}
	}
	if kpt, ok := row["KeyProtectorTypes"].([]uint64); ok {
		for _, kt := range kpt {
			protectors = append(protectors, bitLockerKeyProtectorTypeToString(kt))
			if kt == 2 || kt == 3 { // TPM, TPM+PIN, TPM+StartupKey, TPM+PIN+StartupKey
				tpm = true
			}
		}
	}

	// If still unknown from WMI, try shell fallback
	if status == "" || status == "unknown" {
		shellStatus, _ := queryShellBitLockerProtection(root)
		if shellStatus > 0 {
			status = bitLockerShellStatusToString(shellStatus)
		}
	}
	if status == "" {
		status = "unknown"
	}
	return status, driveType, encMethod, tpm, protectors
}

func bitLockerProtectionStatusToString(ps uint64) string {
	switch ps {
	case 0:
		return "off"
	case 1:
		return "on"
	case 2:
		return "locked"
	default:
		return "unknown"
	}
}

func bitLockerEncryptionMethodToString(em uint64) string {
	switch em {
	case 1:
		return "AES_128_DIFFUSER"
	case 2:
		return "AES_256_DIFFUSER"
	case 3:
		return "AES_128"
	case 4:
		return "AES_256"
	case 5:
		return "XTS_AES_128"
	case 6:
		return "XTS_AES_256"
	default:
		return ""
	}
}

func bitLockerKeyProtectorTypeToString(kt uint64) string {
	switch kt {
	case 1:
		return "password"
	case 2:
		return "tpk"
	case 3:
		return "tpk_pin"
	case 4:
		return "startup_key"
	case 5:
		return "tpk_startup_key"
	case 6:
		return "tpk_pin_startup_key"
	case 7:
		return "recovery_password"
	case 8:
		return "recovery_key"
	case 9:
		return "auto_unlock"
	default:
		return fmt.Sprintf("unknown_%d", kt)
	}
}

func bitLockerShellStatusToString(shellStatus int64) string {
	switch shellStatus {
	case 1:
		return "on"
	case 2:
		return "off"
	case 3:
		return "encrypting"
	case 4:
		return "decrypting"
	case 5:
		return "suspended"
	case 6:
		return "locked"
	case 7:
		return "pre_provisioned"
	case 8:
		return "waiting"
	default:
		return "unknown"
	}
}

var (
	shell32                        = syscall.NewLazyDLL("shell32.dll")
	procSHGetPropertyStoreFromName = shell32.NewProc("SHGetPropertyStoreFromParsingName")

	propsys                     = syscall.NewLazyDLL("propsys.dll")
	procPSGetPropertyKeyFromNam = propsys.NewProc("PSGetPropertyKeyFromName")

	iidIPropertyStore = comGUID{
		Data1: 0x886d8eeb,
		Data2: 0x8cf2,
		Data3: 0x4446,
		Data4: [8]byte{0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99},
	}
)

type propertyKey struct {
	fmtid comGUID
	pid   uint32
}

func queryShellBitLockerProtection(rootPath string) (int64, error) {
	type outcome struct {
		val int64
		err error
	}
	ch := make(chan outcome, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		v, err := queryShellBitLockerProtectionOnThread(rootPath)
		ch <- outcome{val: v, err: err}
	}()
	res := <-ch
	return res.val, res.err
}

func queryShellBitLockerProtectionOnThread(rootPath string) (int64, error) {
	hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded)
	code := hrCode(hr)
	// Check for failure first (any HRESULT with high bit set).
	if hrFailed(hr) {
		// Allow known success codes that are not S_OK: S_FALSE (1), RPC_E_CHANGED_MODE (0x80010106).
		// CO_E_ALREADYINITIALIZED has the same value as RPC_E_CHANGED_MODE.
		if code != 1 && code != rpcEChangedMode {
			return 0, fmt.Errorf("CoInitializeEx failed: 0x%08x", code)
		}
	}
	// Only call CoUninitialize if CoInitializeEx succeeded (S_OK = 0).
	// S_FALSE (1) and RPC_E_CHANGED_MODE mean the thread is already initialized by another caller.
	needUninit := code == 0
	if needUninit {
		defer func() { _, _, _ = procCoUninitialize.Call() }()
	}

	propNamePtr, err := syscall.UTF16PtrFromString("System.Volume.BitLockerProtection")
	if err != nil {
		return 0, err
	}
	var pkey propertyKey
	// #nosec G103 -- PSGetPropertyKeyFromName writes PROPERTYKEY for canonical property name.
	hr, _, _ = procPSGetPropertyKeyFromNam.Call(
		uintptr(unsafe.Pointer(propNamePtr)),
		uintptr(unsafe.Pointer(&pkey)),
	)
	if hrFailed(hr) {
		return 0, fmt.Errorf("PSGetPropertyKeyFromName failed: 0x%08x", hrCode(hr))
	}

	pathPtr, err := syscall.UTF16PtrFromString(rootPath)
	if err != nil {
		return 0, err
	}

	var store *comObject
	// #nosec G103 -- SHGetPropertyStoreFromParsingName requires UTF-16 path, IID and out pointer.
	hr, _, _ = procSHGetPropertyStoreFromName.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		0,
		0,
		uintptr(unsafe.Pointer(&iidIPropertyStore)),
		uintptr(unsafe.Pointer(&store)),
	)
	if hrFailed(hr) || store == nil {
		return 0, fmt.Errorf("SHGetPropertyStoreFromParsingName failed: 0x%08x", hrCode(hr))
	}
	defer store.release()

	var pv comVariant
	// IPropertyStore::GetValue is vtable index 5.
	// #nosec G103 -- COM vtable call requires object, PROPERTYKEY and PROPVARIANT pointers.
	hr, _, _ = syscall.SyscallN(
		store.vtable[5],
		uintptr(unsafe.Pointer(store)),
		uintptr(unsafe.Pointer(&pkey)),
		uintptr(unsafe.Pointer(&pv)),
	)
	if hrFailed(hr) {
		return 0, fmt.Errorf("IPropertyStore::GetValue failed: 0x%08x", hrCode(hr))
	}
	defer func() {
		// #nosec G103 -- PropVariantClear frees PROPVARIANT resources.
		_, _, _ = procPropVariantClear.Call(uintptr(unsafe.Pointer(&pv)))
	}()

	val := variantToAny(&pv)
	if n, ok := toUint64(val); ok {
		if n <= 0x7FFFFFFFFFFFFFFF {
			return int64(n), nil
		}
	}
	return 0, fmt.Errorf("BitLockerProtection property missing or non-numeric (vt=%d)", pv.vt)
}

func wmiQueryBitLocker(wql string) ([]map[string]any, error) {
	return wmiQueryNamespace(wmiBitLockerNamespace, wql, []string{"ProtectionStatus", "EncryptionMethod", "ConversionStatus", "KeyProtectorTypes"})
}

func wmiQueryNamespace(namespace, wql string, cols []string) ([]map[string]any, error) {
	// Use the same COM WMI approach as posture probes
	hr, _, _ := procCoInitializeEx.Call(0, coinitMultithreaded)
	code := hrCode(hr)
	if hrFailed(hr) {
		if code != 1 && code != rpcEChangedMode {
			return nil, fmt.Errorf("CoInitializeEx failed: 0x%08x", code)
		}
	}
	needUninit := code == 0
	if needUninit {
		defer func() { _, _, _ = procCoUninitialize.Call() }()
	}

	var locator *comObject
	// #nosec G103 -- Windows COM interop requires unsafe.Pointer for syscall parameter passing.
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

	nsBSTR, err := allocBSTR(namespace)
	if err != nil {
		return nil, err
	}
	defer freeBSTR(nsBSTR)

	var services *comObject
	// #nosec G103 -- Windows COM interop requires unsafe.Pointer for syscall parameter passing.
	hr, _, _ = syscall.SyscallN(locator.vtable[3], uintptr(unsafe.Pointer(locator)), nsBSTR, 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&services)))
	if hrFailed(hr) || services == nil {
		return nil, fmt.Errorf("ConnectServer: 0x%08x", hrCode(hr))
	}
	defer services.release()

	// #nosec G103 -- Windows COM interop requires unsafe.Pointer for syscall parameter passing.
	_, _, _ = procCoSetProxyBlank.Call(
		uintptr(unsafe.Pointer(services)),
		rpcCAuthnWinNT, rpcCAuthzNone, 0, rpcCAuthnLevelCall, rpcCImpLevelImperson, 0, eoacNone,
	)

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
	// #nosec G103 -- Windows COM interop requires unsafe.Pointer for syscall parameter passing.
	hr, _, _ = syscall.SyscallN(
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
	defer enum.release()

	var out []map[string]any
	for i := 0; i < maxWMIRows; i++ {
		obj, ok := nextWMIObject(enum)
		if !ok {
			break
		}
		row := make(map[string]any)
		for _, col := range cols {
			pU16, _ := syscall.UTF16PtrFromString(col)
			var v comVariant
			// #nosec G103 -- Windows COM interop requires unsafe.Pointer for syscall parameter passing.
			_, _, _ = procVariantInit.Call(uintptr(unsafe.Pointer(&v)))
			// #nosec G103 -- Windows COM interop requires unsafe.Pointer for syscall parameter passing.
			hr, _, _ = syscall.SyscallN(obj.vtable[4], uintptr(unsafe.Pointer(obj)), uintptr(unsafe.Pointer(pU16)), 0, uintptr(unsafe.Pointer(&v)), 0, 0)
			if !hrFailed(hr) && v.vt != vtEmpty && v.vt != vtNull {
				row[col] = variantToAny(&v)
			}
			// #nosec G103 -- Windows COM interop requires unsafe.Pointer for syscall parameter passing.
			_, _, _ = procPropVariantClear.Call(uintptr(unsafe.Pointer(&v)))
		}
		if len(row) > 0 {
			out = append(out, row)
		}
		obj.release()
	}
	return out, nil
}

const (
	wmiBitLockerNamespace      = `ROOT\CIMV2\Security\MicrosoftVolumeEncryption`
	wmiSecurityCenterNamespace = `ROOT\SecurityCenter2`
)

// QuerySecurityCenterProducts reads registered antivirus and firewall product
// display names from ROOT\SecurityCenter2 via COM WMI without PowerShell.
func QuerySecurityCenterProducts() ([]string, error) {
	queries := []string{
		"SELECT displayName FROM AntiVirusProduct",
		"SELECT displayName FROM FirewallProduct",
	}
	seen := make(map[string]struct{})
	var products []string
	var firstErr error
	for _, q := range queries {
		rows, err := wmiQueryNamespace(wmiSecurityCenterNamespace, q, []string{"displayName"})
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, row := range rows {
			name, ok := row["displayName"].(string)
			if !ok {
				continue
			}
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			key := strings.ToLower(name)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			products = append(products, name)
		}
	}
	if len(products) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return products, nil
}

func computeFreePercent(free, total uint64) int {
	if total == 0 || free == 0 {
		return 0
	}
	if free >= total {
		return 100
	}
	// Scale using float64 to avoid uint64*100 overflow on very large volumes.
	pct := int((float64(free) / float64(total)) * 100.0)
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return pct
}

// ReadWindowsUninstallEntries reads all subkeys under the 64-bit and 32-bit
// HKLM Uninstall registry paths (including SystemComponent entries so uninstall
// verification can explicitly refuse them).
func ReadWindowsUninstallEntries() []RawUninstallEntry {
	var out []RawUninstallEntry
	for _, basePath := range WindowsUninstallPaths {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, basePath, registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
		if err != nil {
			continue
		}
		subkeys, err := k.ReadSubKeyNames(maxWindowsSoftwareItems)
		_ = k.Close()
		// ReadSubKeyNames(n > 0) returns io.EOF whenever fewer than n subkeys exist
		// (e.g. 192 apps < 2000 cap). Only skip on real registry errors (B-002).
		if err != nil && !errors.Is(err, io.EOF) {
			continue
		}
		for _, sub := range subkeys {
			if len(out) >= maxWindowsSoftwareItems*2 {
				break
			}
			sk, err := registry.OpenKey(registry.LOCAL_MACHINE, basePath+`\`+sub, registry.QUERY_VALUE|registry.WOW64_64KEY)
			if err != nil {
				continue
			}
			name, _, _ := sk.GetStringValue("DisplayName")
			ver, _, _ := sk.GetStringValue("DisplayVersion")
			pub, _, _ := sk.GetStringValue("Publisher")
			dt, _, _ := sk.GetStringValue("InstallDate")
			uninst, _, _ := sk.GetStringValue("UninstallString")
			quietUninst, _, _ := sk.GetStringValue("QuietUninstallString")
			winInst, _, winInstErr := sk.GetIntegerValue("WindowsInstaller")
			sysComp, _, sysErr := sk.GetIntegerValue("SystemComponent")
			_ = sk.Close()

			out = append(out, RawUninstallEntry{
				BasePath:             basePath,
				SubKey:               sub,
				DisplayName:          name,
				DisplayVersion:       ver,
				Publisher:            pub,
				InstallDate:          dt,
				UninstallString:      uninst,
				QuietUninstallString: quietUninst,
				WindowsInstaller:     winInst,
				HasWindowsInstaller:  winInstErr == nil,
				SystemComponent:      sysComp,
				HasSystemComponent:   sysErr == nil,
			})
		}
	}
	return out
}

func collectWindowsSoftware() []SoftwareItem {
	seen := make(map[string]struct{})
	var items []SoftwareItem

	for _, raw := range ReadWindowsUninstallEntries() {
		if len(items) >= maxWindowsSoftwareItems {
			break
		}
		item, ok := ParseWindowsUninstallEntry(raw)
		if !ok || item.SystemComponent {
			continue
		}
		key := softwareKey(item)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		items = append(items, item)
	}

	sortSoftware(items)
	return items
}

func collectNetworkState() (string, []string, []AdapterInfo) {
	res := netaddr.Discover()
	out := make([]AdapterInfo, 0, len(res.Adapters))
	for _, a := range res.Adapters {
		out = append(out, AdapterInfo{
			Name:      a.Name,
			MAC:       a.MAC,
			Up:        a.Up,
			Primary:   a.Primary,
			Virtual:   a.Virtual,
			PrimaryIP: a.PrimaryIP,
			Addresses: a.Addresses,
		})
	}
	return res.PrimaryEgressIP, res.PhysicalLANIPs, out
}

func queryGlobalMemory() memoryStatusEx {
	var m memoryStatusEx
	m.length = uint32(unsafe.Sizeof(m))
	// #nosec G103 -- GlobalMemoryStatusEx requires pointer to MEMORYSTATUSEX struct.
	_, _, _ = procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m)))
	return m
}

func queryUptimeSeconds() uint64 {
	ms, _, _ := procGetTickCount64.Call()
	return uint64(ms) / 1000
}

// CollectFirewallStatus reads the Windows Firewall profile states from the registry.
func (WindowsProvider) CollectFirewallStatus() (map[string]interface{}, error) {
	profiles := make(map[string]interface{})
	paths := map[string]string{
		"domain":  `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile`,
		"private": `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile`,
		"public":  `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile`,
	}

	for name, path := range paths {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
		if err != nil {
			profiles[name] = map[string]interface{}{
				"enabled":          false,
				"default_inbound":  "block",
				"default_outbound": "allow",
			}
			continue
		}
		defer func() { _ = k.Close() }()

		enabled, _, _ := k.GetIntegerValue("EnableFirewall")
		inbound, _, _ := k.GetIntegerValue("DefaultInboundAction")
		outbound, _, _ := k.GetIntegerValue("DefaultOutboundAction")

		profiles[name] = map[string]interface{}{
			"enabled":          enabled == 1,
			"default_inbound":  mapAction(inbound),
			"default_outbound": mapAction(outbound),
		}
	}

	return profiles, nil
}

func mapAction(val uint64) string {
	if val == 1 {
		return "block"
	}
	return "allow"
}

const (
	coinitMultithreaded     = 0x0
	coinitApartmentThreaded = 0x2
	clsctxInprocServer      = 0x1
	rpcEChangedMode         = 0x80010106
	rpcCAuthnWinNT          = 10
	rpcCAuthzNone           = 0
	rpcCAuthnLevelCall      = 3
	rpcCImpLevelImperson    = 3
	eoacNone                = 0
	wbemFlagForwardOnly     = 0x20
	wbemFlagReturnImmed     = 0x10
	wmiNextTimeoutMS        = 10000
	maxWMIRows              = 256

	vtEmpty = 0
	vtNull  = 1
	vtI2    = 2
	vtI4    = 3
	vtBSTR  = 8
	vtBool  = 11
	vtI1    = 16
	vtUI1   = 17
	vtUI2   = 18
	vtUI4   = 19
	vtUI8   = 21
	vtI8    = 20
	vtInt   = 22
	vtUInt  = 23
)

type comGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

var (
	clsidWbemLocator = comGUID{
		Data1: 0x4590f811,
		Data2: 0x1d3a,
		Data3: 0x11d0,
		Data4: [8]byte{0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24},
	}
	iidIWbemLocator = comGUID{
		Data1: 0xdc12a687,
		Data2: 0x737f,
		Data3: 0x11cf,
		Data4: [8]byte{0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24},
	}

	ole32               = syscall.NewLazyDLL("ole32.dll")
	procCoInitializeEx  = ole32.NewProc("CoInitializeEx")
	procCoUninitialize  = ole32.NewProc("CoUninitialize")
	procCoCreateInst    = ole32.NewProc("CoCreateInstance")
	procCoSetProxyBlank = ole32.NewProc("CoSetProxyBlanket")

	oleaut32           = syscall.NewLazyDLL("oleaut32.dll")
	procSysAllocString = oleaut32.NewProc("SysAllocString")
	procSysFreeString  = oleaut32.NewProc("SysFreeString")
	procSysStringLen   = oleaut32.NewProc("SysStringLen")
	procVariantInit    = oleaut32.NewProc("VariantInit")

	ole32prop            = syscall.NewLazyDLL("ole32.dll")
	procPropVariantClear = ole32prop.NewProc("PropVariantClear")
)

type comObject struct {
	vtable *[32]uintptr
}

func (o *comObject) release() {
	if o == nil {
		return
	}
	// #nosec G103 -- COM IUnknown::Release vtable call requires unsafe.Pointer.
	_, _, _ = syscall.SyscallN(o.vtable[2], uintptr(unsafe.Pointer(o)))
}

type comVariant struct {
	vt         uint16
	wReserved1 uint16
	wReserved2 uint16
	wReserved3 uint16
	valPtr     unsafe.Pointer
	pad        uint64
}

func (v *comVariant) asUint64() uint64 {
	// #nosec G103 -- reading scalar union slot of Windows COM VARIANT.
	return *(*uint64)(unsafe.Pointer(&v.valPtr))
}

func hrFailed(hr uintptr) bool {
	return (hr & 0x80000000) != 0
}

func hrCode(hr uintptr) uint64 {
	return uint64(hr & 0xFFFFFFFF)
}

func allocBSTR(s string) (uintptr, error) {
	u16, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		return 0, err
	}
	// #nosec G103 -- SysAllocString requires pointer to UTF-16 string.
	r, _, _ := procSysAllocString.Call(uintptr(unsafe.Pointer(u16)))
	if r == 0 {
		return 0, errors.New("SysAllocString failed")
	}
	return r, nil
}

func freeBSTR(b uintptr) {
	if b != 0 {
		_, _, _ = procSysFreeString.Call(b)
	}
}

func bstrToString(ptr unsafe.Pointer) string {
	if ptr == nil {
		return ""
	}
	// #nosec G103 -- SysStringLen reads BSTR length from COM allocated memory.
	n, _, _ := procSysStringLen.Call(uintptr(ptr))
	if n == 0 {
		return ""
	}
	// #nosec G103 -- reading UTF-16 code units from COM BSTR of known length.
	u16 := unsafe.Slice((*uint16)(ptr), int(n))
	return string(utf16.Decode(u16))
}

func variantToAny(v *comVariant) any {
	raw := v.asUint64()
	switch v.vt {
	case vtEmpty, vtNull:
		return nil
	case vtBool:
		return (raw & 0xFFFF) != 0
	case vtBSTR:
		return bstrToString(v.valPtr)
	case vtUI1:
		return uint64(raw & 0xFF)
	case vtUI2:
		return uint64(raw & 0xFFFF)
	case vtUI4, vtUInt:
		return uint64(raw & 0xFFFFFFFF)
	case vtUI8:
		return raw
	case vtI1:
		u := raw & 0xFF
		if (u & 0x80) != 0 {
			return int64(u) - 0x100
		}
		return int64(u)
	case vtI2:
		u := raw & 0xFFFF
		if (u & 0x8000) != 0 {
			return int64(u) - 0x10000
		}
		return int64(u)
	case vtI4, vtInt:
		u := raw & 0xFFFFFFFF
		if (u & 0x80000000) != 0 {
			return int64(u) - 0x100000000
		}
		return int64(u)
	case vtI8:
		if raw <= 0x7FFFFFFFFFFFFFFF {
			return int64(raw)
		}
		return raw
	default:
		return nil
	}
}

func nextWMIObject(enum *comObject) (*comObject, bool) {
	var obj *comObject
	var returned uint32
	// #nosec G103 -- COM IEnumWbemClassObject::Next vtable call.
	hr, _, _ := syscall.SyscallN(
		enum.vtable[4],
		uintptr(unsafe.Pointer(enum)),
		uintptr(wmiNextTimeoutMS),
		1,
		uintptr(unsafe.Pointer(&obj)),
		uintptr(unsafe.Pointer(&returned)),
	)
	if hrFailed(hr) || returned == 0 || obj == nil {
		return nil, false
	}
	return obj, true
}

func toUint64(v any) (uint64, bool) {
	switch n := v.(type) {
	case uint:
		return uint64(n), true
	case uint8:
		return uint64(n), true
	case uint16:
		return uint64(n), true
	case uint32:
		return uint64(n), true
	case uint64:
		return n, true
	case int:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case int8:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case int16:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case int32:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case int64:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	default:
		return 0, false
	}
}

func EscapeWQLString(s string) string {
	// Escape single quotes per WQL specification.
	// Defense in depth: callers should validate input format before interpolation.
	return strings.ReplaceAll(s, "'", "''")
}
