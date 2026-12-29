//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package posture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

const (
	keyWow6464Key        = 0x0100
	maxRegistryValueSize = 64 * 1024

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
	vtI8    = 20
	vtUI8   = 21
	vtInt   = 22
	vtUInt  = 23

	tokenQuery                  = 0x0008
	tokenDuplicate              = 0x0002
	tokenInfoElevationType      = 18
	tokenElevationTypeDefault   = 1
	tokenElevationTypeFull      = 2
	tokenElevationTypeLimited   = 3
	securityIdentification      = 1
	winBuiltinAdministratorsSID = 26
	maxSIDSize                  = 68
	noConsoleSession            = 0xFFFFFFFF
)

type comGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type propertyKey struct {
	fmtid comGUID
	pid   uint32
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
	iidIPropertyStore = comGUID{
		Data1: 0x886d8eeb,
		Data2: 0x8cf2,
		Data3: 0x4446,
		Data4: [8]byte{0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99},
	}

	ole32                = syscall.NewLazyDLL("ole32.dll")
	procCoInitializeEx   = ole32.NewProc("CoInitializeEx")
	procCoUninitialize   = ole32.NewProc("CoUninitialize")
	procCoCreateInst     = ole32.NewProc("CoCreateInstance")
	procCoSetProxyBlank  = ole32.NewProc("CoSetProxyBlanket")
	procPropVariantClear = ole32.NewProc("PropVariantClear")

	oleaut32           = syscall.NewLazyDLL("oleaut32.dll")
	procSysAllocString = oleaut32.NewProc("SysAllocString")
	procSysFreeString  = oleaut32.NewProc("SysFreeString")
	procSysStringLen   = oleaut32.NewProc("SysStringLen")
	procVariantInit    = oleaut32.NewProc("VariantInit")
	procVariantClear   = oleaut32.NewProc("VariantClear")

	shell32                        = syscall.NewLazyDLL("shell32.dll")
	procSHGetPropertyStoreFromName = shell32.NewProc("SHGetPropertyStoreFromParsingName")

	propsys                     = syscall.NewLazyDLL("propsys.dll")
	procPSGetPropertyKeyFromNam = propsys.NewProc("PSGetPropertyKeyFromName")

	advapi32                 = syscall.NewLazyDLL("advapi32.dll")
	procOpenProcessToken     = advapi32.NewProc("OpenProcessToken")
	procGetTokenInformation  = advapi32.NewProc("GetTokenInformation")
	procDuplicateToken       = advapi32.NewProc("DuplicateToken")
	procCreateWellKnownSid   = advapi32.NewProc("CreateWellKnownSid")
	procCheckTokenMembership = advapi32.NewProc("CheckTokenMembership")

	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procGetCurrentProcess    = kernel32.NewProc("GetCurrentProcess")
	procGetCurrentProcessId  = kernel32.NewProc("GetCurrentProcessId")
	procProcessIdToSessionId = kernel32.NewProc("ProcessIdToSessionId")
	procWTSGetActiveConsole  = kernel32.NewProc("WTSGetActiveConsoleSessionId")

	wtsapi32              = syscall.NewLazyDLL("wtsapi32.dll")
	procWTSQueryUserToken = wtsapi32.NewProc("WTSQueryUserToken")
)

// NewWindowsProbeReader creates a live read only Windows posture probe reader
// using native Win32 Registry, WMI COM, Shell PropertyStore, and Token APIs
// with no PowerShell and no CGO (ADR-008, ADR-009).
func NewWindowsProbeReader() *SystemProbeReader {
	reg := windowsRegistryReader{}
	wmi := windowsWMIQuerier{}
	host := windowsHostInspector{reg: reg, wmi: wmi}
	return NewSystemProbeReader(reg, wmi, host)
}

// NewPlatformProbeReader returns the Windows posture probe reader.
func NewPlatformProbeReader() ProbeReader { return NewWindowsProbeReader() }

type windowsRegistryReader struct{}

func (windowsRegistryReader) ReadSmartScreenValue(path, name string) (any, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	defer key.Close()
	if value, _, err := key.GetIntegerValue(name); err == nil {
		return value, nil
	}
	if value, _, err := key.GetStringValue(name); err == nil {
		return value, nil
	} else if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return nil, ErrNotFound
	} else {
		return nil, err
	}
}

func (windowsRegistryReader) ReadValue(path, name string) (any, error) {
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("invalid registry path: %w", err)
	}
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, fmt.Errorf("invalid registry value name: %w", err)
	}

	var hKey syscall.Handle
	err = syscall.RegOpenKeyEx(
		syscall.HKEY_LOCAL_MACHINE,
		pathPtr,
		0,
		syscall.KEY_READ|keyWow6464Key,
		&hKey,
	)
	if err != nil {
		if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	defer func() {
		_ = syscall.RegCloseKey(hKey)
	}()

	var valType uint32
	var bufLen uint32
	err = syscall.RegQueryValueEx(hKey, namePtr, nil, &valType, nil, &bufLen)
	if err != nil {
		if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if bufLen > maxRegistryValueSize {
		return nil, fmt.Errorf("registry value %s\\%s exceeds max size (%d bytes)", path, name, bufLen)
	}

	buf := make([]byte, bufLen)
	var dataPtr *byte
	if len(buf) > 0 {
		dataPtr = &buf[0]
	}
	err = syscall.RegQueryValueEx(hKey, namePtr, nil, &valType, dataPtr, &bufLen)
	if err != nil {
		return nil, err
	}
	if int(bufLen) < len(buf) {
		buf = buf[:bufLen]
	}

	switch valType {
	case syscall.REG_DWORD:
		if len(buf) < 4 {
			return nil, fmt.Errorf("registry DWORD %s\\%s truncated (%d bytes)", path, name, len(buf))
		}
		return binary.LittleEndian.Uint32(buf[:4]), nil
	case syscall.REG_QWORD:
		if len(buf) < 8 {
			return nil, fmt.Errorf("registry QWORD %s\\%s truncated (%d bytes)", path, name, len(buf))
		}
		return binary.LittleEndian.Uint64(buf[:8]), nil
	case syscall.REG_SZ, syscall.REG_EXPAND_SZ:
		if len(buf) < 2 {
			return "", nil
		}
		u16 := make([]uint16, len(buf)/2)
		for i := range u16 {
			u16[i] = binary.LittleEndian.Uint16(buf[i*2 : i*2+2])
		}
		for len(u16) > 0 && u16[len(u16)-1] == 0 {
			u16 = u16[:len(u16)-1]
		}
		return string(utf16.Decode(u16)), nil
	default:
		return nil, fmt.Errorf("unsupported registry value type %d for %s\\%s", valType, path, name)
	}
}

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

type windowsWMIQuerier struct{}

func (windowsWMIQuerier) QueryRows(namespace, wql string, columns []string) ([]map[string]any, error) {
	type outcome struct {
		rows []map[string]any
		err  error
	}
	ch := make(chan outcome, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		rows, err := execWMIQuery(namespace, wql, columns)
		ch <- outcome{rows: rows, err: err}
	}()
	res := <-ch
	return res.rows, res.err
}

func execWMIQuery(namespace, wql string, columns []string) ([]map[string]any, error) {
	hr, _, _ := procCoInitializeEx.Call(0, coinitMultithreaded)
	code := hrCode(hr)
	needUninit := code == 0 || code == 1
	if !needUninit && code != rpcEChangedMode {
		return nil, fmt.Errorf("CoInitializeEx failed: 0x%08x", code)
	}
	if needUninit {
		defer func() {
			_, _, _ = procCoUninitialize.Call()
		}()
	}

	var locator *comObject
	// #nosec G103 -- CoCreateInstance requires pointers to CLSID, IID and out pointer.
	hr, _, _ = procCoCreateInst.Call(
		uintptr(unsafe.Pointer(&clsidWbemLocator)),
		0,
		clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidIWbemLocator)),
		uintptr(unsafe.Pointer(&locator)),
	)
	if hrFailed(hr) || locator == nil {
		return nil, fmt.Errorf("CoCreateInstance(WbemLocator) failed: 0x%08x", hrCode(hr))
	}
	defer locator.release()

	nsBSTR, err := allocBSTR(namespace)
	if err != nil {
		return nil, err
	}
	defer freeBSTR(nsBSTR)

	var services *comObject
	// IWbemLocator::ConnectServer is vtable index 3.
	// #nosec G103 -- COM vtable call requires object and out pointer.
	hr, _, _ = syscall.SyscallN(
		locator.vtable[3],
		uintptr(unsafe.Pointer(locator)),
		nsBSTR,
		0, 0, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&services)),
	)
	if hrFailed(hr) || services == nil {
		return nil, fmt.Errorf("ConnectServer(%s) failed: 0x%08x", namespace, hrCode(hr))
	}
	defer services.release()

	// #nosec G103 -- CoSetProxyBlanket configures WMI COM proxy security.
	hr, _, _ = procCoSetProxyBlank.Call(
		uintptr(unsafe.Pointer(services)),
		rpcCAuthnWinNT,
		rpcCAuthzNone,
		0,
		rpcCAuthnLevelCall,
		rpcCImpLevelImperson,
		0,
		eoacNone,
	)
	if hrFailed(hr) {
		return nil, fmt.Errorf("CoSetProxyBlanket failed: 0x%08x", hrCode(hr))
	}

	langBSTR, err := allocBSTR("WQL")
	if err != nil {
		return nil, err
	}
	defer freeBSTR(langBSTR)

	queryBSTR, err := allocBSTR(wql)
	if err != nil {
		return nil, err
	}
	defer freeBSTR(queryBSTR)

	var enumerator *comObject
	// IWbemServices::ExecQuery is vtable index 20.
	// #nosec G103 -- COM vtable call requires object and out pointer.
	hr, _, _ = syscall.SyscallN(
		services.vtable[20],
		uintptr(unsafe.Pointer(services)),
		langBSTR,
		queryBSTR,
		wbemFlagForwardOnly|wbemFlagReturnImmed,
		0,
		uintptr(unsafe.Pointer(&enumerator)),
	)
	if hrFailed(hr) || enumerator == nil {
		return nil, fmt.Errorf("ExecQuery failed: 0x%08x", hrCode(hr))
	}
	defer enumerator.release()

	var rows []map[string]any
	for len(rows) < maxWMIRows {
		var obj *comObject
		var returned uint32
		// IEnumWbemClassObject::Next is vtable index 4.
		// #nosec G103 -- COM vtable call requires object and out pointers.
		hr, _, _ = syscall.SyscallN(
			enumerator.vtable[4],
			uintptr(unsafe.Pointer(enumerator)),
			uintptr(wmiNextTimeoutMS),
			1,
			uintptr(unsafe.Pointer(&obj)),
			uintptr(unsafe.Pointer(&returned)),
		)
		if hrFailed(hr) {
			return nil, fmt.Errorf("IEnumWbemClassObject::Next failed: 0x%08x", hrCode(hr))
		}
		if returned == 0 || obj == nil {
			break
		}

		row := make(map[string]any, len(columns))
		for _, col := range columns {
			if val, ok := readCOMObjectProperty(obj, col); ok {
				row[col] = val
			}
		}
		obj.release()
		rows = append(rows, row)
	}

	return rows, nil
}

func readCOMObjectProperty(obj *comObject, name string) (any, bool) {
	u16, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, false
	}
	var v comVariant
	// #nosec G103 -- VariantInit requires pointer to VARIANT struct.
	_, _, _ = procVariantInit.Call(uintptr(unsafe.Pointer(&v)))
	defer func() {
		// #nosec G103 -- VariantClear frees COM VARIANT resources.
		_, _, _ = procVariantClear.Call(uintptr(unsafe.Pointer(&v)))
	}()

	// IWbemClassObject::Get is vtable index 4.
	// #nosec G103 -- COM vtable call requires pointers to object, name and VARIANT.
	hr, _, _ := syscall.SyscallN(
		obj.vtable[4],
		uintptr(unsafe.Pointer(obj)),
		uintptr(unsafe.Pointer(u16)),
		0,
		uintptr(unsafe.Pointer(&v)),
		0,
		0,
	)
	if hrFailed(hr) {
		return nil, false
	}
	return variantToAny(&v), true
}

type windowsHostInspector struct {
	reg windowsRegistryReader
	wmi windowsWMIQuerier
}

func (h windowsHostInspector) SystemDriveEncryption() (string, error) {
	drive := systemDriveLetter()
	encryptedLabel := h.encryptionOnLabel()

	// Primary path: BitLocker WMI provider (exact when running elevated as SYSTEM/Admin).
	wql := fmt.Sprintf(
		"SELECT ProtectionStatus, ConversionStatus FROM Win32_EncryptableVolume WHERE DriveLetter = '%s'",
		EscapeWQLString(drive),
	)
	rows, wmiErr := h.wmi.QueryRows(wmiBitLockerNamespace, wql, []string{"ProtectionStatus", "ConversionStatus"})
	if wmiErr == nil && len(rows) > 0 {
		if ps, ok := toUint64(rows[0]["ProtectionStatus"]); ok {
			switch ps {
			case 1:
				return encryptedLabel, nil
			case 0:
				return "off", nil
			default:
				return "", fmt.Errorf("BitLocker ProtectionStatus is unknown (%d)", ps)
			}
		}
	}

	// Non-elevated fallback: Windows Shell property System.Volume.BitLockerProtection.
	shellStatus, shellErr := queryShellBitLockerProtection(drive + `\`)
	if shellErr == nil {
		switch shellStatus {
		case 1, 6: // 1 = On, 6 = Locked (encrypted)
			return encryptedLabel, nil
		case 2, 3, 4, 5, 7, 8: // Off, Encrypting, Decrypting, Suspended, Pre-provisioning, Waiting
			return "off", nil
		}
	}

	if wmiErr != nil && shellErr != nil {
		return "", fmt.Errorf("query system drive encryption: wmi=%v; shell=%v", wmiErr, shellErr)
	}
	if wmiErr != nil {
		return "", fmt.Errorf("query system drive encryption: %w (shell status=%d)", wmiErr, shellStatus)
	}
	if shellErr != nil {
		return "", fmt.Errorf("query system drive encryption: %w", shellErr)
	}
	return "", errors.New("system drive encryption status unavailable")
}

func (h windowsHostInspector) encryptionOnLabel() string {
	val, err := h.reg.ReadValue(`SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "EditionID")
	if err == nil {
		if ed, ok := val.(string); ok && strings.HasPrefix(strings.ToLower(ed), "core") {
			return "device_encryption_on"
		}
	}
	return "bitlocker_on"
}

func systemDriveLetter() string {
	d := strings.ToUpper(strings.TrimSpace(os.Getenv("SystemDrive")))
	if len(d) == 2 && d[0] >= 'A' && d[0] <= 'Z' && d[1] == ':' {
		return d
	}
	return "C:"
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
	needUninit := code == 0 || code == 1
	if !needUninit && code != rpcEChangedMode {
		return 0, fmt.Errorf("CoInitializeEx failed: 0x%08x", code)
	}
	if needUninit {
		defer func() {
			_, _, _ = procCoUninitialize.Call()
		}()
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

func (windowsHostInspector) InteractiveUserIsAdmin() (bool, error) {
	token, err := openInteractiveUserToken()
	if err != nil {
		return false, err
	}
	defer func() {
		_ = syscall.CloseHandle(token)
	}()

	var elevType uint32
	var retLen uint32
	// #nosec G103 -- GetTokenInformation writes TokenElevationType uint32.
	r, _, callErr := procGetTokenInformation.Call(
		uintptr(token),
		tokenInfoElevationType,
		uintptr(unsafe.Pointer(&elevType)),
		unsafe.Sizeof(elevType),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if r != 0 {
		switch elevType {
		case tokenElevationTypeFull, tokenElevationTypeLimited:
			// Both Full (elevated) and Limited (UAC split token) belong to an administrator account.
			return true, nil
		case tokenElevationTypeDefault:
			// Either a standard user, or UAC is disabled; check direct membership in Administrators.
			return tokenHasBuiltinAdminGroup(token)
		}
	}
	if callErr != nil && !errors.Is(callErr, syscall.Errno(0)) {
		return false, fmt.Errorf("GetTokenInformation(TokenElevationType): %w", callErr)
	}
	return tokenHasBuiltinAdminGroup(token)
}

func openInteractiveUserToken() (syscall.Handle, error) {
	pid, _, _ := procGetCurrentProcessId.Call()
	var sessionID uint32
	// #nosec G103 -- ProcessIdToSessionId writes uint32 session ID.
	ok, _, _ := procProcessIdToSessionId.Call(pid, uintptr(unsafe.Pointer(&sessionID)))
	if ok != 0 && sessionID == 0 {
		// Running as a Windows service in Session 0: inspect the active console user.
		activeSess, _, _ := procWTSGetActiveConsole.Call()
		if uint64(activeSess&0xFFFFFFFF) == noConsoleSession {
			return 0, errors.New("no active interactive console session")
		}
		var userToken syscall.Handle
		// #nosec G103 -- WTSQueryUserToken writes user token handle.
		r, _, callErr := procWTSQueryUserToken.Call(activeSess, uintptr(unsafe.Pointer(&userToken)))
		if r == 0 {
			return 0, fmt.Errorf("WTSQueryUserToken failed: %w", callErr)
		}
		return userToken, nil
	}

	procHandle, _, _ := procGetCurrentProcess.Call()
	var token syscall.Handle
	// #nosec G103 -- OpenProcessToken writes process token handle.
	r, _, callErr := procOpenProcessToken.Call(
		procHandle,
		tokenQuery|tokenDuplicate,
		uintptr(unsafe.Pointer(&token)),
	)
	if r == 0 {
		return 0, fmt.Errorf("OpenProcessToken failed: %w", callErr)
	}
	return token, nil
}

func tokenHasBuiltinAdminGroup(token syscall.Handle) (bool, error) {
	var impToken syscall.Handle
	// #nosec G103 -- DuplicateToken writes impersonation token handle.
	r, _, callErr := procDuplicateToken.Call(
		uintptr(token),
		securityIdentification,
		uintptr(unsafe.Pointer(&impToken)),
	)
	if r == 0 {
		return false, fmt.Errorf("DuplicateToken failed: %w", callErr)
	}
	defer func() {
		_ = syscall.CloseHandle(impToken)
	}()

	var sidBuf [maxSIDSize]byte
	sidLen := uint32(len(sidBuf))
	// #nosec G103 -- CreateWellKnownSid writes binary SID into fixed byte buffer.
	r, _, callErr = procCreateWellKnownSid.Call(
		winBuiltinAdministratorsSID,
		0,
		uintptr(unsafe.Pointer(&sidBuf[0])),
		uintptr(unsafe.Pointer(&sidLen)),
	)
	if r == 0 {
		return false, fmt.Errorf("CreateWellKnownSid failed: %w", callErr)
	}

	var isMember int32
	// #nosec G103 -- CheckTokenMembership checks SID membership and writes BOOL result.
	r, _, callErr = procCheckTokenMembership.Call(
		uintptr(impToken),
		uintptr(unsafe.Pointer(&sidBuf[0])),
		uintptr(unsafe.Pointer(&isMember)),
	)
	if r == 0 {
		return false, fmt.Errorf("CheckTokenMembership failed: %w", callErr)
	}
	return isMember != 0, nil
}
