//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only

package shield

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	defenderNamespace = `ROOT\Microsoft\Windows\Defender`
	defenderWQL       = `SELECT AMServiceEnabled, AntivirusEnabled, AntispywareEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IOAVProtectionEnabled, NISEnabled, OnAccessProtectionEnabled, IsTamperProtected, TamperProtectionSource, AMProductVersion, AMEngineVersion, AntivirusSignatureVersion, AntivirusSignatureAge, AntivirusSignatureLastUpdated, QuickScanAge, FullScanAge, ComputerState FROM MSFT_MpComputerStatus`

	coinitMultithreaded  = 0x0
	clsctxInprocServer   = 0x1
	rpcEChangedMode      = 0x80010106
	rpcCAuthnWinNT       = 10
	rpcCAuthzNone        = 0
	rpcCAuthnLevelCall   = 3
	rpcCImpLevelImperson = 3
	eoacNone             = 0
	wbemFlagForwardOnly  = 0x20
	wbemFlagReturnImmed  = 0x10
	wmiNextTimeoutMS     = 10000
	vtEmpty              = 0
	vtNull               = 1
	vtI2                 = 2
	vtI4                 = 3
	vtBSTR               = 8
	vtBool               = 11
	vtI1                 = 16
	vtUI1                = 17
	vtUI2                = 18
	vtUI4                = 19
	vtI8                 = 20
	vtUI8                = 21
	vtInt                = 22
	vtUInt               = 23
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
	procVariantClear   = oleaut32.NewProc("VariantClear")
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

// variant matches the 24 byte Windows amd64 COM VARIANT layout.
// valPtr holds pointer-typed payloads (such as VT_BSTR) so we never convert
// an integer uintptr back into an unsafe.Pointer.
type variant struct {
	vt         uint16
	wReserved1 uint16
	wReserved2 uint16
	wReserved3 uint16
	valPtr     unsafe.Pointer
	pad        uint64
}

func (v *variant) asUint64() uint64 {
	// #nosec G103 -- reading scalar union slot of Windows COM VARIANT.
	return *(*uint64)(unsafe.Pointer(&v.valPtr))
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

// WMIStatusReader queries Microsoft Defender MSFT_MpComputerStatus through
// Windows WMI COM directly, with no PowerShell and no CGO (ADR-008, ADR-009).
type WMIStatusReader struct{}

// NewWMIStatusReader creates a read only Windows WMI Defender status reader.
func NewWMIStatusReader() *WMIStatusReader {
	return &WMIStatusReader{}
}

// ReadStatus queries ROOT\Microsoft\Windows\Defender MSFT_MpComputerStatus.
func (*WMIStatusReader) ReadStatus(ctx context.Context) (DefenderStatus, error) {
	if err := ctx.Err(); err != nil {
		return DefenderStatus{}, err
	}

	// COM apartment state is thread affine; run on a dedicated OS thread.
	type outcome struct {
		status DefenderStatus
		err    error
	}
	ch := make(chan outcome, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		st, err := queryDefenderWMI()
		ch <- outcome{status: st, err: err}
	}()

	select {
	case <-ctx.Done():
		return DefenderStatus{}, ctx.Err()
	case out := <-ch:
		return out.status, out.err
	}
}

func hrFailed(hr uintptr) bool {
	return (hr & 0x80000000) != 0
}

func hrCode(hr uintptr) uint64 {
	return uint64(hr & 0xFFFFFFFF)
}

func queryDefenderWMI() (DefenderStatus, error) {
	hr, _, _ := procCoInitializeEx.Call(0, coinitMultithreaded)
	code := hrCode(hr)
	needUninit := code == 0 || code == 1 // S_OK or S_FALSE
	if !needUninit && code != rpcEChangedMode {
		return DefenderStatus{}, fmt.Errorf("CoInitializeEx failed: 0x%08x", code)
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
		return DefenderStatus{}, fmt.Errorf("CoCreateInstance(WbemLocator) failed: 0x%08x", hrCode(hr))
	}
	defer locator.release()

	nsBSTR, err := allocBSTR(defenderNamespace)
	if err != nil {
		return DefenderStatus{}, err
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
		return DefenderStatus{}, fmt.Errorf("IWbemLocator::ConnectServer failed: 0x%08x", hrCode(hr))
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
		return DefenderStatus{}, fmt.Errorf("CoSetProxyBlanket failed: 0x%08x", hrCode(hr))
	}

	langBSTR, err := allocBSTR("WQL")
	if err != nil {
		return DefenderStatus{}, err
	}
	defer freeBSTR(langBSTR)

	queryBSTR, err := allocBSTR(defenderWQL)
	if err != nil {
		return DefenderStatus{}, err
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
		return DefenderStatus{}, fmt.Errorf("IWbemServices::ExecQuery failed: 0x%08x", hrCode(hr))
	}
	defer enumerator.release()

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
		return DefenderStatus{}, fmt.Errorf("IEnumWbemClassObject::Next failed: 0x%08x", hrCode(hr))
	}
	if returned == 0 || obj == nil {
		return DefenderStatus{}, ErrNoDefenderStatus
	}
	defer obj.release()

	var st DefenderStatus
	st.AMServiceEnabled = getWMIBool(obj, "AMServiceEnabled")
	st.AntivirusEnabled = getWMIBool(obj, "AntivirusEnabled")
	st.AntispywareEnabled = getWMIBool(obj, "AntispywareEnabled")
	st.RealTimeProtectionEnabled = getWMIBool(obj, "RealTimeProtectionEnabled")
	st.BehaviorMonitorEnabled = getWMIBool(obj, "BehaviorMonitorEnabled")
	st.IOAVProtectionEnabled = getWMIBool(obj, "IOAVProtectionEnabled")
	st.NISEnabled = getWMIBool(obj, "NISEnabled")
	st.OnAccessProtectionEnabled = getWMIBool(obj, "OnAccessProtectionEnabled")
	st.IsTamperProtected = getWMIBool(obj, "IsTamperProtected")
	st.TamperProtectionSource = getWMIString(obj, "TamperProtectionSource")
	st.AMProductVersion = getWMIString(obj, "AMProductVersion")
	st.AMEngineVersion = getWMIString(obj, "AMEngineVersion")
	st.AntivirusSignatureVersion = getWMIString(obj, "AntivirusSignatureVersion")
	st.AntivirusSignatureAge = getWMIUint32(obj, "AntivirusSignatureAge")
	st.QuickScanAge = getWMIUint32(obj, "QuickScanAge")
	st.FullScanAge = getWMIUint32(obj, "FullScanAge")
	st.ComputerState = getWMIUint32(obj, "ComputerState")

	if rawDate := getWMIString(obj, "AntivirusSignatureLastUpdated"); rawDate != "" {
		if parsed, err := ParseCIMDateTime(rawDate); err == nil {
			st.AntivirusSignatureLastUpdated = parsed
		}
	}

	return st, nil
}

func getWMIProperty(obj *comObject, name string) (variant, bool) {
	u16, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return variant{}, false
	}
	var v variant
	// #nosec G103 -- VariantInit requires pointer to VARIANT struct.
	_, _, _ = procVariantInit.Call(uintptr(unsafe.Pointer(&v)))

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
		// #nosec G103 -- VariantClear frees COM VARIANT resources.
		_, _, _ = procVariantClear.Call(uintptr(unsafe.Pointer(&v)))
		return variant{}, false
	}
	return v, true
}

func clearVariant(v *variant) {
	// #nosec G103 -- VariantClear frees COM VARIANT resources.
	_, _, _ = procVariantClear.Call(uintptr(unsafe.Pointer(v)))
}

func getWMIBool(obj *comObject, name string) bool {
	v, ok := getWMIProperty(obj, name)
	if !ok {
		return false
	}
	defer clearVariant(&v)
	if v.vt != vtBool {
		return false
	}
	return (v.asUint64() & 0xFFFF) != 0
}

func getWMIString(obj *comObject, name string) string {
	v, ok := getWMIProperty(obj, name)
	if !ok {
		return ""
	}
	defer clearVariant(&v)
	if v.vt != vtBSTR {
		return ""
	}
	return bstrToString(v.valPtr)
}

func getWMIUint32(obj *comObject, name string) uint32 {
	v, ok := getWMIProperty(obj, name)
	if !ok {
		return 0
	}
	defer clearVariant(&v)
	raw := v.asUint64()
	switch v.vt {
	case vtEmpty, vtNull:
		return 0
	case vtUI1, vtI1:
		return uint32(raw & 0xFF)
	case vtUI2, vtI2:
		return uint32(raw & 0xFFFF)
	case vtUI4, vtI4, vtInt, vtUInt:
		return uint32(raw & 0xFFFFFFFF)
	case vtUI8, vtI8:
		if raw > 0xFFFFFFFF {
			return 0xFFFFFFFF
		}
		return uint32(raw)
	default:
		return 0
	}
}
