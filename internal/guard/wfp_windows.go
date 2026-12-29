//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package guard

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Fixed GUIDs for Ruru's persistent Windows Filtering Platform provider and sublayer.
var (
	ruruWFPProviderGUID = windows.GUID{
		Data1: 0x8e7a9c11, Data2: 0x4f21, Data3: 0x4d5e,
		Data4: [8]byte{0xa1, 0x32, 0x0c, 0x88, 0xf7, 0xe4, 0x10, 0x01},
	}
	ruruWFPSublayerGUID = windows.GUID{
		Data1: 0x8e7a9c11, Data2: 0x4f21, Data3: 0x4d5e,
		Data4: [8]byte{0xa1, 0x32, 0x0c, 0x88, 0xf7, 0xe4, 0x10, 0x02},
	}

	// Standard Windows Filtering Platform Layer GUIDs.
	fwpmLayerALEAuthConnectV4 = windows.GUID{
		Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33,
		Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82},
	}
	fwpmLayerALEAuthRecvAcceptV4 = windows.GUID{
		Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273,
		Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50},
	}
	fwpmLayerALEAuthConnectV6 = windows.GUID{
		Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc,
		Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4},
	}
	fwpmLayerALEAuthRecvAcceptV6 = windows.GUID{
		Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672,
		Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f},
	}

	// Standard WFP Condition Field GUIDs.
	fwpmConditionIPRemoteAddress = windows.GUID{
		Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8,
		Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45},
	}
	fwpmConditionIPRemotePort = windows.GUID{
		Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a,
		Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xdd, 0x67, 0x4b},
	}
	fwpmConditionIPLocalPort = windows.GUID{
		Data1: 0x0c1ba1af, Data2: 0x5765, Data3: 0x453f,
		Data4: [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b},
	}
	fwpmConditionIPProtocol = windows.GUID{
		Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a,
		Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7},
	}
	// FWPM_CONDITION_ALE_APP_ID ({d78e1e87-8644-4ea5-9437-d809ecefc971}) scopes
	// Server permit rules strictly to the Ruru agent executable.
	fwpmConditionALEAppID = windows.GUID{
		Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5,
		Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71},
	}

	fwpuclnt                        = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0             = fwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0            = fwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0       = fwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0      = fwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0       = fwpuclnt.NewProc("FwpmTransactionAbort0")
	procFwpmProviderAdd0            = fwpuclnt.NewProc("FwpmProviderAdd0")
	procFwpmSubLayerAdd0            = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmSubLayerGetByKey0       = fwpuclnt.NewProc("FwpmSubLayerGetByKey0")
	procFwpmSubLayerDeleteByKey0    = fwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmFilterAdd0              = fwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterCreateEnumHandle0 = fwpuclnt.NewProc("FwpmFilterCreateEnumHandle0")
	procFwpmFilterEnum0             = fwpuclnt.NewProc("FwpmFilterEnum0")
	procFwpmFilterDestroyEnumHandle = fwpuclnt.NewProc("FwpmFilterDestroyEnumHandle0")
	procFwpmFilterDeleteById0       = fwpuclnt.NewProc("FwpmFilterDeleteById0")
	procFwpmGetAppIdFromFileName0   = fwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0             = fwpuclnt.NewProc("FwpmFreeMemory0")
)

const (
	rpcCAuthnWinNT               = 10
	fwpmProviderPersistent       = 0x00000001
	fwpmSubLayerPersistent       = 0x00000001
	fwpmFilterPersistent         = 0x00000002
	fwpActionBlock               = 0x00001001
	fwpActionPermit              = 0x00001002
	fwpMatchEqual                = 0
	fwpUint8                     = 1
	fwpUint16                    = 2
	fwpByteBlobType              = 16
	fwpV4AddrMask                = 0x100
	fwpV6AddrMask                = 0x101
	fwpErrAlreadyExists          = 0x80320009
	fwpErrSublayerNotFound       = 0x80320007
	ipProtoTCP             uint8 = 6
	ipProtoUDP             uint8 = 17
)

type fwpmDisplayData0 struct {
	name        *uint16
	description *uint16
}

type fwpmProvider0 struct {
	providerKey windows.GUID
	displayData fwpmDisplayData0
	flags       uint32
	_           uint32
	providerDat struct {
		size uint32
		_    uint32
		data uintptr
	}
	serviceName *uint16
}

type fwpmSubLayer0 struct {
	subLayerKey windows.GUID
	displayData fwpmDisplayData0
	flags       uint32
	_           uint32
	providerKey *windows.GUID
	providerDat struct {
		size uint32
		_    uint32
		data uintptr
	}
	weight uint16
	_      [6]byte
}

type fwpValue0 struct {
	typ uint32
	_   uint32
	val uint64
}

type fwpmFilterCondition0 struct {
	fieldKey       windows.GUID
	matchType      uint32
	_              uint32
	conditionValue fwpValue0
}

type fwpmAction0 struct {
	typ uint32
	_   uint32
	key windows.GUID
}

type fwpmFilter0 struct {
	filterKey    windows.GUID
	displayData  fwpmDisplayData0
	flags        uint32
	_            uint32
	providerKey  *windows.GUID
	providerData struct {
		size uint32
		_    uint32
		data uintptr
	}
	layerKey            windows.GUID
	subLayerKey         windows.GUID
	weight              fwpValue0
	numFilterConditions uint32
	_                   uint32
	filterCondition     *fwpmFilterCondition0
	action              fwpmAction0
	rawContext          uint64
	reserved            *windows.GUID
	filterID            uint64
	effectiveWeight     fwpValue0
}

type fwpV4AddrAndMask struct {
	addr uint32
	mask uint32
}

type fwpV6AddrAndMask struct {
	addr         [16]byte
	prefixLength uint8
	_            [3]byte
}

// WindowsWFPBackend enforces persistent Windows Filtering Platform isolation
// in Ruru's dedicated sublayer so isolation survives reboots (ADR-029).
type WindowsWFPBackend struct{}

// NewOSIsolationBackend returns the native Windows WFP isolation backend.
func NewOSIsolationBackend() IsolationBackend {
	return WindowsWFPBackend{}
}

// IsIsolated reports whether Ruru's persistent WFP isolation sublayer exists.
func (WindowsWFPBackend) IsIsolated() (bool, error) {
	eng, err := openWFPEngine()
	if err != nil {
		return false, err
	}
	defer closeWFPEngine(eng)

	var sublayerPtr uintptr
	// #nosec G103 -- WFP FwpmSubLayerGetByKey0 requires GUID and out pointer.
	r, _, _ := procFwpmSubLayerGetByKey0.Call(
		eng,
		uintptr(unsafe.Pointer(&ruruWFPSublayerGUID)),
		uintptr(unsafe.Pointer(&sublayerPtr)),
	)
	if r == 0 && sublayerPtr != 0 {
		// #nosec G103 -- FwpmFreeMemory0 frees WFP allocated struct.
		_, _, _ = procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&sublayerPtr)))
		return true, nil
	}
	if uint64(r&0xFFFFFFFF) == fwpErrSublayerNotFound {
		return false, nil
	}
	return false, fmt.Errorf("FwpmSubLayerGetByKey0 failed: 0x%08x", uint64(r&0xFFFFFFFF))
}

// ApplyIsolation atomically creates the persistent Ruru WFP sublayer and adds
// permit filters for loopback, resolved Server endpoints scoped to
// AgentBinaryPath (FWPM_CONDITION_ALE_APP_ID), and optional DHCP, followed by
// a catch-all block filter on IPv4 and IPv6 layers. All DNS is blocked.
func (WindowsWFPBackend) ApplyIsolation(spec IsolateRequest) ([]uint64, error) {
	appIDBlob, err := getWFPAppID(spec.AgentBinaryPath)
	if err != nil {
		return nil, err
	}
	defer freeWFPMemory(&appIDBlob)

	eng, err := openWFPEngine()
	if err != nil {
		return nil, err
	}
	defer closeWFPEngine(eng)

	if r, _, _ := procFwpmTransactionBegin0.Call(eng, 0); r != 0 {
		return nil, fmt.Errorf("FwpmTransactionBegin0 failed: 0x%08x", uint64(r&0xFFFFFFFF))
	}
	committed := false
	defer func() {
		if !committed {
			_, _, _ = procFwpmTransactionAbort0.Call(eng)
		}
	}()

	if err := ensureWFPProviderAndSublayer(eng); err != nil {
		return nil, err
	}

	var ids []uint64
	addID := func(id uint64, err error) error {
		if err != nil {
			return err
		}
		ids = append(ids, id)
		return nil
	}

	// 1. Permit loopback (127.0.0.0/8) so local agent IPC stays functional.
	if err := addID(addV4CIDRPermit(eng, "Ruru Isolate Permit Loopback V4", fwpmLayerALEAuthConnectV4, 0x7F000000, 0xFF000000, 100)); err != nil {
		return nil, err
	}
	if err := addID(addV4CIDRPermit(eng, "Ruru Isolate Permit Loopback Recv V4", fwpmLayerALEAuthRecvAcceptV4, 0x7F000000, 0xFF000000, 100)); err != nil {
		return nil, err
	}

	// 2. Permit exact resolved Ruru Server IP(s) + port scoped to ruru-agent.exe only.
	for _, ep := range spec.ServerEndpoints {
		ip := ep.IP.Unmap()
		if ip.Is4() {
			ip4 := ipv4Uint32(ip)
			if err := addID(addV4EndpointPermitForApp(eng, "Ruru Isolate Permit Server", fwpmLayerALEAuthConnectV4, ip4, ipProtoTCP, ep.Port, appIDBlob, 90)); err != nil {
				return nil, err
			}
		} else if ip.Is6() {
			if err := addID(addV6EndpointPermitForApp(eng, "Ruru Isolate Permit Server V6", fwpmLayerALEAuthConnectV6, ip.As16(), ipProtoTCP, ep.Port, appIDBlob, 90)); err != nil {
				return nil, err
			}
		}
	}

	// 3. Permit DHCP client (UDP 68 -> 67) so IP lease is retained.
	if spec.AllowDHCP {
		if err := addID(addPortPermit(eng, "Ruru Isolate Permit DHCP", fwpmLayerALEAuthConnectV4, ipProtoUDP, 67, 68, 80)); err != nil {
			return nil, err
		}
	}

	// 4. Block ALL other outbound and inbound traffic including all DNS (IPv4 & IPv6).
	for _, layer := range []windows.GUID{
		fwpmLayerALEAuthConnectV4,
		fwpmLayerALEAuthRecvAcceptV4,
		fwpmLayerALEAuthConnectV6,
		fwpmLayerALEAuthRecvAcceptV6,
	} {
		if err := addID(addBlockAllFilter(eng, "Ruru Isolate Block All", layer, 10)); err != nil {
			return nil, err
		}
	}

	if r, _, _ := procFwpmTransactionCommit0.Call(eng); r != 0 {
		return nil, fmt.Errorf("FwpmTransactionCommit0 failed: 0x%08x", uint64(r&0xFFFFFFFF))
	}
	committed = true
	return ids, nil
}

// ClearIsolation removes all persistent filters inside Ruru's isolation sublayer
// and deletes the sublayer in a single WFP transaction.
func (WindowsWFPBackend) ClearIsolation() error {
	eng, err := openWFPEngine()
	if err != nil {
		return err
	}
	defer closeWFPEngine(eng)

	if r, _, _ := procFwpmTransactionBegin0.Call(eng, 0); r != 0 {
		return fmt.Errorf("FwpmTransactionBegin0 failed: 0x%08x", uint64(r&0xFFFFFFFF))
	}
	committed := false
	defer func() {
		if !committed {
			_, _, _ = procFwpmTransactionAbort0.Call(eng)
		}
	}()

	var enumHandle uintptr
	// #nosec G103 -- FwpmFilterCreateEnumHandle0 writes enum handle.
	if r, _, _ := procFwpmFilterCreateEnumHandle0.Call(eng, 0, uintptr(unsafe.Pointer(&enumHandle))); r != 0 {
		return fmt.Errorf("FwpmFilterCreateEnumHandle0 failed: 0x%08x", uint64(r&0xFFFFFFFF))
	}
	defer func() {
		_, _, _ = procFwpmFilterDestroyEnumHandle.Call(eng, enumHandle)
	}()

	for {
		var entries **fwpmFilter0
		var numReturned uint32
		// #nosec G103 -- FwpmFilterEnum0 returns pointer to array of *fwpmFilter0.
		r, _, _ := procFwpmFilterEnum0.Call(
			eng,
			enumHandle,
			64,
			uintptr(unsafe.Pointer(&entries)),
			uintptr(unsafe.Pointer(&numReturned)),
		)
		if r != 0 {
			return fmt.Errorf("FwpmFilterEnum0 failed: 0x%08x", uint64(r&0xFFFFFFFF))
		}
		if numReturned == 0 || entries == nil {
			break
		}
		// #nosec G103 -- iterating returned WFP filter pointer slice of exact length numReturned.
		ptrs := unsafe.Slice(entries, numReturned)
		for _, f := range ptrs {
			if f != nil && f.subLayerKey == ruruWFPSublayerGUID {
				_, _, _ = procFwpmFilterDeleteById0.Call(eng, uintptr(f.filterID))
			}
		}
		// #nosec G103 -- FwpmFreeMemory0 frees enumerated entries array.
		_, _, _ = procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&entries)))
	}

	// #nosec G103 -- FwpmSubLayerDeleteByKey0 requires pointer to GUID.
	if r, _, _ := procFwpmSubLayerDeleteByKey0.Call(eng, uintptr(unsafe.Pointer(&ruruWFPSublayerGUID))); r != 0 {
		if uint64(r&0xFFFFFFFF) != fwpErrSublayerNotFound {
			return fmt.Errorf("FwpmSubLayerDeleteByKey0 failed: 0x%08x", uint64(r&0xFFFFFFFF))
		}
	}

	if r, _, _ := procFwpmTransactionCommit0.Call(eng); r != 0 {
		return fmt.Errorf("FwpmTransactionCommit0 failed: 0x%08x", uint64(r&0xFFFFFFFF))
	}
	committed = true
	return nil
}

func getWFPAppID(filePath string) (uintptr, error) {
	if filePath == "" {
		return 0, ErrAgentBinaryRequired
	}
	pathPtr, err := windows.UTF16PtrFromString(filePath)
	if err != nil {
		return 0, fmt.Errorf("encode agent path: %w", err)
	}
	var appIDBlob uintptr
	// #nosec G103 -- FwpmGetAppIdFromFileName0 writes allocated FWP_BYTE_BLOB pointer.
	r, _, _ := procFwpmGetAppIdFromFileName0.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(unsafe.Pointer(&appIDBlob)),
	)
	if r != 0 || appIDBlob == 0 {
		return 0, fmt.Errorf("FwpmGetAppIdFromFileName0(%s) failed: 0x%08x", filePath, uint64(r&0xFFFFFFFF))
	}
	return appIDBlob, nil
}

func freeWFPMemory(ptr *uintptr) {
	if ptr != nil && *ptr != 0 {
		// #nosec G103 -- FwpmFreeMemory0 takes pointer to WFP-allocated pointer.
		_, _, _ = procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(ptr)))
		*ptr = 0
	}
}

func openWFPEngine() (uintptr, error) {
	var eng uintptr
	// #nosec G103 -- FwpmEngineOpen0 writes WFP engine handle.
	r, _, _ := procFwpmEngineOpen0.Call(0, rpcCAuthnWinNT, 0, 0, uintptr(unsafe.Pointer(&eng)))
	if r != 0 || eng == 0 {
		return 0, fmt.Errorf("FwpmEngineOpen0 failed (requires SYSTEM/Admin): 0x%08x", uint64(r&0xFFFFFFFF))
	}
	return eng, nil
}

func closeWFPEngine(eng uintptr) {
	if eng != 0 {
		_, _, _ = procFwpmEngineClose0.Call(eng)
	}
}

func ensureWFPProviderAndSublayer(eng uintptr) error {
	provName, _ := windows.UTF16PtrFromString("Ruru Security Agent")
	provDesc, _ := windows.UTF16PtrFromString("Ruru persistent endpoint isolation provider")
	prov := fwpmProvider0{
		providerKey: ruruWFPProviderGUID,
		displayData: fwpmDisplayData0{name: provName, description: provDesc},
		flags:       fwpmProviderPersistent,
	}
	// #nosec G103 -- FwpmProviderAdd0 requires pointer to FWPM_PROVIDER0.
	if r, _, _ := procFwpmProviderAdd0.Call(eng, uintptr(unsafe.Pointer(&prov)), 0); r != 0 && uint64(r&0xFFFFFFFF) != fwpErrAlreadyExists {
		return fmt.Errorf("FwpmProviderAdd0 failed: 0x%08x", uint64(r&0xFFFFFFFF))
	}

	subName, _ := windows.UTF16PtrFromString("Ruru Isolation Sublayer")
	subDesc, _ := windows.UTF16PtrFromString("Persistent isolation sublayer allowing only Ruru Agent to Ruru Server IPs and DHCP")
	sub := fwpmSubLayer0{
		subLayerKey: ruruWFPSublayerGUID,
		displayData: fwpmDisplayData0{name: subName, description: subDesc},
		flags:       fwpmSubLayerPersistent,
		providerKey: &ruruWFPProviderGUID,
		weight:      0xFFFF,
	}
	// #nosec G103 -- FwpmSubLayerAdd0 requires pointer to FWPM_SUBLAYER0.
	if r, _, _ := procFwpmSubLayerAdd0.Call(eng, uintptr(unsafe.Pointer(&sub)), 0); r != 0 && uint64(r&0xFFFFFFFF) != fwpErrAlreadyExists {
		return fmt.Errorf("FwpmSubLayerAdd0 failed: 0x%08x", uint64(r&0xFFFFFFFF))
	}
	return nil
}

func addV4CIDRPermit(eng uintptr, name string, layer windows.GUID, addr, mask uint32, weight uint8) (uint64, error) {
	v4 := fwpV4AddrAndMask{addr: addr, mask: mask}
	conds := []fwpmFilterCondition0{
		{
			fieldKey:  fwpmConditionIPRemoteAddress,
			matchType: fwpMatchEqual,
			// #nosec G103 -- WFP condition holds pointer to FWP_V4_ADDR_AND_MASK.
			conditionValue: fwpValue0{typ: fwpV4AddrMask, val: uint64(uintptr(unsafe.Pointer(&v4)))},
		},
	}
	return addWFPFilter(eng, name, layer, fwpActionPermit, weight, conds)
}

func addV4EndpointPermitForApp(eng uintptr, name string, layer windows.GUID, ip4 uint32, proto uint8, port uint16, appIDBlob uintptr, weight uint8) (uint64, error) {
	v4 := fwpV4AddrAndMask{addr: ip4, mask: 0xFFFFFFFF}
	conds := []fwpmFilterCondition0{
		{
			fieldKey:  fwpmConditionIPRemoteAddress,
			matchType: fwpMatchEqual,
			// #nosec G103 -- WFP condition holds pointer to FWP_V4_ADDR_AND_MASK.
			conditionValue: fwpValue0{typ: fwpV4AddrMask, val: uint64(uintptr(unsafe.Pointer(&v4)))},
		},
		{
			fieldKey:       fwpmConditionIPProtocol,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{typ: fwpUint8, val: uint64(proto)},
		},
		{
			fieldKey:       fwpmConditionIPRemotePort,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{typ: fwpUint16, val: uint64(port)},
		},
		{
			fieldKey:       fwpmConditionALEAppID,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{typ: fwpByteBlobType, val: uint64(appIDBlob)},
		},
	}
	return addWFPFilter(eng, name, layer, fwpActionPermit, weight, conds)
}

func addV6EndpointPermitForApp(eng uintptr, name string, layer windows.GUID, ip6 [16]byte, proto uint8, port uint16, appIDBlob uintptr, weight uint8) (uint64, error) {
	v6 := fwpV6AddrAndMask{addr: ip6, prefixLength: 128}
	conds := []fwpmFilterCondition0{
		{
			fieldKey:  fwpmConditionIPRemoteAddress,
			matchType: fwpMatchEqual,
			// #nosec G103 -- WFP condition holds pointer to FWP_V6_ADDR_AND_MASK.
			conditionValue: fwpValue0{typ: fwpV6AddrMask, val: uint64(uintptr(unsafe.Pointer(&v6)))},
		},
		{
			fieldKey:       fwpmConditionIPProtocol,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{typ: fwpUint8, val: uint64(proto)},
		},
		{
			fieldKey:       fwpmConditionIPRemotePort,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{typ: fwpUint16, val: uint64(port)},
		},
		{
			fieldKey:       fwpmConditionALEAppID,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{typ: fwpByteBlobType, val: uint64(appIDBlob)},
		},
	}
	return addWFPFilter(eng, name, layer, fwpActionPermit, weight, conds)
}

func addPortPermit(eng uintptr, name string, layer windows.GUID, proto uint8, remotePort, localPort uint16, weight uint8) (uint64, error) {
	conds := []fwpmFilterCondition0{
		{
			fieldKey:       fwpmConditionIPProtocol,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{typ: fwpUint8, val: uint64(proto)},
		},
		{
			fieldKey:       fwpmConditionIPRemotePort,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{typ: fwpUint16, val: uint64(remotePort)},
		},
		{
			fieldKey:       fwpmConditionIPLocalPort,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{typ: fwpUint16, val: uint64(localPort)},
		},
	}
	return addWFPFilter(eng, name, layer, fwpActionPermit, weight, conds)
}

func addBlockAllFilter(eng uintptr, name string, layer windows.GUID, weight uint8) (uint64, error) {
	return addWFPFilter(eng, name, layer, fwpActionBlock, weight, nil)
}

func addWFPFilter(eng uintptr, name string, layer windows.GUID, action uint32, weight uint8, conds []fwpmFilterCondition0) (uint64, error) {
	if len(conds) > 16 {
		return 0, fmt.Errorf("too many WFP filter conditions (%d)", len(conds))
	}
	namePtr, _ := windows.UTF16PtrFromString(name)
	var condPtr *fwpmFilterCondition0
	var numConds uint32
	if len(conds) > 0 {
		condPtr = &conds[0]
		numConds = uint32(len(conds)) // #nosec G115 -- len(conds) bounded to <= 16 above.
	}
	filter := fwpmFilter0{
		displayData:         fwpmDisplayData0{name: namePtr},
		flags:               fwpmFilterPersistent,
		providerKey:         &ruruWFPProviderGUID,
		layerKey:            layer,
		subLayerKey:         ruruWFPSublayerGUID,
		weight:              fwpValue0{typ: fwpUint8, val: uint64(weight)},
		numFilterConditions: numConds,
		filterCondition:     condPtr,
		action:              fwpmAction0{typ: action},
	}
	var id uint64
	// #nosec G103 -- FwpmFilterAdd0 requires pointers to FWPM_FILTER0 and uint64 out ID.
	r, _, _ := procFwpmFilterAdd0.Call(eng, uintptr(unsafe.Pointer(&filter)), 0, uintptr(unsafe.Pointer(&id)))
	if r != 0 {
		return 0, fmt.Errorf("FwpmFilterAdd0(%s) failed: 0x%08x", name, uint64(r&0xFFFFFFFF))
	}
	return id, nil
}

func ipv4Uint32(addr netip.Addr) uint32 {
	b := addr.As4()
	return binary.BigEndian.Uint32(b[:])
}
