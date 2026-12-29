//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package inventory

import (
	"errors"
	"math"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

// Pure-Go Windows Update Agent (WUA) COM offline-cache reader (ADR-029).
// Uses CLSID_UpdateSession {4CB43D7F-7EEE-4906-8698-60DA1C38F2FE} with
// Online=false so it reads the local WUA catalog in milliseconds with zero
// shell calls and zero outbound network traffic.

const (
	wuaMaxUpdates         = 100
	wuaQueryTimeout       = 8 * time.Second
	wuaCLSCTXInprocServer = 0x1
	wuaDispatchMethod     = 0x1
	wuaDispatchPropGet    = 0x2
	wuaDispatchPropPut    = 0x4
	wuaDispidPropPut      = int32(-3)
	wuaVTEmpty            = 0
	wuaVTI4               = 3
	wuaVTDate             = 7
	wuaVTBSTR             = 8
	wuaVTDispatch         = 9
	wuaVTBool             = 11
)

type wuaGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

var (
	clsidUpdateSession = wuaGUID{
		Data1: 0x4CB43D7F,
		Data2: 0x7EEE,
		Data3: 0x4906,
		Data4: [8]byte{0x86, 0x98, 0x60, 0xDA, 0x1C, 0x38, 0xF2, 0xFE},
	}
	iidIDispatch = wuaGUID{
		Data1: 0x00020400,
		Data2: 0x0000,
		Data3: 0x0000,
		Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46},
	}
	iidNULL = wuaGUID{}

	wuaOle32          = syscall.NewLazyDLL("ole32.dll")
	wuaCoInitializeEx = wuaOle32.NewProc("CoInitializeEx")
	wuaCoUninitialize = wuaOle32.NewProc("CoUninitialize")
	wuaCoCreateInst   = wuaOle32.NewProc("CoCreateInstance")
	wuaOleAut32       = syscall.NewLazyDLL("oleaut32.dll")
	wuaSysAllocString = wuaOleAut32.NewProc("SysAllocString")
	wuaSysStringLen   = wuaOleAut32.NewProc("SysStringLen")
	wuaVariantInit    = wuaOleAut32.NewProc("VariantInit")
	wuaVariantClear   = wuaOleAut32.NewProc("VariantClear")
)

type wuaDispatch struct {
	vtable *[16]uintptr
}

func (d *wuaDispatch) release() {
	if d == nil {
		return
	}
	// #nosec G103 -- COM IUnknown::Release vtable call.
	_, _, _ = syscall.SyscallN(d.vtable[2], uintptr(unsafe.Pointer(d)))
}

type wuaVariant struct {
	vt         uint16
	wReserved1 uint16
	wReserved2 uint16
	wReserved3 uint16
	valPtr     unsafe.Pointer
	pad        uint64
}

func (v *wuaVariant) clear() {
	// #nosec G103 -- COM VariantClear.
	_, _, _ = wuaVariantClear.Call(uintptr(unsafe.Pointer(v)))
}

func (v *wuaVariant) setInt32(n int32) {
	v.vt = wuaVTI4
	// #nosec G103 -- writing scalar int32 into COM VARIANT union.
	*(*int32)(unsafe.Pointer(&v.valPtr)) = n
}

func (v *wuaVariant) setBool(b bool) {
	v.vt = wuaVTBool
	var val int16
	if b {
		val = -1
	}
	// #nosec G103 -- writing VARIANT_BOOL into COM VARIANT union.
	*(*int16)(unsafe.Pointer(&v.valPtr)) = val
}

func (v *wuaVariant) asInt32() int32 {
	// #nosec G103 -- reading scalar int32 from COM VARIANT union.
	return *(*int32)(unsafe.Pointer(&v.valPtr))
}

func (v *wuaVariant) asFloat64() float64 {
	// #nosec G103 -- reading VT_DATE float64 from COM VARIANT union.
	return *(*float64)(unsafe.Pointer(&v.valPtr))
}

func (v *wuaVariant) asDispatch() *wuaDispatch {
	if v.vt != wuaVTDispatch || v.valPtr == nil {
		return nil
	}
	// #nosec G103 -- reading IDispatch pointer from COM VARIANT union.
	return (*wuaDispatch)(v.valPtr)
}

func (v *wuaVariant) asString() string {
	if v.vt != wuaVTBSTR || v.valPtr == nil {
		return ""
	}
	// #nosec G103 -- SysStringLen on COM BSTR.
	n, _, _ := wuaSysStringLen.Call(uintptr(v.valPtr))
	if n == 0 || n > 4096 {
		return ""
	}
	// #nosec G103 -- reading UTF-16 code units from COM BSTR.
	u16 := unsafe.Slice((*uint16)(v.valPtr), int(n))
	return string(utf16.Decode(u16))
}

type wuaDispParams struct {
	rgvarg            *wuaVariant
	rgdispidNamedArgs *int32
	cArgs             uint32
	cNamedArgs        uint32
}

func (d *wuaDispatch) getIDOfName(name string) (int32, error) {
	u16, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	names := [1]*uint16{u16}
	var dispid int32
	// #nosec G103 -- COM IDispatch::GetIDsOfNames vtable call.
	hr, _, _ := syscall.SyscallN(
		d.vtable[5],
		uintptr(unsafe.Pointer(d)),
		uintptr(unsafe.Pointer(&iidNULL)),
		uintptr(unsafe.Pointer(&names[0])),
		1,
		0x0400,
		uintptr(unsafe.Pointer(&dispid)),
	)
	if (hr & 0x80000000) != 0 {
		return 0, errors.New("GetIDsOfNames failed")
	}
	return dispid, nil
}

func (d *wuaDispatch) invoke(name string, flags uint16, args []wuaVariant, putProp bool) (wuaVariant, error) {
	dispid, err := d.getIDOfName(name)
	if err != nil {
		return wuaVariant{}, err
	}
	var dp wuaDispParams
	if len(args) > 0 {
		dp.rgvarg = &args[0]
		dp.cArgs = uint32(len(args)) // #nosec G115 -- small COM argument count (<= 2).
	}
	named := wuaDispidPropPut
	if putProp {
		dp.rgdispidNamedArgs = &named
		dp.cNamedArgs = 1
	}
	var res wuaVariant
	// #nosec G103 -- COM VariantInit.
	_, _, _ = wuaVariantInit.Call(uintptr(unsafe.Pointer(&res)))
	// #nosec G103 -- COM IDispatch::Invoke vtable call.
	hr, _, _ := syscall.SyscallN(
		d.vtable[6],
		uintptr(unsafe.Pointer(d)),
		uintptr(uint32(dispid)), // #nosec G115 -- COM DISPID ABI.
		uintptr(unsafe.Pointer(&iidNULL)),
		0x0400,
		uintptr(flags),
		uintptr(unsafe.Pointer(&dp)),
		uintptr(unsafe.Pointer(&res)),
		0,
		0,
	)
	if (hr & 0x80000000) != 0 {
		res.clear()
		return wuaVariant{}, errors.New("IDispatch Invoke failed")
	}
	return res, nil
}

// oleDateToUTC converts a Windows COM VT_DATE (days since 1899-12-30) to UTC time.
func oleDateToUTC(oleDate float64) time.Time {
	if math.IsNaN(oleDate) || math.IsInf(oleDate, 0) || oleDate <= 0 {
		return time.Time{}
	}
	epoch := time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC)
	secs := int64(math.Round(oleDate * 86400.0))
	return epoch.Add(time.Duration(secs) * time.Second)
}

func collectPendingWindowsUpdates(now time.Time) []PendingUpdate {
	ch := make(chan []PendingUpdate, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		ch <- queryWUAOfflineCache(now)
	}()
	select {
	case out := <-ch:
		return out
	case <-time.After(wuaQueryTimeout):
		return nil
	}
}

func queryWUAOfflineCache(now time.Time) []PendingUpdate {
	// COINIT_APARTMENTTHREADED (0x2) is safest for WUA COM.
	hr, _, _ := wuaCoInitializeEx.Call(0, 0x2)
	code := uint64(hr & 0xFFFFFFFF)
	needUninit := code == 0 || code == 1
	if !needUninit && code != 0x80010106 {
		return nil
	}
	if needUninit {
		defer func() { _, _, _ = wuaCoUninitialize.Call() }()
	}

	var session *wuaDispatch
	// #nosec G103 -- COM CoCreateInstance for Microsoft.Update.Session.
	hr, _, _ = wuaCoCreateInst.Call(
		uintptr(unsafe.Pointer(&clsidUpdateSession)),
		0,
		wuaCLSCTXInprocServer,
		uintptr(unsafe.Pointer(&iidIDispatch)),
		uintptr(unsafe.Pointer(&session)),
	)
	if (hr&0x80000000) != 0 || session == nil {
		return nil
	}
	defer session.release()

	searcherVar, err := session.invoke("CreateUpdateSearcher", wuaDispatchMethod, nil, false)
	if err != nil {
		return nil
	}
	defer searcherVar.clear()
	searcher := searcherVar.asDispatch()
	if searcher == nil {
		return nil
	}

	// Offline cache only: fast (< 100 ms), zero network calls, zero hang risk.
	var onlineArg wuaVariant
	onlineArg.setBool(false)
	if _, err := searcher.invoke("Online", wuaDispatchPropPut, []wuaVariant{onlineArg}, true); err != nil {
		return nil
	}

	// Build BSTR argument using VariantChangeType or SysAllocString written directly into variant via RtlMoveMemory.
	criteria := "IsInstalled=0 and Type='Software' and IsHidden=0"
	var critVar wuaVariant
	if err := initBSTRVariant(&critVar, criteria); err != nil {
		return nil
	}
	defer critVar.clear()

	resVar, err := searcher.invoke("Search", wuaDispatchMethod, []wuaVariant{critVar}, false)
	if err != nil {
		return nil
	}
	defer resVar.clear()
	searchRes := resVar.asDispatch()
	if searchRes == nil {
		return nil
	}

	updatesVar, err := searchRes.invoke("Updates", wuaDispatchPropGet, nil, false)
	if err != nil {
		return nil
	}
	defer updatesVar.clear()
	updates := updatesVar.asDispatch()
	if updates == nil {
		return nil
	}

	countVar, err := updates.invoke("Count", wuaDispatchPropGet, nil, false)
	if err != nil {
		return nil
	}
	count := int(countVar.asInt32())
	countVar.clear()
	if count <= 0 {
		return nil
	}
	if count > wuaMaxUpdates {
		count = wuaMaxUpdates
	}

	out := make([]PendingUpdate, 0, count)
	for i := 0; i < count; i++ {
		var idxVar wuaVariant
		idxVar.setInt32(int32(i)) // #nosec G115 -- bounded <= 100.
		itemVar, err := updates.invoke("Item", wuaDispatchPropGet, []wuaVariant{idxVar}, false)
		if err != nil {
			continue
		}
		upd := itemVar.asDispatch()
		if upd == nil {
			itemVar.clear()
			continue
		}

		title := readDispString(upd, "Title")
		sev := normalizeUpdateSeverity(readDispString(upd, "MsrcSeverity"))
		kb := readFirstKB(upd)
		if kb == "" {
			kb = extractKBFromTitle(title)
		}
		pubAt, ageDays := readUpdateDateAndAge(upd, now)
		itemVar.clear()

		if title == "" {
			continue
		}
		out = append(out, PendingUpdate{
			KB:          kb,
			Title:       title,
			Severity:    sev,
			PublishedAt: pubAt,
			AgeDays:     ageDays,
		})
	}
	return out
}

var procWuaRtlMoveMemory = kernel32DLL.NewProc("RtlMoveMemory")

func initBSTRVariant(v *wuaVariant, s string) error {
	u16, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		return err
	}
	// #nosec G103 -- SysAllocString requires UTF-16 pointer.
	bstr, _, _ := wuaSysAllocString.Call(uintptr(unsafe.Pointer(u16)))
	if bstr == 0 {
		return errors.New("SysAllocString failed")
	}
	v.vt = wuaVTBSTR
	// Copy the BSTR pointer value into v.valPtr cleanly without uintptr->unsafe.Pointer.
	// #nosec G103 -- writing COM BSTR handle into VARIANT union slot.
	_, _, _ = procWuaRtlMoveMemory.Call(uintptr(unsafe.Pointer(&v.valPtr)), uintptr(unsafe.Pointer(&bstr)), unsafe.Sizeof(bstr))
	return nil
}

func readDispString(d *wuaDispatch, prop string) string {
	v, err := d.invoke(prop, wuaDispatchPropGet, nil, false)
	if err != nil {
		return ""
	}
	defer v.clear()
	return strings.TrimSpace(v.asString())
}

func readFirstKB(upd *wuaDispatch) string {
	kbsVar, err := upd.invoke("KBArticleIDs", wuaDispatchPropGet, nil, false)
	if err != nil {
		return ""
	}
	defer kbsVar.clear()
	kbs := kbsVar.asDispatch()
	if kbs == nil {
		return ""
	}
	cntVar, err := kbs.invoke("Count", wuaDispatchPropGet, nil, false)
	if err != nil {
		return ""
	}
	cnt := cntVar.asInt32()
	cntVar.clear()
	if cnt <= 0 {
		return ""
	}
	var idx wuaVariant
	idx.setInt32(0)
	v, err := kbs.invoke("Item", wuaDispatchPropGet, []wuaVariant{idx}, false)
	if err != nil {
		return ""
	}
	defer v.clear()
	raw := strings.TrimSpace(v.asString())
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToUpper(raw), "KB") {
		return strings.ToUpper(raw)
	}
	return "KB" + raw
}

func readUpdateDateAndAge(upd *wuaDispatch, now time.Time) (string, int) {
	v, err := upd.invoke("LastDeploymentChangeTime", wuaDispatchPropGet, nil, false)
	if err != nil {
		return "", 0
	}
	defer v.clear()
	if v.vt != wuaVTDate {
		return "", 0
	}
	ts := oleDateToUTC(v.asFloat64())
	if ts.IsZero() {
		return "", 0
	}
	age := int(now.UTC().Sub(ts).Hours() / 24)
	if age < 0 {
		age = 0
	}
	return ts.Format(time.RFC3339), age
}

func normalizeUpdateSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return "Critical"
	case "important":
		return "Important"
	case "moderate":
		return "Moderate"
	case "low":
		return "Low"
	default:
		return "Unspecified"
	}
}

func extractKBFromTitle(title string) string {
	upper := strings.ToUpper(title)
	idx := strings.Index(upper, "KB")
	if idx < 0 {
		return ""
	}
	rest := upper[idx+2:]
	n := 0
	for n < len(rest) && rest[n] >= '0' && rest[n] <= '9' {
		n++
	}
	if n < 5 || n > 9 {
		return ""
	}
	return "KB" + rest[:n]
}
