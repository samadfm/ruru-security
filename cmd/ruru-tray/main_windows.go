//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/ruru-security/ruru/internal/ipc"
	"github.com/ruru-security/ruru/internal/shield"
)

const (
	wmDestroy         = 0x0002
	wmPaint           = 0x000F
	wmClose           = 0x0010
	wmQueryEndSession = 0x0011
	wmEraseBkgnd      = 0x0014
	wmEndSession      = 0x0016
	wmCopyData        = 0x004A
	wmContextMenu     = 0x007B
	wmCommand         = 0x0111
	wmLButtonUp       = 0x0202
	wmLButtonDown     = 0x0201
	wmRButtonUp       = 0x0205
	wmMouseWheel      = 0x020A
	wmKeyDown         = 0x0100
	wmDeviceChange    = 0x0219
	wmApp             = 0x8000
	wmTrayCallback    = wmApp + 1
	wmStatusUpdated   = wmApp + 2
	wmSize            = 0x0005
	ninBalloonUserClk = 0x0405
	dbtDeviceArrival  = 0x8000
	dbtDevTypVolume   = 0x00000002
	driveRemovable    = 2

	nimAdd              = 0x00000000
	nimModify           = 0x00000001
	nimDelete           = 0x00000002
	nifMessage          = 0x00000001
	nifIcon             = 0x00000002
	nifTip              = 0x00000004
	nifInfo             = 0x00000010
	niifInfo            = 0x00000001
	niifWarning         = 0x00000002
	mfString            = 0x00000000
	tpmRightButton      = 0x0002
	tpmBottomAlign      = 0x0020
	tpmReturnCmd        = 0x0100
	swHide              = 0
	swShowNormal        = 1
	swRestore           = 9
	smCxSmIcon          = 49
	mbOK                = 0x00000000
	mbIconInformation   = 0x00000040
	wsOverlapped        = 0x00000000
	wsCaption           = 0x00C00000
	wsSysMenu           = 0x00080000
	wsMinimizeBox       = 0x00020000
	wsChild             = 0x40000000
	wsVisible           = 0x10000000
	wsTabStop           = 0x00010000
	bsPushButton        = 0x00000000
	diNormal            = 0x0003
	transparentMode     = 1
	errAlreadyExists    = 183
	copyDataScanPathID  = 0x52555255
	copyDataQuickScanID = 0x52555256
	copyDataFullScanID  = 0x52555257

	// Menu and button command IDs.
	cmdIDOpenWindow           = 1000
	cmdIDAbout                = 1002
	cmdIDTabStatus            = 1010
	cmdIDTabScan              = 1011
	cmdIDTabThreats           = 1012
	cmdIDTabHistory           = 1013
	cmdIDTabTools             = 1014
	cmdIDTabSetup             = 1015
	cmdIDTabVault             = 1016
	cmdIDTabRemote            = 1017
	cmdIDQuickScan            = 1020
	cmdIDFullScan             = 1021
	cmdIDUpdateSigs           = 1022
	cmdIDCancelScan           = 1023
	cmdIDThreatDetail         = 1030
	cmdIDThreatRemove         = 1031
	cmdIDQuarantine           = 1040
	cmdIDRestore              = 1041
	cmdIDDelete               = 1042
	cmdIDProcessDetail        = 1043
	cmdIDNetworkDetail        = 1044
	cmdIDScheduler            = 1045
	cmdIDSubmitSample         = 1046
	cmdIDDiskCleanup          = 1047
	cmdIDSetupDetail          = 1050
	cmdIDSetupToggle          = 1051
	cmdIDOwnerKeyApprove      = 1060
	cmdIDOwnerKeyNotNow       = 1061
	cmdIDVaultOpenCreate      = 1070
	cmdIDVaultTypePersonal    = 1071
	cmdIDVaultTypeShared      = 1072
	cmdIDVaultSubmitCreate    = 1073
	cmdIDVaultCancelCreate    = 1074
	cmdIDVaultCopyRecovery    = 1075
	cmdIDVaultRecoveryDone    = 1076
	cmdIDVaultOpenUnlock      = 1090
	cmdIDVaultSubmitUnlock    = 1091
	cmdIDVaultCancelUnlock    = 1092
	cmdIDVaultLockNow         = 1093
	cmdIDVaultCycleAutoLock   = 1094
	cmdIDVaultFilterAll       = 1095
	cmdIDVaultFilterFav       = 1096
	cmdIDVaultFilterFolder    = 1097
	cmdIDVaultFilterTrash     = 1098
	cmdIDVaultApplySearch     = 1099
	cmdIDVaultPrevItem        = 1100
	cmdIDVaultNextItem        = 1101
	cmdIDVaultAddItem         = 1102
	cmdIDVaultEditItem        = 1103
	cmdIDVaultToggleReveal    = 1104
	cmdIDVaultCopyUser        = 1105
	cmdIDVaultCopySecret      = 1106
	cmdIDVaultCopyTOTP        = 1107
	cmdIDVaultToggleFav       = 1108
	cmdIDVaultMoveTrash       = 1109
	cmdIDVaultRestoreItem     = 1110
	cmdIDVaultAskPurge        = 1111
	cmdIDVaultConfirmPurge    = 1112
	cmdIDVaultCancelPurge     = 1113
	cmdIDVaultFormTypeLogin   = 1114
	cmdIDVaultFormTypeNote    = 1115
	cmdIDVaultFormTypeCard    = 1116
	cmdIDVaultFormTypeId      = 1117
	cmdIDVaultFormSave        = 1118
	cmdIDVaultFormCancel      = 1119
	cmdIDVaultFormGenPw       = 1120
	cmdIDVaultOpenGen         = 1121
	cmdIDVaultGenRegen        = 1122
	cmdIDVaultGenToggleUpper  = 1123
	cmdIDVaultGenToggleLower  = 1124
	cmdIDVaultGenToggleDigits = 1125
	cmdIDVaultGenToggleSym    = 1126
	cmdIDVaultGenTogglePhrase = 1127
	cmdIDVaultGenCycleLen     = 1128
	cmdIDVaultGenCopy         = 1129
	cmdIDVaultGenUse          = 1130
	cmdIDVaultGenBack         = 1131
	cmdIDVaultOpenIE          = 1132
	cmdIDVaultIEPreview       = 1133
	cmdIDVaultIEImport        = 1134
	cmdIDVaultIEExportEnc     = 1135
	cmdIDVaultIEExportPlain   = 1136
	cmdIDVaultIEBack          = 1137
	cmdIDVaultMax             = 1137
	cmdIDRemoteAccept         = 1080
	cmdIDRemoteDeny           = 1081
	cmdIDRemoteDisconnect     = 1082

	tabStatus       = 0
	tabScan         = 1
	tabThreats      = 2
	tabHistory      = 3
	tabThreatDetail = 4
	tabTools        = 5
	tabSetup        = 6
	tabOwnerKey     = 7
	tabVault        = 8
	tabRemote       = 9

	pollIntervalIdle   = 15 * time.Second
	pollIntervalActive = 1 * time.Second
	maxTrayLogBytes    = 256 << 10

	// Base window size at 100% DPI (96 DPI).
	baseWinWidth  = 720
	baseWinHeight = 540
	// Minimum and maximum window sizes.
	minWinWidth  = 560
	minWinHeight = 420
	maxWinWidth  = 1200
	maxWinHeight = 900

	// PROCESS_DPI_AWARENESS values.
	processDPIUnaware           = 0
	processSystemDPIAware       = 1
	processPerMonitorDPIAware   = 2
	processPerMonitorDPIAwareV2 = 3

	// DrawText flags.
	dtLeft         = 0x00000000
	dtTop          = 0x00000000
	dtWordBreak    = 0x00000010
	dtNoPrefix     = 0x00000800
	dtEndEllipsis  = 0x00008000
	dtModifyString = 0x00010000
	dtPathEllipsis = 0x00004000

	// Window messages for DPI.
	wmDPIChanged = 0x02E0

	// Scrollbar messages and constants.
	wmVScroll          = 0x0115
	wmHScroll          = 0x0114
	sbLineUp           = 0
	sbLineDown         = 1
	sbPageUp           = 2
	sbPageDown         = 3
	sbThumbTrack       = 5
	sbThumbPosition    = 4
	sbTop              = 6
	sbBottom           = 7
	sbEndScroll        = 8
	sifRange           = 0x0001
	sifPage            = 0x0002
	sifPos             = 0x0004
	sifDisableNoScroll = 0x0008
	sifTrackPos        = 0x0010
	sifAll             = sifRange | sifPage | sifPos | sifTrackPos

	// Virtual key codes for keyboard scrolling.
	vkPrior    = 0x21 // PageUp
	vkNext     = 0x22 // PageDown
	vkEnd      = 0x23
	vkHome     = 0x24
	vkUp       = 0x26
	vkDown     = 0x28
	wheelDelta = 120 // WHEEL_DELTA: one notch = 120
	wheelLines = 3   // Scroll 3 lines per wheel notch.

	// TaskDialogIndirect flags (commctrl.h).
	tdfEnableHyperlinks        = 0x0001
	tdfUseHiconMain            = 0x0002
	tdfUseHiconFooter          = 0x0004
	tdfAllowDialogCancellation = 0x0008
	tdfUseCommandLinks         = 0x0010
	tdfUseCommandLinksNoIcon   = 0x0020
	tdfExpandFooterArea        = 0x0040
	tdfExpandedByDefault       = 0x0080
	tdfVerificationFlagChecked = 0x0100
	tdfShowProgressBar         = 0x0200
	tdfShowMarqueeProgressBar  = 0x0400
	tdfCallbackTimer           = 0x0800
	tdfPositionRelativeWindow  = 0x1000
	tdfRtlLayout               = 0x2000
	tdfNoDefaultRadioButton    = 0x4000
	tdfCanBeMinimized          = 0x8000

	// TaskDialog common button flags.
	tdcbfOkButton     = 0x0001
	tdcbfYesButton    = 0x0002
	tdcbfNoButton     = 0x0004
	tdcbfCancelButton = 0x0008
	tdcbfRetryButton  = 0x0010
	tdcbfCloseButton  = 0x0020

	// TaskDialog icon identifiers.
	tdWarningIcon     = 65535
	tdErrorIcon       = 65534
	tdInformationIcon = 65533
	tdShieldIcon      = 65532
)

var (
	modUser32                     = windows.NewLazySystemDLL("user32.dll")
	modShell32                    = windows.NewLazySystemDLL("shell32.dll")
	modGdi32                      = windows.NewLazySystemDLL("gdi32.dll")
	modKernel32Tray               = windows.NewLazySystemDLL("kernel32.dll")
	modShcore                     = windows.NewLazySystemDLL("shcore.dll")
	modComctl32                   = windows.NewLazySystemDLL("comctl32.dll")
	procRegisterClassExW          = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW           = modUser32.NewProc("CreateWindowExW")
	procFindWindowW               = modUser32.NewProc("FindWindowW")
	procSendMessageW              = modUser32.NewProc("SendMessageW")
	procShowWindow                = modUser32.NewProc("ShowWindow")
	procInvalidateRect            = modUser32.NewProc("InvalidateRect")
	procBeginPaint                = modUser32.NewProc("BeginPaint")
	procEndPaint                  = modUser32.NewProc("EndPaint")
	procFillRect                  = modUser32.NewProc("FillRect")
	procDrawIconEx                = modUser32.NewProc("DrawIconEx")
	procDefWindowProcW            = modUser32.NewProc("DefWindowProcW")
	procDestroyWindow             = modUser32.NewProc("DestroyWindow")
	procGetMessageW               = modUser32.NewProc("GetMessageW")
	procTranslateMessage          = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW          = modUser32.NewProc("DispatchMessageW")
	procPostQuitMessage           = modUser32.NewProc("PostQuitMessage")
	procPostMessageW              = modUser32.NewProc("PostMessageW")
	procRegisterWindowMessageW    = modUser32.NewProc("RegisterWindowMessageW")
	procCreateIconFromResourceEx  = modUser32.NewProc("CreateIconFromResourceEx")
	procDestroyIcon               = modUser32.NewProc("DestroyIcon")
	procGetSystemMetrics          = modUser32.NewProc("GetSystemMetrics")
	procCreatePopupMenu           = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW               = modUser32.NewProc("AppendMenuW")
	procTrackPopupMenu            = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenu               = modUser32.NewProc("DestroyMenu")
	procGetCursorPos              = modUser32.NewProc("GetCursorPos")
	procSetForegroundWindow       = modUser32.NewProc("SetForegroundWindow")
	procMessageBoxW               = modUser32.NewProc("MessageBoxW")
	procShellNotifyIconW          = modShell32.NewProc("Shell_NotifyIconW")
	procCreateSolidBrush          = modGdi32.NewProc("CreateSolidBrush")
	procDeleteObject              = modGdi32.NewProc("DeleteObject")
	procCreateFontW               = modGdi32.NewProc("CreateFontW")
	procSelectObject              = modGdi32.NewProc("SelectObject")
	procSetBkMode                 = modGdi32.NewProc("SetBkMode")
	procSetTextColor              = modGdi32.NewProc("SetTextColor")
	procTextOutW                  = modGdi32.NewProc("TextOutW")
	procDrawTextW                 = modUser32.NewProc("DrawTextW")
	procGetDriveTypeW             = modKernel32Tray.NewProc("GetDriveTypeW")
	procRtlMoveMemory             = modKernel32Tray.NewProc("RtlMoveMemory")
	procSetProcessDpiAwareness    = modShcore.NewProc("SetProcessDpiAwareness")
	procGetDpiForWindow           = modUser32.NewProc("GetDpiForWindow")
	procEnableNonClientDpiScaling = modUser32.NewProc("EnableNonClientDpiScaling")
	procSetWindowPos              = modUser32.NewProc("SetWindowPos")
	procTaskDialogIndirect        = modComctl32.NewProc("TaskDialogIndirect")
	procSetScrollInfo             = modUser32.NewProc("SetScrollInfo")
	procGetScrollInfo             = modUser32.NewProc("GetScrollInfo")
	procIsWindow                  = modUser32.NewProc("IsWindow")
	procIntersectClipRect         = modGdi32.NewProc("IntersectClipRect")
	procSaveDC                    = modGdi32.NewProc("SaveDC")
	procRestoreDC                 = modGdi32.NewProc("RestoreDC")
)

var (
	trayCrashLogMu  sync.Mutex
	trayCrashLogDir string // empty = default (LocalAppData\Ruru), set in tests to temp dir
)

// safeGo runs fn in a goroutine with panic recovery.
// Panics are logged to ruru-tray-crash.log in the tray data or temp directory.
// The process never exits from a panic in a safeGo goroutine.
func safeGo(name string, fn func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				logTrayPanic(name, r)
			}
		}()
		fn()
	}()
}

// logTrayPanic writes the panic value and stack trace to the crash log file.
// The log file is created in the user's LocalAppData\Ruru directory as ruru-tray-crash.log.
// This function is safe to call from any goroutine.
func logTrayPanic(name string, r any) {
	trayCrashLogMu.Lock()
	defer trayCrashLogMu.Unlock()

	var dir string
	if trayCrashLogDir != "" {
		dir = trayCrashLogDir
	} else {
		base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
		if err != nil || base == "" {
			return
		}
		dir = filepath.Join(filepath.Clean(base), "Ruru")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }()
	f, err := root.OpenFile("ruru-tray-crash.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()

	st := debug.Stack()
	_, _ = fmt.Fprintf(f, "\n=== PANIC in %s ===\n%s\n%s\n", name, r, string(st))
	_ = f.Sync()
}

// isWindowValid returns true if the given handle is a valid window.
func isWindowValid(hwnd windows.Handle) bool {
	if hwnd == 0 {
		return false
	}
	r1, _, _ := procIsWindow.Call(uintptr(hwnd))
	return r1 != 0
}

type wndClassExW struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background windows.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}

type point struct{ X, Y int32 }

type rect struct{ Left, Top, Right, Bottom int32 }

type paintStruct struct {
	Hdc        windows.Handle
	FErase     int32
	RcPaint    rect
	FRestore   int32
	FIncUpdate int32
	RgbReserve [32]byte
}

type scrollInfo struct {
	CbSize    uint32
	FMask     uint32
	NMin      int32
	NMax      int32
	NPage     uint32
	NPos      int32
	NTrackPos int32
}

type msg struct {
	Hwnd    windows.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type copyDataStruct struct {
	DwData uintptr
	CbData uint32
	LpData uintptr
}

type devBroadcastHdr struct {
	DbchSize       uint32
	DbchDeviceType uint32
	DbchReserved   uint32
}

type devBroadcastVolume struct {
	DbcvSize       uint32
	DbcvDeviceType uint32
	DbcvReserved   uint32
	DbcvUnitMask   uint32
	DbcvFlags      uint16
}

type notifyIconDataW struct {
	CbSize           uint32
	Hwnd             windows.Handle
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            windows.Handle
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UTimeoutOrVer    uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         windows.GUID
	HBalloonIcon     windows.Handle
}

// TASKDIALOG_BUTTON for TaskDialogIndirect command links.
// Must be 1-byte packed: 4 byte int32 ID + 8 byte pointer = 12 bytes.
// Do not use this struct directly; use packTaskDialogButtons instead.
type taskDialogButton struct {
	ButtonID   int32
	ButtonText *uint16
}

// packTaskDialogButtons serializes buttons into a 1-byte packed []byte slice
// matching the Windows TASKDIALOG_BUTTON layout (4 byte int32 + 8 byte pointer).
func packTaskDialogButtons(btns []taskDialogButton) []byte {
	if len(btns) == 0 {
		return nil
	}
	buf := make([]byte, len(btns)*12)
	for i, b := range btns {
		offset := i * 12
		// #nosec G103 -- packing int32 and uintptr into byte slice matching TASKDIALOG_BUTTON struct layout for Windows API call.
		*(*int32)(unsafe.Pointer(&buf[offset])) = b.ButtonID
		// #nosec G103 -- packing uintptr pointer to UTF-16 string into byte slice matching TASKDIALOG_BUTTON struct layout for Windows API call.
		*(*uintptr)(unsafe.Pointer(&buf[offset+4])) = uintptr(unsafe.Pointer(b.ButtonText))
	}
	return buf
}

type trayApp struct {
	hwnd             windows.Handle
	hInst            windows.Handle
	wmTaskbarCreated uint32
	icons            map[ipc.ProtectionState]windows.Handle
	headerIcon       windows.Handle
	aboutOpen        atomic.Bool

	// Child Win32 buttons shown/hidden by active tab.
	btnTabStatus        windows.Handle
	btnTabScan          windows.Handle
	btnTabThreats       windows.Handle
	btnTabHistory       windows.Handle
	btnTabTools         windows.Handle
	btnTabSetup         windows.Handle
	btnTabVault         windows.Handle
	btnTabRemote        windows.Handle
	btnRemoteAccept     windows.Handle
	btnRemoteDeny       windows.Handle
	btnRemoteDisconnect windows.Handle
	btnQuickScan        windows.Handle
	btnFullScan         windows.Handle
	btnUpdateSigs       windows.Handle
	btnCancelScan       windows.Handle
	btnThreatDetail     windows.Handle
	btnThreatRemove     windows.Handle
	btnQuarantine       windows.Handle
	btnRestore          windows.Handle
	btnDelete           windows.Handle
	btnProcessDetail    windows.Handle
	btnNetworkDetail    windows.Handle
	btnScheduler        windows.Handle
	btnSubmitSample     windows.Handle
	btnDiskCleanup      windows.Handle
	btnSetupDetail      windows.Handle
	btnOwnerKeyApprove  windows.Handle
	btnOwnerKeyNotNow   windows.Handle

	// Password vault screen controls.
	btnVaultOpenCreate   windows.Handle
	btnVaultTypePersonal windows.Handle
	btnVaultTypeShared   windows.Handle
	btnVaultSubmitCreate windows.Handle
	btnVaultCancelCreate windows.Handle
	btnVaultCopyRecovery windows.Handle
	btnVaultRecoveryDone windows.Handle
	editVaultClient      windows.Handle
	editVaultMasterPw    windows.Handle
	editVaultConfirmPw   windows.Handle
	vaultUI              trayVaultControls

	fontUI    windows.Handle
	fontTitle windows.Handle
	fontBold  windows.Handle
	fontSmall windows.Handle
	fontMono  windows.Handle

	mu                     sync.RWMutex
	activeTab              int
	status                 ipc.SystemStatus
	scanFeedback           string
	ownerKeyFeedback       string
	dismissedOwnerKeyReqID string
	lastNotifOwnerKeyReqID string
	vaultState             trayVaultState
	lastNotifScanID        string
	lastThreatCount        int
	toastAction            string // "scan" | "threats" | "usb"
	pendingUSBDrive        string
	pollWake               chan struct{}

	// DPI scaling.
	dpiX      uint32
	dpiY      uint32
	scaleX    float32
	scaleY    float32
	winWidth  int32
	winHeight int32

	// Threat detail view state.
	detailViewOpen  bool
	detailThreatIdx int

	// Remote desktop tab state.
	remoteFeedback        string
	lastNotifRemoteSessID string
	remoteWake            chan struct{}
	remotePipeMu          sync.Mutex
	activeRemotePipe      io.ReadWriteCloser

	// Scroll state for content area.
	// These fields are accessed only on the UI thread (the thread running the message loop).
	// No mutex is needed because all access happens on the same thread.
	// The UI thread is the main thread (locked with runtime.LockOSThread) and all
	// window messages (WM_VSCROLL, WM_PAINT, WM_COMMAND, WM_COPYDATA, WM_DPICHANGED, WM_SIZE)
	// are dispatched on that thread. switchTab is only called from UI-thread message handlers
	// and from main() which runs on the UI thread. Startup CLI paths (opts.ScanPath, QuickScan, FullScan)
	// call switchTab directly on the UI thread before the message loop starts.
	scrollPos      int32
	scrollMax      int32
	scrollPage     int32
	contentHeight  int32
	vScrollVisible bool
	hVScroll       windows.Handle // child vertical scrollbar control handle
	vScrollX       int32
	vScrollY       int32
	vScrollW       int32
	vScrollH       int32
}

var globalTray *trayApp

func main() {
	defer func() {
		if r := recover(); r != nil {
			logTrayPanic("main", r)
		}
	}()

	runtime.LockOSThread()

	opts := ParseTrayCLIOptions(os.Args[1:])
	if opts.WriteIcoPath != "" {
		if err := writeStateICOFile(opts.WriteIcoPath); err != nil {
			os.Exit(1)
		}
		return
	}

	// Single-instance guard per user session; forward scan/show flags to existing instance.
	mutexName, _ := windows.UTF16PtrFromString(`Local\RuruTraySingleInstance`)
	mHandle, err := windows.CreateMutex(nil, false, mutexName)
	if err != nil {
		if errno, ok := err.(syscall.Errno); ok && errno == errAlreadyExists {
			switch {
			case opts.ScanPath != "":
				forwardScanPathToExisting(opts.ScanPath)
			case opts.QuickScan:
				forwardCommandToExisting(copyDataQuickScanID)
			case opts.FullScan:
				forwardCommandToExisting(copyDataFullScanID)
			default:
				focusExistingWindow()
			}
			return
		}
	}
	if mHandle != 0 {
		defer func() { _ = windows.CloseHandle(mHandle) }()
	}

	app, err := newTrayApp()
	if err != nil {
		logTrayError("startup failed: %v", err)
		return
	}
	defer app.cleanup()

	globalTray = app
	if err := app.createWindow(); err != nil {
		logTrayError("create window failed: %v", err)
		return
	}

	app.addOrUpdateIcon(true)
	app.maybeShowFirstRunToast()

	stopPoll := make(chan struct{})
	safeGo("pollLoop", func() {
		app.pollLoop(stopPoll)
	})
	safeGo("remoteDesktopWorker", func() {
		app.runRemoteDesktopWorker(stopPoll)
	})
	defer close(stopPoll)

	switch {
	case opts.ScanPath != "":
		app.switchTab(tabScan)
		app.showMainWindow()
		app.triggerCustomScan(opts.ScanPath)
	case opts.QuickScan:
		app.switchTab(tabScan)
		app.showMainWindow()
		app.triggerQuickScan()
	case opts.FullScan:
		app.switchTab(tabScan)
		app.showMainWindow()
		app.triggerFullScan()
	case opts.ShowWindow:
		app.showMainWindow()
	}

	var m msg
	for {
		// #nosec G103 -- passing MSG struct pointer to Win32 GetMessageW.
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if ret == 0 || ret == ^uintptr(0) {
			break
		}
		// #nosec G103 -- passing MSG struct pointer to Win32 TranslateMessage.
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		// #nosec G103 -- passing MSG struct pointer to Win32 DispatchMessageW.
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func writeStateICOFile(dest string) error {
	clean := filepath.Clean(dest)
	raw, err := BuildStateICO(ipc.StateProtected)
	if err != nil {
		return err
	}
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	f, err := root.OpenFile(base, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func forwardScanPathToExisting(path string) {
	cleanPath, err := shield.ValidateCustomScanPath(path)
	if err != nil {
		return
	}
	className, _ := windows.UTF16PtrFromString("RuruTrayWindowClass")
	// #nosec G103 -- passing UTF-16 window class name to Win32 FindWindowW.
	hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(className)), 0)
	if hwnd == 0 {
		return
	}
	utf16Path, err := windows.UTF16FromString(cleanPath)
	if err != nil || len(utf16Path) == 0 {
		return
	}
	byteLen := len(utf16Path) * 2
	if byteLen > 4096 {
		return
	}
	cds := copyDataStruct{
		DwData: copyDataScanPathID,
		CbData: uint32(byteLen), // #nosec G115 -- bounded <= 4096 bytes.
		// #nosec G103 -- passing UTF-16 scan path buffer in COPYDATASTRUCT to existing tray window.
		LpData: uintptr(unsafe.Pointer(&utf16Path[0])),
	}
	// #nosec G103 -- passing COPYDATASTRUCT pointer to Win32 SendMessageW.
	_, _, _ = procSendMessageW.Call(hwnd, wmCopyData, 0, uintptr(unsafe.Pointer(&cds)))
}

// decodeCopyDataScanPath validates a WM_COPYDATA scan-path payload, rejecting
// null, empty, odd-length, or oversized buffers and validating the decoded
// UTF-16 path with shield.ValidateCustomScanPath before returning it.
func decodeCopyDataScanPath(cds copyDataStruct) (string, bool) {
	if cds.LpData == 0 || cds.CbData < 2 || cds.CbData > 4096 || cds.CbData%2 != 0 {
		return "", false
	}
	u16 := make([]uint16, (cds.CbData+1)/2)
	// #nosec G103 -- copying bounded, even-length UTF-16 scan path payload from WM_COPYDATA.
	_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&u16[0])), cds.LpData, uintptr(cds.CbData))
	rawPath := windows.UTF16ToString(u16)
	cleanPath, err := shield.ValidateCustomScanPath(rawPath)
	if err != nil {
		return "", false
	}
	return cleanPath, true
}

func forwardCommandToExisting(cmdID uintptr) {
	className, _ := windows.UTF16PtrFromString("RuruTrayWindowClass")
	// #nosec G103 -- passing UTF-16 window class name to Win32 FindWindowW.
	hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(className)), 0)
	if hwnd == 0 {
		return
	}
	cds := copyDataStruct{DwData: cmdID}
	// #nosec G103 -- passing COPYDATASTRUCT pointer to Win32 SendMessageW.
	_, _, _ = procSendMessageW.Call(hwnd, wmCopyData, 0, uintptr(unsafe.Pointer(&cds)))
}

func focusExistingWindow() {
	className, _ := windows.UTF16PtrFromString("RuruTrayWindowClass")
	// #nosec G103 -- passing UTF-16 window class name to Win32 FindWindowW.
	hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(className)), 0)
	if hwnd != 0 {
		_, _, _ = procShowWindow.Call(hwnd, swRestore)
		_, _, _ = procSetForegroundWindow.Call(hwnd)
	}
}

func newTrayApp() (*trayApp, error) {
	iconPx := selectTrayIconSize()
	icons := make(map[ipc.ProtectionState]windows.Handle, 3)
	for _, st := range []ipc.ProtectionState{ipc.StateProtected, ipc.StateScanning, ipc.StateActionNeeded} {
		h, err := loadStateHICON(st, iconPx)
		if err != nil {
			for _, created := range icons {
				_, _, _ = procDestroyIcon.Call(uintptr(created))
			}
			return nil, fmt.Errorf("create icon (%s): %w", st, err)
		}
		icons[st] = h
	}
	headerIcon, err := loadStateHICON(ipc.StateProtected, 32)
	if err != nil {
		headerIcon = icons[ipc.StateProtected]
	}

	tbMsgName, _ := windows.UTF16PtrFromString("TaskbarCreated")
	// #nosec G103 -- passing UTF-16 message name to Win32 RegisterWindowMessageW.
	tbMsg, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(tbMsgName)))

	return &trayApp{
		wmTaskbarCreated: uint32(tbMsg & 0xffff),
		icons:            icons,
		headerIcon:       headerIcon,
		pollWake:         make(chan struct{}, 1),
		remoteWake:       make(chan struct{}, 1),
		status: ipc.SystemStatus{
			Version:       Version,
			State:         ipc.StateUnreachable,
			DefenderState: "Unknown",
			ConsoleURL:    "https://localhost:9443",
		},
	}, nil
}

func selectTrayIconSize() int {
	sm, _, _ := procGetSystemMetrics.Call(uintptr(smCxSmIcon))
	if sm == 0 || sm > 256 {
		return IconSizes[0]
	}
	px := int(sm) // #nosec G115 -- bounded to [1, 256] directly above.
	best := IconSizes[0]
	for _, s := range IconSizes {
		if s <= px {
			best = s
		}
	}
	if px > IconSizes[len(IconSizes)-1] {
		best = IconSizes[len(IconSizes)-1]
	}
	return best
}

func loadStateHICON(st ipc.ProtectionState, size int) (windows.Handle, error) {
	pngBytes, err := RenderOwlPNG(st, size)
	if err != nil {
		return 0, err
	}
	if size <= 0 || size > 256 {
		size = 16
	}
	// #nosec G103,G115 -- pngBytes is a Go slice backed by array; &pngBytes[0] valid for len(pngBytes) elements. Size clamped to [1, 256] above. Win32 API reads only that range.
	r1, _, callErr := procCreateIconFromResourceEx.Call(
		uintptr(unsafe.Pointer(&pngBytes[0])),
		uintptr(len(pngBytes)),
		1,          // fIcon = TRUE
		0x00030000, // dwVer = 0x00030000
		uintptr(size),
		uintptr(size),
		0,
	)
	if r1 == 0 {
		return 0, callErr
	}
	return windows.Handle(r1), nil
}

func createSegoeFont(height int32, weight int32) windows.Handle {
	face, _ := windows.UTF16PtrFromString("Segoe UI")
	// #nosec G103,G115 -- face is a UTF-16 string from UTF16PtrFromString (null-terminated, valid for len(face) elements). Height/weight are bounded int32. Win32 API reads only that range.
	h, _, _ := procCreateFontW.Call(
		uintptr(height), 0, 0, 0, uintptr(weight), 0, 0, 0, 1, 0, 0, 5, 0,
		uintptr(unsafe.Pointer(face)),
	)
	return windows.Handle(h)
}

// initDPIAwareness sets the process DPI awareness to per-monitor v2.
func initDPIAwareness() {
	// Try to set per-monitor DPI awareness v2 (Windows 10 1703+).
	r1, _, _ := procSetProcessDpiAwareness.Call(uintptr(processPerMonitorDPIAwareV2))
	if r1 != 0 {
		// Fallback to per-monitor DPI awareness (Windows 8.1+).
		_, _, _ = procSetProcessDpiAwareness.Call(uintptr(processPerMonitorDPIAware))
	}
}

// getWindowDPI returns the DPI for the given window.
func (a *trayApp) getWindowDPI() (uint32, uint32) {
	if a.hwnd == 0 {
		return 96, 96
	}
	dpi, _, _ := procGetDpiForWindow.Call(uintptr(a.hwnd))
	// #nosec G115 -- GetDpiForWindow returns UINT (0..UINT_MAX), safe to convert to uint32.
	dpiVal := uint32(dpi)
	if dpiVal == 0 {
		return 96, 96
	}
	return dpiVal, dpiVal
}

// scale scales a base size by the current DPI factor.
func (a *trayApp) scale(base int32) int32 {
	return int32(float32(base) * a.scaleX)
}

// drawTextWrapped draws text with word wrapping within the given rectangle.
func (a *trayApp) drawTextWrapped(hdc windows.Handle, font windows.Handle, colorRef uint32, r rect, text string) {
	if font != 0 {
		_, _, _ = procSelectObject.Call(uintptr(hdc), uintptr(font))
	}
	_, _, _ = procSetTextColor.Call(uintptr(hdc), uintptr(colorRef))
	_, _, _ = procSetBkMode.Call(uintptr(hdc), transparentMode)
	u16, err := windows.UTF16FromString(text)
	if err != nil || len(u16) <= 1 {
		return
	}
	// #nosec G103,G115 -- u16 is a Go slice backed by array; &u16[0] valid for len(u16)-1 elements (excludes null terminator). RECT r is a stack-allocated struct. Win32 API reads only that range.
	_, _, _ = procDrawTextW.Call(
		uintptr(hdc),
		uintptr(unsafe.Pointer(&u16[0])),
		uintptr(len(u16)-1),
		uintptr(unsafe.Pointer(&r)),
		uintptr(dtLeft|dtTop|dtWordBreak|dtNoPrefix),
	)
}

// truncateMiddle truncates text in the middle with ellipsis if it exceeds maxChars.
func truncateMiddle(text string, maxChars int) string {
	const maxTruncateInput = 4096
	if len(text) > maxTruncateInput {
		text = text[:maxTruncateInput]
	}
	runes := []rune(text)
	if len(runes) <= maxChars {
		return text
	}
	if maxChars < 5 {
		return string(runes[:maxChars])
	}
	keepStart := (maxChars - 3) / 2
	keepEnd := maxChars - 3 - keepStart
	return string(runes[:keepStart]) + "..." + string(runes[len(runes)-keepEnd:])
}

// drawTextTruncated draws text with middle truncation and tooltip support.
func (a *trayApp) drawTextTruncated(hdc windows.Handle, font windows.Handle, colorRef uint32, x, y, maxWidth int32, text, fullText string) {
	if font != 0 {
		_, _, _ = procSelectObject.Call(uintptr(hdc), uintptr(font))
	}
	_, _, _ = procSetTextColor.Call(uintptr(hdc), uintptr(colorRef))
	_, _, _ = procSetBkMode.Call(uintptr(hdc), transparentMode)

	// Estimate chars that fit (rough approximation).
	avgCharWidth := int32(8) * int32(a.scaleX)
	if avgCharWidth == 0 {
		avgCharWidth = 8
	}
	maxChars := int(maxWidth / avgCharWidth)
	if maxChars < 10 {
		maxChars = 10
	}

	displayText := truncateMiddle(text, maxChars)
	u16, err := windows.UTF16FromString(displayText)
	if err != nil || len(u16) <= 1 {
		return
	}
	// #nosec G103,G115 -- u16 is a Go slice backed by array; &u16[0] valid for len(u16)-1 elements (excludes null terminator). Win32 API reads only that range.
	_, _, _ = procTextOutW.Call(
		uintptr(hdc),
		uintptr(x),
		uintptr(y),
		uintptr(unsafe.Pointer(&u16[0])),
		uintptr(len(u16)-1),
	)
}

// clampWindowSize ensures window dimensions are within min/max bounds.
func (a *trayApp) clampWindowSize(w, h int32) (int32, int32) {
	if w < a.scale(minWinWidth) {
		w = a.scale(minWinWidth)
	}
	if h < a.scale(minWinHeight) {
		h = a.scale(minWinHeight)
	}
	if w > a.scale(maxWinWidth) {
		w = a.scale(maxWinWidth)
	}
	if h > a.scale(maxWinHeight) {
		h = a.scale(maxWinHeight)
	}
	return w, h
}

func (a *trayApp) createWindow() error {
	// Initialize DPI awareness before creating window.
	initDPIAwareness()

	className, _ := windows.UTF16PtrFromString("RuruTrayWindowClass")
	winTitle, _ := windows.UTF16PtrFromString("Ruru Security")

	var hInst windows.Handle
	_ = windows.GetModuleHandleEx(0, nil, &hInst)
	a.hInst = hInst

	wc := wndClassExW{
		Size:      uint32(unsafe.Sizeof(wndClassExW{})),
		WndProc:   syscall.NewCallback(trayWndProc),
		Instance:  hInst,
		Icon:      a.headerIcon,
		IconSm:    a.icons[ipc.StateProtected],
		ClassName: className,
	}
	// #nosec G103 -- passing WNDCLASSEXW struct pointer to Win32 RegisterClassExW.
	if r1, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r1 == 0 {
		return err
	}

	// Get initial DPI and calculate scaled window size.
	a.dpiX, a.dpiY = a.getWindowDPI()
	a.scaleX = float32(a.dpiX) / 96.0
	a.scaleY = float32(a.dpiY) / 96.0

	// Calculate base window size and clamp to min/max.
	baseW := int32(baseWinWidth)
	baseH := int32(baseWinHeight)
	a.winWidth, a.winHeight = a.clampWindowSize(baseW, baseH)

	style := uintptr(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox)
	// #nosec G103 -- passing UTF-16 class and title pointers to Win32 CreateWindowExW.
	// #nosec G115 -- winWidth/winHeight are positive int32 from DPI scaling (clamped to valid range), safe for uintptr in Win32 API.
	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(winTitle)),
		style,
		180, 140,
		// #nosec G115 -- winWidth/winHeight are positive int32 from DPI scaling (clamped to valid range), safe for uintptr in Win32 API.
		uintptr(a.winWidth), uintptr(a.winHeight),
		0, 0, uintptr(hInst), 0,
	)
	if hwnd == 0 {
		return err
	}
	a.hwnd = windows.Handle(hwnd)

	// Enable non-client DPI scaling for title bar and borders.
	ret, _, _ := procEnableNonClientDpiScaling.Call(uintptr(a.hwnd))
	if ret == 0 {
		// Non-client DPI scaling not available on this Windows version; title bar may not scale.
	}

	// Create scaled fonts.
	a.fontUI = createSegoeFont(-int32(15*a.scaleY), 400)
	a.fontBold = createSegoeFont(-int32(16*a.scaleY), 700)
	a.fontTitle = createSegoeFont(-int32(22*a.scaleY), 700)
	a.fontSmall = createSegoeFont(-int32(13*a.scaleY), 400)
	a.fontMono = createSegoeFont(-int32(13*a.scaleY), 400)

	// Left sidebar navigation buttons (Status, Scan, Detections, History, Tools, Setup).
	sidebarX := a.scale(18)
	btnW := a.scale(132)
	btnH := a.scale(36)
	a.btnTabStatus = a.createButton("Status", sidebarX, a.scale(92), btnW, btnH, cmdIDTabStatus, true)
	a.btnTabScan = a.createButton("Scan", sidebarX, a.scale(138), btnW, btnH, cmdIDTabScan, true)
	a.btnTabThreats = a.createButton("Detections", sidebarX, a.scale(184), btnW, btnH, cmdIDTabThreats, true)
	a.btnTabHistory = a.createButton("History", sidebarX, a.scale(230), btnW, btnH, cmdIDTabHistory, true)
	a.btnTabTools = a.createButton("Tools", sidebarX, a.scale(276), btnW, btnH, cmdIDTabTools, true)
	a.btnTabSetup = a.createButton("Setup", sidebarX, a.scale(322), btnW, btnH, cmdIDTabSetup, true)
	a.btnTabVault = a.createButton("Password vault", sidebarX, a.scale(368), btnW, btnH, cmdIDTabVault, true)
	a.btnTabRemote = a.createButton("Remote", sidebarX, a.scale(414), btnW, btnH, cmdIDTabRemote, true)

	// Create all tab-specific buttons hidden initially; repositionButtons will position and show them.
	// Scan tab action buttons.
	btnH2 := a.scale(34)
	a.btnQuickScan = a.createButton("Quick scan", 0, 0, a.scale(124), btnH2, cmdIDQuickScan, false)
	a.btnFullScan = a.createButton("Full scan", 0, 0, a.scale(114), btnH2, cmdIDFullScan, false)
	a.btnUpdateSigs = a.createButton("Update signatures", 0, 0, a.scale(146), btnH2, cmdIDUpdateSigs, false)
	a.btnCancelScan = a.createButton("Cancel", 0, 0, a.scale(86), btnH2, cmdIDCancelScan, false)

	// Setup tab button.
	a.btnSetupDetail = a.createButton("Open detail...", 0, 0, a.scale(220), btnH2, cmdIDSetupDetail, false)

	// Approve owner key screen buttons.
	a.btnOwnerKeyApprove = a.createButton("Approve", 0, 0, a.scale(120), btnH2, cmdIDOwnerKeyApprove, false)
	a.btnOwnerKeyNotNow = a.createButton("Not now", 0, 0, a.scale(120), btnH2, cmdIDOwnerKeyNotNow, false)

	// Remote desktop screen buttons (Accept, Deny, and red Disconnect now).
	a.btnRemoteAccept = a.createButton("Accept", 0, 0, a.scale(110), btnH2, cmdIDRemoteAccept, false)
	a.btnRemoteDeny = a.createButton("Deny", 0, 0, a.scale(110), btnH2, cmdIDRemoteDeny, false)
	a.btnRemoteDisconnect = a.createRedButton("Disconnect now", 0, 0, a.scale(156), btnH2, cmdIDRemoteDisconnect, false)

	// Password vault screen controls (hidden initially).
	a.createVaultControls(btnH2)

	// Tools tab buttons.
	toolsBtnW := a.scale(150)
	a.btnQuarantine = a.createButton("Quarantine", 0, 0, toolsBtnW, btnH2, cmdIDQuarantine, false)
	a.btnRestore = a.createButton("Restore", 0, 0, a.scale(100), btnH2, cmdIDRestore, false)
	a.btnDelete = a.createButton("Delete", 0, 0, a.scale(90), btnH2, cmdIDDelete, false)
	a.btnProcessDetail = a.createButton("Running processes", 0, 0, toolsBtnW, btnH2, cmdIDProcessDetail, false)
	a.btnNetworkDetail = a.createButton("Network connections", 0, 0, a.scale(160), btnH2, cmdIDNetworkDetail, false)
	a.btnScheduler = a.createButton("Scheduler", 0, 0, toolsBtnW, btnH2, cmdIDScheduler, false)
	a.btnSubmitSample = a.createButton("Submit sample", 0, 0, a.scale(130), btnH2, cmdIDSubmitSample, false)
	a.btnDiskCleanup = a.createButton("Disk cleanup", 0, 0, toolsBtnW, btnH2, cmdIDDiskCleanup, false)

	// Threat detail view back button (hidden by default).
	a.btnThreatDetail = a.createButton("Back", 0, 0, a.scale(100), a.scale(36), cmdIDThreatDetail, false)
	// Threat detail view remove button (hidden by default).
	// Removal is performed by Defender; this button shows the current state.
	a.btnThreatRemove = a.createButton("Remove", 0, 0, a.scale(100), a.scale(36), cmdIDThreatRemove, false)

	// Create vertical scrollbar for content area.
	a.createVScrollBar()

	return nil
}

func (a *trayApp) createButton(label string, x, y, w, h int32, id uintptr, visible bool) windows.Handle {
	cls, _ := windows.UTF16PtrFromString("BUTTON")
	txt, _ := windows.UTF16PtrFromString(label)
	style := uintptr(wsChild | wsTabStop | bsPushButton)
	if visible {
		style |= wsVisible
	}
	// #nosec G103,G115 -- class/label are UTF-16 strings from UTF16PtrFromString (null-terminated, valid). x,y,w,h are positive int32 from scale() (clamped). Win32 API reads only those bounds.
	bh, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(cls)),
		uintptr(unsafe.Pointer(txt)),
		style,
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		uintptr(a.hwnd), id, uintptr(a.hInst), 0,
	)
	const wmSetFont = 0x0030
	if bh != 0 && a.fontUI != 0 {
		_, _, _ = procSendMessageW.Call(bh, wmSetFont, uintptr(a.fontUI), 1)
	}
	return windows.Handle(bh)
}

// createVScrollBar creates a vertical scrollbar for the content area.
func (a *trayApp) createVScrollBar() {
	a.repositionVScrollBar()
	cls, _ := windows.UTF16PtrFromString("SCROLLBAR")
	style := uintptr(wsChild | 0x0001) // SBS_VERT, initially hidden
	// #nosec G103,G115 -- class is a constant string, coordinates are validated positive int32 from scale().
	bh, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(cls)),
		0,
		style,
		uintptr(a.vScrollX), uintptr(a.vScrollY), uintptr(a.vScrollW), uintptr(a.vScrollH),
		uintptr(a.hwnd), 0xE000, uintptr(a.hInst), 0,
	)
	if bh != 0 {
		a.hVScroll = windows.Handle(bh)
		a.vScrollVisible = false // hidden until content exceeds viewport
	}
}

// repositionVScrollBar calculates the scrollbar geometry and repositions it if it exists.
func (a *trayApp) repositionVScrollBar() {
	a.mu.RLock()
	tab := a.activeTab
	a.mu.RUnlock()
	contentH := a.getContentHeight()
	layout := computeContentLayout(a.winWidth, a.winHeight, a.scale, tab, contentH, a.scrollPos)

	scrollBarW := a.scale(17)
	scrollBarX := layout.contentX + layout.contentW - scrollBarW
	scrollBarY := layout.contentY
	scrollBarH := layout.contentH

	a.vScrollX = scrollBarX
	a.vScrollY = scrollBarY
	a.vScrollW = scrollBarW
	a.vScrollH = scrollBarH

	if a.hVScroll != 0 {
		// #nosec G103,G115 -- coordinates are validated positive int32 from scale().
		_, _, _ = procSetWindowPos.Call(
			uintptr(a.hVScroll), 0,
			uintptr(scrollBarX), uintptr(scrollBarY),
			uintptr(scrollBarW), uintptr(scrollBarH),
			0x0004|0x0010|0x0040, // SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOOWNERZORDER
		)
	}
}

// updateScrollInfo recalculates and updates the vertical scrollbar for the current tab.
// UI thread only: no lock needed.
func (a *trayApp) updateScrollInfo() {
	if a.hVScroll == 0 {
		return
	}
	contentH := a.getContentHeight()

	a.mu.RLock()
	tab := a.activeTab
	a.mu.RUnlock()

	layout := computeContentLayout(a.winWidth, a.winHeight, a.scale, tab, contentH, a.scrollPos)

	a.contentHeight = contentH
	a.scrollPage = layout.scrollPage
	a.scrollMax = layout.scrollMax
	a.scrollPos = layout.scrollPos

	var si scrollInfo
	si.CbSize = uint32(unsafe.Sizeof(si))
	si.FMask = sifAll
	si.NMin = 0
	si.NMax = calculateNMax(contentH)
	if layout.scrollPage < 0 {
		layout.scrollPage = 0
	}
	// #nosec G115 -- layout.scrollPage is validated >= 0 above; safe to convert to uint32 for SCROLLINFO.
	si.NPage = uint32(layout.scrollPage)
	si.NPos = a.scrollPos
	si.NTrackPos = 0
	// #nosec G103 -- si is a stack-allocated struct; &si valid for Sizeof(scrollInfo) bytes. Win32 API reads only that range.
	// Use SB_CTL (2) with the child scrollbar control handle.
	_, _, _ = procSetScrollInfo.Call(uintptr(a.hVScroll), 2, uintptr(unsafe.Pointer(&si)), 1) // SB_CTL = 2

	// Show/hide scrollbar based on whether scrolling is needed.
	if a.scrollMax > 0 {
		if !a.vScrollVisible {
			a.vScrollVisible = true
			_, _, _ = procShowWindow.Call(uintptr(a.hVScroll), swShowNormal)
		}
	} else if a.vScrollVisible {
		a.vScrollVisible = false
		_, _, _ = procShowWindow.Call(uintptr(a.hVScroll), swHide)
	}
}

// getContentHeight calculates the total content height for the current tab.
// This is a pure function for a given tab and status - separated for testability.
func (a *trayApp) getContentHeight() int32 {
	a.mu.RLock()
	tab := a.activeTab
	threatCount := len(a.status.Threats)
	historyCount := len(a.status.History)
	a.mu.RUnlock()

	return calculateContentHeight(tab, threatCount, historyCount, a.scale)
}

// calculateContentHeight is a pure function that calculates the content height for a given tab.
// It is separated for testability.
func calculateContentHeight(tab int, threatCount, historyCount int, scale func(int32) int32) int32 {
	// Base line heights (scaled)
	lineH := scale(24)
	headingH := scale(30)
	sectionGap := scale(50)
	itemH := scale(22) + scale(20) + scale(28) // line1 + path + hint

	y := int32(0)
	y += headingH + scale(6) // Title + spacing

	switch tab {
	case tabStatus:
		// Status tab has variable lines, use a reasonable estimate
		y += 10 * lineH
	case tabScan:
		// Scan tab has variable lines, below the button row
		y += scale(32)
		y += 15 * lineH
	case tabThreats:
		if threatCount == 0 {
			y += scale(60) + scale(40)
		} else {
			maxShow := threatCount
			if maxShow > 8 {
				maxShow = 8
			}
			y += int32(maxShow) * itemH
			y += scale(30)
		}
	case tabHistory:
		if historyCount == 0 {
			y += scale(40)
		} else {
			maxShow := historyCount
			if maxShow > 13 {
				maxShow = 13
			}
			y += int32(maxShow) * lineH
		}
	case tabTools:
		// Title + spacing, then button block reserve (4 rows at gap 44), then
		// 7 tool entries each with bold name and wrapped description.
		y += scale(176) // button block reserve below title
		y += 7 * (scale(28) + scale(46))
	case tabSetup:
		// Button row below the title, then 7 sections, each with heading + description + gap
		y += scale(32)
		y += 7 * (headingH + scale(24) + scale(60) + sectionGap)
	case tabOwnerKey:
		// Plain screen: title + one sentence + Approve / Not now button row + optional feedback.
		y += headingH + scale(16) + scale(64) + scale(52) + scale(36)
	case tabVault:
		// Password vault list / create form / recovery key once-only screen.
		y += scale(420)
	case tabRemote:
		// Remote desktop ID, rotating OTP, consent dialog, and Disconnect now button.
		y += scale(380)
	case tabThreatDetail:
		// Detail view: title + what was found + file + action + severity + when + did it run + advice
		y += headingH + scale(6)  // Title
		y += headingH + scale(28) // What was found heading
		y += scale(70)            // Threat name
		y += headingH + scale(28) // File heading
		y += scale(70)            // File path
		y += headingH + scale(28) // What Ruru and Defender did heading
		y += scale(40)            // Action sentence
		y += headingH + scale(28) // Severity heading
		y += scale(40)            // Severity
		y += headingH + scale(28) // When detected heading
		y += scale(40)            // Detection time
		y += headingH + scale(28) // Did it run heading
		y += scale(50)            // Did it run answer
		y += headingH + scale(28) // What you should do heading
		y += scale(60)            // Advice
		y += scale(50)            // Bottom padding for Back button
	default:
		y += scale(200)
	}

	y += scale(20) // bottom padding
	return y
}

// calculateScrollMax calculates the maximum scroll position.
// contentHeight: total content height in pixels
// pageHeight: viewport height in pixels
// Returns max(0, contentHeight - pageHeight).
func calculateScrollMax(contentHeight, pageHeight int32) int32 {
	max := contentHeight - pageHeight
	if max < 0 {
		return 0
	}
	return max
}

// clampScrollPos clamps the scroll position to [0, scrollMax].
func clampScrollPos(pos, scrollMax int32) int32 {
	if pos < 0 {
		return 0
	}
	if pos > scrollMax {
		return scrollMax
	}
	return pos
}

// calculateNMax calculates the NMax value for SetScrollInfo.
// NMax is the maximum scrolling position. The largest reachable position is
// contentHeight - page, so NMax should be contentHeight - 1 when contentHeight > 0.
// This is a pure function for testability.
func calculateNMax(contentHeight int32) int32 {
	if contentHeight > 0 {
		return contentHeight - 1
	}
	return 0
}

// calculateThumbTrackPos extracts the thumb track position from wParam.
// wParam: HIWORD = thumb position (for SB_THUMBTRACK/SB_THUMBPOSITION).
func calculateThumbTrackPos(wParam uintptr) int32 {
	return int32((wParam >> 16) & 0xffff)
}

// calculateScrollStep returns the scroll step for line up/down.
// scale: DPI scaling function.
func calculateScrollStep(scale func(int32) int32) int32 {
	return scale(24)
}

// calculateMouseWheelNewPos computes the new scroll position after a WM_MOUSEWHEEL
// message. delta is the signed wheel delta from HIWORD(wParam). One notch
// (WHEEL_DELTA = 120) scrolls by wheelLines lines. Pure function for testability.
func calculateMouseWheelNewPos(delta int32, scrollPos, scrollMax int32, scale func(int32) int32) int32 {
	notches := delta / wheelDelta
	if notches == 0 {
		return scrollPos
	}
	step := scale(24) * wheelLines
	var newPos int32
	if delta > 0 {
		newPos = scrollPos - step*notches
	} else {
		newPos = scrollPos + step*(-notches)
	}
	return clampScrollPos(newPos, scrollMax)
}

// calculateKeyScrollNewPos computes the new scroll position after a WM_KEYDOWN
// message for PageUp, PageDown, Home, End, Up, Down. Returns the new position
// and whether the key was handled. Pure function for testability.
func calculateKeyScrollNewPos(vkey, scrollPos, scrollMax, scrollPage int32, scale func(int32) int32) (int32, bool) {
	switch vkey {
	case vkPrior: // PageUp
		return clampScrollPos(scrollPos-scrollPage, scrollMax), true
	case vkNext: // PageDown
		return clampScrollPos(scrollPos+scrollPage, scrollMax), true
	case vkHome:
		return 0, true
	case vkEnd:
		return scrollMax, true
	case vkUp:
		return clampScrollPos(scrollPos-scale(24), scrollMax), true
	case vkDown:
		return clampScrollPos(scrollPos+scale(24), scrollMax), true
	default:
		return 0, false
	}
}

// contentLayout holds all computed layout metrics for the content area.
// It is a pure value calculated from window size, DPI, and active tab.
// All painting, button positioning, and scroll calculations use this.
type contentLayout struct {
	// Window and sidebar dimensions.
	winWidth  int32
	winHeight int32
	sidebarW  int32
	headerH   int32

	// Content rectangle (area between header and bottom border).
	contentX      int32
	contentY      int32
	contentW      int32
	contentH      int32
	contentBottom int32 // contentY + contentH

	// Card rectangle (inset within content area).
	cardX int32
	cardY int32
	cardW int32
	cardH int32

	// Scroll state.
	scrollPos  int32
	scrollMax  int32
	scrollPage int32
	contentHgt int32 // total content height for current tab

	// Button positioning (relative to content area, before scroll applied).
	// These are the base Y positions within the content coordinate space.
	btnScanActionsY  int32 // Quick/Full/Update/Cancel scan buttons
	btnToolsStartY   int32 // First tools button (Quarantine) from content top
	btnToolsGapY     int32 // Vertical gap between tool button rows
	btnSetupDetailY  int32 // Setup "Open detail" button from content top
	btnOwnerKeyY     int32 // Approve owner key "Approve" / "Not now" buttons from content top
	btnThreatDetailY int32 // Threat detail "Back" button from content top
}

// computeContentLayout calculates the complete content layout for the current window state.
// This is a pure function for testability: given window dimensions, DPI scale, and tab,
// it returns all layout metrics needed for painting, button positioning, and scrolling.
func computeContentLayout(winWidth, winHeight int32, scale func(int32) int32, tab int, contentHeight int32, scrollPos int32) contentLayout {
	sidebarW := scale(166)
	headerH := scale(72)
	contentX := sidebarW + scale(12)
	contentW := winWidth - sidebarW - scale(24)
	contentY := headerH + scale(14)
	// Leave space for bottom border (2px teal line) and padding.
	contentH := winHeight - contentY - scale(16)
	if contentH < 0 {
		contentH = 0
	}
	contentBottom := contentY + contentH

	cardX := contentX
	cardY := contentY
	cardW := contentW
	cardH := contentH

	scrollPage := cardH
	scrollMax := calculateScrollMax(contentHeight, scrollPage)
	clampedScrollPos := clampScrollPos(scrollPos, scrollMax)

	// Button base positions within content coordinate space (before scroll applied).
	// Scan tab: action buttons at top of content.
	btnScanActionsY := scale(24) // Below title (headingH=30 + spacing=6) = ~36, but use 24 for tight fit
	// Tools tab: buttons in a fixed block at the top of the content area,
	// below the title. Explanatory text is painted below the last button row
	// by paintToolsTab.
	btnToolsStartY := scale(24) // First tools button row (below title)
	btnToolsGapY := scale(44)   // Button height (34) + gap (10)
	// Setup tab: "Open detail" button near the top of content, below the title,
	// so it is always visible when the tab is active. Placing it at
	// contentHeight - 60 put it below the viewport when content is taller than
	// the window, so it was hidden and could not be clicked.
	btnSetupDetailY := scale(24)
	btnOwnerKeyY := scale(120)
	// Threat detail: "Back" button at bottom.
	btnThreatDetailY := contentHeight - scale(50)

	return contentLayout{
		winWidth:         winWidth,
		winHeight:        winHeight,
		sidebarW:         sidebarW,
		headerH:          headerH,
		contentX:         contentX,
		contentY:         contentY,
		contentW:         contentW,
		contentH:         contentH,
		contentBottom:    contentBottom,
		cardX:            cardX,
		cardY:            cardY,
		cardW:            cardW,
		cardH:            cardH,
		scrollPos:        clampedScrollPos,
		scrollMax:        scrollMax,
		scrollPage:       scrollPage,
		contentHgt:       contentHeight,
		btnScanActionsY:  btnScanActionsY,
		btnToolsStartY:   btnToolsStartY,
		btnToolsGapY:     btnToolsGapY,
		btnSetupDetailY:  btnSetupDetailY,
		btnOwnerKeyY:     btnOwnerKeyY,
		btnThreatDetailY: btnThreatDetailY,
	}
}

// buttonScreenRect calculates the screen rectangle for a button given its content-relative position.
// Returns (x, y, w, h) in window coordinates, or zero rect if button is outside visible content area.
// The button is clipped to the content rectangle and hidden if scrolled out of view.
func (cl contentLayout) buttonScreenRect(btnContentX, btnContentY, btnW, btnH int32) (int32, int32, int32, int32) {
	// Convert content-relative position to window coordinates with scroll applied.
	screenX := cl.contentX + btnContentX
	screenY := cl.contentY + btnContentY - cl.scrollPos

	// Check if button intersects with visible content rectangle.
	btnTop := screenY
	btnBottom := screenY + btnH
	contentTop := cl.contentY
	contentBottom := cl.contentBottom

	// Button is completely above or below visible content area -> hide it.
	if btnBottom <= contentTop || btnTop >= contentBottom {
		return 0, 0, 0, 0
	}

	// Clip button to content rectangle vertically.
	clippedTop := btnTop
	clippedH := btnH
	if btnTop < contentTop {
		clippedTop = contentTop
		clippedH = btnBottom - contentTop
	}
	if btnBottom > contentBottom {
		clippedH = contentBottom - btnTop
	}
	if clippedH <= 0 {
		return 0, 0, 0, 0
	}

	// Horizontal clipping to content width.
	clippedX := screenX
	clippedW := btnW
	if screenX < cl.contentX {
		clippedX = cl.contentX
		clippedW = screenX + btnW - cl.contentX
	}
	if screenX+btnW > cl.contentX+cl.contentW {
		clippedW = cl.contentX + cl.contentW - screenX
	}
	if clippedW <= 0 {
		return 0, 0, 0, 0
	}

	return clippedX, clippedTop, clippedW, clippedH
}

// handleVScroll handles WM_VSCROLL messages for the content area.
// The child scrollbar control sends WM_VSCROLL with lParam = control handle.
// UI thread only: no lock needed.

// allTabButtons returns every tab-specific button handle in one shared list.
// The list exists once so hide-all and per-tab show logic can never drift out
// of sync. It must stay in sync with the buttons created in createWindow.
func allTabButtons(a *trayApp) []windows.Handle {
	base := []windows.Handle{
		a.btnQuickScan, a.btnFullScan, a.btnUpdateSigs, a.btnCancelScan,
		a.btnQuarantine, a.btnRestore, a.btnDelete, a.btnProcessDetail,
		a.btnNetworkDetail, a.btnScheduler, a.btnSubmitSample, a.btnDiskCleanup,
		a.btnSetupDetail, a.btnThreatDetail, a.btnThreatRemove,
		a.btnOwnerKeyApprove, a.btnOwnerKeyNotNow,
		a.btnRemoteAccept, a.btnRemoteDeny, a.btnRemoteDisconnect,
		a.btnVaultOpenCreate, a.btnVaultTypePersonal, a.btnVaultTypeShared,
		a.btnVaultSubmitCreate, a.btnVaultCancelCreate, a.btnVaultCopyRecovery,
		a.btnVaultRecoveryDone, a.editVaultClient, a.editVaultMasterPw, a.editVaultConfirmPw,
	}
	return append(base, a.vaultControlHandles()...)
}

// cancelShouldShow reports whether the Cancel scan button should be visible.
// It is shown only on the Scan tab while a scan is active
// (a.status.ActiveScan != nil). Pure: no Win32 calls, no lock, testable directly.
// repositionButtons and syncCancelButtonVisibility both use it so the cancel
// visibility decision lives in one place.
func cancelShouldShow(tab int, activeScan bool) bool {
	return tab == tabScan && activeScan
}

// visibleButtonsForTab returns the command IDs of the tab-specific buttons that
// belong to the given tab and should be shown when it is active. It is pure: no
// Win32 calls and no app state, so it can be unit tested without a window.
// activeScan reports whether a scan is running; the Cancel button is only
// included for the Scan tab while a scan is active. The Cancel button is never
// part of any other tab's set.
func visibleButtonsForTab(tab int, activeScan bool) map[uintptr]bool {
	switch tab {
	case tabScan:
		buttons := map[uintptr]bool{
			cmdIDQuickScan:  true,
			cmdIDFullScan:   true,
			cmdIDUpdateSigs: true,
		}
		if cancelShouldShow(tab, activeScan) {
			buttons[cmdIDCancelScan] = true
		}
		return buttons
	case tabTools:
		return map[uintptr]bool{
			cmdIDQuarantine:    true,
			cmdIDRestore:       true,
			cmdIDDelete:        true,
			cmdIDProcessDetail: true,
			cmdIDNetworkDetail: true,
			cmdIDScheduler:     true,
			cmdIDSubmitSample:  true,
			cmdIDDiskCleanup:   true,
		}
	case tabSetup:
		return map[uintptr]bool{cmdIDSetupDetail: true}
	case tabOwnerKey:
		return map[uintptr]bool{cmdIDOwnerKeyApprove: true, cmdIDOwnerKeyNotNow: true}
	case tabVault:
		return map[uintptr]bool{cmdIDVaultOpenCreate: true}
	case tabRemote:
		return map[uintptr]bool{cmdIDRemoteAccept: true, cmdIDRemoteDeny: true, cmdIDRemoteDisconnect: true}
	case tabThreatDetail:
		return map[uintptr]bool{cmdIDThreatDetail: true, cmdIDThreatRemove: true}
	case tabStatus, tabThreats, tabHistory:
		return map[uintptr]bool{}
	default:
		return map[uintptr]bool{}
	}
}

// repositionButtons repositions all tab-specific buttons based on the current layout and scroll position.
// Buttons are positioned relative to the content area and move with scroll. Buttons outside the
// visible content rectangle are hidden.
//
// Every tab-specific button is hidden first, then only the buttons that belong to
// the active tab are shown. This prevents buttons from a previously visited tab
// (for example the Tools buttons) from staying visible and drawing over another
// tab's text.
func (a *trayApp) repositionButtons() {
	// Read tab and scan state under the lock, then release before any Win32
	// call. No UI call happens under a.mu.
	a.mu.RLock()
	tab := a.activeTab
	activeScan := a.status.ActiveScan != nil
	a.mu.RUnlock()
	contentH := a.getContentHeight()
	layout := computeContentLayout(a.winWidth, a.winHeight, a.scale, tab, contentH, a.scrollPos)

	btnH := a.scale(34)
	visible := visibleButtonsForTab(tab, activeScan)

	// Hide every tab-specific button first so the visible set is exactly the
	// active tab's buttons, never a leftover from another tab.
	for _, b := range allTabButtons(a) {
		if b == 0 {
			continue
		}
		_, _, _ = procShowWindow.Call(uintptr(b), swHide)
	}

	// Scan tab buttons: Quick scan, Full scan, Update signatures, Cancel.
	if tab == tabScan {
		btnY := layout.btnScanActionsY
		btns := []struct {
			handle windows.Handle
			cmdID  uintptr
			x      int32
			w      int32
		}{
			{a.btnQuickScan, cmdIDQuickScan, a.scale(0), a.scale(124)},
			{a.btnFullScan, cmdIDFullScan, a.scale(132), a.scale(114)},
			{a.btnUpdateSigs, cmdIDUpdateSigs, a.scale(254), a.scale(146)},
			{a.btnCancelScan, cmdIDCancelScan, a.scale(408), a.scale(86)},
		}
		for _, btn := range btns {
			if btn.handle == 0 || !visible[btn.cmdID] {
				continue
			}
			sx, sy, sw, sh := layout.buttonScreenRect(btn.x, btnY, btn.w, btnH)
			if sw > 0 && sh > 0 {
				// #nosec G115 -- sx, sy, sw, sh are validated > 0 by buttonScreenRect and the check above; safe for Win32 API.
				_, _, _ = procSetWindowPos.Call(uintptr(btn.handle), 0, uintptr(sx), uintptr(sy), uintptr(sw), uintptr(sh), 0x0004|0x0010|0x0040)
				_, _, _ = procShowWindow.Call(uintptr(btn.handle), swShowNormal)
			} else {
				_, _, _ = procShowWindow.Call(uintptr(btn.handle), swHide)
			}
		}
		return
	}

	// Tools tab buttons: Quarantine, Restore, Delete, Running processes, Network connections, Scheduler, Submit sample, Disk cleanup.
	if tab == tabTools {
		toolsBtnW := a.scale(150)
		toolsGap := a.scale(12)
		btns := []struct {
			handle windows.Handle
			cmdID  uintptr
			relX   int32
			relY   int32
			width  int32
		}{
			{a.btnQuarantine, cmdIDQuarantine, a.scale(0), layout.btnToolsStartY + 0*layout.btnToolsGapY, toolsBtnW},
			{a.btnRestore, cmdIDRestore, a.scale(0) + toolsBtnW + toolsGap, layout.btnToolsStartY + 0*layout.btnToolsGapY, a.scale(100)},
			{a.btnDelete, cmdIDDelete, a.scale(0) + 2*(toolsBtnW+toolsGap), layout.btnToolsStartY + 0*layout.btnToolsGapY, a.scale(90)},
			{a.btnProcessDetail, cmdIDProcessDetail, a.scale(0), layout.btnToolsStartY + 1*layout.btnToolsGapY, toolsBtnW},
			{a.btnNetworkDetail, cmdIDNetworkDetail, a.scale(0) + toolsBtnW + toolsGap, layout.btnToolsStartY + 1*layout.btnToolsGapY, a.scale(160)},
			{a.btnScheduler, cmdIDScheduler, a.scale(0), layout.btnToolsStartY + 2*layout.btnToolsGapY, toolsBtnW},
			{a.btnSubmitSample, cmdIDSubmitSample, a.scale(0) + toolsBtnW + toolsGap, layout.btnToolsStartY + 2*layout.btnToolsGapY, a.scale(130)},
			{a.btnDiskCleanup, cmdIDDiskCleanup, a.scale(0), layout.btnToolsStartY + 3*layout.btnToolsGapY, toolsBtnW},
		}
		for _, btn := range btns {
			if btn.handle == 0 || !visible[btn.cmdID] {
				continue
			}
			sx, sy, sw, sh := layout.buttonScreenRect(btn.relX, btn.relY, btn.width, btnH)
			if sw > 0 && sh > 0 {
				// #nosec G115 -- sx, sy, sw, sh are validated > 0 by buttonScreenRect and the check above; safe for Win32 API.
				_, _, _ = procSetWindowPos.Call(uintptr(btn.handle), 0, uintptr(sx), uintptr(sy), uintptr(sw), uintptr(sh), 0x0004|0x0010|0x0040)
				_, _, _ = procShowWindow.Call(uintptr(btn.handle), swShowNormal)
			} else {
				_, _, _ = procShowWindow.Call(uintptr(btn.handle), swHide)
			}
		}
		return
	}

	// Setup tab: Open detail button.
	if tab == tabSetup {
		if a.btnSetupDetail != 0 && visible[cmdIDSetupDetail] {
			btnW := a.scale(220)
			btnX := a.scale(0)
			btnY := layout.btnSetupDetailY
			sx, sy, sw, sh := layout.buttonScreenRect(btnX, btnY, btnW, btnH)
			if sw > 0 && sh > 0 {
				// #nosec G115 -- sx, sy, sw, sh are validated > 0 by buttonScreenRect and the check above; safe for Win32 API.
				_, _, _ = procSetWindowPos.Call(uintptr(a.btnSetupDetail), 0, uintptr(sx), uintptr(sy), uintptr(sw), uintptr(sh), 0x0004|0x0010|0x0040)
				_, _, _ = procShowWindow.Call(uintptr(a.btnSetupDetail), swShowNormal)
			} else {
				_, _, _ = procShowWindow.Call(uintptr(a.btnSetupDetail), swHide)
			}
		}
		return
	}

	// Approve owner key screen: Approve and Not now buttons.
	if tab == tabOwnerKey {
		btnW := a.scale(120)
		btnGap := a.scale(12)
		btnY := layout.btnOwnerKeyY
		if a.btnOwnerKeyApprove != 0 && visible[cmdIDOwnerKeyApprove] {
			sx, sy, sw, sh := layout.buttonScreenRect(a.scale(0), btnY, btnW, btnH)
			if sw > 0 && sh > 0 {
				// #nosec G115 -- sx, sy, sw, sh are validated > 0 by buttonScreenRect and the check above; safe for Win32 API.
				_, _, _ = procSetWindowPos.Call(uintptr(a.btnOwnerKeyApprove), 0, uintptr(sx), uintptr(sy), uintptr(sw), uintptr(sh), 0x0004|0x0010|0x0040)
				_, _, _ = procShowWindow.Call(uintptr(a.btnOwnerKeyApprove), swShowNormal)
			} else {
				_, _, _ = procShowWindow.Call(uintptr(a.btnOwnerKeyApprove), swHide)
			}
		}
		if a.btnOwnerKeyNotNow != 0 && visible[cmdIDOwnerKeyNotNow] {
			sx, sy, sw, sh := layout.buttonScreenRect(a.scale(0)+btnW+btnGap, btnY, btnW, btnH)
			if sw > 0 && sh > 0 {
				// #nosec G115 -- sx, sy, sw, sh are validated > 0 by buttonScreenRect and the check above; safe for Win32 API.
				_, _, _ = procSetWindowPos.Call(uintptr(a.btnOwnerKeyNotNow), 0, uintptr(sx), uintptr(sy), uintptr(sw), uintptr(sh), 0x0004|0x0010|0x0040)
				_, _, _ = procShowWindow.Call(uintptr(a.btnOwnerKeyNotNow), swShowNormal)
			} else {
				_, _, _ = procShowWindow.Call(uintptr(a.btnOwnerKeyNotNow), swHide)
			}
		}
		return
	}

	if tab == tabVault {
		a.repositionVaultControls(layout, btnH)
		return
	}

	if tab == tabRemote {
		a.repositionRemoteControls(layout, btnH)
		return
	}

	// Threat detail: Back and Remove buttons.
	if tab == tabThreatDetail {
		btnW := a.scale(100)
		btnGap := a.scale(12)
		btnY := layout.btnThreatDetailY

		if a.btnThreatDetail != 0 && visible[cmdIDThreatDetail] {
			btnX := a.scale(0)
			sx, sy, sw, sh := layout.buttonScreenRect(btnX, btnY, btnW, btnH)
			if sw > 0 && sh > 0 {
				// #nosec G115 -- sx, sy, sw, sh are validated > 0 by buttonScreenRect and the check above; safe for Win32 API.
				_, _, _ = procSetWindowPos.Call(uintptr(a.btnThreatDetail), 0, uintptr(sx), uintptr(sy), uintptr(sw), uintptr(sh), 0x0004|0x0010|0x0040)
				_, _, _ = procShowWindow.Call(uintptr(a.btnThreatDetail), swShowNormal)
			} else {
				_, _, _ = procShowWindow.Call(uintptr(a.btnThreatDetail), swHide)
			}
		}

		if a.btnThreatRemove != 0 && visible[cmdIDThreatRemove] {
			btnX := a.scale(0) + btnW + btnGap
			sx, sy, sw, sh := layout.buttonScreenRect(btnX, btnY, btnW, btnH)
			if sw > 0 && sh > 0 {
				// #nosec G115 -- sx, sy, sw, sh are validated > 0 by buttonScreenRect and the check above; safe for Win32 API.
				_, _, _ = procSetWindowPos.Call(uintptr(a.btnThreatRemove), 0, uintptr(sx), uintptr(sy), uintptr(sw), uintptr(sh), 0x0004|0x0010|0x0040)
				_, _, _ = procShowWindow.Call(uintptr(a.btnThreatRemove), swShowNormal)
			} else {
				_, _, _ = procShowWindow.Call(uintptr(a.btnThreatRemove), swHide)
			}
		}
		return
	}

	// Status, Detections and History tabs show no tab-specific buttons; all were
	// hidden by the loop above.
}

func (a *trayApp) handleVScroll(wParam, lParam uintptr) {
	if a.hVScroll == 0 || a.scrollMax <= 0 {
		return
	}
	// Only handle scroll messages from our child scrollbar control.
	if windows.Handle(lParam) != a.hVScroll {
		return
	}

	scrollCode := int32(wParam & 0xffff)
	var newPos int32

	switch scrollCode {
	case sbLineUp:
		newPos = a.scrollPos - a.scale(24)
	case sbLineDown:
		newPos = a.scrollPos + a.scale(24)
	case sbPageUp:
		newPos = a.scrollPos - a.scrollPage
	case sbPageDown:
		newPos = a.scrollPos + a.scrollPage
	case sbThumbTrack, sbThumbPosition:
		// For thumb tracking/position, the 16-bit HIWORD of wParam wraps above 65535 pixels.
		// Use GetScrollInfo with SIF_TRACKPOS to get the full 32-bit track position.
		var si scrollInfo
		si.CbSize = uint32(unsafe.Sizeof(si))
		si.FMask = sifTrackPos
		// #nosec G103 -- si is a stack-allocated struct; &si valid for Sizeof(scrollInfo) bytes.
		_, _, _ = procGetScrollInfo.Call(uintptr(a.hVScroll), 2, uintptr(unsafe.Pointer(&si))) // SB_CTL = 2
		newPos = si.NTrackPos
	case sbTop:
		newPos = 0
	case sbBottom:
		newPos = a.scrollMax
	default:
		return
	}

	newPos = clampScrollPos(newPos, a.scrollMax)

	if newPos != a.scrollPos {
		a.scrollPos = newPos
		var si scrollInfo
		si.CbSize = uint32(unsafe.Sizeof(si))
		si.FMask = sifPos
		si.NPos = a.scrollPos
		// #nosec G103 -- si is a stack-allocated struct; &si valid for Sizeof(scrollInfo) bytes.
		_, _, _ = procSetScrollInfo.Call(uintptr(a.hVScroll), 2, uintptr(unsafe.Pointer(&si)), 1) // SB_CTL = 2
		a.repositionButtons()
		a.redrawWindow()
	}
}

// handleMouseWheel handles WM_MOUSEWHEEL (0x020A). Scrolls content by 3 lines
// per wheel notch using the same scroll machinery as handleVScroll. UI thread
// only. No-op when content fits in the viewport (scrollMax <= 0).
func (a *trayApp) handleMouseWheel(wParam uintptr) {
	// HIWORD of wParam is the wheel delta. Positive = scrolled up (forward),
	// negative = scrolled down (backward). One notch = WHEEL_DELTA (120).
	delta := int32((wParam >> 16) & 0xffff)
	if delta >= 0x8000 {
		// Convert unsigned 16-bit to signed 32-bit. delta is masked to 16 bits above, so int16(delta) is safe and correctly sign-extends the wheel delta.
		delta = int32(int16(delta)) // #nosec G115 -- delta masked to 16 bits (0xffff) above; int16 conversion is safe sign-extension of the wheel delta.
	}
	newPos := calculateMouseWheelNewPos(delta, a.scrollPos, a.scrollMax, a.scale)
	if newPos != a.scrollPos {
		a.scrollPos = newPos
		var si scrollInfo
		si.CbSize = uint32(unsafe.Sizeof(si))
		si.FMask = sifPos
		si.NPos = a.scrollPos
		// #nosec G103 -- si is a stack-allocated struct; &si valid for Sizeof(scrollInfo) bytes. Win32 API reads only that range. Use SB_CTL (2) with the child scrollbar control handle.
		_, _, _ = procSetScrollInfo.Call(uintptr(a.hVScroll), 2, uintptr(unsafe.Pointer(&si)), 1) // SB_CTL = 2
		a.repositionButtons()
		a.redrawWindow()
	}
}

// handleKeyScroll handles WM_KEYDOWN for PageUp, PageDown, Home, End, Up, Down
// when the window has focus. UI thread only. No-op when content fits.
func (a *trayApp) handleKeyScroll(wParam uintptr) {
	newPos, handled := calculateKeyScrollNewPos(int32(wParam), a.scrollPos, a.scrollMax, a.scrollPage, a.scale) // #nosec G115 -- wParam is a WPARAM carrying a virtual key code (VK_* constants are small values 0x21-0x28), so uintptr->int32 conversion is safe.
	if !handled {
		return
	}
	if newPos != a.scrollPos {
		a.scrollPos = newPos
		var si scrollInfo
		si.CbSize = uint32(unsafe.Sizeof(si))
		si.FMask = sifPos
		si.NPos = a.scrollPos
		// #nosec G103 -- si is a stack-allocated struct; &si valid for Sizeof(scrollInfo) bytes. Win32 API reads only that range. Use SB_CTL (2) with the child scrollbar control handle.
		_, _, _ = procSetScrollInfo.Call(uintptr(a.hVScroll), 2, uintptr(unsafe.Pointer(&si)), 1) // SB_CTL = 2
		a.repositionButtons()
		a.redrawWindow()
	}
}

func (a *trayApp) switchTab(tab int) {
	a.mu.Lock()
	a.activeTab = tab
	a.mu.Unlock()
	// Reset scroll position when switching tabs. UI thread only: no lock needed.
	a.scrollPos = 0
	a.updateScrollInfo()
	a.repositionButtons()
	a.redrawWindow()
}

func (a *trayApp) syncCancelButtonVisibility() {
	if a.btnCancelScan == 0 {
		return
	}
	// Read tab and scan state under the lock, then release before any Win32
	// call. No UI call happens under a.mu. Uses the same cancelShouldShow
	// logic as repositionButtons.
	a.mu.RLock()
	show := cancelShouldShow(a.activeTab, a.status.ActiveScan != nil)
	a.mu.RUnlock()
	if show {
		_, _, _ = procShowWindow.Call(uintptr(a.btnCancelScan), swShowNormal)
	} else {
		_, _, _ = procShowWindow.Call(uintptr(a.btnCancelScan), swHide)
	}
}

func (a *trayApp) showMainWindow() {
	if a.hwnd == 0 {
		return
	}
	_, _, _ = procShowWindow.Call(uintptr(a.hwnd), swShowNormal)
	_, _, _ = procSetForegroundWindow.Call(uintptr(a.hwnd))
	a.redrawWindow()
}

func (a *trayApp) redrawWindow() {
	if a.hwnd != 0 {
		_, _, _ = procInvalidateRect.Call(uintptr(a.hwnd), 0, 1)
	}
}

func (a *trayApp) paintWindow(hwnd windows.Handle) {
	var ps paintStruct
	// #nosec G103 -- passing PAINTSTRUCT pointer to Win32 BeginPaint.
	hdcPtr, _, _ := procBeginPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))
	if hdcPtr == 0 {
		return
	}
	// #nosec G103 -- passing PAINTSTRUCT pointer to Win32 EndPaint.
	defer func() { _, _, _ = procEndPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps))) }()
	hdc := windows.Handle(hdcPtr)

	a.mu.RLock()
	st := a.status
	tab := a.activeTab
	feedback := a.scanFeedback
	detailIdx := a.detailThreatIdx
	detailOpen := a.detailViewOpen
	scrollPos := a.scrollPos
	a.mu.RUnlock()

	contentH := a.getContentHeight()
	layout := computeContentLayout(a.winWidth, a.winHeight, a.scale, tab, contentH, scrollPos)

	// Palette in Win32 COLORREF (0x00BBGGRR) matching Ruru Console dark theme.
	const (
		colBgDark   = 0x0024180D // #0d1824
		colHeaderBg = 0x00302010 // #102030
		colSidebar  = 0x002A1C10 // #101c2a
		colCardBg   = 0x00332213 // #132233
		colTextMain = 0x00F5EEE7 // #e7eef5
		colTextMute = 0x00C2B09B // #9bb0c2
		colTeal     = 0x00B5A62E // #2ea6b5
		colGreen    = 0x005EC522 // #22c55e
		colBlue     = 0x00F6823B // #3b82f6
		colRed      = 0x004444EF // #ef4444
		colYellow   = 0x0044D4F5 // #f5d444
	)

	w := a.winWidth
	h := a.winHeight

	// Paint background areas.
	fillRectColor(hdc, rect{0, 0, w, h}, colBgDark)
	fillRectColor(hdc, rect{0, 0, w, layout.headerH}, colHeaderBg)
	fillRectColor(hdc, rect{0, layout.headerH, layout.sidebarW, h}, colSidebar)
	fillRectColor(hdc, rect{0, layout.headerH - 1, w, layout.headerH + 1}, colTeal)

	// Paint content area background (card) clipped to content rectangle.
	fillRectColor(hdc, rect{layout.contentX - a.scale(6), layout.contentY, layout.contentX + layout.contentW, layout.contentBottom}, colCardBg)

	// Header Owl icon (32x32 scaled).
	iconSize := a.scale(32)
	if a.headerIcon != 0 {
		// #nosec G115 -- All values are positive int32 from scale(), safe for uintptr conversion in Win32 API.
		_, _, _ = procDrawIconEx.Call(uintptr(hdc), uintptr(a.scale(20)), uintptr(a.scale(20)), uintptr(a.headerIcon), uintptr(iconSize), uintptr(iconSize), 0, 0, diNormal)
	}

	_, _, _ = procSetBkMode.Call(uintptr(hdc), transparentMode)
	a.drawTextWrapped(hdc, a.fontTitle, colTextMain, rect{a.scale(64), a.scale(18), a.scale(300), a.scale(44)}, "Ruru Security")

	// Status pill in top-right header (strictly 3 states: green, blue, red).
	pillColor := uint32(colRed)
	switch st.State {
	case ipc.StateProtected:
		pillColor = colGreen
	case ipc.StateScanning:
		pillColor = colBlue
	}
	pillW := a.scale(160)
	pillH := a.scale(34)
	pillX := w - a.scale(24) - pillW
	pillY := a.scale(18)
	fillRectColor(hdc, rect{pillX, pillY, pillX + pillW, pillY + pillH}, pillColor)
	a.drawTextWrapped(hdc, a.fontBold, colHeaderBg, rect{pillX + a.scale(12), pillY + a.scale(6), pillX + pillW - a.scale(12), pillY + pillH}, StateLabelForStatus(st))

	now := time.Now().UTC()

	// Paint sidebar tab buttons background (only up to last real tab entry).
	a.paintSidebarBackground(hdc, layout, colSidebar, colCardBg)

	// Clip all content painting to the content rectangle so scrolled text never
	// draws over the header, sidebar, or left navigation buttons.
	savedDC, _, _ := procSaveDC.Call(uintptr(hdc))
	// #nosec G103 -- IntersectClipRect clips all GDI output to the content rect.
	// #nosec G115 -- hdc, contentX, contentY, contentX+contentW, contentBottom are int32 values derived from clamped window dimensions (min/maxWinWidth/Height) and DPI scale of small constants; always non-negative and far below int32 max, safe for uintptr in Win32 API.
	_, _, _ = procIntersectClipRect.Call(
		uintptr(hdc),                             // #nosec G115 -- see above: hdc is a windows.Handle (uintptr), content rect values are clamped positive int32.
		uintptr(layout.contentX),                 // #nosec G115 -- see above.
		uintptr(layout.contentY),                 // #nosec G115 -- see above.
		uintptr(layout.contentX+layout.contentW), // #nosec G115 -- see above.
		uintptr(layout.contentBottom),            // #nosec G115 -- see above.
	)

	if tab == tabThreatDetail && detailOpen && detailIdx >= 0 && detailIdx < len(st.Threats) {
		a.paintThreatDetail(hdc, st, detailIdx, layout.cardX, layout.cardY, layout.cardW, layout.cardH, colTextMain, colTextMute, colTeal, colGreen, colBlue, colRed, colYellow, now, layout.scrollPos)
	} else {
		switch tab {
		case tabStatus:
			a.paintStatusTab(hdc, st, now, layout.cardX, layout.cardY, layout.cardW, colTextMain, colTextMute, colTeal, colGreen, layout.scrollPos)
		case tabScan:
			a.paintScanTab(hdc, st, feedback, now, layout.cardX, layout.cardY, layout.cardW, colTextMain, colTextMute, colTeal, colGreen, colBlue, layout.scrollPos)
		case tabThreats:
			a.paintThreatsTab(hdc, st, layout.cardX, layout.cardY, layout.cardW, layout.cardH, colTextMain, colTextMute, colTeal, colGreen, colBlue, colRed, colYellow, now, layout.scrollPos)
		case tabHistory:
			a.paintHistoryTab(hdc, st, now, layout.cardX, layout.cardY, layout.cardW, colTextMain, colTextMute, colTeal, layout.scrollPos)
		case tabTools:
			a.paintToolsTab(hdc, st, now, layout.cardX, layout.cardY, layout.cardW, layout.cardH, colTextMain, colTextMute, colTeal, colGreen, colBlue, colRed, colYellow, layout.scrollPos)
		case tabSetup:
			a.paintSetupTab(hdc, st, now, layout.cardX, layout.cardY, layout.cardW, layout.cardH, colTextMain, colTextMute, colTeal, colGreen, colBlue, colRed, colYellow, layout.scrollPos)
		case tabOwnerKey:
			a.paintOwnerKeyTab(hdc, layout.cardX, layout.cardY, layout.cardW, colTextMain, colTextMute, colTeal, layout.scrollPos)
		case tabVault:
			a.paintVaultTab(hdc, layout.cardX, layout.cardY, layout.cardW, colTextMain, colTextMute, colTeal, layout.scrollPos)
		case tabRemote:
			a.paintRemoteTab(hdc, st, layout.cardX, layout.cardY, layout.cardW, colTextMain, colTextMute, colTeal, colRed, layout.scrollPos)
		}
	}

	// Restore the clip so subsequent painting (sidebar, header) is unaffected.
	if savedDC != 0 {
		// #nosec G103 -- RestoreDC restores the saved DC state including clip.
		_, _, _ = procRestoreDC.Call(uintptr(hdc), savedDC)
	}
}

// paintSidebarBackground paints the sidebar background only up to the last tab button,
// avoiding the empty white block below the last tab entry.
func (a *trayApp) paintSidebarBackground(hdc windows.Handle, layout contentLayout, colSidebar, colCardBg uint32) {
	// Last tab button (Password vault) bottom position.
	lastTabBottom := a.scale(368) + a.scale(36) // sidebarX=18, Password vault at y=368, btnH=36
	// Paint sidebar background from header to last tab bottom.
	fillRectColor(hdc, rect{0, layout.headerH, layout.sidebarW, lastTabBottom}, colSidebar)
	// Below last tab, paint with card background color (or sidebar color) to avoid white block.
	// Use sidebar color for consistency.
	fillRectColor(hdc, rect{0, lastTabBottom, layout.sidebarW, layout.winHeight}, colSidebar)
}

func (a *trayApp) paintStatusTab(hdc windows.Handle, st ipc.SystemStatus, now time.Time, x, y, w int32, colTextMain, colTextMute, colTeal, colGreen uint32, scrollPos int32) {
	y -= scrollPos
	a.drawTextWrapped(hdc, a.fontBold, colTeal, rect{x, y, x + w, y + a.scale(30)}, "Protection Status")
	y += a.scale(36)

	lines := FormatStatusPageLines(st, now)
	for _, line := range lines {
		a.drawTextWrapped(hdc, a.fontUI, colTextMain, rect{x, y, x + w, y + a.scale(28)}, line)
		y += a.scale(28)
	}
}

func (a *trayApp) paintScanTab(hdc windows.Handle, st ipc.SystemStatus, feedback string, now time.Time, x, y, w int32, colTextMain, colTextMute, colTeal, colGreen, colBlue uint32, scrollPos int32) {
	y -= scrollPos
	a.drawTextWrapped(hdc, a.fontBold, colTeal, rect{x, y, x + w, y + a.scale(30)}, "Scans")
	y += a.scale(36)
	// The action buttons are child controls at the top of the content area;
	// start the text below that row so it is not hidden behind them.
	y += a.scale(32)

	lines := FormatScanPageLines(st, feedback, now)
	for _, line := range lines {
		if line != "" {
			color := colTextMain
			if strings.HasPrefix(line, "Notice:") {
				color = colBlue
			}
			a.drawTextWrapped(hdc, a.fontUI, color, rect{x, y, x + w, y + a.scale(24)}, line)
		}
		y += a.scale(24)
	}
}

func (a *trayApp) paintThreatsTab(hdc windows.Handle, st ipc.SystemStatus, x, y, w, h int32, colTextMain, colTextMute, colTeal, colGreen, colBlue, colRed, colYellow uint32, now time.Time, scrollPos int32) {
	y -= scrollPos
	a.drawTextWrapped(hdc, a.fontBold, colTeal, rect{x, y, x + w, y + a.scale(30)}, "Detections")
	y += a.scale(36)

	if len(st.Threats) == 0 {
		a.drawTextWrapped(hdc, a.fontUI, colGreen, rect{x, y, x + w, y + a.scale(60)}, "No threats detected. Your device is clean.")
		y += a.scale(60)
		a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, y, x + w, y + a.scale(40)}, "Security policies and exclusions are managed by your IT team.")
		return
	}

	sorted := a.sortedThreats(st)

	maxShow := len(sorted)
	if maxShow > 8 {
		maxShow = 8
	}

	for i := 0; i < maxShow; i++ {
		d := sorted[i]
		sev := strings.TrimSpace(d.Severity)
		if sev == "" {
			sev = "Not reported"
		}
		act := strings.TrimSpace(d.ActionTaken)
		if act == "" {
			act = "Not reported"
		}

		// Format: "1. Threat Name [Severity] | Action | Date"
		// Truncate threat name if too long
		threatName := d.ThreatName
		maxNameChars := int(w/int32(8*a.scaleX)) - 20
		if maxNameChars < 30 {
			maxNameChars = 30
		}
		if len([]rune(threatName)) > maxNameChars {
			threatName = truncateMiddle(threatName, maxNameChars)
		}

		detectedAt := d.DetectedAt
		if _, err := time.Parse(time.RFC3339, detectedAt); err == nil {
			detectedAt = FormatRelativeTime(detectedAt, now)
		}

		line1 := fmt.Sprintf("%d. %s [%s] | %s | %s", i+1, threatName, sev, act, detectedAt)
		a.drawTextWrapped(hdc, a.fontUI, colTextMain, rect{x, y, x + w, y + a.scale(22)}, line1)
		y += a.scale(22)

		// Show path truncated with full path available in detail view
		path := d.ResourcePath
		if path != "" {
			pathLabel := "Path: " + path
			a.drawTextTruncated(hdc, a.fontSmall, colTextMute, x, y, w, pathLabel, path)
			y += a.scale(20)
		}

		// "Click for details" hint
		a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x + a.scale(12), y, x + w, y + a.scale(18)}, "Click for details →")
		y += a.scale(28)
	}

	a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, y, x + w, y + a.scale(30)}, "Threat remediation and exclusions are managed by your IT team.")
}

func (a *trayApp) paintThreatDetail(hdc windows.Handle, st ipc.SystemStatus, idx int, x, y, w, h int32, colTextMain, colTextMute, colTeal, colGreen, colBlue, colRed, colYellow uint32, now time.Time, scrollPos int32) {
	y -= scrollPos
	sorted := a.sortedThreats(st)

	if idx >= len(sorted) {
		return
	}
	d := sorted[idx]

	// Use card width for text bounds to prevent overflow.
	cardRight := x + w

	// Title
	a.drawTextWrapped(hdc, a.fontBold, colTeal, rect{x, y, cardRight, y + a.scale(30)}, "Detection Details")
	y += a.scale(36)

	// What was found
	a.drawTextWrapped(hdc, a.fontBold, colTextMain, rect{x, y, cardRight, y + a.scale(24)}, "What was found")
	y += a.scale(28)
	a.drawTextWrapped(hdc, a.fontUI, colTextMain, rect{x, y, cardRight, y + a.scale(60)}, d.ThreatName)
	y += a.scale(70)

	// File path
	a.drawTextWrapped(hdc, a.fontBold, colTextMain, rect{x, y, cardRight, y + a.scale(24)}, "File")
	y += a.scale(28)
	a.drawTextWrapped(hdc, a.fontMono, colTextMute, rect{x, y, cardRight, y + a.scale(60)}, d.ResourcePath)
	y += a.scale(70)

	// What Ruru and Defender did
	a.drawTextWrapped(hdc, a.fontBold, colTextMain, rect{x, y, cardRight, y + a.scale(24)}, "What Ruru and Defender did")
	y += a.scale(28)
	actionSentence := FormatThreatActionSentence(d.ActionTaken)
	actionColor := colTextMain
	actLower := strings.ToLower(d.ActionTaken)
	switch {
	case strings.Contains(actLower, "remove") || strings.Contains(actLower, "clean") || strings.Contains(actLower, "quarantine") || strings.Contains(actLower, "block"):
		actionColor = colGreen
	case strings.Contains(actLower, "allow") || strings.Contains(actLower, "pending"):
		actionColor = colYellow
	}
	a.drawTextWrapped(hdc, a.fontUI, actionColor, rect{x, y, cardRight, y + a.scale(24)}, actionSentence)
	y += a.scale(40)

	// Severity
	sev := strings.TrimSpace(d.Severity)
	if sev == "" {
		sev = "Not reported"
	}
	a.drawTextWrapped(hdc, a.fontBold, colTextMain, rect{x, y, cardRight, y + a.scale(24)}, "Severity")
	y += a.scale(28)
	sevColor := colTextMain
	sevLower := strings.ToLower(sev)
	switch {
	case strings.Contains(sevLower, "high") || strings.Contains(sevLower, "critical") || strings.Contains(sevLower, "severe"):
		sevColor = colRed
	case strings.Contains(sevLower, "medium"):
		sevColor = colYellow
	case strings.Contains(sevLower, "low"):
		sevColor = colGreen
	}
	a.drawTextWrapped(hdc, a.fontUI, sevColor, rect{x, y, cardRight, y + a.scale(24)}, sev)
	y += a.scale(40)

	// When detected
	a.drawTextWrapped(hdc, a.fontBold, colTextMain, rect{x, y, cardRight, y + a.scale(24)}, "When detected")
	y += a.scale(28)
	detectedAt := FormatDetectionTimeLocal(d.DetectedAt)
	a.drawTextWrapped(hdc, a.fontUI, colTextMute, rect{x, y, cardRight, y + a.scale(24)}, detectedAt)
	y += a.scale(40)

	// Whether it ran (based on action taken)
	a.drawTextWrapped(hdc, a.fontBold, colTextMain, rect{x, y, cardRight, y + a.scale(24)}, "Did it run?")
	y += a.scale(28)
	ran := "Unknown"
	ranColor := colTextMute
	actionLower := strings.ToLower(d.ActionTaken)
	if strings.Contains(actionLower, "block") || strings.Contains(actionLower, "quarantine") || strings.Contains(actionLower, "remove") || strings.Contains(actionLower, "clean") {
		ran = "No — blocked before it could run"
		ranColor = colGreen
	} else if strings.Contains(actionLower, "allow") || strings.Contains(actionLower, "pending") {
		ran = "Yes — allowed to run"
		ranColor = colRed
	} else if strings.Contains(actionLower, "detect") {
		ran = "Detected — action pending"
		ranColor = colYellow
	}
	a.drawTextWrapped(hdc, a.fontUI, ranColor, rect{x, y, cardRight, y + a.scale(40)}, ran)
	y += a.scale(50)

	// What you should do
	a.drawTextWrapped(hdc, a.fontBold, colTeal, rect{x, y, cardRight, y + a.scale(24)}, "What you should do")
	y += a.scale(28)
	advice := "No action needed. Ruru and Defender handled this threat."
	if strings.Contains(actionLower, "pending") || strings.Contains(actionLower, "allow") {
		advice = "Contact your IT team. This threat may need manual review."
	} else if strings.Contains(actionLower, "detect") && !strings.Contains(actionLower, "block") {
		advice = "Contact your IT team. The threat was detected but not automatically removed."
	}
	a.drawTextWrapped(hdc, a.fontUI, colTextMain, rect{x, y, cardRight, y + a.scale(60)}, advice)
}

func (a *trayApp) paintHistoryTab(hdc windows.Handle, st ipc.SystemStatus, now time.Time, x, y, w int32, colTextMain, colTextMute, colTeal uint32, scrollPos int32) {
	y -= scrollPos
	a.drawTextWrapped(hdc, a.fontBold, colTeal, rect{x, y, x + w, y + a.scale(30)}, "Scans and Signature Updates (last 30 days)")
	y += a.scale(36)

	if len(st.History) == 0 {
		a.drawTextWrapped(hdc, a.fontUI, colTextMute, rect{x, y, x + w, y + a.scale(40)}, "No scans or signature updates recorded in the last 30 days.")
		return
	}

	maxShow := len(st.History)
	if maxShow > 13 {
		maxShow = 13
	}
	for i := 0; i < maxShow; i++ {
		ev := st.History[i]
		when := FormatRelativeTime(ev.Timestamp, now)
		line := fmt.Sprintf("%-10s  %s", when, ev.Summary)
		a.drawTextWrapped(hdc, a.fontUI, colTextMain, rect{x, y, x + w, y + a.scale(24)}, line)
		y += a.scale(24)
	}
}

func (a *trayApp) paintToolsTab(hdc windows.Handle, st ipc.SystemStatus, now time.Time, x, y, w, h int32, colTextMain, colTextMute, colTeal, colGreen, colBlue, colRed, colYellow uint32, scrollPos int32) {
	y -= scrollPos
	a.drawTextWrapped(hdc, a.fontBold, colTeal, rect{x, y, x + w, y + a.scale(30)}, "Tools")
	y += a.scale(36)

	// Reserve space for the action button grid at the top of the tab. Buttons
	// are child Win32 controls positioned by repositionButtons starting at
	// btnToolsStartY. Explanatory text for each tool is painted below the
	// button block, not interleaved with the buttons.
	y += a.scale(176) // 4 button rows at gap 44 plus padding below the last row

	type toolDesc struct {
		name string
		desc string
	}
	tools := []toolDesc{
		{"Quarantine", "View and manage quarantined items. Restore with confirmation or delete permanently."},
		{"Running processes", "View running processes with signer and reputation information."},
		{"Network connections", "View active network connections per process."},
		{"Security report", "Weekly and monthly security summary in plain words."},
		{"Scheduler", "Manage scan and update schedules."},
		{"Submit a sample", "Submit a suspicious file to Microsoft for analysis (opens official page)."},
		{"Disk cleanup", "Open Windows Storage Sense to clean temporary files."},
	}
	for _, t := range tools {
		a.drawTextWrapped(hdc, a.fontBold, colTextMain, rect{x, y, x + w, y + a.scale(24)}, t.name)
		y += a.scale(28)
		a.drawTextWrapped(hdc, a.fontUI, colTextMute, rect{x, y, x + w, y + a.scale(40)}, t.desc)
		y += a.scale(46)
	}
}

func (a *trayApp) paintSetupTab(hdc windows.Handle, st ipc.SystemStatus, now time.Time, x, y, w, h int32, colTextMain, colTextMute, colTeal, colGreen, colBlue, colRed, colYellow uint32, scrollPos int32) {
	y -= scrollPos
	a.drawTextWrapped(hdc, a.fontBold, colTeal, rect{x, y, x + w, y + a.scale(30)}, "Setup")
	y += a.scale(36)
	// The Open detail button sits in the first row below the title; start the
	// text below it so the first line is not covered.
	y += a.scale(32)

	a.drawTextWrapped(hdc, a.fontUI, colTextMute, rect{x, y, x + w, y + a.scale(40)}, "Protection settings managed by Microsoft Defender and Windows. Changes apply through IT policy or require admin rights.")
	y += a.scale(50)

	// Device protection section
	a.drawTextWrapped(hdc, a.fontBold, colTextMain, rect{x, y, x + w, y + a.scale(24)}, "Device protection")
	y += a.scale(28)
	a.drawTextWrapped(hdc, a.fontUI, colTextMute, rect{x, y, x + w, y + a.scale(60)}, "Real-time protection, Device control (USB), Behaviour blocking (ASR rules), Ransomware protection (Controlled folder access), Camera and microphone report, Game mode.")
	y += a.scale(70)

	// Internet protection section
	a.drawTextWrapped(hdc, a.fontBold, colTextMain, rect{x, y, x + w, y + a.scale(24)}, "Internet protection")
	y += a.scale(28)
	a.drawTextWrapped(hdc, a.fontUI, colTextMute, rect{x, y, x + w, y + a.scale(60)}, "Web protection (Network Protection plus SmartScreen), Safe banking, Parental control, Phishing protection.")
	y += a.scale(70)

	// Network protection section
	a.drawTextWrapped(hdc, a.fontBold, colTextMain, rect{x, y, x + w, y + a.scale(24)}, "Network protection")
	y += a.scale(28)
	a.drawTextWrapped(hdc, a.fontUI, colTextMute, rect{x, y, x + w, y + a.scale(60)}, "Firewall (on, Block all, Pause 10 min), Network attack protection, Botnet protection, Home network check.")
	y += a.scale(70)

	// Security tools section
	a.drawTextWrapped(hdc, a.fontBold, colTextMain, rect{x, y, x + w, y + a.scale(24)}, "Security tools")
	y += a.scale(28)
	a.drawTextWrapped(hdc, a.fontUI, colTextMute, rect{x, y, x + w, y + a.scale(60)}, "Password vault, Anti-theft (Find my device), Browser privacy check.")
	y += a.scale(70)

	// Advanced setup section
	a.drawTextWrapped(hdc, a.fontBold, colTextMain, rect{x, y, x + w, y + a.scale(24)}, "Advanced setup")
	y += a.scale(28)
	a.drawTextWrapped(hdc, a.fontUI, colTextMute, rect{x, y, x + w, y + a.scale(60)}, "Detection level, PUA, exclusions with expiry, scan options, update channel, notifications, privacy, connectivity, troubleshooting.")
	y += a.scale(70)

	// Import/export
	a.drawTextWrapped(hdc, a.fontBold, colTextMain, rect{x, y, x + w, y + a.scale(24)}, "Import and export settings")
	y += a.scale(28)
	a.drawTextWrapped(hdc, a.fontUI, colTextMute, rect{x, y, x + w, y + a.scale(40)}, "Import or export settings as a signed file.")
}

func fillRectColor(hdc windows.Handle, r rect, colorRef uint32) {
	brush, _, _ := procCreateSolidBrush.Call(uintptr(colorRef))
	if brush == 0 {
		return
	}
	defer func() { _, _, _ = procDeleteObject.Call(brush) }()
	// #nosec G103 -- passing RECT pointer to Win32 FillRect.
	_, _, _ = procFillRect.Call(uintptr(hdc), uintptr(unsafe.Pointer(&r)), brush)
}

func (a *trayApp) cleanup() {
	if a.hVScroll != 0 {
		_, _, _ = procDestroyWindow.Call(uintptr(a.hVScroll))
		a.hVScroll = 0
	}
	if a.hwnd != 0 {
		var nid notifyIconDataW
		nid.CbSize = uint32(unsafe.Sizeof(nid))
		nid.Hwnd = a.hwnd
		nid.UID = 1
		// #nosec G103 -- passing NOTIFYICONDATAW pointer to Win32 Shell_NotifyIconW.
		_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
	}
	for _, h := range a.icons {
		if h != 0 {
			_, _, _ = procDestroyIcon.Call(uintptr(h))
		}
	}
	if a.headerIcon != 0 {
		_, _, _ = procDestroyIcon.Call(uintptr(a.headerIcon))
	}
	for _, f := range []windows.Handle{a.fontUI, a.fontBold, a.fontTitle, a.fontSmall, a.fontMono} {
		if f != 0 {
			_, _, _ = procDeleteObject.Call(uintptr(f))
		}
	}
}

// sortedThreats returns threats sorted newest-first by parsed UTC timestamp.
// Threats with unparseable timestamps are included with epoch fallback so they remain visible.
func (a *trayApp) sortedThreats(st ipc.SystemStatus) []ipc.ThreatDetection {
	sorted := make([]ipc.ThreatDetection, 0, len(st.Threats))
	for _, d := range st.Threats {
		parsed := false
		if ts, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(d.DetectedAt)); err == nil {
			d.DetectedAt = ts.UTC().Format(time.RFC3339)
			parsed = true
		} else if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(d.DetectedAt)); err == nil {
			d.DetectedAt = ts.UTC().Format(time.RFC3339)
			parsed = true
		}
		if !parsed {
			// Keep original string, assign epoch for sorting so they appear last
			d.DetectedAt = "1970-01-01T00:00:00Z"
		}
		sorted = append(sorted, d)
	}
	sort.SliceStable(sorted, func(i, j int) bool {
		ti, _ := time.Parse(time.RFC3339, sorted[i].DetectedAt)
		tj, _ := time.Parse(time.RFC3339, sorted[j].DetectedAt)
		return ti.After(tj)
	})
	return sorted
}

func (a *trayApp) iconForState(st ipc.ProtectionState) windows.Handle {
	switch st {
	case ipc.StateProtected:
		return a.icons[ipc.StateProtected]
	case ipc.StateScanning:
		return a.icons[ipc.StateScanning]
	default:
		return a.icons[ipc.StateActionNeeded]
	}
}

func (a *trayApp) addOrUpdateIcon(add bool) {
	a.mu.RLock()
	st := a.status
	a.mu.RUnlock()

	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.Hwnd = a.hwnd
	nid.UID = 1
	nid.UFlags = nifMessage | nifIcon | nifTip
	nid.UCallbackMessage = wmTrayCallback
	nid.HIcon = a.iconForState(st.State)

	tip := FormatTooltip(st, time.Now().UTC())
	utf16Tip, _ := windows.UTF16FromString(tip)
	copy(nid.SzTip[:len(nid.SzTip)-1], utf16Tip)

	action := uintptr(nimModify)
	if add {
		action = nimAdd
	}
	// #nosec G103 -- passing NOTIFYICONDATAW pointer to Win32 Shell_NotifyIconW.
	_, _, _ = procShellNotifyIconW.Call(action, uintptr(unsafe.Pointer(&nid)))
}

// showToast displays a native Windows Notification Center toast via Shell_NotifyIconW NIF_INFO.
func (a *trayApp) showToast(title, body string, warning bool, action string) {
	if a.hwnd == 0 {
		return
	}
	a.mu.Lock()
	a.toastAction = action
	st := a.status
	a.mu.Unlock()

	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.Hwnd = a.hwnd
	nid.UID = 1
	nid.UFlags = nifInfo | nifIcon
	nid.HIcon = a.iconForState(st.State)
	nid.DwInfoFlags = niifInfo
	if warning {
		nid.DwInfoFlags = niifWarning
	}
	title16, _ := windows.UTF16FromString(title)
	body16, _ := windows.UTF16FromString(body)
	copy(nid.SzInfoTitle[:len(nid.SzInfoTitle)-1], title16)
	copy(nid.SzInfo[:len(nid.SzInfo)-1], body16)

	// #nosec G103 -- passing NOTIFYICONDATAW pointer to Win32 Shell_NotifyIconW.
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (a *trayApp) wakePoll() {
	select {
	case a.pollWake <- struct{}{}:
	default:
	}
}

func (a *trayApp) pollLoop(stop <-chan struct{}) {
	a.refreshStatus()

	// Watch for reboot notifications via IPC (secure channel)
	safeGo("watchRebootNotificationsIPC", func() { a.watchRebootNotificationsIPC(stop) })

	for {
		a.mu.RLock()
		active := a.status.ActiveScan != nil
		a.mu.RUnlock()
		interval := pollIntervalIdle
		if active {
			interval = pollIntervalActive
		}
		t := time.NewTimer(interval)
		select {
		case <-stop:
			t.Stop()
			return
		case <-a.pollWake:
			t.Stop()
			a.refreshStatus()
		case <-t.C:
			a.refreshStatus()
		}
	}
}

// watchRebootNotificationsIPC listens for reboot notices from the agent via a dedicated
// IPC notification mechanism. The agent sends a Tier 1 command "tray.reboot_notice"
// which the tray app receives by polling a notification endpoint.
func (a *trayApp) watchRebootNotificationsIPC(stop <-chan struct{}) {
	// Poll the agent for reboot notices every 5 seconds.
	// This uses the existing IPC channel which is authenticated and authorized.
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			a.checkRebootNotice()
		}
	}
}

// checkRebootNotice queries the agent for any pending reboot notice.
func (a *trayApp) checkRebootNotice() {
	// Use a custom IPC command to check for reboot notices.
	// For now, we use the existing system.status call and check for a reboot notice field.
	// In the future, a dedicated "tray.get_reboot_notice" command could be added.
	st, err := ipc.QuerySystemStatus(ipc.ClientOptions{
		PipeName:    ipc.DefaultUserPipePath,
		ServiceName: "RuruAgent",
		Timeout:     5 * time.Second,
	})
	if err != nil {
		return
	}
	// Check if there's a reboot notice in the status (added by agent)
	if st.RebootNotice != nil {
		title := "Reboot Required"
		if st.RebootNotice.ForceAfterMinutes > 0 {
			title = fmt.Sprintf("Reboot Required in %d Minutes", st.RebootNotice.ForceAfterMinutes)
		}
		a.showToast(title, st.RebootNotice.Message, st.RebootNotice.ForceAfterMinutes > 0, "reboot")
	}
}

func (a *trayApp) refreshStatus() {
	st, err := ipc.QuerySystemStatus(ipc.ClientOptions{
		PipeName:    ipc.DefaultUserPipePath,
		ServiceName: "RuruAgent",
		Timeout:     ipc.DefaultPipeTimeout,
	})

	var toastTitle, toastBody, toastAct string
	toastWarn := false

	a.mu.Lock()
	if err != nil {
		prevURL := a.status.ConsoleURL
		if prevURL == "" {
			prevURL = "https://localhost:9443"
		}
		a.status = ipc.SystemStatus{
			Version:       Version,
			State:         ipc.StateUnreachable,
			DefenderState: "Unknown",
			ConsoleURL:    prevURL,
		}
	} else {
		// Detect newly completed scan for Windows toast notification.
		if st.LastScan != nil && st.LastScan.ScanID != "" && st.LastScan.ScanID != a.lastNotifScanID {
			if a.lastNotifScanID != "" || st.ActiveScan == nil && a.status.ActiveScan != nil {
				if st.LastScan.ThreatsFound > 0 {
					toastTitle = "Threat blocked"
					toastBody = "Threat blocked, your IT team has been notified"
					toastWarn = false
					toastAct = "threats"
				} else {
					toastTitle = "Ruru: Scan complete"
					toastBody = fmt.Sprintf("Your %s scan finished with no threats found.", st.LastScan.ScanType)
					toastAct = "scan"
				}
			}
			a.lastNotifScanID = st.LastScan.ScanID
		}
		if len(st.Threats) > a.lastThreatCount && a.lastThreatCount >= 0 && toastTitle == "" && a.status.UpdatedAt != "" {
			toastTitle = "Threat blocked"
			toastBody = "Threat blocked, your IT team has been notified"
			toastWarn = false
			toastAct = "threats"
		}
		a.lastThreatCount = len(st.Threats)
		if shouldPromptOwnerKey(st, a.dismissedOwnerKeyReqID) {
			if st.OwnerKeyApproval.RequestID != a.lastNotifOwnerKeyReqID {
				a.lastNotifOwnerKeyReqID = st.OwnerKeyApproval.RequestID
				a.activeTab = tabOwnerKey
				a.ownerKeyFeedback = ""
				if toastTitle == "" {
					toastTitle = ownerKeyScreenTitle()
					toastBody = "Open Ruru Security to approve your organisation owner key."
					toastWarn = false
					toastAct = "owner_key"
				}
			}
		} else if st.OwnerKeyApproval == nil && a.activeTab == tabOwnerKey {
			a.activeTab = tabStatus
			a.ownerKeyFeedback = ""
		}
		if shouldPromptRemoteConsent(st, a.lastNotifRemoteSessID) {
			a.lastNotifRemoteSessID = st.RemoteDesktop.PendingConsent.SessionID
			a.activeTab = tabRemote
			a.remoteFeedback = ""
			if toastTitle == "" {
				toastTitle = remoteScreenTitle()
				toastBody = formatRemoteConsentMessage(st.RemoteDesktop.PendingConsent)
				toastWarn = false
				toastAct = "remote"
			}
		}
		if st.RemoteDesktop != nil && (st.RemoteDesktop.PendingConsent != nil || st.RemoteDesktop.ActiveSession != nil) {
			a.wakeRemoteWorker()
		}
		a.status = st
	}
	a.mu.Unlock()

	if a.hwnd != 0 {
		_, _, _ = procPostMessageW.Call(uintptr(a.hwnd), wmStatusUpdated, 0, 0)
		if toastTitle != "" {
			a.showToast(toastTitle, toastBody, toastWarn, toastAct)
		}
	}
}

func (a *trayApp) triggerQuickScan() {
	a.runTier1Action("Starting Microsoft Defender quick scan...", func(opts ipc.ClientOptions) (ipc.ScanAck, error) {
		return ipc.TriggerQuickScan(opts)
	})
}

func (a *trayApp) triggerFullScan() {
	a.runTier1Action("Starting Microsoft Defender full scan...", func(opts ipc.ClientOptions) (ipc.ScanAck, error) {
		return ipc.TriggerFullScan(opts)
	})
}

func (a *trayApp) triggerSignatureUpdate() {
	a.runTier1Action("Updating protection signatures...", func(opts ipc.ClientOptions) (ipc.ScanAck, error) {
		return ipc.TriggerSignatureUpdate(opts)
	})
}

func (a *trayApp) triggerCancelScan() {
	a.runTier1Action("Stopping scan...", func(opts ipc.ClientOptions) (ipc.ScanAck, error) {
		return ipc.CancelActiveScan(opts)
	})
}

func (a *trayApp) triggerCustomScan(path string) {
	clean, err := shield.ValidateCustomScanPath(path)
	if err != nil {
		a.setScanFeedback("Refused scan: path must be a local file, folder, or drive root.")
		return
	}
	a.runTier1Action("Starting Microsoft Defender scan of "+clean+"...", func(opts ipc.ClientOptions) (ipc.ScanAck, error) {
		return ipc.TriggerCustomScan(opts, clean)
	})
}

func (a *trayApp) setScanFeedback(msg string) {
	a.mu.Lock()
	a.scanFeedback = msg
	a.mu.Unlock()
	if a.hwnd != 0 {
		_, _, _ = procPostMessageW.Call(uintptr(a.hwnd), wmStatusUpdated, 0, 0)
	}
}

func (a *trayApp) runTier1Action(pendingMsg string, fn func(ipc.ClientOptions) (ipc.ScanAck, error)) {
	a.setScanFeedback(pendingMsg)
	safeGo("runTier1Action", func() {
		opts := ipc.ClientOptions{
			PipeName:    ipc.DefaultUserPipePath,
			ServiceName: "RuruAgent",
			Timeout:     ipc.DefaultPipeTimeout,
		}
		ack, err := fn(opts)
		if err != nil {
			a.setScanFeedback(err.Error())
		} else {
			a.setScanFeedback(ack.Message)
		}
		a.wakePoll()
	})
}

func (a *trayApp) handleUSBVolumeArrival(unitMask uint32) {
	drive := DriveLetterFromUnitMask(unitMask)
	if drive == "" {
		return
	}
	drivePtr, err := windows.UTF16PtrFromString(drive)
	if err != nil {
		return
	}
	// #nosec G103 -- passing UTF-16 drive root to Win32 GetDriveTypeW.
	dt, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(drivePtr)))
	if dt != driveRemovable {
		return
	}
	// offer Scan this drive in a toast with NO automatic action.
	a.mu.Lock()
	a.pendingUSBDrive = drive
	a.mu.Unlock()
	a.showToast(
		fmt.Sprintf("USB drive %s connected", drive),
		fmt.Sprintf("Click to scan %s with Ruru (Microsoft Defender). No automatic scan was started.", drive),
		false,
		"usb",
	)
}

func (a *trayApp) showMenu() {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer func() { _, _, _ = procDestroyMenu.Call(menu) }()

	openAppLbl, _ := windows.UTF16PtrFromString("Open Ruru")
	quickLbl, _ := windows.UTF16PtrFromString("Quick scan")
	aboutLbl, _ := windows.UTF16PtrFromString("About")
	// #nosec G103 -- passing UTF-16 menu labels to Win32 AppendMenuW.
	_, _, _ = procAppendMenuW.Call(menu, mfString, cmdIDOpenWindow, uintptr(unsafe.Pointer(openAppLbl)))
	// #nosec G103 -- passing UTF-16 menu labels to Win32 AppendMenuW.
	_, _, _ = procAppendMenuW.Call(menu, mfString, cmdIDQuickScan, uintptr(unsafe.Pointer(quickLbl)))
	// #nosec G103 -- passing UTF-16 menu labels to Win32 AppendMenuW.
	_, _, _ = procAppendMenuW.Call(menu, mfString, cmdIDAbout, uintptr(unsafe.Pointer(aboutLbl)))

	var pt point
	// #nosec G103 -- passing POINT pointer to Win32 GetCursorPos.
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(uintptr(a.hwnd))

	// #nosec G115 -- Win32 TrackPopupMenu takes signed 32-bit screen coordinates.
	cmd, _, _ := procTrackPopupMenu.Call(
		menu,
		tpmRightButton|tpmBottomAlign|tpmReturnCmd,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		uintptr(a.hwnd),
		0,
	)
	a.dispatchCommand(cmd)
}

func (a *trayApp) dispatchCommand(cmd uintptr) {
	switch cmd {
	case uintptr(cmdIDOpenWindow):
		a.showMainWindow()
	case uintptr(cmdIDTabStatus):
		a.switchTab(tabStatus)
	case uintptr(cmdIDTabScan):
		a.switchTab(tabScan)
	case uintptr(cmdIDTabThreats):
		a.switchTab(tabThreats)
	case uintptr(cmdIDTabHistory):
		a.switchTab(tabHistory)
	case uintptr(cmdIDTabTools):
		a.switchTab(tabTools)
	case uintptr(cmdIDTabSetup):
		a.switchTab(tabSetup)
	case uintptr(cmdIDTabVault):
		a.openVaultTab()
	case uintptr(cmdIDTabRemote):
		a.switchTab(tabRemote)
	case uintptr(cmdIDRemoteAccept):
		a.triggerRemoteConsent(true)
	case uintptr(cmdIDRemoteDeny):
		a.triggerRemoteConsent(false)
	case uintptr(cmdIDRemoteDisconnect):
		a.triggerRemoteDisconnect()
	case uintptr(cmdIDQuickScan):
		a.switchTab(tabScan)
		a.showMainWindow()
		a.triggerQuickScan()
	case uintptr(cmdIDFullScan):
		a.switchTab(tabScan)
		a.triggerFullScan()
	case uintptr(cmdIDUpdateSigs):
		a.switchTab(tabScan)
		a.triggerSignatureUpdate()
	case uintptr(cmdIDCancelScan):
		a.triggerCancelScan()
	case uintptr(cmdIDThreatDetail):
		a.switchTab(tabThreats)
	case uintptr(cmdIDThreatRemove):
		a.showThreatRemoveDialog()
	case uintptr(cmdIDQuarantine):
		a.showQuarantineDialog()
	case uintptr(cmdIDRestore):
		a.showRestoreDialog()
	case uintptr(cmdIDDelete):
		a.showDeleteDialog()
	case uintptr(cmdIDProcessDetail):
		a.showProcessDetailDialog()
	case uintptr(cmdIDNetworkDetail):
		a.showNetworkDetailDialog()
	case uintptr(cmdIDScheduler):
		a.showSchedulerDialog()
	case uintptr(cmdIDSubmitSample):
		a.openSubmitSampleURL()
	case uintptr(cmdIDDiskCleanup):
		a.openDiskCleanup()
	case uintptr(cmdIDSetupDetail):
		a.showSetupDetailDialog()
	case uintptr(cmdIDOwnerKeyApprove):
		a.triggerApproveOwnerKey()
	case uintptr(cmdIDOwnerKeyNotNow):
		a.dismissOwnerKeyPrompt()
	case uintptr(cmdIDVaultOpenCreate), uintptr(cmdIDVaultTypePersonal), uintptr(cmdIDVaultTypeShared),
		uintptr(cmdIDVaultSubmitCreate), uintptr(cmdIDVaultCancelCreate),
		uintptr(cmdIDVaultCopyRecovery), uintptr(cmdIDVaultRecoveryDone):
		a.handleVaultCommand(cmd)
	default:
		if cmd >= uintptr(cmdIDVaultOpenUnlock) && cmd <= uintptr(cmdIDVaultMax) {
			a.handleVaultCommand(cmd)
		}
	case uintptr(cmdIDAbout):
		a.showAboutDialog()
	}
}

func (a *trayApp) showAboutDialog() {
	if !a.aboutOpen.CompareAndSwap(false, true) {
		return
	}
	a.mu.RLock()
	st := a.status
	a.mu.RUnlock()
	safeGo("showAboutDialog", func() {
		defer a.aboutOpen.Store(false)
		textPtr, _ := windows.UTF16PtrFromString(FormatAboutText(st, time.Now().UTC()))
		titlePtr, _ := windows.UTF16PtrFromString("About Ruru")
		// #nosec G103 -- passing UTF-16 dialog strings to Win32 MessageBoxW.
		_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(textPtr)), uintptr(unsafe.Pointer(titlePtr)), mbOK|mbIconInformation)
	})
}

func (a *trayApp) handleToastClick() {
	a.mu.Lock()
	act := a.toastAction
	usbDrive := a.pendingUSBDrive
	a.toastAction = ""
	a.pendingUSBDrive = ""
	a.mu.Unlock()

	switch act {
	case "usb":
		if usbDrive != "" {
			a.switchTab(tabScan)
			a.showMainWindow()
			a.triggerCustomScan(usbDrive)
		}
	case "threats":
		a.switchTab(tabThreats)
		a.showMainWindow()
	case "owner_key":
		a.switchTab(tabOwnerKey)
		a.showMainWindow()
	default:
		a.switchTab(tabScan)
		a.showMainWindow()
	}
}

func (a *trayApp) handleThreatClick(wParam, lParam uintptr) {
	a.mu.RLock()
	tab := a.activeTab
	st := a.status
	scrollPos := a.scrollPos
	a.mu.RUnlock()

	if tab != tabThreats || len(st.Threats) == 0 {
		return
	}

	// Extract mouse coordinates.
	x := int32(lParam & 0xffff)
	y := int32((lParam >> 16) & 0xffff)

	// Adjust y for scroll position.
	y += scrollPos

	sorted := a.sortedThreats(st)

	maxShow := len(sorted)
	if maxShow > 8 {
		maxShow = 8
	}

	// Calculate threat item positions (same as paintThreatsTab).
	sidebarW := a.scale(166)
	headerH := a.scale(72)
	contentX := sidebarW + a.scale(12)
	contentW := a.winWidth - sidebarW - a.scale(24)
	cardTop := headerH + a.scale(14)

	yPos := cardTop + a.scale(36) + a.scale(36) // Title + spacing
	for i := 0; i < maxShow; i++ {
		itemTop := yPos
		itemH := a.scale(22) + a.scale(20) + a.scale(28) // line1 + path + hint
		if x >= contentX && x <= contentX+contentW && y >= itemTop && y <= itemTop+itemH {
			a.mu.Lock()
			a.detailViewOpen = true
			a.detailThreatIdx = i
			a.activeTab = tabThreatDetail
			a.mu.Unlock()
			a.switchTab(tabThreatDetail)
			return
		}
		yPos += itemH
	}
}

func (a *trayApp) handleDPIChange(wParam, lParam uintptr) {
	// wParam: LOWORD = new DPI X, HIWORD = new DPI Y
	newDPIX := uint32(wParam & 0xffff)
	newDPIY := uint32((wParam >> 16) & 0xffff)

	if newDPIX == 0 || newDPIY == 0 {
		return
	}

	a.dpiX = newDPIX
	a.dpiY = newDPIY
	a.scaleX = float32(a.dpiX) / 96.0
	a.scaleY = float32(a.dpiY) / 96.0

	// lParam points to a RECT with the suggested new window rect.
	if lParam != 0 {
		var suggestedRect rect
		// #nosec G103,G115 -- suggestedRect is a stack-allocated struct; &suggestedRect valid for Sizeof(rect) bytes. lParam from WM_DPICHANGED guaranteed by Windows to point to valid RECT. Win32 API reads only that range.
		_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&suggestedRect)), lParam, unsafe.Sizeof(suggestedRect))
		newW := suggestedRect.Right - suggestedRect.Left
		newH := suggestedRect.Bottom - suggestedRect.Top

		// Clamp to min/max.
		newW, newH = a.clampWindowSize(newW, newH)
		a.winWidth = newW
		a.winHeight = newH

		// Recreate fonts at new scale: create all new fonts first, then atomically replace.
		newUI := createSegoeFont(-int32(15*a.scaleY), 400)
		newBold := createSegoeFont(-int32(16*a.scaleY), 700)
		newTitle := createSegoeFont(-int32(22*a.scaleY), 700)
		newSmall := createSegoeFont(-int32(13*a.scaleY), 400)
		newMono := createSegoeFont(-int32(13*a.scaleY), 400)
		if newUI != 0 && newBold != 0 && newTitle != 0 && newSmall != 0 && newMono != 0 {
			for _, f := range []windows.Handle{a.fontUI, a.fontBold, a.fontTitle, a.fontSmall, a.fontMono} {
				if f != 0 {
					_, _, _ = procDeleteObject.Call(uintptr(f))
				}
			}
			a.fontUI, a.fontBold, a.fontTitle, a.fontSmall, a.fontMono = newUI, newBold, newTitle, newSmall, newMono
		}

		// Update button fonts.
		for _, b := range []windows.Handle{a.btnTabStatus, a.btnTabScan, a.btnTabThreats, a.btnTabHistory, a.btnTabTools, a.btnTabSetup, a.btnQuickScan, a.btnFullScan, a.btnUpdateSigs, a.btnCancelScan, a.btnThreatDetail, a.btnQuarantine, a.btnRestore, a.btnDelete, a.btnProcessDetail, a.btnNetworkDetail, a.btnScheduler, a.btnSubmitSample, a.btnDiskCleanup, a.btnSetupDetail} {
			if b != 0 && a.fontUI != 0 {
				const wmSetFont = 0x0030
				_, _, _ = procSendMessageW.Call(uintptr(b), wmSetFont, uintptr(a.fontUI), 1)
			}
		}

		// Resize window to suggested rect using SetWindowPos.
		// #nosec G103 -- hwnd, rect coordinates, and flags are validated Go values; SetWindowPos is the correct API for programmatic window resize.
		// #nosec G115 -- coordinates are clamped to non-negative by clampWindowSize; conversion to uintptr is safe.
		const swpNoZOrder = 0x0004
		const swpNoActivate = 0x0010
		_, _, _ = procSetWindowPos.Call(
			uintptr(a.hwnd),
			0,
			uintptr(max(0, suggestedRect.Left)),
			uintptr(max(0, suggestedRect.Top)),
			uintptr(max(0, newW)),
			uintptr(max(0, newH)),
			swpNoZOrder|swpNoActivate,
		)
	}

	// Reposition scrollbar for new DPI/size.
	a.repositionVScrollBar()
	a.updateScrollInfo()
	a.redrawWindow()
}

// handleSize handles WM_SIZE messages to reposition the scrollbar on window resize.
func (a *trayApp) handleSize(wParam, lParam uintptr) {
	// wParam: resize type (SIZE_MINIMIZED, SIZE_MAXIMIZED, SIZE_RESTORED)
	// lParam: LOWORD = new width, HIWORD = new height
	if wParam == 1 { // SIZE_MINIMIZED
		return
	}
	newW := int32(lParam & 0xffff)
	newH := int32((lParam >> 16) & 0xffff)
	if newW <= 0 || newH <= 0 {
		return
	}
	newW, newH = a.clampWindowSize(newW, newH)
	a.winWidth = newW
	a.winHeight = newH
	a.repositionVScrollBar()
	a.updateScrollInfo()
}

func trayWndProc(hwnd windows.Handle, message uint32, wParam, lParam uintptr) uintptr {
	app := globalTray
	if app != nil && app.wmTaskbarCreated != 0 && message == app.wmTaskbarCreated {
		app.addOrUpdateIcon(true)
		return 0
	}
	switch message {
	case wmEraseBkgnd:
		return 1
	case wmPaint:
		if app != nil {
			app.paintWindow(hwnd)
		}
		return 0
	case wmTrayCallback:
		ev := lParam & 0xffff
		if app != nil {
			switch ev {
			case uintptr(wmLButtonUp):
				app.showMainWindow()
			case uintptr(wmRButtonUp), uintptr(wmContextMenu):
				app.showMenu()
			case uintptr(ninBalloonUserClk):
				app.handleToastClick()
			}
		}
		return 0
	case wmLButtonDown:
		if app != nil {
			app.handleThreatClick(wParam, lParam)
		}
		return 0
	case wmStatusUpdated:
		if app != nil {
			app.addOrUpdateIcon(false)
			app.syncCancelButtonVisibility()
			app.repositionButtons()
			app.updateScrollInfo() // clamp scrollPos if content height changed
			app.redrawWindow()
		}
		return 0
	case wmDrawItem:
		if app != nil {
			if res := app.handleDrawItem(lParam); res != 0 {
				return res
			}
		}
		return 0
	case wmCommand:
		if app != nil {
			app.dispatchCommand(wParam & 0xffff)
		}
		return 0
	case wmCopyData:
		if app != nil && lParam != 0 {
			var cds copyDataStruct
			// #nosec G103 -- copying Win32 COPYDATASTRUCT from lParam into Go-owned struct.
			_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&cds)), lParam, unsafe.Sizeof(cds))
			switch cds.DwData {
			case copyDataScanPathID:
				if scanPath, ok := decodeCopyDataScanPath(cds); ok {
					app.switchTab(tabScan)
					app.showMainWindow()
					app.triggerCustomScan(scanPath)
				}
			case copyDataQuickScanID:
				app.switchTab(tabScan)
				app.showMainWindow()
				app.triggerQuickScan()
			case copyDataFullScanID:
				app.switchTab(tabScan)
				app.showMainWindow()
				app.triggerFullScan()
			}
		}
		return 1
	case wmDeviceChange:
		if app != nil && wParam == uintptr(dbtDeviceArrival) && lParam != 0 {
			var hdr devBroadcastHdr
			// #nosec G103 -- copying Win32 DEV_BROADCAST_HDR from lParam into Go-owned struct.
			_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&hdr)), lParam, unsafe.Sizeof(hdr))
			if hdr.DbchDeviceType == dbtDevTypVolume && hdr.DbchSize >= uint32(unsafe.Sizeof(devBroadcastVolume{})) {
				var vol devBroadcastVolume
				// #nosec G103 -- copying Win32 DEV_BROADCAST_VOLUME from lParam into Go-owned struct.
				_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&vol)), lParam, unsafe.Sizeof(vol))
				app.handleUSBVolumeArrival(vol.DbcvUnitMask)
			}
		}
		return 1
	case wmDPIChanged:
		if app != nil {
			app.handleDPIChange(wParam, lParam)
		}
		return 0
	case wmSize:
		if app != nil {
			app.handleSize(wParam, lParam)
		}
		return 0
	case wmVScroll:
		if app != nil {
			app.handleVScroll(wParam, lParam)
		}
		return 0
	case wmMouseWheel:
		if app != nil && app.scrollMax > 0 {
			app.handleMouseWheel(wParam)
		}
		return 0
	case wmKeyDown:
		if app != nil && app.scrollMax > 0 {
			app.handleKeyScroll(wParam)
		}
		return 0
	case wmClose:
		// Hide back to notification area like a normal antivirus tray app.
		_, _, _ = procShowWindow.Call(uintptr(hwnd), swHide)
		return 0
	case wmQueryEndSession:
		return 1
	case wmEndSession:
		_, _, _ = procDestroyWindow.Call(uintptr(hwnd))
		return 0
	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}
	r1, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(message), wParam, lParam)
	return r1
}

// maybeShowFirstRunToast shows a one-time onboarding toast on first tray start
// gated by %LOCALAPPDATA%\Ruru\first-run.flag.
func (a *trayApp) maybeShowFirstRunToast() {
	base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil || base == "" {
		return
	}
	dir := filepath.Join(filepath.Clean(base), "Ruru")
	// #nosec G301,G703 -- dir is derived strictly from SHGetKnownFolderPath(FOLDERID_LocalAppData).
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }()
	if _, err := root.Stat("first-run.flag"); err == nil {
		return
	}
	f, err := root.OpenFile("first-run.flag", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(time.Now().UTC().Format(time.RFC3339) + "\n")
	_ = f.Close()
	a.showToast("Ruru Security", "Ruru is running. Pin the owl from the ^ menu to keep it visible.", false, "status")
}

// logTrayError writes only to the signed-in user's own %LOCALAPPDATA%\Ruru\tray.log (capped),
// resolved via SHGetKnownFolderPath (FOLDERID_LocalAppData) rather than environment variables.
func logTrayError(format string, args ...any) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil || base == "" {
		return
	}
	dir := filepath.Join(filepath.Clean(base), "Ruru")
	// #nosec G301,G703 -- dir is derived strictly from SHGetKnownFolderPath(FOLDERID_LocalAppData).
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }()
	if info, err := root.Stat("tray.log"); err == nil && info.Size() > maxTrayLogBytes {
		_ = root.Remove("tray.log")
	}
	f, err := root.OpenFile("tray.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = fmt.Fprintf(f, "%s %s\n", time.Now().UTC().Format(time.RFC3339), fmt.Sprintf(format, args...))
}

// showTaskDialog displays a native Windows TaskDialog using TaskDialogIndirect.
// It runs on a locked OS thread to satisfy TaskDialogIndirect threading requirements.
// parent is the parent window handle (can be 0), title, mainInstruction, content are UTF-16 strings.
// buttons is a slice of (buttonID, buttonText) pairs. commonButtons uses TDCBF_* flags.
// icon is one of TD_*_ICON constants. flags uses TDF_* constants.
// Returns the pressed button ID, or 0 if cancelled/error.
func (a *trayApp) showTaskDialog(parent windows.Handle, title, mainInstruction, content string, buttons []struct {
	ID   int32
	Text string
}, commonButtons uint32, icon uintptr, flags uint32) int32 {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if a.hwnd == 0 && parent == 0 {
		return 0
	}
	hwnd := a.hwnd
	if parent != 0 && isWindowValid(parent) {
		hwnd = parent
	}

	titlePtr, _ := windows.UTF16PtrFromString(title)
	mainPtr, _ := windows.UTF16PtrFromString(mainInstruction)
	contentPtr, _ := windows.UTF16PtrFromString(content)

	btns := make([]taskDialogButton, len(buttons))
	for i, b := range buttons {
		t, _ := windows.UTF16PtrFromString(b.Text)
		btns[i] = taskDialogButton{ButtonID: b.ID, ButtonText: t}
	}
	packedBtns := packTaskDialogButtons(btns)
	var btnPtr *byte
	if len(packedBtns) > 0 {
		btnPtr = &packedBtns[0]
	}

	// Build a 1-byte packed TASKDIALOGCONFIG byte buffer matching the Windows layout exactly.
	// Field offsets (from commctrl.h with #pragma pack(1)):
	// 0:  cbSize (UINT32)
	// 4:  hwndParent (HANDLE, 8 bytes on x64)
	// 12: hInstance (HANDLE, 8 bytes on x64)
	// 20: dwFlags (UINT32)
	// 24: dwCommonButtons (UINT32)
	// 28: pszWindowTitle (PCWSTR, 8 bytes)
	// 36: hMainIcon/pszMainIcon (union, 8 bytes)
	// 44: pszMainInstruction (PCWSTR, 8 bytes)
	// 52: pszContent (PCWSTR, 8 bytes)
	// 60: cButtons (UINT32)
	// 64: pButtons (const TASKDIALOG_BUTTON*, 8 bytes)
	// 72: nDefaultButton (INT32)
	// 76: cRadioButtons (UINT32)
	// 80: pRadioButtons (const TASKDIALOG_BUTTON*, 8 bytes)
	// 88: nDefaultRadioButton (INT32)
	// 92: pszVerificationText (PCWSTR, 8 bytes)
	// 100: pszExpandedInformation (PCWSTR, 8 bytes)
	// 108: pszExpandedControlText (PCWSTR, 8 bytes)
	// 116: pszCollapsedControlText (PCWSTR, 8 bytes)
	// 124: hFooterIcon/pszFooterIcon (union, 8 bytes)
	// 132: pszFooterText (PCWSTR, 8 bytes)
	// 140: pfCallback (PFTASKDIALOGCALLBACK, 8 bytes)
	// 148: lpCallbackData (LONG_PTR, 8 bytes)
	// 156: cxWidth (UINT32)
	// Total size: 160 bytes on x64

	var buf [160]byte
	// cbSize
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for uint32 field.
	*(*uint32)(unsafe.Pointer(&buf[0])) = uint32(len(buf))
	// hwndParent
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for HWND field.
	*(*uintptr)(unsafe.Pointer(&buf[4])) = uintptr(hwnd)
	// hInstance
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for HINSTANCE field.
	*(*uintptr)(unsafe.Pointer(&buf[12])) = uintptr(a.hInst)
	// dwFlags
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for uint32 field.
	*(*uint32)(unsafe.Pointer(&buf[20])) = flags
	// dwCommonButtons
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for uint32 field.
	*(*uint32)(unsafe.Pointer(&buf[24])) = commonButtons
	// pszWindowTitle
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for PCWSTR field.
	*(*uintptr)(unsafe.Pointer(&buf[28])) = uintptr(unsafe.Pointer(titlePtr))
	// hMainIcon (union)
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for union field.
	*(*uintptr)(unsafe.Pointer(&buf[36])) = icon
	// pszMainInstruction
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for PCWSTR field.
	*(*uintptr)(unsafe.Pointer(&buf[44])) = uintptr(unsafe.Pointer(mainPtr))
	// pszContent
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for PCWSTR field.
	*(*uintptr)(unsafe.Pointer(&buf[52])) = uintptr(unsafe.Pointer(contentPtr))
	// cButtons - button count is bounded by Windows Task Dialog limits (max 10 command links)
	btnCount := len(btns)
	if btnCount > 10 {
		btnCount = 10
	}
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for uint32 field.
	*(*uint32)(unsafe.Pointer(&buf[60])) = uint32(btnCount)
	// pButtons
	if btnPtr != nil {
		// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for pointer field.
		*(*uintptr)(unsafe.Pointer(&buf[64])) = uintptr(unsafe.Pointer(btnPtr))
	}
	// nDefaultButton (0 = no default)
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for int32 field.
	*(*int32)(unsafe.Pointer(&buf[72])) = 0
	// cRadioButtons
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for uint32 field.
	*(*uint32)(unsafe.Pointer(&buf[76])) = 0
	// pRadioButtons
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for pointer field.
	*(*uintptr)(unsafe.Pointer(&buf[80])) = 0
	// nDefaultRadioButton (0 = no default)
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for int32 field.
	*(*int32)(unsafe.Pointer(&buf[88])) = 0
	// pszVerificationText
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for PCWSTR field.
	*(*uintptr)(unsafe.Pointer(&buf[92])) = 0
	// pszExpandedInformation
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for PCWSTR field.
	*(*uintptr)(unsafe.Pointer(&buf[100])) = 0
	// pszExpandedControlText
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for PCWSTR field.
	*(*uintptr)(unsafe.Pointer(&buf[108])) = 0
	// pszCollapsedControlText
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for PCWSTR field.
	*(*uintptr)(unsafe.Pointer(&buf[116])) = 0
	// hFooterIcon (union)
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for union field.
	*(*uintptr)(unsafe.Pointer(&buf[124])) = 0
	// pszFooterText
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for PCWSTR field.
	*(*uintptr)(unsafe.Pointer(&buf[132])) = 0
	// pfCallback (0 = no callback)
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for function pointer field.
	*(*uintptr)(unsafe.Pointer(&buf[140])) = 0
	// lpCallbackData
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for LONG_PTR field.
	*(*uintptr)(unsafe.Pointer(&buf[148])) = 0
	// cxWidth
	// #nosec G103 -- Windows API struct packing requires unsafe.Pointer for uint32 field.
	*(*uint32)(unsafe.Pointer(&buf[156])) = 0

	var result int32
	// #nosec G103 -- Windows API syscall requires unsafe.Pointer for struct and output parameters.
	r1, _, _ := procTaskDialogIndirect.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&result)),
		0, 0,
	)
	// Keep all Go pointers alive until after the syscall returns.
	// This prevents the GC from freeing the UTF-16 strings and button slice during the call.
	runtime.KeepAlive(titlePtr)
	runtime.KeepAlive(mainPtr)
	runtime.KeepAlive(contentPtr)
	runtime.KeepAlive(packedBtns)
	runtime.KeepAlive(btns)
	if r1 != 0 {
		logTrayError("showTaskDialog(%q) failed: TaskDialogIndirect returned %d", title, r1)
		return 0
	}
	return result
}

// showQuarantineDialog shows the quarantine management dialog.
func (a *trayApp) showQuarantineDialog() {
	safeGo("showQuarantineDialog", func() {
		btn := a.showTaskDialog(
			a.hwnd,
			"Ruru Security - Quarantine",
			"Quarantined items",
			"View and manage items quarantined by Microsoft Defender.\n\nRestore with confirmation or delete permanently.\n\nNote: Quarantine actions require IT admin approval on managed devices.",
			[]struct {
				ID   int32
				Text string
			}{
				{1, "View quarantined items"},
				{2, "Restore selected"},
				{3, "Delete selected"},
			},
			tdcbfCancelButton|tdcbfCloseButton,
			tdShieldIcon,
			tdfUseCommandLinks|tdfAllowDialogCancellation|tdfPositionRelativeWindow,
		)
		switch btn {
		case 1:
			a.showTaskDialog(
				a.hwnd,
				"Ruru Security - Quarantine",
				"View quarantined items",
				"This feature is not available in this version.\n\nQuarantine item listing requires IPC integration with the agent service.",
				nil,
				tdcbfCloseButton,
				tdInformationIcon,
				tdfAllowDialogCancellation|tdfPositionRelativeWindow,
			)
		case 2:
			a.showRestoreDialog()
		case 3:
			a.showDeleteDialog()
		}
	})
}

// showRestoreDialog shows the restore confirmation dialog.
func (a *trayApp) showRestoreDialog() {
	safeGo("showRestoreDialog", func() {
		a.showTaskDialog(
			a.hwnd,
			"Ruru Security - Restore",
			"Restore quarantined item",
			"Restoring a quarantined item will return it to its original location.\n\nThis action cannot be undone automatically. The item may be detected again by Microsoft Defender.\n\nDo you want to proceed?",
			nil,
			tdcbfYesButton|tdcbfNoButton,
			tdWarningIcon,
			tdfAllowDialogCancellation|tdfPositionRelativeWindow,
		)
		// Result: 6 = Yes, 7 = No
	})
}

// showDeleteDialog shows the delete confirmation dialog.
func (a *trayApp) showDeleteDialog() {
	safeGo("showDeleteDialog", func() {
		a.showTaskDialog(
			a.hwnd,
			"Ruru Security - Delete",
			"Delete quarantined item permanently",
			"Deleting a quarantined item removes it permanently from your device.\n\nThis action cannot be undone. The item will not be recoverable.\n\nAre you sure you want to delete this item?",
			nil,
			tdcbfYesButton|tdcbfNoButton,
			tdErrorIcon,
			tdfAllowDialogCancellation|tdfPositionRelativeWindow,
		)
		// Result: 6 = Yes, 7 = No
	})
}

// showProcessDetailDialog shows the running processes dialog.
func (a *trayApp) showProcessDetailDialog() {
	safeGo("showProcessDetailDialog", func() {
		a.showTaskDialog(
			a.hwnd,
			"Ruru Security - Running Processes",
			"Running processes with signer and reputation",
			"This feature is not available in this version.\n\nProcess listing requires IPC integration with the agent service.",
			nil,
			tdcbfCloseButton,
			tdInformationIcon,
			tdfAllowDialogCancellation|tdfPositionRelativeWindow,
		)
	})
}

// showNetworkDetailDialog shows the network connections dialog.
func (a *trayApp) showNetworkDetailDialog() {
	safeGo("showNetworkDetailDialog", func() {
		a.showTaskDialog(
			a.hwnd,
			"Ruru Security - Network Connections",
			"Active network connections per process",
			"This feature is not available in this version.\n\nNetwork connection listing requires IPC integration with the agent service.",
			nil,
			tdcbfCloseButton,
			tdInformationIcon,
			tdfAllowDialogCancellation|tdfPositionRelativeWindow,
		)
	})
}

// showSchedulerDialog shows the scheduler dialog.
func (a *trayApp) showSchedulerDialog() {
	safeGo("showSchedulerDialog", func() {
		a.showTaskDialog(
			a.hwnd,
			"Ruru Security - Scheduler",
			"Scan and update schedules",
			"This feature is not available in this version.\n\nSchedule management requires IPC integration with the agent service.",
			nil,
			tdcbfCloseButton,
			tdInformationIcon,
			tdfAllowDialogCancellation|tdfPositionRelativeWindow,
		)
	})
}

// openSubmitSampleURL opens the Microsoft sample submission page in the default browser
// and shows a short status text so the click is never silent.
func (a *trayApp) openSubmitSampleURL() {
	safeGo("openSubmitSampleURL", func() {
		urlPtr, _ := windows.UTF16PtrFromString("https://www.microsoft.com/en-us/wdsi/filesubmission")
		verbPtr, _ := windows.UTF16PtrFromString("open")
		// #nosec G103 -- ShellExecuteW is the documented way to open a URL in the default browser.
		_, _, _ = modShell32.NewProc("ShellExecuteW").Call(
			0,
			uintptr(unsafe.Pointer(verbPtr)),
			uintptr(unsafe.Pointer(urlPtr)),
			0, 0, swShowNormal,
		)
		a.showToast("Sample page opened", "The Microsoft sample submission page opened in your default browser.", false, "")
	})
}

// openDiskCleanup opens Windows Storage Sense settings.
func (a *trayApp) openDiskCleanup() {
	safeGo("openDiskCleanup", func() {
		urlPtr, _ := windows.UTF16PtrFromString("ms-settings:storagesense")
		verbPtr, _ := windows.UTF16PtrFromString("open")
		// #nosec G103 -- ShellExecuteW opens the Windows Settings page for Storage Sense.
		_, _, _ = modShell32.NewProc("ShellExecuteW").Call(
			0,
			uintptr(unsafe.Pointer(verbPtr)),
			uintptr(unsafe.Pointer(urlPtr)),
			0, 0, swShowNormal,
		)
	})
}

// showSetupDetailDialog shows the setup detail dialog.
// TaskDialogIndirect failures are logged by showTaskDialog via logTrayError.
func (a *trayApp) showSetupDetailDialog() {
	safeGo("showSetupDetailDialog", func() {
		a.showTaskDialog(
			a.hwnd,
			"Ruru Security - Setup",
			"Protection settings",
			"This feature is not available in this version.\n\nSettings management requires IPC integration with the agent service.",
			[]struct {
				ID   int32
				Text string
			}{
				{1, "Open Windows Security"},
				{2, "Open Ruru Console"},
			},
			tdcbfCloseButton,
			tdShieldIcon,
			tdfUseCommandLinks|tdfAllowDialogCancellation|tdfPositionRelativeWindow,
		)
	})
}

// showThreatRemoveDialog shows an honest message that threat removal is handled by
// Microsoft Defender, and displays the current state from the detection record.
func (a *trayApp) showThreatRemoveDialog() {
	a.mu.RLock()
	st := a.status
	idx := a.detailThreatIdx
	a.mu.RUnlock()

	sorted := a.sortedThreats(st)
	if idx < 0 || idx >= len(sorted) {
		return
	}
	d := sorted[idx]

	actionSentence := FormatThreatActionSentence(d.ActionTaken)
	content := fmt.Sprintf("Threat: %s\n\nFile: %s\n\nCurrent state: %s\n\nRemoval is performed automatically by Microsoft Defender.\nRuru cannot trigger removal directly.\n\nOpen Windows Security to review Defender actions.", d.ThreatName, d.ResourcePath, actionSentence)

	safeGo("showThreatRemoveDialog", func() {
		a.showTaskDialog(
			a.hwnd,
			"Ruru Security - Threat Removal",
			"Threat removal status",
			content,
			nil,
			tdcbfCloseButton,
			tdInformationIcon,
			tdfAllowDialogCancellation|tdfPositionRelativeWindow,
		)
	})
}
