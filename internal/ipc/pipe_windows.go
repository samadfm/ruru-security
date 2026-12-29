//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/ruru-security/ruru/internal/guard"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	pipeAccessDuplex         = 0x00000003
	fileFlagFirstPipeInst    = 0x00080000
	fileFlagOverlapped       = 0x40000000
	pipeTypeMessage          = 0x00000004
	pipeReadmodeMessage      = 0x00000002
	pipeWait                 = 0x00000000
	pipeRejectRemoteClients  = 0x00000008
	securitySQOSPresent      = 0x00100000
	securityIdentification   = 0x00010000
	securityImpersonation    = 0x00020000
	fileReadData             = 0x00000001
	fileReadAttributes       = 0x00000080
	fileFlagBackupSemantics  = 0x02000000
	fileFlagOpenReparsePoint = 0x00200000
	fileWriteData            = 0x00000002
	fileWriteAttributes      = 0x00000100
	fileGenericRead          = 0x00120089
	userPipeClientAccessMask = fileGenericRead | fileWriteData | fileWriteAttributes // 0x0012018b

	errPipeConnected   windows.Errno = 535
	errNoData          windows.Errno = 232
	errBrokenPipe      windows.Errno = 109
	errMoreData        windows.Errno = 234
	errIOPending       windows.Errno = 997
	errPipeBusy        windows.Errno = 231
	errOperationAbort  windows.Errno = 995
	waitObject0        uint32        = 0
	waitTimeout        uint32        = 0x00000102
	defaultPipeBufSize uint32        = 65536

	tokenQuery              = 0x0008
	tokenElevation          = 20
	tokenUser               = 1
	tokenIsRestricted       = 0x00000008
	securityMaxSidSize      = 68
	tokenStatistics         = 10
	tokenIntegrityLevel     = 25
	processQueryLimitedInfo = 0x1000

	// WTS session change notifications
	wtsRegisterCurrentSession = 0x00000001
	wtsEventNone              = 0x00000000
	wtsEventCreate            = 0x00000001
	wtsEventDelete            = 0x00000002
	wtsEventRename            = 0x00000003
	wtsEventConnect           = 0x00000004
	wtsEventDisconnect        = 0x00000005
	wtsEventLogon             = 0x00000006
	wtsEventLogoff            = 0x00000007
	wtsEventLicense           = 0x00000008
	wtsEventRemoteConnect     = 0x00000009
	wtsEventRemoteDisconnect  = 0x0000000A

	wmWtsSessionChange = 0x02B1
	noConsoleSession   = 0xFFFFFFFF
)

var (
	modKernel32                     = windows.NewLazySystemDLL("kernel32.dll")
	procCreateNamedPipeW            = modKernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe            = modKernel32.NewProc("ConnectNamedPipe")
	procDisconnectNamedPipe         = modKernel32.NewProc("DisconnectNamedPipe")
	procSetNamedPipeHandleState     = modKernel32.NewProc("SetNamedPipeHandleState")
	procGetNamedPipeServerPID       = modKernel32.NewProc("GetNamedPipeServerProcessId")
	procWaitNamedPipeW              = modKernel32.NewProc("WaitNamedPipeW")
	procCancelIoEx                  = modKernel32.NewProc("CancelIoEx")
	procFlushFileBuffers            = modKernel32.NewProc("FlushFileBuffers")
	procGetOverlappedResult         = modKernel32.NewProc("GetOverlappedResult")
	procWaitForMultipleObjects      = modKernel32.NewProc("WaitForMultipleObjects")
	procOpenProcess                 = modKernel32.NewProc("OpenProcess")
	procCloseHandle                 = modKernel32.NewProc("CloseHandle")
	procQueryFullProcessImageNameW  = modKernel32.NewProc("QueryFullProcessImageNameW")
	modAdvapi32                     = windows.NewLazyDLL("advapi32.dll")
	procImpersonateNamedPipeClnt    = modAdvapi32.NewProc("ImpersonateNamedPipeClient")
	procRevertToSelf                = modAdvapi32.NewProc("RevertToSelf")
	procOpenProcessToken            = modAdvapi32.NewProc("OpenProcessToken")
	procGetTokenInformation         = modAdvapi32.NewProc("GetTokenInformation")
	procGetNamedPipeClientProcessId = modKernel32.NewProc("GetNamedPipeClientProcessId")
	modWtsapi32                     = windows.NewLazyDLL("wtsapi32.dll")
	procWTSRegisterSessionNotif     = modWtsapi32.NewProc("WTSRegisterSessionNotification")
	procWTSUnRegisterSessionNotif   = modWtsapi32.NewProc("WTSUnRegisterSessionNotification")
	procWTSGetActiveConsoleSession  = modKernel32.NewProc("WTSGetActiveConsoleSessionId")
	procWTSQueryUserToken           = modWtsapi32.NewProc("WTSQueryUserToken")
)

// sessionNotifyMap maps session notification window handles to their Tier0PipeServer instances.
// This allows the global window procedure to find the correct server instance.
var (
	sessionNotifyMu  sync.Mutex
	sessionNotifyMap = make(map[windows.Handle]*Tier0PipeServer)
)

// buildPipeSDDL creates a security descriptor string that grants full access to
// SYSTEM and read/write access to the active console session user (via their logon SID).
// Falls back to Authenticated Users if no console session is available.
// Network access is explicitly denied by not granting any network SIDs.
// Returns the SDDL string and the logon SID used (empty string if fallback to AU).
func buildPipeSDDL() (string, string, error) {
	// Start with SYSTEM full control
	sddl := "D:P(A;;GA;;;SY)"

	// Try to get the active console session user's logon SID
	activeSess, _, _ := procWTSGetActiveConsoleSession.Call()
	if activeSess != 0 && uint64(activeSess&0xFFFFFFFF) != noConsoleSession {
		var userToken windows.Handle
		// #nosec G103 -- Windows API interop requires unsafe.Pointer for output parameter.
		r1, _, _ := procWTSQueryUserToken.Call(activeSess, uintptr(unsafe.Pointer(&userToken)))
		if r1 != 0 && userToken != 0 {
			defer procCloseHandle.Call(uintptr(userToken))

			// Get the token user SID using windows.Token.GetTokenUser which properly allocates buffer
			tok := windows.Token(userToken)
			tu, err := tok.GetTokenUser()
			if err == nil && tu != nil && tu.User.Sid != nil {
				logonSID := tu.User.Sid.String()
				// Grant FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES (0x0012018b)
				sddl += "(A;;0x0012018b;;;" + logonSID + ")"
				return sddl, logonSID, nil
			}
		}
	}

	// Fallback: Authenticated Users with the same restricted access
	sddl += "(A;;0x0012018b;;;AU)"
	return sddl, "", nil
}

// sessionNotifyWndProc handles WM_WTSSESSION_CHANGE messages to refresh the
// active console session logon SID when the session changes.
func sessionNotifyWndProc(hwnd windows.Handle, msg uint32, wParam, lParam uintptr) uintptr {
	if msg == wmWtsSessionChange {
		if wParam == wtsEventLogon || wParam == wtsEventLogoff || wParam == wtsEventConnect || wParam == wtsEventDisconnect {
			// Session changed - refresh the logon SID for this server instance.
			sessionNotifyMu.Lock()
			s := sessionNotifyMap[hwnd]
			sessionNotifyMu.Unlock()
			if s != nil {
				_, newLogonSID, err := buildPipeSDDL()
				if err == nil {
					s.currentLogonSID = newLogonSID
					log.Printf("pipe: session change event %d received, logon SID refreshed to %s", wParam, newLogonSID)
				} else {
					log.Printf("pipe: session change event %d received, failed to refresh logon SID: %v", wParam, err)
				}
			}
		}
	}
	modUser32 := windows.NewLazySystemDLL("user32.dll")
	procDefWindowProcW := modUser32.NewProc("DefWindowProcW")
	// #nosec G103 -- passing message parameters to DefWindowProcW.
	r1, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(msg), wParam, lParam)
	return r1
}

// createSessionNotifyWindow creates a hidden window to receive WTS session change notifications.
func createSessionNotifyWindow() (windows.Handle, error) {
	modUser32 := windows.NewLazySystemDLL("user32.dll")
	procRegisterClassExW := modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW := modUser32.NewProc("CreateWindowExW")
	procGetModuleHandleEx := modKernel32.NewProc("GetModuleHandleExW")

	var hInst windows.Handle
	// #nosec G103 -- Windows API interop requires unsafe.Pointer for output parameter.
	r1, _, err := procGetModuleHandleEx.Call(0, 0, uintptr(unsafe.Pointer(&hInst)))
	if r1 == 0 {
		return 0, err
	}

	className, _ := windows.UTF16PtrFromString("RuruPipeSessionNotify")
	wc := struct {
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
	}{
		Size: uint32(unsafe.Sizeof(struct {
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
		}{})),
		WndProc:   syscall.NewCallback(sessionNotifyWndProc),
		Instance:  hInst,
		ClassName: className,
	}
	// #nosec G103 -- passing WNDCLASSEXW struct pointer to Win32 RegisterClassExW.
	r1, _, callErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	if r1 == 0 {
		// ERROR_CLASS_ALREADY_EXISTS = 1410 (0x582) - class already registered, which is fine.
		if errno, ok := callErr.(syscall.Errno); ok && errno == 1410 {
			// Class already exists, continue.
		} else {
			return 0, callErr
		}
	}

	hwnd, _, err := procCreateWindowExW.Call(
		0,
		// #nosec G103 -- Windows API interop requires unsafe.Pointer for string parameter.
		uintptr(unsafe.Pointer(className)),
		0,
		0,
		0, 0, 0, 0,
		0, 0, uintptr(hInst), 0,
	)
	if hwnd == 0 {
		return 0, err
	}

	// Register for session change notifications
	r1, _, _ = procWTSRegisterSessionNotif.Call(uintptr(hwnd), wtsRegisterCurrentSession)
	if r1 == 0 {
		modUser32 := windows.NewLazySystemDLL("user32.dll")
		_, _, _ = modUser32.NewProc("DestroyWindow").Call(uintptr(hwnd))
		return 0, err
	}

	return windows.Handle(hwnd), nil
}

// destroySessionNotifyWindow unregisters and destroys the session notification window.
func destroySessionNotifyWindow(hwnd windows.Handle) {
	if hwnd != 0 {
		modUser32 := windows.NewLazySystemDLL("user32.dll")
		_, _, _ = procWTSUnRegisterSessionNotif.Call(uintptr(hwnd))
		_, _, _ = modUser32.NewProc("DestroyWindow").Call(uintptr(hwnd))
	}
}

// Tier0PipeServer serves strictly read-only Tier 0 IPC requests over a hardened
// Windows named pipe with explicit SDDL ACLs, message framing, size limits, and
// per-connection timeouts (docs/IPC.md).
type Tier0PipeServer struct {
	PipeName       string
	SDDL           string
	Timeout        time.Duration
	MaxRequestSize int
	Dispatcher     *Tier0Dispatcher

	mu        sync.Mutex
	stopEvent windows.Handle
	stopped   bool
	wg        sync.WaitGroup

	// Connection rate limiting (tokens per second per client PID).
	connRateLimiter *connRateLimiter

	// Optional: expected user SID for client token verification.
	// If set, the connected client's user SID must match this value.
	// If empty, user SID verification is skipped (only elevation/integrity checks apply).
	ExpectedUserSID string

	// Tray executable path for client process image verification.
	// If set, the connected client's executable path must match this value.
	// If empty, executable path verification is skipped.
	TrayExecutablePath string

	// Session change notification window handle.
	sessionNotifyHwnd windows.Handle

	// Current active console session logon SID for SDDL refresh.
	currentLogonSID string

	// Test-only: disable client token verification (for CI where token checks may fail).
	DisableTokenVerify bool
	// Test-only: disable connection rate limiting.
	DisableRateLimit bool
}

type connRateLimiter struct {
	mu         sync.Mutex
	limiters   map[uint32]*tokenBucket
	rate       float64 // tokens per second
	burst      int
	cleanupTTL time.Duration
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

type tokenBucket struct {
	tokens     float64
	lastRefill time.Time
	lastAccess time.Time
}

// newConnRateLimiter creates a connection rate limiter.
// It starts a background cleanup goroutine that removes stale limiters.
// Call Stop() on shutdown to stop the cleanup goroutine and avoid leaking it.
func newConnRateLimiter(rate float64, burst int) *connRateLimiter {
	crl := &connRateLimiter{
		limiters:   make(map[uint32]*tokenBucket),
		rate:       rate,
		burst:      burst,
		cleanupTTL: 5 * time.Minute,
		stopCh:     make(chan struct{}),
	}
	crl.wg.Add(1)
	go crl.cleanupLoop()
	return crl
}

func (crl *connRateLimiter) allow(pid uint32) bool {
	crl.mu.Lock()
	defer crl.mu.Unlock()

	now := time.Now()
	tb, ok := crl.limiters[pid]
	if !ok {
		tb = &tokenBucket{
			tokens:     float64(crl.burst),
			lastRefill: now,
			lastAccess: now,
		}
		crl.limiters[pid] = tb
	}

	elapsed := now.Sub(tb.lastRefill).Seconds()
	tb.tokens += elapsed * crl.rate
	if tb.tokens > float64(crl.burst) {
		tb.tokens = float64(crl.burst)
	}
	tb.lastRefill = now
	tb.lastAccess = now

	if tb.tokens >= 1.0 {
		tb.tokens--
		return true
	}
	return false
}

func (crl *connRateLimiter) cleanupLoop() {
	defer crl.wg.Done()
	ticker := time.NewTicker(crl.cleanupTTL)
	defer ticker.Stop()

	for {
		select {
		case <-crl.stopCh:
			return
		case <-ticker.C:
			crl.cleanupOld()
		}
	}
}

func (crl *connRateLimiter) cleanupOld() {
	crl.mu.Lock()
	defer crl.mu.Unlock()

	now := time.Now()
	for pid, tb := range crl.limiters {
		if now.Sub(tb.lastAccess) > crl.cleanupTTL {
			delete(crl.limiters, pid)
		}
	}
}

func (crl *connRateLimiter) Stop() {
	select {
	case <-crl.stopCh:
		// Already stopped
	default:
		close(crl.stopCh)
	}
	crl.wg.Wait()
}

// Start creates the listening pipe with FILE_FLAG_FIRST_PIPE_INSTANCE and an
// explicit security descriptor allowing only SYSTEM and the active console
// session user (falling back to Authenticated Users). The pipe is created once
// and kept for the lifetime of the server; it is never closed and recreated.
func (s *Tier0PipeServer) Start(ctx context.Context) error {
	pipeName := s.PipeName
	if pipeName == "" {
		pipeName = DefaultUserPipePath
	}

	// Build SDDL with active console session user's logon SID.
	// If caller provided an explicit SDDL, use it (for tests).
	var sddl string
	var logonSID string
	if s.SDDL != "" {
		sddl = s.SDDL
	} else {
		var err error
		sddl, logonSID, err = buildPipeSDDL()
		if err != nil {
			return fmt.Errorf("ipc: build pipe SDDL: %w", err)
		}
		s.currentLogonSID = logonSID
	}

	timeout := s.Timeout
	if timeout <= 0 {
		timeout = DefaultPipeTimeout
	}
	if s.Dispatcher == nil {
		return errors.New("ipc: Tier0PipeServer requires a Dispatcher")
	}

	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("ipc: parse pipe SDDL: %w", err)
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}

	// Create session notification window to refresh logon SID on session changes.
	notifyHwnd, err := createSessionNotifyWindow()
	if err != nil {
		return fmt.Errorf("ipc: create session notify window: %w", err)
	}
	s.sessionNotifyHwnd = notifyHwnd

	// Register this server instance with the session notification window.
	sessionNotifyMu.Lock()
	sessionNotifyMap[notifyHwnd] = s
	sessionNotifyMu.Unlock()

	stopEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		destroySessionNotifyWindow(notifyHwnd)
		sessionNotifyMu.Lock()
		delete(sessionNotifyMap, notifyHwnd)
		sessionNotifyMu.Unlock()
		return fmt.Errorf("ipc: create stop event: %w", err)
	}

	// Create the listening pipe with FILE_FLAG_FIRST_PIPE_INSTANCE.
	// This call fails with ERROR_ACCESS_DENIED if another process already owns the pipe name.
	firstHandle, err := createNamedPipe(pipeName, sa, true)
	if err != nil {
		_ = windows.CloseHandle(stopEv)
		destroySessionNotifyWindow(notifyHwnd)
		return fmt.Errorf("ipc: create pipe instance %s: %w", pipeName, err)
	}

	// Pre-create up to MaxPipeInstances server handles up front so there is never
	// a window with 0 listening instances between client requests. When running as
	// SYSTEM (or an owner granted GA), all 8 instances open; under a restricted
	// non-SYSTEM test token with the SDDL, the kernel blocks extra instances.
	handles := []windows.Handle{firstHandle}
	for i := 1; i < MaxPipeInstances; i++ {
		h, cErr := createNamedPipe(pipeName, sa, false)
		if cErr != nil {
			break
		}
		handles = append(handles, h)
	}

	s.mu.Lock()
	s.stopEvent = stopEv
	s.stopped = false
	s.mu.Unlock()

	// Initialize connection rate limiter: 10 connections/second burst, 2 sustained.
	s.connRateLimiter = newConnRateLimiter(2.0, 10)

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		<-ctx.Done()
		s.signalStop()
	}()

	var workers sync.WaitGroup
	for _, pipeH := range handles {
		workers.Add(1)
		s.wg.Add(1)
		go func(h windows.Handle) {
			defer workers.Done()
			defer s.wg.Done()
			defer func() { _ = windows.CloseHandle(h) }()
			for {
				if ctx.Err() != nil || s.isStopped() {
					return
				}
				connected, err := waitConnectNamedPipe(h, stopEv)
				if err != nil || !connected {
					if ctx.Err() != nil || s.isStopped() {
						return
					}
					_ = disconnectPipe(h)
					continue
				}
				s.serveConnection(h, timeout)
				_ = disconnectPipe(h)
			}
		}(pipeH)
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		workers.Wait()
		s.mu.Lock()
		ev := s.stopEvent
		s.stopEvent = 0
		s.stopped = true
		s.mu.Unlock()
		if ev != 0 {
			_ = windows.CloseHandle(ev)
		}
	}()

	return nil
}

func (s *Tier0PipeServer) signalStop() {
	s.mu.Lock()
	s.stopped = true
	ev := s.stopEvent
	s.mu.Unlock()
	if ev != 0 {
		_ = windows.SetEvent(ev)
	}
}

func (s *Tier0PipeServer) isStopped() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopped
}

// Close signals the pipe server to stop accepting connections and waits for
// active handlers to finish cleanly.
func (s *Tier0PipeServer) Close() {
	s.signalStop()
	if s.connRateLimiter != nil {
		s.connRateLimiter.Stop()
	}
	if s.sessionNotifyHwnd != 0 {
		sessionNotifyMu.Lock()
		delete(sessionNotifyMap, s.sessionNotifyHwnd)
		sessionNotifyMu.Unlock()
		destroySessionNotifyWindow(s.sessionNotifyHwnd)
		s.sessionNotifyHwnd = 0
	}
	s.wg.Wait()
}

func (s *Tier0PipeServer) serveConnection(h windows.Handle, timeout time.Duration) {
	// Get client PID for rate limiting.
	clientPID, err := getNamedPipeClientPID(h)
	if err != nil || clientPID == 0 {
		return
	}

	// Connection rate limiting per client PID (prevents connection flood DoS).
	if !s.DisableRateLimit && s.connRateLimiter != nil && !s.connRateLimiter.allow(clientPID) {
		return
	}

	// Verify client token on every connection (defense against pipe squatting and elevation).
	if !s.DisableTokenVerify {
		if err := verifyPipeClientToken(h, s.ExpectedUserSID, s.TrayExecutablePath); err != nil {
			log.Printf("pipe client rejected: PID %d: %v", clientPID, err)
			return
		}
	}

	maxReq := s.MaxRequestSize
	if maxReq <= 0 || maxReq > MaxMessageSize {
		maxReq = MaxTier0RequestBytes
	}

	raw, tooLarge, err := readMessageWithTimeout(h, maxReq, timeout)
	if err != nil {
		return
	}
	var resp Response
	if tooLarge {
		resp = Response{
			V:     ProtocolVersion,
			OK:    false,
			Error: newErr(ErrTooLarge, "message exceeds maximum allowed size"),
		}
	} else {
		resp = s.Dispatcher.HandleWithAccessCheck(raw, func(path string) error {
			return verifyPipeClientCanReadPath(h, path)
		})
	}
	out, err := json.Marshal(resp)
	if err != nil {
		return
	}
	_ = writeMessageWithTimeout(h, out, timeout)
	_, _, _ = procFlushFileBuffers.Call(uintptr(h))
}

// verifyPipeClientCanReadPath impersonates the connected named-pipe client on
// a locked OS thread, attempts to open path for read (with FILE_FLAG_BACKUP_SEMANTICS
// for folders and FILE_FLAG_OPEN_REPARSE_POINT to avoid following symlinks),
// immediately reverts to self, and returns an error if the caller lacks read access.
// If RevertToSelf fails, the OS thread is deliberately left locked so
// the Go runtime retires it when this goroutine exits, and E_INTERNAL is returned.
// Also validates the path against allowed roots and resolves symlinks/junctions.
func verifyPipeClientCanReadPath(pipeH windows.Handle, path string) error {
	// First, validate and canonicalize the path against allowed roots.
	canonicalPath, err := guard.ResolveAndValidatePath(path)
	if err != nil {
		return fmt.Errorf("path validation failed: %w", err)
	}

	pathPtr, err := windows.UTF16PtrFromString(canonicalPath)
	if err != nil {
		return err
	}
	errCh := make(chan error, 1)
	go func() {
		runtime.LockOSThread()

		r1, _, impErr := procImpersonateNamedPipeClnt.Call(uintptr(pipeH))
		if r1 == 0 {
			runtime.UnlockOSThread()
			errCh <- fmt.Errorf("impersonate pipe client: %w", impErr)
			return
		}

		fh, openErr := windows.CreateFile(
			pathPtr,
			fileReadData|fileReadAttributes,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil,
			windows.OPEN_EXISTING,
			fileFlagBackupSemantics|fileFlagOpenReparsePoint,
			0,
		)
		if openErr == nil {
			_ = windows.CloseHandle(fh)
		}

		revOK, _, _ := procRevertToSelf.Call()
		if revOK == 0 {
			// Deliberately do NOT unlock the OS thread so Go retires this thread
			// rather than returning a potentially impersonated thread to the pool.
			errCh <- newErr(ErrInternal, "failed to revert security context")
			return
		}
		runtime.UnlockOSThread()
		errCh <- openErr
	}()
	return <-errCh
}

// verifyPipeClientToken verifies the connected pipe client's process token.
// Returns error if the client is SYSTEM, elevated, or not an interactive user.
// If expectedUserSID is non-empty, also verifies the client's user SID matches.
// If trayExePath is non-empty, also verifies the client's executable path matches.
func verifyPipeClientToken(pipeH windows.Handle, expectedUserSID, trayExePath string) error {
	var clientPID uint32
	// #nosec G103 -- Windows API interop requires unsafe.Pointer for syscall parameter passing.
	r1, _, err := procGetNamedPipeClientProcessId.Call(uintptr(pipeH), uintptr(unsafe.Pointer(&clientPID)))
	if r1 == 0 {
		return fmt.Errorf("get named pipe client PID: %w", err)
	}
	if clientPID == 0 {
		return newErr(ErrAccess, "unable to determine client process")
	}

	// Open client process with limited query access
	hProc, _, err := procOpenProcess.Call(processQueryLimitedInfo, 0, uintptr(clientPID))
	if hProc == 0 {
		return fmt.Errorf("open client process %d: %w", clientPID, err)
	}
	defer procCloseHandle.Call(hProc)

	// Verify executable path if trayExePath is provided
	if trayExePath != "" {
		var exePathLen uint32 = 260
		exePathBuf := make([]uint16, exePathLen)
		// #nosec G103 -- QueryFullProcessImageNameW writes to the provided buffer.
		r1, _, callErr := procQueryFullProcessImageNameW.Call(
			hProc,
			0,
			uintptr(unsafe.Pointer(&exePathBuf[0])),
			uintptr(unsafe.Pointer(&exePathLen)),
		)
		if r1 == 0 {
			return fmt.Errorf("query client process image name: %w", callErr)
		}
		clientExePath := windows.UTF16ToString(exePathBuf[:exePathLen])
		if !strings.EqualFold(clientExePath, trayExePath) {
			log.Printf("pipe client verification: rejected client PID %d (executable %s != expected %s)", clientPID, clientExePath, trayExePath)
			return newErr(ErrAccess, "client executable does not match expected tray executable")
		}
	}

	// Open process token
	var hToken windows.Handle
	// #nosec G103 -- Windows API interop requires unsafe.Pointer for syscall parameter passing.
	r1, _, err = procOpenProcessToken.Call(hProc, tokenQuery, uintptr(unsafe.Pointer(&hToken)))
	if r1 == 0 {
		return fmt.Errorf("open client process token: %w", err)
	}
	defer procCloseHandle.Call(uintptr(hToken))

	// Check if token is elevated (has admin rights)
	var elevation uint32
	var retLen uint32
	// #nosec G103 -- Windows API interop requires unsafe.Pointer for syscall parameter passing.
	r1, _, err = procGetTokenInformation.Call(
		uintptr(hToken),
		tokenElevation,
		uintptr(unsafe.Pointer(&elevation)),
		unsafe.Sizeof(elevation),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if r1 == 0 {
		return fmt.Errorf("get token elevation: %w", err)
	}
	if elevation != 0 {
		log.Printf("pipe client token verification: rejected elevated client PID %d", clientPID)
		return newErr(ErrAccess, "elevated clients are not permitted")
	}

	// TOKEN_USER and TOKEN_MANDATORY_LABEL hold a pointer to a SID that lives
	// in the same buffer after the fixed struct, so the buffer must be sized
	// with a first call that returns the required length.
	var userSidStr string
	buf, bufErr := getTokenInfoBuffer(windows.Token(hToken), tokenUser)
	if bufErr != nil && expectedUserSID != "" {
		log.Printf("pipe client token verification: rejected client PID %d (user SID query failed: %v)", clientPID, bufErr)
		return fmt.Errorf("get token user: %w", bufErr)
	}
	if bufErr == nil {
		userSID := *(**windows.SID)(unsafe.Pointer(&buf[0])) // #nosec G103 -- SID pointer points inside buf which stays alive here.
		if userSID != nil {
			userSidStr = userSID.String()
			log.Printf("pipe client token verification: client PID %d user SID %s", clientPID, userSidStr)
			if expectedUserSID != "" && userSidStr != expectedUserSID {
				log.Printf("pipe client token verification: rejected client PID %d (user SID %s != expected %s)", clientPID, userSidStr, expectedUserSID)
				return newErr(ErrAccess, "client user SID does not match expected user")
			}
		}
		runtime.KeepAlive(buf)
	}

	// Check token integrity level (must be Medium or Low, not High/System)
	ilBuf, ilErr := getTokenInfoBuffer(windows.Token(hToken), tokenIntegrityLevel)
	if ilErr != nil {
		log.Printf("pipe client token verification: rejected client PID %d (integrity level query failed: %v)", clientPID, ilErr)
		return fmt.Errorf("get token integrity level: %w", ilErr)
	}
	sid := *(**windows.SID)(unsafe.Pointer(&ilBuf[0])) // #nosec G103 -- SID pointer points inside ilBuf which stays alive here.
	defer runtime.KeepAlive(ilBuf)
	if sid != nil {
		// Check if it's SYSTEM (S-1-5-18) or High IL (S-1-16-12288)
		subAuthCount := sid.SubAuthorityCount()
		if subAuthCount > 0 {
			lastSubAuth := sid.SubAuthority(uint32(subAuthCount - 1))
			// SECURITY_MANDATORY_HIGH_RID = 0x3000 (12288)
			// SECURITY_MANDATORY_SYSTEM_RID = 0x4000 (16384)
			if lastSubAuth >= 0x3000 {
				return newErr(ErrAccess, "high integrity or system clients are not permitted")
			}
		}
	}

	return nil
}

// getTokenInfoBuffer returns the raw GetTokenInformation buffer for class,
// sized by a first call that reports the required length.
func getTokenInfoBuffer(tok windows.Token, class uint32) ([]byte, error) {
	var need uint32
	err := windows.GetTokenInformation(tok, class, nil, 0, &need)
	if err != windows.ERROR_INSUFFICIENT_BUFFER || need < uint32(unsafe.Sizeof(windows.SIDAndAttributes{})) {
		if err == nil {
			err = errors.New("empty token information")
		}
		return nil, err
	}
	buf := make([]byte, need)
	if err := windows.GetTokenInformation(tok, class, &buf[0], need, &need); err != nil {
		return nil, err
	}
	return buf, nil
}

func clampWaitMs(d time.Duration, maxMs int64) uint32 {
	if maxMs <= 0 || maxMs > 60000 {
		maxMs = 60000
	}
	ms := d.Milliseconds()
	if ms <= 0 {
		return 1
	}
	if ms > maxMs {
		ms = maxMs
	}
	return uint32(ms) // #nosec G115 -- ms is strictly clamped to [1, 60000] directly above.
}

func createNamedPipe(name string, sa *windows.SecurityAttributes, first bool) (windows.Handle, error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	openMode := uint32(pipeAccessDuplex | fileFlagOverlapped)
	if first {
		openMode |= fileFlagFirstPipeInst
	}
	pipeMode := uint32(pipeTypeMessage | pipeReadmodeMessage | pipeWait | pipeRejectRemoteClients)
	// #nosec G103 -- passing UTF-16 pipe name and SECURITY_ATTRIBUTES to Win32 CreateNamedPipeW.
	r1, _, callErr := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(openMode),
		uintptr(pipeMode),
		uintptr(MaxPipeInstances),
		uintptr(defaultPipeBufSize),
		uintptr(defaultPipeBufSize),
		uintptr(clampWaitMs(DefaultPipeTimeout, 60000)),
		uintptr(unsafe.Pointer(sa)),
	)
	h := windows.Handle(r1)
	if h == windows.InvalidHandle {
		return windows.InvalidHandle, callErr
	}
	return h, nil
}

func waitConnectNamedPipe(h windows.Handle, stopEv windows.Handle) (bool, error) {
	connEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = windows.CloseHandle(connEv) }()

	var ov windows.Overlapped
	ov.HEvent = connEv
	var pinner runtime.Pinner
	pinner.Pin(&ov)
	defer pinner.Unpin()
	// #nosec G103 -- passing OVERLAPPED struct to Win32 ConnectNamedPipe.
	r1, _, callErr := procConnectNamedPipe.Call(uintptr(h), uintptr(unsafe.Pointer(&ov)))
	if r1 != 0 {
		return true, nil
	}
	if errors.Is(callErr, errPipeConnected) {
		return true, nil
	}
	if !errors.Is(callErr, errIOPending) {
		return false, callErr
	}

	handles := [2]windows.Handle{connEv, stopEv}
	// #nosec G103 -- passing fixed 2-handle array to Win32 WaitForMultipleObjects.
	wr, _, wErr := procWaitForMultipleObjects.Call(
		uintptr(len(handles)),
		uintptr(unsafe.Pointer(&handles[0])),
		0,
		uintptr(windows.INFINITE),
	)
	switch wr {
	case uintptr(waitObject0):
		var transferred uint32
		// #nosec G103 -- passing OVERLAPPED and byte count pointers to Win32 GetOverlappedResult.
		ok, _, ovErr := procGetOverlappedResult.Call(uintptr(h), uintptr(unsafe.Pointer(&ov)), uintptr(unsafe.Pointer(&transferred)), 0)
		if ok == 0 {
			return false, ovErr
		}
		return true, nil
	case uintptr(waitObject0 + 1):
		// #nosec G103 -- passing OVERLAPPED pointer to Win32 CancelIoEx.
		_, _, _ = procCancelIoEx.Call(uintptr(h), uintptr(unsafe.Pointer(&ov)))
		return false, context.Canceled
	default:
		// #nosec G103 -- passing OVERLAPPED pointer to Win32 CancelIoEx.
		_, _, _ = procCancelIoEx.Call(uintptr(h), uintptr(unsafe.Pointer(&ov)))
		return false, wErr
	}
}

func disconnectPipe(h windows.Handle) error {
	r1, _, err := procDisconnectNamedPipe.Call(uintptr(h))
	if r1 == 0 {
		return err
	}
	return nil
}

func readMessageWithTimeout(h windows.Handle, maxBytes int, timeout time.Duration) ([]byte, bool, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = windows.CloseHandle(ev) }()

	deadline := time.Now().Add(timeout)
	var out []byte
	chunk := make([]byte, 8192)
	var pinner runtime.Pinner
	pinner.Pin(&chunk[0])
	defer pinner.Unpin()

	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, false, context.DeadlineExceeded
		}
		_ = windows.ResetEvent(ev)
		ov := new(windows.Overlapped)
		ov.HEvent = ev
		pinner.Pin(ov)
		var n uint32
		err := windows.ReadFile(h, chunk, &n, ov)
		more := false
		if err != nil {
			switch {
			case errors.Is(err, errMoreData):
				more = true
			case errors.Is(err, errIOPending):
				waitMs := clampWaitMs(remaining, 60000)
				ws, wErr := windows.WaitForSingleObject(ev, waitMs)
				if wErr != nil || ws != waitObject0 {
					// #nosec G103 -- passing OVERLAPPED pointer to Win32 CancelIoEx.
					_, _, _ = procCancelIoEx.Call(uintptr(h), uintptr(unsafe.Pointer(ov)))
					// #nosec G103 -- waiting for kernel to release OVERLAPPED and chunk via GetOverlappedResult.
					_, _, _ = procGetOverlappedResult.Call(uintptr(h), uintptr(unsafe.Pointer(ov)), uintptr(unsafe.Pointer(&n)), 1)
					return nil, false, context.DeadlineExceeded
				}
				// #nosec G103 -- passing OVERLAPPED and byte count pointers to Win32 GetOverlappedResult.
				ok, _, ovErr := procGetOverlappedResult.Call(uintptr(h), uintptr(unsafe.Pointer(ov)), uintptr(unsafe.Pointer(&n)), 1)
				if ok == 0 {
					if errors.Is(ovErr, errMoreData) {
						more = true
					} else {
						return nil, false, ovErr
					}
				}
			default:
				return nil, false, err
			}
		}
		runtime.KeepAlive(ov)
		if len(out)+int(n) > maxBytes {
			return nil, true, nil
		}
		out = append(out, chunk[:n]...)
		if !more {
			return out, false, nil
		}
	}
}

func writeMessageWithTimeout(h windows.Handle, data []byte, timeout time.Duration) error {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(ev) }()

	ov := new(windows.Overlapped)
	ov.HEvent = ev
	var pinner runtime.Pinner
	pinner.Pin(ov)
	if len(data) > 0 {
		pinner.Pin(&data[0])
	}
	defer pinner.Unpin()
	var written uint32
	err = windows.WriteFile(h, data, &written, ov)
	if err == nil {
		return nil
	}
	if !errors.Is(err, errIOPending) {
		return err
	}
	waitMs := clampWaitMs(timeout, 60000)
	ws, wErr := windows.WaitForSingleObject(ev, waitMs)
	if wErr != nil || ws != waitObject0 {
		// #nosec G103 -- passing OVERLAPPED pointer to Win32 CancelIoEx.
		_, _, _ = procCancelIoEx.Call(uintptr(h), uintptr(unsafe.Pointer(ov)))
		// #nosec G103 -- waiting for kernel to release OVERLAPPED and buffer via GetOverlappedResult.
		_, _, _ = procGetOverlappedResult.Call(uintptr(h), uintptr(unsafe.Pointer(ov)), uintptr(unsafe.Pointer(&written)), 1)
		return context.DeadlineExceeded
	}
	// #nosec G103 -- passing OVERLAPPED and byte count pointers to Win32 GetOverlappedResult.
	ok, _, ovErr := procGetOverlappedResult.Call(uintptr(h), uintptr(unsafe.Pointer(ov)), uintptr(unsafe.Pointer(&written)), 1)
	runtime.KeepAlive(ov)
	if ok == 0 {
		return ovErr
	}
	return nil
}

// ClientOptions configures a Tier 0 named pipe client call.
type ClientOptions struct {
	PipeName          string
	ServiceName       string // Defaults to "RuruAgent" when ExpectedServerPID == 0
	ExpectedServerPID uint32 // Optional explicit PID override (used in unit tests)
	Timeout           time.Duration
}

// QuerySystemStatus connects to the Tier 0 read-only user pipe with
// SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, verifies the pipe server PID
// matches the RuruAgent Windows service before sending any bytes, and requests
// system.status.
func QuerySystemStatus(opts ClientOptions) (SystemStatus, error) {
	reqBytes, err := json.Marshal(Request{
		V:   ProtocolVersion,
		ID:  NewRequestID(),
		Cmd: "system.status",
	})
	if err != nil {
		return SystemStatus{}, err
	}
	resp, err := SendRawRequest(opts, reqBytes)
	if err != nil {
		return SystemStatus{}, err
	}
	if !resp.OK {
		if resp.Error != nil {
			return SystemStatus{}, resp.Error
		}
		return SystemStatus{}, errors.New("ipc: request failed")
	}
	var st SystemStatus
	if err := json.Unmarshal(resp.Result, &st); err != nil {
		return SystemStatus{}, fmt.Errorf("ipc: decode status: %w", err)
	}
	if st.ConsoleURL != "" {
		if clean, ok := ValidateConsoleURL(st.ConsoleURL); ok {
			st.ConsoleURL = clean
		} else {
			st.ConsoleURL = ""
		}
	}
	return st, nil
}

// TriggerQuickScan requests a Tier 1 Microsoft Defender Quick Scan (1 per 10 minutes).
func TriggerQuickScan(opts ClientOptions) (ScanAck, error) {
	return triggerScanCmd(opts, "defender.scan_quick", nil)
}

// TriggerFullScan requests a Tier 1 Microsoft Defender Full Scan (1 per 6 hours).
func TriggerFullScan(opts ClientOptions) (ScanAck, error) {
	return triggerScanCmd(opts, "defender.scan_full", nil)
}

// TriggerCustomScan requests a Tier 1 Microsoft Defender Custom Scan on path (6 per 10 minutes).
// Opens with SECURITY_IMPERSONATION (only after verifying server PID == RuruAgent)
// so the agent can verify the caller's read access to path via ImpersonateNamedPipeClient.
func TriggerCustomScan(opts ClientOptions, path string) (ScanAck, error) {
	rawArgs, err := json.Marshal(ScanCustomArgs{Path: path})
	if err != nil {
		return ScanAck{}, err
	}
	return triggerScanCmdWithSQOS(opts, "defender.scan_custom", rawArgs, securitySQOSPresent|securityImpersonation)
}

// TriggerSignatureUpdate requests a Tier 1 Microsoft Defender signature update (1 per 30 minutes).
func TriggerSignatureUpdate(opts ClientOptions) (ScanAck, error) {
	return triggerScanCmd(opts, "defender.update_signatures", nil)
}

// CancelActiveScan cancels the currently running Tier 1 Microsoft Defender scan, if any.
func CancelActiveScan(opts ClientOptions) (ScanAck, error) {
	return triggerScanCmd(opts, "defender.scan_cancel", nil)
}

// ApproveOwnerKey sends the user's local tray Approve decision for requestID
// to the agent over the user pipe.
func ApproveOwnerKey(opts ClientOptions, requestID string) (OwnerKeyAck, error) {
	rawArgs, err := json.Marshal(OwnerKeyApproveArgs{RequestID: requestID})
	if err != nil {
		return OwnerKeyAck{}, err
	}
	reqBytes, err := json.Marshal(Request{
		V:    ProtocolVersion,
		ID:   NewRequestID(),
		Cmd:  "owner_key.approve",
		Args: rawArgs,
	})
	if err != nil {
		return OwnerKeyAck{}, err
	}
	resp, err := sendRawRequestWithSQOS(opts, reqBytes, securitySQOSPresent|securityIdentification)
	if err != nil {
		return OwnerKeyAck{}, err
	}
	if !resp.OK {
		if resp.Error != nil {
			return OwnerKeyAck{}, errors.New(resp.Error.Message)
		}
		return OwnerKeyAck{}, errors.New("owner key approval failed")
	}
	var ack OwnerKeyAck
	if err := json.Unmarshal(resp.Result, &ack); err != nil {
		return OwnerKeyAck{}, err
	}
	return ack, nil
}

// AcceptRemoteConsent sends the local user's Accept click for an attended remote session.
func AcceptRemoteConsent(opts ClientOptions, sessionID string) (RemoteActionAck, error) {
	rawArgs, err := json.Marshal(RemoteConsentArgs{SessionID: sessionID})
	if err != nil {
		return RemoteActionAck{}, err
	}
	return sendRemoteAction(opts, "remote.consent_accept", rawArgs)
}

// DenyRemoteConsent sends the local user's Deny click for an attended remote session.
func DenyRemoteConsent(opts ClientOptions, sessionID string) (RemoteActionAck, error) {
	rawArgs, err := json.Marshal(RemoteConsentArgs{SessionID: sessionID})
	if err != nil {
		return RemoteActionAck{}, err
	}
	return sendRemoteAction(opts, "remote.consent_deny", rawArgs)
}

// DisconnectRemoteSession immediately disconnects any active remote desktop session.
func DisconnectRemoteSession(opts ClientOptions) (RemoteActionAck, error) {
	return sendRemoteAction(opts, "remote.disconnect", nil)
}

func sendRemoteAction(opts ClientOptions, cmd string, args json.RawMessage) (RemoteActionAck, error) {
	reqBytes, err := json.Marshal(Request{
		V:    ProtocolVersion,
		ID:   NewRequestID(),
		Cmd:  cmd,
		Args: args,
	})
	if err != nil {
		return RemoteActionAck{}, err
	}
	resp, err := sendRawRequestWithSQOS(opts, reqBytes, securitySQOSPresent|securityIdentification)
	if err != nil {
		return RemoteActionAck{}, err
	}
	if !resp.OK {
		if resp.Error != nil {
			return RemoteActionAck{}, errors.New(resp.Error.Message)
		}
		return RemoteActionAck{}, errors.New("remote desktop action failed")
	}
	var ack RemoteActionAck
	if err := json.Unmarshal(resp.Result, &ack); err != nil {
		return RemoteActionAck{}, err
	}
	return ack, nil
}

func triggerScanCmd(opts ClientOptions, cmd string, args json.RawMessage) (ScanAck, error) {
	return triggerScanCmdWithSQOS(opts, cmd, args, securitySQOSPresent|securityIdentification)
}

func triggerScanCmdWithSQOS(opts ClientOptions, cmd string, args json.RawMessage, sqos uint32) (ScanAck, error) {
	reqBytes, err := json.Marshal(Request{
		V:    ProtocolVersion,
		ID:   NewRequestID(),
		Cmd:  cmd,
		Args: args,
	})
	if err != nil {
		return ScanAck{}, err
	}
	resp, err := sendRawRequestWithSQOS(opts, reqBytes, sqos)
	if err != nil {
		return ScanAck{}, err
	}
	if !resp.OK {
		if resp.Error != nil {
			return ScanAck{}, resp.Error
		}
		return ScanAck{}, errors.New("ipc: scan request failed")
	}
	var ack ScanAck
	if err := json.Unmarshal(resp.Result, &ack); err != nil {
		return ScanAck{}, fmt.Errorf("ipc: decode scan ack: %w", err)
	}
	return ack, nil
}

// SendRawRequest opens the Tier 0 pipe safely (SECURITY_IDENTIFICATION), verifies
// the server PID, writes rawMsg, and reads the JSON Response.
func SendRawRequest(opts ClientOptions, rawMsg []byte) (Response, error) {
	return sendRawRequestWithSQOS(opts, rawMsg, securitySQOSPresent|securityIdentification)
}

func sendRawRequestWithSQOS(opts ClientOptions, rawMsg []byte, sqos uint32) (Response, error) {
	pipeName := opts.PipeName
	if pipeName == "" {
		pipeName = DefaultUserPipePath
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultPipeTimeout
	}

	expectedPID := opts.ExpectedServerPID
	if expectedPID == 0 {
		svcName := opts.ServiceName
		if svcName == "" {
			svcName = "RuruAgent"
		}
		pid, err := queryServicePID(svcName)
		if err != nil {
			return Response{}, fmt.Errorf("ipc: verify %s service PID: %w", svcName, err)
		}
		expectedPID = pid
	}

	h, err := openUserPipeClientWithSQOS(pipeName, timeout, sqos)
	if err != nil {
		return Response{}, err
	}
	defer func() { _ = windows.CloseHandle(h) }()

	// docs/IPC.md Client Rule 2: verify server PID BEFORE sending a single byte.
	serverPID, err := getNamedPipeServerPID(h)
	if err != nil {
		return Response{}, fmt.Errorf("ipc: query pipe server PID: %w", err)
	}
	if serverPID == 0 || serverPID != expectedPID {
		return Response{}, fmt.Errorf("ipc: pipe server PID mismatch (got %d, want %d)", serverPID, expectedPID)
	}

	mode := uint32(pipeReadmodeMessage)
	// #nosec G103 -- passing mode pointer to Win32 SetNamedPipeHandleState.
	_, _, _ = procSetNamedPipeHandleState.Call(uintptr(h), uintptr(unsafe.Pointer(&mode)), 0, 0)

	if err := writeMessageWithTimeout(h, rawMsg, timeout); err != nil {
		return Response{}, fmt.Errorf("ipc: write request: %w", err)
	}
	rawResp, tooLarge, err := readMessageWithTimeout(h, MaxMessageSize, timeout)
	if err != nil {
		return Response{}, fmt.Errorf("ipc: read response: %w", err)
	}
	if tooLarge {
		return Response{}, errors.New("ipc: response exceeded maximum size")
	}
	var resp Response
	if err := json.Unmarshal(rawResp, &resp); err != nil {
		return Response{}, fmt.Errorf("ipc: decode response: %w", err)
	}
	return resp, nil
}

func openUserPipeClientWithSQOS(pipeName string, timeout time.Duration, sqos uint32) (windows.Handle, error) {
	namePtr, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return windows.InvalidHandle, err
	}
	deadline := time.Now().Add(timeout)
	for {
		// SECURITY_SQOS_PRESENT bounds server impersonation to the explicit level.
		h, err := windows.CreateFile(
			namePtr,
			userPipeClientAccessMask,
			0,
			nil,
			windows.OPEN_EXISTING,
			sqos|fileFlagOverlapped,
			0,
		)
		if err == nil {
			return h, nil
		}
		if !errors.Is(err, errPipeBusy) || time.Now().After(deadline) {
			return windows.InvalidHandle, err
		}
		waitMs := clampWaitMs(time.Until(deadline), 250)
		// #nosec G103 -- passing UTF-16 pipe name to Win32 WaitNamedPipeW.
		_, _, _ = procWaitNamedPipeW.Call(uintptr(unsafe.Pointer(namePtr)), uintptr(waitMs))
	}
}

func getNamedPipeServerPID(h windows.Handle) (uint32, error) {
	var pid uint32
	// #nosec G103 -- passing output PID pointer to Win32 GetNamedPipeServerProcessId.
	r1, _, err := procGetNamedPipeServerPID.Call(uintptr(h), uintptr(unsafe.Pointer(&pid)))
	if r1 == 0 {
		return 0, err
	}
	return pid, nil
}

// getNamedPipeClientPID retrieves the client process ID connected to the named pipe.
func getNamedPipeClientPID(h windows.Handle) (uint32, error) {
	var pid uint32
	// #nosec G103 -- Windows API interop requires unsafe.Pointer for syscall parameter passing.
	r1, _, err := procGetNamedPipeClientProcessId.Call(uintptr(h), uintptr(unsafe.Pointer(&pid)))
	if r1 == 0 {
		return 0, err
	}
	return pid, nil
}

// queryServicePID queries the Windows Service Control Manager with read-only
// SERVICE_QUERY_STATUS access (allowed for standard unprivileged users).
func queryServicePID(serviceName string) (uint32, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseServiceHandle(scm) }()

	namePtr, err := windows.UTF16PtrFromString(serviceName)
	if err != nil {
		return 0, err
	}
	sh, err := windows.OpenService(scm, namePtr, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseServiceHandle(sh) }()

	s := &mgr.Service{Name: serviceName, Handle: sh}
	st, err := s.Query()
	if err != nil {
		return 0, err
	}
	if st.ProcessId == 0 {
		return 0, errors.New("service is not running")
	}
	return st.ProcessId, nil
}
