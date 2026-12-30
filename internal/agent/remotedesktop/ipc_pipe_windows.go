//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package remotedesktop

import (
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	pipeAccessDuplex         = 0x00000003
	fileFlagFirstPipeInst    = 0x00080000
	fileFlagOverlapped       = 0x40000000
	pipeTypeByte             = 0x00000000
	pipeReadmodeByte         = 0x00000000
	pipeWait                 = 0x00000000
	pipeRejectRemoteClients  = 0x00000008
	securitySQOSPresent      = 0x00100000
	securityIdentification   = 0x00010000
	fileGenericRead          = 0x00120089
	fileWriteData            = 0x00000002
	fileWriteAttributes      = 0x00000100
	remotePipeClientMask     = fileGenericRead | fileWriteData | fileWriteAttributes // 0x0012018b
	remotePipeBufSize        = 65536
	processQueryLimitedInfo  = 0x1000
	tokenQuery               = 0x0008
	noConsoleSession         = 0xFFFFFFFF
	errPipeConnected         = windows.Errno(535)
	errIOPending             = windows.Errno(997)
	errPipeBusy              = windows.Errno(231)
	waitObject0              = uint32(0)
	defaultTrayConnectWindow = 5 * time.Second
)

var (
	modKernel32RD                  = windows.NewLazySystemDLL("kernel32.dll")
	modAdvapi32RD                  = windows.NewLazySystemDLL("advapi32.dll")
	modWtsapi32RD                  = windows.NewLazySystemDLL("wtsapi32.dll")
	procCreateNamedPipeW           = modKernel32RD.NewProc("CreateNamedPipeW")
	procConnectNamedPipe           = modKernel32RD.NewProc("ConnectNamedPipe")
	procCancelIoEx                 = modKernel32RD.NewProc("CancelIoEx")
	procGetOverlappedResult        = modKernel32RD.NewProc("GetOverlappedResult")
	procWaitForMultipleObjects     = modKernel32RD.NewProc("WaitForMultipleObjects")
	procGetNamedPipeClientPID      = modKernel32RD.NewProc("GetNamedPipeClientProcessId")
	procGetNamedPipeServerPID      = modKernel32RD.NewProc("GetNamedPipeServerProcessId")
	procProcessIDToSessionID       = modKernel32RD.NewProc("ProcessIdToSessionId")
	procWTSGetActiveConsoleSession = modKernel32RD.NewProc("WTSGetActiveConsoleSessionId")
	procOpenProcess                = modKernel32RD.NewProc("OpenProcess")
	procOpenProcessToken           = modAdvapi32RD.NewProc("OpenProcessToken")
	procWTSQueryUserToken          = modWtsapi32RD.NewProc("WTSQueryUserToken")
)

// ActiveUserLookup returns the active interactive console session ID and that
// logged-in user's SID string, or ErrNoInteractiveUser if no user is signed in.
type ActiveUserLookup func() (sessionID uint32, userSID string, err error)

// NamedPipeConnector creates a per-session ACL-restricted Windows named pipe
// allowing only SYSTEM and the logged-in user, waits for the user-session tray
// to connect, verifies the client's session ID and user SID, and returns a
// DesktopSession.
type NamedPipeConnector struct {
	PipeName         string
	ConnectTimeout   time.Duration
	LookupActiveUser ActiveUserLookup
	SkipSessionCheck bool // test-only when running inside a single user session
}

// NewOSDesktopConnector returns the production Windows named pipe connector
// used by the session 0 agent service to reach the user-session tray.
func NewOSDesktopConnector() DesktopConnector {
	return &NamedPipeConnector{
		PipeName:       DefaultRemotePipeName,
		ConnectTimeout: defaultTrayConnectWindow,
	}
}

// Connect creates the ACL-hardened named pipe and waits for the tray process
// in the active user session to connect.
func (c *NamedPipeConnector) Connect(ctx context.Context) (DesktopSession, error) {
	lookup := c.LookupActiveUser
	if lookup == nil {
		lookup = lookupActiveConsoleUser
	}
	activeSessionID, userSID, err := lookup()
	if err != nil {
		return nil, err
	}

	sddl, err := BuildRemotePipeSDDL(userSID)
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("remotedesktop: parse pipe SDDL: %w", err)
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}

	pipeName := c.PipeName
	if pipeName == "" {
		pipeName = DefaultRemotePipeName
	}
	h, err := createRemoteNamedPipe(pipeName, sa)
	if err != nil {
		return nil, fmt.Errorf("remotedesktop: create named pipe: %w", err)
	}

	timeout := c.ConnectTimeout
	if timeout <= 0 {
		timeout = defaultTrayConnectWindow
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := waitRemotePipeConnect(waitCtx, h); err != nil {
		_ = windows.CloseHandle(h)
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, ErrTrayUnavailable
		}
		return nil, err
	}

	if err := verifyRemotePipeClient(h, activeSessionID, userSID, c.SkipSessionCheck); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}

	return NewPipeDesktopSession(newWinPipeConn(h)), nil
}

func lookupActiveConsoleUser() (uint32, string, error) {
	rawSess, _, _ := procWTSGetActiveConsoleSession.Call()
	sessID := uint32(rawSess & 0xFFFFFFFF) // #nosec G115 -- WTSGetActiveConsoleSessionId returns a 32-bit DWORD session ID.
	if sessID == 0 || sessID == noConsoleSession {
		return 0, "", ErrNoInteractiveUser
	}

	var userToken windows.Handle
	// #nosec G103 -- Windows API interop requires unsafe.Pointer for output handle.
	r1, _, _ := procWTSQueryUserToken.Call(uintptr(sessID), uintptr(unsafe.Pointer(&userToken)))
	if r1 == 0 || userToken == 0 {
		return 0, "", ErrNoInteractiveUser
	}
	defer func() { _ = windows.CloseHandle(userToken) }()

	tu, err := windows.Token(userToken).GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return 0, "", ErrNoInteractiveUser
	}
	return sessID, tu.User.Sid.String(), nil
}

func createRemoteNamedPipe(name string, sa *windows.SecurityAttributes) (windows.Handle, error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	openMode := uint32(pipeAccessDuplex | fileFlagFirstPipeInst | fileFlagOverlapped)
	pipeMode := uint32(pipeTypeByte | pipeReadmodeByte | pipeWait | pipeRejectRemoteClients)
	// #nosec G103 -- passing UTF-16 pipe name and SECURITY_ATTRIBUTES to CreateNamedPipeW.
	r1, _, callErr := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(openMode),
		uintptr(pipeMode),
		1, // max instances: 1 active remote desktop helper at a time
		uintptr(remotePipeBufSize),
		uintptr(remotePipeBufSize),
		5000,
		uintptr(unsafe.Pointer(sa)),
	)
	h := windows.Handle(r1)
	if h == windows.InvalidHandle {
		return windows.InvalidHandle, callErr
	}
	return h, nil
}

func waitRemotePipeConnect(ctx context.Context, h windows.Handle) error {
	connEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(connEv) }()

	stopEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(stopEv) }()

	doneWatch := make(chan struct{})
	defer close(doneWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = windows.SetEvent(stopEv)
		case <-doneWatch:
		}
	}()

	var ov windows.Overlapped
	ov.HEvent = connEv
	var pinner runtime.Pinner
	pinner.Pin(&ov)
	defer pinner.Unpin()

	// #nosec G103 -- passing pinned OVERLAPPED struct to ConnectNamedPipe.
	r1, _, callErr := procConnectNamedPipe.Call(uintptr(h), uintptr(unsafe.Pointer(&ov)))
	if r1 != 0 || errors.Is(callErr, errPipeConnected) {
		return nil
	}
	if !errors.Is(callErr, errIOPending) {
		return callErr
	}

	handles := [2]windows.Handle{connEv, stopEv}
	// #nosec G103 -- passing fixed 2-handle array to WaitForMultipleObjects.
	wr, _, wErr := procWaitForMultipleObjects.Call(
		uintptr(len(handles)),
		uintptr(unsafe.Pointer(&handles[0])),
		0,
		uintptr(windows.INFINITE),
	)
	if wr == uintptr(waitObject0) {
		var transferred uint32
		// #nosec G103 -- passing pinned OVERLAPPED and output count to GetOverlappedResult.
		ok, _, ovErr := procGetOverlappedResult.Call(uintptr(h), uintptr(unsafe.Pointer(&ov)), uintptr(unsafe.Pointer(&transferred)), 0)
		if ok == 0 {
			return ovErr
		}
		return nil
	}
	// Cancel pending ConnectNamedPipe before returning so the kernel stops referencing ov.
	// #nosec G103 -- passing pinned OVERLAPPED pointer to CancelIoEx.
	_, _, _ = procCancelIoEx.Call(uintptr(h), uintptr(unsafe.Pointer(&ov)))
	var transferred uint32
	// #nosec G103 -- waiting for kernel to release OVERLAPPED via GetOverlappedResult.
	_, _, _ = procGetOverlappedResult.Call(uintptr(h), uintptr(unsafe.Pointer(&ov)), uintptr(unsafe.Pointer(&transferred)), 1)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return wErr
}

func verifyRemotePipeClient(h windows.Handle, expectedSessionID uint32, expectedUserSID string, skipSessionCheck bool) error {
	var clientPID uint32
	// #nosec G103 -- passing output PID pointer to GetNamedPipeClientProcessId.
	r1, _, err := procGetNamedPipeClientPID.Call(uintptr(h), uintptr(unsafe.Pointer(&clientPID)))
	if r1 == 0 || clientPID == 0 {
		return fmt.Errorf("remotedesktop: get pipe client PID: %w", err)
	}

	if !skipSessionCheck {
		var clientSessionID uint32
		// #nosec G103 -- passing output session ID pointer to ProcessIdToSessionId.
		ok, _, sErr := procProcessIDToSessionID.Call(uintptr(clientPID), uintptr(unsafe.Pointer(&clientSessionID)))
		if ok == 0 {
			return fmt.Errorf("remotedesktop: query client session ID: %w", sErr)
		}
		if clientSessionID == 0 || clientSessionID != expectedSessionID {
			return fmt.Errorf("remotedesktop: pipe client session %d does not match active session %d", clientSessionID, expectedSessionID)
		}
	}

	hProc, _, err := procOpenProcess.Call(processQueryLimitedInfo, 0, uintptr(clientPID))
	if hProc == 0 {
		return fmt.Errorf("remotedesktop: open pipe client process: %w", err)
	}
	defer func() { _ = windows.CloseHandle(windows.Handle(hProc)) }()

	var hToken windows.Handle
	// #nosec G103 -- passing output token handle pointer to OpenProcessToken.
	r1, _, err = procOpenProcessToken.Call(hProc, tokenQuery, uintptr(unsafe.Pointer(&hToken)))
	if r1 == 0 {
		return fmt.Errorf("remotedesktop: open pipe client token: %w", err)
	}
	defer func() { _ = windows.CloseHandle(hToken) }()

	tu, err := windows.Token(hToken).GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return fmt.Errorf("remotedesktop: query pipe client user SID: %w", err)
	}
	if tu.User.Sid.String() != expectedUserSID {
		return fmt.Errorf("remotedesktop: pipe client user SID mismatch")
	}
	return nil
}

// RemotePipeClientOptions configures the tray-side named pipe dialer.
type RemotePipeClientOptions struct {
	PipeName          string
	ServiceName       string // Defaults to "RuruAgent" when ExpectedServerPID == 0
	ExpectedServerPID uint32 // Optional explicit PID override for tests
}

// DialRemoteDesktopPipe connects from the user-session tray to the service's
// remote desktop named pipe using SECURITY_IDENTIFICATION and verifies the
// server PID matches the RuruAgent service before returning the connection.
func DialRemoteDesktopPipe(opts RemotePipeClientOptions) (io.ReadWriteCloser, error) {
	pipeName := opts.PipeName
	if pipeName == "" {
		pipeName = DefaultRemotePipeName
	}

	expectedPID := opts.ExpectedServerPID
	if expectedPID == 0 {
		svcName := opts.ServiceName
		if svcName == "" {
			svcName = "RuruAgent"
		}
		pid, err := queryWindowsServicePID(svcName)
		if err != nil {
			return nil, fmt.Errorf("remotedesktop: verify %s service PID: %w", svcName, err)
		}
		expectedPID = pid
	}

	namePtr, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		namePtr,
		remotePipeClientMask,
		0,
		nil,
		windows.OPEN_EXISTING,
		securitySQOSPresent|securityIdentification|fileFlagOverlapped,
		0,
	)
	if err != nil {
		return nil, err
	}

	var serverPID uint32
	// #nosec G103 -- passing output PID pointer to GetNamedPipeServerProcessId.
	r1, _, pidErr := procGetNamedPipeServerPID.Call(uintptr(h), uintptr(unsafe.Pointer(&serverPID)))
	if r1 == 0 || serverPID == 0 || serverPID != expectedPID {
		_ = windows.CloseHandle(h)
		if r1 == 0 {
			return nil, fmt.Errorf("remotedesktop: query pipe server PID: %w", pidErr)
		}
		return nil, fmt.Errorf("remotedesktop: pipe server PID mismatch (got %d, want %d)", serverPID, expectedPID)
	}

	return newWinPipeConn(h), nil
}

func queryWindowsServicePID(serviceName string) (uint32, error) {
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

// winPipeConn wraps an overlapped Windows named pipe handle as an
// io.ReadWriteCloser safe for concurrent Read and Write calls.
type winPipeConn struct {
	h         windows.Handle
	closeOnce sync.Once
	closed    chan struct{}
}

func newWinPipeConn(h windows.Handle) *winPipeConn {
	return &winPipeConn{
		h:      h,
		closed: make(chan struct{}),
	}
}

func (c *winPipeConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	select {
	case <-c.closed:
		return 0, io.EOF
	default:
	}

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseHandle(ev) }()

	var ov windows.Overlapped
	ov.HEvent = ev
	var pinner runtime.Pinner
	pinner.Pin(&ov)
	pinner.Pin(&p[0])
	defer pinner.Unpin()

	var n uint32
	err = windows.ReadFile(c.h, p, &n, &ov)
	if err == nil {
		return int(n), nil
	}
	if !errors.Is(err, errIOPending) {
		return 0, err
	}
	// #nosec G103 -- waiting for overlapped ReadFile to complete on pinned OVERLAPPED.
	ok, _, ovErr := procGetOverlappedResult.Call(uintptr(c.h), uintptr(unsafe.Pointer(&ov)), uintptr(unsafe.Pointer(&n)), 1)
	if ok == 0 {
		return 0, ovErr
	}
	return int(n), nil
}

func (c *winPipeConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	select {
	case <-c.closed:
		return 0, io.ErrClosedPipe
	default:
	}

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseHandle(ev) }()

	var ov windows.Overlapped
	ov.HEvent = ev
	var pinner runtime.Pinner
	pinner.Pin(&ov)
	pinner.Pin(&p[0])
	defer pinner.Unpin()

	var n uint32
	err = windows.WriteFile(c.h, p, &n, &ov)
	if err == nil {
		return int(n), nil
	}
	if !errors.Is(err, errIOPending) {
		return 0, err
	}
	// #nosec G103 -- waiting for overlapped WriteFile to complete on pinned OVERLAPPED.
	ok, _, ovErr := procGetOverlappedResult.Call(uintptr(c.h), uintptr(unsafe.Pointer(&ov)), uintptr(unsafe.Pointer(&n)), 1)
	if ok == 0 {
		return 0, ovErr
	}
	return int(n), nil
}

func (c *winPipeConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.closed)
		_, _, _ = procCancelIoEx.Call(uintptr(c.h), 0)
		err = windows.CloseHandle(c.h)
	})
	return err
}
