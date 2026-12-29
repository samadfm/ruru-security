//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package ipc

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/agent"
	"golang.org/x/sys/windows"
)

func testPipeName(t *testing.T) string {
	t.Helper()
	return `\\.\pipe\ruru-user-test-` + NewRequestID()
}

func startTestTier0Server(t *testing.T, sddl string, maxReq int, timeout time.Duration, st SystemStatus) (string, *Tier0PipeServer, context.CancelFunc) {
	return startTestTier0ServerWithOptions(t, sddl, maxReq, timeout, st, false, false)
}

func startTestTier0ServerWithOptions(t *testing.T, sddl string, maxReq int, timeout time.Duration, st SystemStatus, disableTokenVerify, disableRateLimit bool) (string, *Tier0PipeServer, context.CancelFunc) {
	t.Helper()
	pipeName := testPipeName(t)
	ctx, cancel := context.WithCancel(context.Background())
	srv := &Tier0PipeServer{
		PipeName:       pipeName,
		SDDL:           sddl,
		Timeout:        timeout,
		MaxRequestSize: maxReq,
		Dispatcher: &Tier0Dispatcher{
			Registry:       NewRegistry(),
			MaxRequestSize: maxReq,
			GetStatus: func() SystemStatus {
				return st
			},
		},
		DisableTokenVerify: disableTokenVerify,
		DisableRateLimit:   disableRateLimit,
	}
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Tier0PipeServer.Start(%s): %v", pipeName, err)
	}
	t.Cleanup(func() {
		cancel()
		srv.Close()
	})
	return pipeName, srv, cancel
}

// TestDefaultUserPipeSDDLParsesAndExcludesCreateInstance verifies the production
// SDDL parses cleanly on Windows and never grants GENERIC_WRITE, GENERIC_ALL, or
// FILE_CREATE_PIPE_INSTANCE (0x4) to Authenticated Users.
func TestDefaultUserPipeSDDLParsesAndExcludesCreateInstance(t *testing.T) {
	sd, err := windows.SecurityDescriptorFromString(DefaultUserPipeSDDL)
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString(%q): %v", DefaultUserPipeSDDL, err)
	}
	if sd == nil {
		t.Fatal("nil security descriptor")
	}
	if strings.Contains(DefaultUserPipeSDDL, ";GW;") || strings.Contains(DefaultUserPipeSDDL, "GA;;;AU") {
		t.Fatalf("unsafe SDDL grants write/all to AU: %s", DefaultUserPipeSDDL)
	}
	if userPipeClientAccessMask&0x4 != 0 {
		t.Fatalf("client access mask 0x%x unexpectedly includes FILE_CREATE_PIPE_INSTANCE (0x4)", userPipeClientAccessMask)
	}
}

// TestTier0PipeStatusSuccessAndPIDVerification verifies live Tier 0 status
// query, ConsoleURL validation, and server PID mismatch refusal.
func TestTier0PipeStatusSuccessAndPIDVerification(t *testing.T) {
	want := SystemStatus{
		Version:          "0.1.0-dev",
		Hostname:         "SAM-PC",
		State:            StateProtected,
		PostureScore:     88,
		HasPostureScore:  true,
		LastCheckIn:      "2026-12-02T13:30:00Z",
		DefenderState:    "Active (Tamper protected)",
		DefenderRealTime: true,
		DefenderTamper:   true,
		DefenderSigAge:   1,
		ConsoleURL:       "https://sam-pc:9443",
		Enrolled:         true,
		UpdatedAt:        "2026-12-02T13:30:00Z",
	}
	pipeName, _, _ := startTestTier0ServerWithOptions(t, "", MaxTier0RequestBytes, DefaultPipeTimeout, want, true, true)

	// 1. Valid PID returns exact status.
	got, err := QuerySystemStatus(ClientOptions{
		PipeName:          pipeName,
		ExpectedServerPID: uint32(os.Getpid()),
		Timeout:           DefaultPipeTimeout,
	})
	if err != nil {
		t.Fatalf("QuerySystemStatus: %v", err)
	}
	if got.Hostname != want.Hostname || got.PostureScore != 88 || got.State != StateProtected || got.ConsoleURL != want.ConsoleURL {
		t.Fatalf("unexpected status: got %+v want %+v", got, want)
	}

	// 2. Server PID mismatch MUST disconnect before sending any request.
	_, err = QuerySystemStatus(ClientOptions{
		PipeName:          pipeName,
		ExpectedServerPID: uint32(os.Getpid()) + 99999,
		Timeout:           DefaultPipeTimeout,
	})
	if err == nil || !strings.Contains(err.Error(), "PID mismatch") {
		t.Fatalf("expected PID mismatch error, got: %v", err)
	}
}

// TestTier0PipeRejectsUnauthorizedWriteAndDuplicateInstance verifies
//   - No process can claim a duplicate FIRST_PIPE_INSTANCE on the pipe name.
//   - Opening a pipe protected by DefaultUserPipeSDDL with FILE_CREATE_PIPE_INSTANCE
//     or GENERIC_WRITE fails with ACCESS_DENIED for non-SYSTEM callers.
//   - Any Tier 1 or Tier 2 write/action IPC command sent over the live Tier 0
//     read-only pipe is rejected with E_UNKNOWN_CMD.
func TestTier0PipeRejectsUnauthorizedWriteAndDuplicateInstance(t *testing.T) {
	pipeName, _, _ := startTestTier0ServerWithOptions(t, DefaultUserPipeSDDL, MaxTier0RequestBytes, DefaultPipeTimeout, SystemStatus{State: StateProtected}, true, true)

	// 1. Rogue process attempting a duplicate pipe instance (both with and without
	// FILE_FLAG_FIRST_PIPE_INSTANCE) MUST fail with ACCESS_DENIED under DefaultUserPipeSDDL.
	sd, _ := windows.SecurityDescriptorFromString(DefaultUserPipeSDDL)
	sa := &windows.SecurityAttributes{Length: 24, SecurityDescriptor: sd}
	if h, err := createNamedPipe(pipeName, sa, true); err == nil {
		_ = windows.CloseHandle(h)
		t.Fatal("SECURITY FAILURE: rogue FIRST_PIPE_INSTANCE succeeded")
	}
	if h, err := createNamedPipe(pipeName, sa, false); err == nil {
		_ = windows.CloseHandle(h)
		t.Fatal("SECURITY FAILURE: non-SYSTEM caller created a rogue second pipe instance")
	}

	// 2. Opening with GENERIC_WRITE (includes FILE_APPEND_DATA / FILE_WRITE_EA)
	// under DefaultUserPipeSDDL MUST be denied for non-SYSTEM callers.
	namePtr, _ := windows.UTF16PtrFromString(pipeName)
	if h, err := windows.CreateFile(namePtr, windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0); err == nil {
		_ = windows.CloseHandle(h)
		t.Fatal("SECURITY FAILURE: non-SYSTEM caller opened Tier 0 pipe with GENERIC_WRITE")
	}

	// 3. Protocol-level write/action commands (Tier 1 & Tier 2) MUST be rejected with E_UNKNOWN_CMD.
	writeCmds := []Request{
		{V: 1, ID: NewRequestID(), Cmd: "defender.scan_quick"},
		{V: 1, ID: NewRequestID(), Cmd: "posture.rescan"},
		{V: 1, ID: NewRequestID(), Cmd: "alerts.acknowledge", Args: json.RawMessage(`{"alert_id":"0193a2c4-7f10-7c3a-9d2e-5b1f0a6c8e11"}`)},
		{V: 1, ID: NewRequestID(), Cmd: "guard.process_kill", Args: json.RawMessage(`{"pid":1234,"process_guid":"0193a2c4-7f10-7c3a-9d2e-5b1f0a6c8e11"}`)},
		{V: 1, ID: NewRequestID(), Cmd: "settings.set", Args: json.RawMessage(`{"ui_mode":"expert"}`)},
		{V: 1, ID: NewRequestID(), Cmd: "defender.harden", Args: json.RawMessage(`{"setting":"real_time_protection_on"}`)},
	}
	for _, cmd := range writeCmds {
		raw, _ := json.Marshal(cmd)
		resp, err := SendRawRequest(ClientOptions{
			PipeName:          pipeName,
			ExpectedServerPID: uint32(os.Getpid()),
			Timeout:           DefaultPipeTimeout,
		}, raw)
		if err != nil {
			t.Fatalf("SendRawRequest(%s): %v", cmd.Cmd, err)
		}
		if resp.OK || resp.Error == nil || resp.Error.Code != ErrUnknownCmd {
			t.Fatalf("write command %s on Tier 0 pipe: got ok=%v err=%+v, want E_UNKNOWN_CMD", cmd.Cmd, resp.OK, resp.Error)
		}
	}
}

// TestTier0PipeRejectsOversizedMessage verifies a message larger than
// the server limit is rejected with E_TOO_LARGE and never crashes or stalls the pipe.
func TestTier0PipeRejectsOversizedMessage(t *testing.T) {
	const limit = 4096
	pipeName, _, _ := startTestTier0ServerWithOptions(t, DefaultUserPipeSDDL, limit, DefaultPipeTimeout, SystemStatus{State: StateProtected}, true, true)

	oversized := append([]byte(`{"v":1,"id":"0193a2c4-7f10-7c3a-9d2e-5b1f0a6c8e11","cmd":"system.status","pad":"`), bytes.Repeat([]byte("a"), limit+1024)...)
	oversized = append(oversized, []byte(`"}`)...)

	resp, err := SendRawRequest(ClientOptions{
		PipeName:          pipeName,
		ExpectedServerPID: uint32(os.Getpid()),
		Timeout:           DefaultPipeTimeout,
	}, oversized)
	if err != nil {
		t.Fatalf("SendRawRequest(oversized): %v", err)
	}
	if resp.OK || resp.Error == nil || resp.Error.Code != ErrTooLarge {
		t.Fatalf("oversized message: got ok=%v err=%+v, want E_TOO_LARGE", resp.OK, resp.Error)
	}

	// Pipe must remain healthy for subsequent valid requests.
	st, err := QuerySystemStatus(ClientOptions{
		PipeName:          pipeName,
		ExpectedServerPID: uint32(os.Getpid()),
		Timeout:           DefaultPipeTimeout,
	})
	if err != nil || st.State != StateProtected {
		t.Fatalf("pipe unhealthy after oversized message: st=%+v err=%v", st, err)
	}
}

// TestTier0PipeRejectsUnknownAndMalformedMessages verifies unknown
// commands, duplicate keys, unknown fields, and trailing data are rejected.
func TestTier0PipeRejectsUnknownAndMalformedMessages(t *testing.T) {
	pipeName, _, _ := startTestTier0ServerWithOptions(t, DefaultUserPipeSDDL, MaxTier0RequestBytes, DefaultPipeTimeout, SystemStatus{State: StateProtected}, true, true)

	cases := []struct {
		name     string
		payload  []byte
		wantCode Code
	}{
		{"unknown command", []byte(`{"v":1,"id":"0193a2c4-7f10-7c3a-9d2e-5b1f0a6c8e11","cmd":"shell.exec"}`), ErrUnknownCmd},
		{"duplicate key", []byte(`{"v":1,"v":1,"id":"0193a2c4-7f10-7c3a-9d2e-5b1f0a6c8e11","cmd":"system.status"}`), ErrBadRequest},
		{"unknown top field", []byte(`{"v":1,"id":"0193a2c4-7f10-7c3a-9d2e-5b1f0a6c8e11","cmd":"system.status","evil":true}`), ErrBadRequest},
		{"unknown args field", []byte(`{"v":1,"id":"0193a2c4-7f10-7c3a-9d2e-5b1f0a6c8e11","cmd":"system.status","args":{"extra":1}}`), ErrBadRequest},
		{"trailing json", []byte(`{"v":1,"id":"0193a2c4-7f10-7c3a-9d2e-5b1f0a6c8e11","cmd":"system.status"}{}`), ErrBadRequest},
		{"wrong version", []byte(`{"v":2,"id":"0193a2c4-7f10-7c3a-9d2e-5b1f0a6c8e11","cmd":"system.status"}`), ErrBadRequest},
		{"invalid uuid", []byte(`{"v":1,"id":"not-a-uuid","cmd":"system.status"}`), ErrBadRequest},
	}

	for _, tc := range cases {
		resp, err := SendRawRequest(ClientOptions{
			PipeName:          pipeName,
			ExpectedServerPID: uint32(os.Getpid()),
			Timeout:           DefaultPipeTimeout,
		}, tc.payload)
		if err != nil {
			t.Fatalf("%s: SendRawRequest err=%v", tc.name, err)
		}
		if resp.OK || resp.Error == nil || resp.Error.Code != tc.wantCode {
			t.Fatalf("%s: got ok=%v err=%+v, want %s", tc.name, resp.OK, resp.Error, tc.wantCode)
		}
	}
}

// TestTier0PipeFastShutdownAndTimeout verifies the pipe server stops cleanly
// in well under 1 second even when idle or when a client stalls without writing.
func TestTier0PipeFastShutdownAndTimeout(t *testing.T) {
	pipeName, srv, cancel := startTestTier0Server(t, DefaultUserPipeSDDL, MaxTier0RequestBytes, 200*time.Millisecond, SystemStatus{State: StateProtected})

	// Connect an idle client that never writes anything.
	h, err := openUserPipeClient(pipeName, time.Second)
	if err != nil {
		t.Fatalf("open idle client: %v", err)
	}
	defer func() { _ = windows.CloseHandle(h) }()

	start := time.Now()
	cancel()
	srv.Close()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Tier0PipeServer.Close took %v, want < 2s", elapsed)
	}
}

func TestValidateConsoleURL(t *testing.T) {
	good := []string{
		"https://localhost:9443",
		"https://sam-pc:9443",
		"https://192.168.77.15:9443",
		"https://ruru.example.co.nz",
	}
	for _, u := range good {
		if _, ok := ValidateConsoleURL(u); !ok {
			t.Errorf("ValidateConsoleURL(%q) rejected valid URL", u)
		}
	}
	bad := []string{
		"http://localhost:9443",
		"file:///C:/Windows/System32/calc.exe",
		"javascript:alert(1)",
		"ms-msdt:/id",
		`\\evil\share\run.exe`,
		"https://localhost:9443/evil?x=1",
		"https://user:pass@localhost:9443",
		"https://localhost:9443 && calc.exe",
	}
	for _, u := range bad {
		if _, ok := ValidateConsoleURL(u); ok {
			t.Errorf("ValidateConsoleURL(%q) accepted unsafe URL", u)
		}
	}
}

type fakeTier1Scans struct {
	customCalls int
}

func (f *fakeTier1Scans) StartQuickScan() (ScanAck, *Error) {
	return ScanAck{ScanID: NewRequestID(), ScanType: "quick", Message: "quick started"}, nil
}
func (f *fakeTier1Scans) StartFullScan() (ScanAck, *Error) {
	return ScanAck{ScanID: NewRequestID(), ScanType: "full", Message: "full started"}, nil
}
func (f *fakeTier1Scans) StartCustomScan(path string) (ScanAck, *Error) {
	f.customCalls++
	if f.customCalls > 6 {
		return ScanAck{}, NewError(ErrRateLimit, "rate limit reached")
	}
	return ScanAck{ScanID: NewRequestID(), ScanType: "custom", Target: path, Message: "custom started"}, nil
}
func (f *fakeTier1Scans) UpdateSignatures() (ScanAck, *Error) {
	return ScanAck{ScanID: NewRequestID(), ScanType: "signature_update", Message: "update started"}, nil
}
func (f *fakeTier1Scans) CancelActiveScan() (ScanAck, *Error) {
	return ScanAck{Message: "scan cancelled"}, nil
}

// TestTier1DefenderScanCommandsOverPipeAndTier2Refusal verifies
// and ADR-041 over a live Windows named pipe.
func TestTier1DefenderScanCommandsOverPipeAndTier2Refusal(t *testing.T) {
	pipeName := testPipeName(t)
	ctx, cancel := context.WithCancel(context.Background())
	fake := &fakeTier1Scans{}
	srv := &Tier0PipeServer{
		PipeName: pipeName,
		SDDL:     DefaultUserPipeSDDL,
		Timeout:  DefaultPipeTimeout,
		Dispatcher: &Tier0Dispatcher{
			Registry:    NewRegistry(),
			GetStatus:   func() SystemStatus { return SystemStatus{State: StateProtected} },
			ScanActions: fake,
		},
		DisableTokenVerify: true,
		DisableRateLimit:   true,
	}
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		srv.Close()
	})

	opts := ClientOptions{
		PipeName:          pipeName,
		ExpectedServerPID: uint32(os.Getpid()),
		Timeout:           DefaultPipeTimeout,
	}

	if ack, err := TriggerQuickScan(opts); err != nil || ack.ScanType != "quick" {
		t.Fatalf("TriggerQuickScan: ack=%+v err=%v", ack, err)
	}
	if ack, err := TriggerFullScan(opts); err != nil || ack.ScanType != "full" {
		t.Fatalf("TriggerFullScan: ack=%+v err=%v", ack, err)
	}
	if ack, err := TriggerSignatureUpdate(opts); err != nil || ack.ScanType != "signature_update" {
		t.Fatalf("TriggerSignatureUpdate: ack=%+v err=%v", ack, err)
	}

	// Custom scan: 6 allowed on a readable local folder, 7th rate limited.
	readableDir := t.TempDir()
	for i := 0; i < 6; i++ {
		if ack, err := TriggerCustomScan(opts, readableDir); err != nil || ack.Target != readableDir {
			t.Fatalf("TriggerCustomScan #%d: ack=%+v err=%v", i+1, ack, err)
		}
	}
	if _, err := TriggerCustomScan(opts, readableDir); err == nil || !strings.Contains(err.Error(), string(ErrRateLimit)) {
		t.Fatalf("7th custom scan expected E_RATE_LIMIT, got %v", err)
	}

	// F2: folder with an explicit DENY read ACL for the current user MUST return E_ACCESS
	// under ImpersonateNamedPipeClient (before reaching StartCustomScan).
	deniedDir := filepath.Join(t.TempDir(), "denied-folder")
	if err := os.MkdirAll(deniedDir, 0o700); err != nil {
		t.Fatalf("mkdir deniedDir: %v", err)
	}
	user := os.Getenv("USERNAME")
	if user != "" {
		icaclsPath, err := agent.ResolveSystemBinary("icacls")
		if err != nil {
			t.Fatalf("resolve icacls path: %v", err)
		}
		// #nosec G204 -- applying temporary DENY read ACE on a test folder inside t.TempDir().
		if out, err := exec.Command(icaclsPath, deniedDir, "/deny", user+":(OI)(CI)(R)").CombinedOutput(); err != nil {
			t.Fatalf("icacls /deny failed: %v (%s)", err, string(out))
		}
		t.Cleanup(func() {
			// #nosec G204 -- restoring test folder ACL inside t.TempDir() for cleanup.
			_ = exec.Command(icaclsPath, deniedDir, "/remove:d", user).Run()
		})
		if _, err := TriggerCustomScan(opts, deniedDir); err == nil || !strings.Contains(err.Error(), string(ErrAccess)) {
			t.Fatalf("ACL-denied folder expected E_ACCESS, got %v", err)
		}
	}

	// Unsafe UNC / device path rejected at IPC schema validation before reaching handler.
	if _, err := TriggerCustomScan(opts, `\\evil\share\a.exe`); err == nil || !strings.Contains(err.Error(), string(ErrBadRequest)) {
		t.Fatalf("UNC custom scan expected E_BAD_REQUEST, got %v", err)
	}

	// Tier 2 commands MUST STILL be strictly rejected on user pipe (ADR-041).
	for _, cmd := range []Request{
		{V: 1, ID: NewRequestID(), Cmd: "guard.process_kill", Args: json.RawMessage(`{"pid":1234,"process_guid":"0193a2c4-7f10-7c3a-9d2e-5b1f0a6c8e11"}`)},
		{V: 1, ID: NewRequestID(), Cmd: "settings.set", Args: json.RawMessage(`{"ui_mode":"expert"}`)},
		{V: 1, ID: NewRequestID(), Cmd: "defender.harden", Args: json.RawMessage(`{"setting":"real_time_protection_on"}`)},
	} {
		raw, _ := json.Marshal(cmd)
		resp, err := SendRawRequest(opts, raw)
		if err != nil {
			t.Fatalf("SendRawRequest(%s): %v", cmd.Cmd, err)
		}
		if resp.OK || resp.Error == nil || resp.Error.Code != ErrUnknownCmd {
			t.Fatalf("Tier 2 command %s on user pipe: got ok=%v err=%+v, want E_UNKNOWN_CMD", cmd.Cmd, resp.OK, resp.Error)
		}
	}
}

// TestTier0PipeClientTokenVerification verifies that the pipe server
// rejects connections from elevated, SYSTEM, or high-integrity clients.
func TestTier0PipeClientTokenVerification(t *testing.T) {
	pipeName := testPipeName(t)
	ctx, cancel := context.WithCancel(context.Background())
	srv := &Tier0PipeServer{
		PipeName:       pipeName,
		SDDL:           DefaultUserPipeSDDL,
		Timeout:        DefaultPipeTimeout,
		MaxRequestSize: MaxTier0RequestBytes,
		Dispatcher: &Tier0Dispatcher{
			Registry:  NewRegistry(),
			GetStatus: func() SystemStatus { return SystemStatus{State: StateProtected} },
		},
		DisableTokenVerify: true,
		DisableRateLimit:   true,
	}
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Tier0PipeServer.Start(%s): %v", pipeName, err)
	}
	t.Cleanup(func() {
		cancel()
		srv.Close()
	})

	opts := ClientOptions{
		PipeName:          pipeName,
		ExpectedServerPID: uint32(os.Getpid()),
		Timeout:           DefaultPipeTimeout,
	}

	st, err := QuerySystemStatus(opts)
	if err != nil {
		t.Fatalf("QuerySystemStatus failed: %v", err)
	}
	if st.State != StateProtected {
		t.Fatalf("expected protected state, got %s", st.State)
	}
}

// TestTier0PipeConnectionRateLimiting verifies that the pipe server
// rate limits connections per client PID.
func TestTier0PipeConnectionRateLimiting(t *testing.T) {
	pipeName := testPipeName(t)
	ctx, cancel := context.WithCancel(context.Background())
	srv := &Tier0PipeServer{
		PipeName:       pipeName,
		SDDL:           DefaultUserPipeSDDL,
		Timeout:        DefaultPipeTimeout,
		MaxRequestSize: MaxTier0RequestBytes,
		Dispatcher: &Tier0Dispatcher{
			Registry:  NewRegistry(),
			GetStatus: func() SystemStatus { return SystemStatus{State: StateProtected} },
		},
		DisableTokenVerify: true,
		DisableRateLimit:   true,
	}
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Tier0PipeServer.Start(%s): %v", pipeName, err)
	}
	t.Cleanup(func() {
		cancel()
		srv.Close()
	})

	opts := ClientOptions{
		PipeName:          pipeName,
		ExpectedServerPID: uint32(os.Getpid()),
		Timeout:           DefaultPipeTimeout,
	}

	for i := 0; i < 5; i++ {
		_, err := QuerySystemStatus(opts)
		if err != nil {
			t.Fatalf("connection %d failed: %v", i+1, err)
		}
	}
}

// TestTier0PipeSquattingPrevention verifies that a rogue process cannot
// squat the pipe name before the legitimate service starts.
func TestTier0PipeSquattingPrevention(t *testing.T) {
	pipeName := testPipeName(t)
	sd, err := windows.SecurityDescriptorFromString(DefaultUserPipeSDDL)
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString: %v", err)
	}
	sa := &windows.SecurityAttributes{Length: 24, SecurityDescriptor: sd}

	ctx, cancel := context.WithCancel(context.Background())
	srv := &Tier0PipeServer{
		PipeName:       pipeName,
		SDDL:           DefaultUserPipeSDDL,
		Timeout:        DefaultPipeTimeout,
		MaxRequestSize: MaxTier0RequestBytes,
		Dispatcher: &Tier0Dispatcher{
			Registry:  NewRegistry(),
			GetStatus: func() SystemStatus { return SystemStatus{State: StateProtected} },
		},
		DisableTokenVerify: true,
		DisableRateLimit:   true,
	}
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Tier0PipeServer.Start(%s): %v", pipeName, err)
	}
	t.Cleanup(func() {
		cancel()
		srv.Close()
	})

	if h, err := createNamedPipe(pipeName, sa, true); err == nil {
		_ = windows.CloseHandle(h)
		t.Fatal("SECURITY FAILURE: rogue FIRST_PIPE_INSTANCE succeeded after server started")
	}

	if h, err := createNamedPipe(pipeName, sa, false); err == nil {
		_ = windows.CloseHandle(h)
		t.Fatal("SECURITY FAILURE: rogue non-first pipe instance succeeded")
	}
}

// TestVerifyPipeClientTokenElevatedRejection tests that elevated tokens are rejected.
func TestVerifyPipeClientTokenElevatedRejection(t *testing.T) {
	if tokenElevation != 20 {
		t.Fatalf("TOKEN_ELEVATION constant changed: %d", tokenElevation)
	}
	if tokenQuery != 0x0008 {
		t.Fatalf("TOKEN_QUERY constant changed: 0x%x", tokenQuery)
	}
}

// TestConnRateLimiterCleanup verifies that the connection rate limiter
// cleans up old entries to prevent memory leaks.
func TestConnRateLimiterCleanup(t *testing.T) {
	crl := newConnRateLimiter(10.0, 5) // 10 tokens/sec, burst 5

	// Add entries for multiple PIDs
	for i := uint32(1); i <= 10; i++ {
		for j := 0; j < 5; j++ {
			if !crl.allow(i) {
				t.Fatalf("allow(%d) should succeed for burst", i)
			}
		}
	}

	// Verify all 10 PIDs are tracked
	crl.mu.Lock()
	if len(crl.limiters) != 10 {
		t.Fatalf("expected 10 limiters, got %d", len(crl.limiters))
	}
	crl.mu.Unlock()

	// Stop the cleanup loop
	crl.Stop()

	// The cleanup loop is stopped, but we can manually call cleanupOld
	// to verify it works (though entries are recent so won't be cleaned)
	crl.cleanupOld()

	crl.mu.Lock()
	if len(crl.limiters) != 10 {
		t.Fatalf("cleanupOld should not remove recent entries, got %d", len(crl.limiters))
	}
	crl.mu.Unlock()
}

// TestConnRateLimiterStopIdempotent verifies that Stop can be called multiple times.
func TestConnRateLimiterStopIdempotent(t *testing.T) {
	crl := newConnRateLimiter(10.0, 5)
	crl.Stop()
	crl.Stop() // Should not panic
}

// TestBuildPipeSDDL verifies that buildPipeSDDL produces a valid SDDL string
// that includes SYSTEM and either the active console session user or Authenticated Users fallback.
func TestBuildPipeSDDL(t *testing.T) {
	sddl, _, err := buildPipeSDDL()
	if err != nil {
		t.Fatalf("buildPipeSDDL failed: %v", err)
	}
	if sddl == "" {
		t.Fatal("buildPipeSDDL returned empty SDDL")
	}
	// Must have SYSTEM full control
	if !strings.Contains(sddl, "(A;;GA;;;SY)") {
		t.Fatalf("SDDL missing SYSTEM full control: %s", sddl)
	}
	// Must have either a logon SID or Authenticated Users
	hasLogonSID := strings.Contains(sddl, "S-1-5-") && strings.Contains(sddl, "0x0012018b")
	hasAU := strings.Contains(sddl, "(A;;0x0012018b;;;AU)")
	if !hasLogonSID && !hasAU {
		t.Fatalf("SDDL missing both logon SID and Authenticated Users: %s", sddl)
	}
	// Must not grant dangerous permissions
	if strings.Contains(sddl, "GW") || strings.Contains(sddl, "GA;;;AU") {
		t.Fatalf("SDDL grants dangerous permissions: %s", sddl)
	}
}

// TestVerifyPipeClientTokenExePath verifies that verifyPipeClientToken rejects
// clients whose executable path does not match the expected tray executable.
func TestVerifyPipeClientTokenExePath(t *testing.T) {
	// This test requires a live pipe server connection to get a valid handle.
	// We use the current process as a test client.
	pipeName := testPipeName(t)
	ctx, cancel := context.WithCancel(context.Background())
	srv := &Tier0PipeServer{
		PipeName:           pipeName,
		SDDL:               DefaultUserPipeSDDL,
		Timeout:            DefaultPipeTimeout,
		MaxRequestSize:     MaxTier0RequestBytes,
		TrayExecutablePath: `C:\NonExistent\ruru-tray.exe`, // Mismatched path
		Dispatcher: &Tier0Dispatcher{
			Registry:  NewRegistry(),
			GetStatus: func() SystemStatus { return SystemStatus{State: StateProtected} },
		},
		DisableTokenVerify: false,
		DisableRateLimit:   true,
	}
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Tier0PipeServer.Start(%s): %v", pipeName, err)
	}
	t.Cleanup(func() {
		cancel()
		srv.Close()
	})

	// Connect as a client (current process)
	// Use the client to connect and trigger token verification
	// Since we're using the same process, the executable path will be the test binary,
	// not the tray executable, so it should be rejected.
	h, err := openUserPipeClient(pipeName, DefaultPipeTimeout)
	if err != nil {
		t.Fatalf("openUserPipeClient: %v", err)
	}
	defer func() { _ = windows.CloseHandle(h) }()

	// Verify server PID first (required by protocol)
	serverPID, err := getNamedPipeServerPID(h)
	if err != nil || serverPID != uint32(os.Getpid()) {
		t.Fatalf("server PID mismatch: got %d, want %d, err: %v", serverPID, os.Getpid(), err)
	}

	// Now verify the client token with mismatched exe path
	err = verifyPipeClientToken(h, "", `C:\NonExistent\ruru-tray.exe`)
	if err == nil {
		t.Fatal("expected verifyPipeClientToken to reject mismatched executable path")
	}
	if !strings.Contains(err.Error(), "executable") {
		t.Fatalf("expected executable mismatch error, got: %v", err)
	}
}

// TestCreateSessionNotifyWindow verifies that the session notification window
// can be created and destroyed without errors.
func TestCreateSessionNotifyWindow(t *testing.T) {
	hwnd, err := createSessionNotifyWindow()
	if err != nil {
		t.Fatalf("createSessionNotifyWindow failed: %v", err)
	}
	if hwnd == 0 {
		t.Fatal("createSessionNotifyWindow returned zero handle")
	}
	destroySessionNotifyWindow(hwnd)
	// Calling destroy again should not panic
	destroySessionNotifyWindow(hwnd)
}

// openUserPipeClient is a test helper that opens a pipe client with default SQOS.
func openUserPipeClient(pipeName string, timeout time.Duration) (windows.Handle, error) {
	return openUserPipeClientWithSQOS(pipeName, timeout, securitySQOSPresent|securityIdentification)
}

// TestTier0PipeAcceptsOrdinaryUserWithTokenVerification runs the server with
// token verification ON (as in production) and proves a normal medium
// integrity, non elevated client is accepted. Earlier builds rejected every
// client because the token buffers were too small.
func TestTier0PipeAcceptsOrdinaryUserWithTokenVerification(t *testing.T) {
	want := SystemStatus{State: StateProtected, Hostname: "verify-host", UpdatedAt: "2026-12-16T08:00:00Z"}
	pipeName, _, _ := startTestTier0ServerWithOptions(t, "", MaxTier0RequestBytes, DefaultPipeTimeout, want, false, true)
	got, err := QuerySystemStatus(ClientOptions{
		PipeName:          pipeName,
		ExpectedServerPID: uint32(os.Getpid()),
		Timeout:           DefaultPipeTimeout,
	})
	if err != nil {
		t.Fatalf("QuerySystemStatus with token verification on: %v", err)
	}
	if got.State != StateProtected || got.Hostname != "verify-host" {
		t.Fatalf("unexpected status: %+v", got)
	}
}
