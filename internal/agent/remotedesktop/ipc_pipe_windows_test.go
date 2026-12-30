//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package remotedesktop

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func currentProcessUserSID(t *testing.T) string {
	t.Helper()
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
		t.Fatalf("OpenProcessToken: %v", err)
	}
	defer func() { _ = tok.Close() }()
	tu, err := tok.GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	return tu.User.Sid.String()
}

func TestBuildRemotePipeSDDLParsesOnWindows(t *testing.T) {
	t.Parallel()

	sid := currentProcessUserSID(t)
	sddl, err := BuildRemotePipeSDDL(sid)
	if err != nil {
		t.Fatalf("BuildRemotePipeSDDL(%q): %v", sid, err)
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil || sd == nil {
		t.Fatalf("SecurityDescriptorFromString(%q): sd=%v err=%v", sddl, sd, err)
	}
}

func TestNamedPipeConnectorEndToEndAndTrayAbsent(t *testing.T) {
	t.Parallel()

	userSID := currentProcessUserSID(t)
	pid := uint32(os.Getpid()) // #nosec G115 -- Windows PID is a 32-bit unsigned integer.

	// 1. When no tray connects, Connect fails with ErrTrayUnavailable.
	absentPipe := fmt.Sprintf(`\\.\pipe\ruru-remote-test-absent-%d-%d`, pid, time.Now().UnixNano())
	absentConn := &NamedPipeConnector{
		PipeName:       absentPipe,
		ConnectTimeout: 150 * time.Millisecond,
		LookupActiveUser: func() (uint32, string, error) {
			return 1, userSID, nil
		},
		SkipSessionCheck: true,
	}
	if _, err := absentConn.Connect(context.Background()); !errors.Is(err, ErrTrayUnavailable) {
		t.Fatalf("expected ErrTrayUnavailable when tray is absent, got %v", err)
	}

	// 2. When no user is logged in, Connect fails immediately with ErrNoInteractiveUser.
	noUserConn := &NamedPipeConnector{
		PipeName:       absentPipe,
		ConnectTimeout: 150 * time.Millisecond,
		LookupActiveUser: func() (uint32, string, error) {
			return 0, "", ErrNoInteractiveUser
		},
	}
	if _, err := noUserConn.Connect(context.Background()); !errors.Is(err, ErrNoInteractiveUser) {
		t.Fatalf("expected ErrNoInteractiveUser, got %v", err)
	}

	// 3. Full named pipe round-trip between service connector and tray dialer.
	livePipe := fmt.Sprintf(`\\.\pipe\ruru-remote-test-live-%d-%d`, pid, time.Now().UnixNano())
	connector := &NamedPipeConnector{
		PipeName:       livePipe,
		ConnectTimeout: 3 * time.Second,
		LookupActiveUser: func() (uint32, string, error) {
			return 1, userSID, nil
		},
		SkipSessionCheck: true,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	capStub := &fakeCapturer{}
	inStub := &fakeInput{}
	trayDone := make(chan error, 1)

	go func() {
		// Retry briefly until the server creates the pipe.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			rw, err := DialRemoteDesktopPipe(RemotePipeClientOptions{
				PipeName:          livePipe,
				ExpectedServerPID: pid,
			})
			if err == nil {
				defer func() { _ = rw.Close() }()
				trayDone <- ServeDesktopIPC(ctx, rw, capStub, inStub)
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		trayDone <- errors.New("timed out dialing test named pipe")
	}()

	sess, err := connector.Connect(ctx)
	if err != nil {
		t.Fatalf("NamedPipeConnector.Connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	rawFrame, err := sess.RequestFrame(ctx, true)
	if err != nil {
		t.Fatalf("RequestFrame over named pipe: %v", err)
	}
	frame, err := DecodeFrame(rawFrame)
	if err != nil || frame.Width != 128 || frame.Height != 64 || len(frame.Tiles) == 0 {
		t.Fatalf("unexpected frame over named pipe: %+v err=%v", frame, err)
	}

	if err := sess.SendInput(ctx, EncodeKeyEvent(KeyEventMessage{VKCode: 0x41, Down: true})); err != nil {
		t.Fatalf("SendInput over named pipe: %v", err)
	}
	if _, err := sess.RequestFrame(ctx, false); err != nil {
		t.Fatalf("second RequestFrame over named pipe: %v", err)
	}
	if _, _, keys := inStub.counts(); keys != 1 {
		t.Fatalf("expected 1 key event over named pipe, got %d", keys)
	}

	if err := sess.Close(); err != nil {
		t.Fatalf("sess.Close: %v", err)
	}
	select {
	case err := <-trayDone:
		if err != nil {
			t.Fatalf("tray ServeDesktopIPC error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("tray did not exit after sess.Close")
	}
}
