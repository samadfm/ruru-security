// SPDX-License-Identifier: AGPL-3.0-only
package remotedesktop

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestIPCFramingRoundTripAndBounds(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	want := EncodeMouseMove(MouseMoveMessage{X: 640, Y: 480})
	if err := WriteIPCMessage(&buf, want); err != nil {
		t.Fatalf("WriteIPCMessage: %v", err)
	}
	got, err := ReadIPCMessage(&buf)
	if err != nil {
		t.Fatalf("ReadIPCMessage: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("round-trip mismatch: got %x want %x", got, want)
	}

	// Capture request flags round-trip.
	kfRaw := EncodeCaptureRequest(true)
	kf, err := DecodeCaptureRequest(kfRaw)
	if err != nil || !kf {
		t.Fatalf("DecodeCaptureRequest(true): kf=%v err=%v", kf, err)
	}
	incRaw := EncodeCaptureRequest(false)
	kf, err = DecodeCaptureRequest(incRaw)
	if err != nil || kf {
		t.Fatalf("DecodeCaptureRequest(false): kf=%v err=%v", kf, err)
	}
	if _, err := DecodeCaptureRequest([]byte{IPCMsgCaptureRequest, 0xFF}); err == nil {
		t.Fatal("expected unknown capture request flag to fail")
	}

	// Capture error round-trip.
	errRaw := EncodeCaptureError("desktop locked")
	errMsg, err := DecodeCaptureError(errRaw)
	if err != nil || errMsg != "desktop locked" {
		t.Fatalf("DecodeCaptureError: msg=%q err=%v", errMsg, err)
	}

	// Reject empty and oversized writes.
	if err := WriteIPCMessage(&buf, nil); err == nil {
		t.Fatal("expected empty payload write to fail")
	}
	tooBig := make([]byte, MaxIPCMessageBytes+1)
	if err := WriteIPCMessage(&buf, tooBig); err == nil {
		t.Fatal("expected oversized payload write to fail")
	}

	// Reject zero-length and oversized read headers.
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], 0)
	if _, err := ReadIPCMessage(bytes.NewReader(hdr[:])); err == nil {
		t.Fatal("expected zero-length IPC frame to fail")
	}
	binary.BigEndian.PutUint32(hdr[:], MaxIPCMessageBytes+1)
	if _, err := ReadIPCMessage(bytes.NewReader(hdr[:])); err == nil {
		t.Fatal("expected oversized IPC frame header to fail")
	}

	// Reject truncated payload.
	binary.BigEndian.PutUint32(hdr[:], 10)
	trunc := append(hdr[:], 1, 2, 3)
	if _, err := ReadIPCMessage(bytes.NewReader(trunc)); err == nil {
		t.Fatal("expected truncated IPC payload to fail")
	}
}

func TestBuildRemotePipeSDDL(t *testing.T) {
	t.Parallel()

	validSIDs := []string{
		"S-1-5-21-3623811015-3361044348-30300820-1001",
		"S-1-12-1-2785801234-1234567890-987654321-1001",
	}
	for _, sid := range validSIDs {
		sddl, err := BuildRemotePipeSDDL(sid)
		if err != nil {
			t.Fatalf("BuildRemotePipeSDDL(%q) failed: %v", sid, err)
		}
		if !strings.HasPrefix(sddl, "D:P(A;;GA;;;SY)") {
			t.Fatalf("SDDL must start with protected DACL for SYSTEM, got %q", sddl)
		}
		if !strings.Contains(sddl, "(A;;0x0012018b;;;"+sid+")") {
			t.Fatalf("SDDL must grant user SID %q, got %q", sid, sddl)
		}
		if strings.Contains(sddl, ";;;AU)") || strings.Contains(sddl, ";;;WD)") || strings.Contains(sddl, ";;;BU)") {
			t.Fatalf("SDDL must never grant broad group access: %q", sddl)
		}
	}

	invalidSIDs := []string{
		"",
		"   ",
		"AU",
		"WD",
		"SY",
		"S-1-1-0",
		"S-1-5-11",
		"S-1-5-18",
		"S-1-5-32-544",
		"S-1-5-21-1-2-3-1001)(A;;GA;;;WD",
		"S-1-5-21-1-2-3-abc",
		"S-1-5-21-1-2",
	}
	for _, sid := range invalidSIDs {
		if _, err := BuildRemotePipeSDDL(sid); !errors.Is(err, ErrInvalidUserSID) {
			t.Fatalf("BuildRemotePipeSDDL(%q): expected ErrInvalidUserSID, got %v", sid, err)
		}
	}
}

func TestServeDesktopIPCAndPipeSessionRoundTrip(t *testing.T) {
	t.Parallel()

	srvEnd, trayEnd := net.Pipe()
	capStub := &fakeCapturer{}
	inStub := &fakeInput{}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	trayDone := make(chan error, 1)
	go func() {
		defer func() { _ = trayEnd.Close() }()
		trayDone <- ServeDesktopIPC(ctx, trayEnd, capStub, inStub)
	}()

	sess := NewPipeDesktopSession(srvEnd)
	defer func() { _ = sess.Close() }()

	// Request keyframe.
	rawFrame, err := sess.RequestFrame(ctx, true)
	if err != nil {
		t.Fatalf("RequestFrame: %v", err)
	}
	frame, err := DecodeFrame(rawFrame)
	if err != nil || frame.Width != 128 || frame.Height != 64 || len(frame.Tiles) == 0 {
		t.Fatalf("unexpected decoded frame: %+v err=%v", frame, err)
	}

	// Send mouse move, click, and key event over IPC.
	if err := sess.SendInput(ctx, EncodeMouseMove(MouseMoveMessage{X: 20, Y: 30})); err != nil {
		t.Fatalf("SendInput MouseMove: %v", err)
	}
	if err := sess.SendInput(ctx, EncodeMouseButton(MouseButtonMessage{Button: MouseButtonLeft, Down: true, X: 20, Y: 30})); err != nil {
		t.Fatalf("SendInput MouseButton: %v", err)
	}
	if err := sess.SendInput(ctx, EncodeKeyEvent(KeyEventMessage{VKCode: 0x41, Down: true})); err != nil {
		t.Fatalf("SendInput KeyEvent: %v", err)
	}

	// Request a second frame to ensure all queued input messages were processed.
	if _, err := sess.RequestFrame(ctx, false); err != nil {
		t.Fatalf("second RequestFrame: %v", err)
	}

	moves, clicks, keys := inStub.counts()
	if moves != 1 || clicks != 1 || keys != 1 {
		t.Fatalf("expected 1 move, 1 click, 1 key, got moves=%d clicks=%d keys=%d", moves, clicks, keys)
	}

	// Closing session sends StatusEnded and stops ServeDesktopIPC cleanly.
	if err := sess.Close(); err != nil {
		t.Fatalf("sess.Close: %v", err)
	}
	select {
	case err := <-trayDone:
		if err != nil {
			t.Fatalf("ServeDesktopIPC returned error on close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeDesktopIPC did not exit after sess.Close()")
	}
}
