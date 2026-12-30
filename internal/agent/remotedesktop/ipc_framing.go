// SPDX-License-Identifier: AGPL-3.0-only
package remotedesktop

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
)

// DefaultRemotePipeName is the Windows named pipe used between the session 0
// RuruAgent service and the logged-in user's Ruru tray process for remote
// desktop frame capture and input injection.
const DefaultRemotePipeName = `\\.\pipe\ruru-remote-desktop`

// MaxIPCMessageBytes caps any single local IPC message between the service and
// the tray at 2 MiB, matching the WebSocket relay frame limit.
const MaxIPCMessageBytes = 2 << 20

// Local IPC control opcodes (high range so they never collide with WebSocket
// protocol message types 0x01..0x06).
const (
	IPCMsgCaptureRequest byte = 0x81
	IPCMsgCaptureError   byte = 0x82
)

// Capture request flag bits.
const (
	CaptureFlagKeyframe byte = 0x01
)

// Local IPC pipe access mask for the logged-in user:
// FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES.
const remotePipeUserAccessHex = "0x0012018b"

var (
	// ErrNoInteractiveUser indicates no interactive user is signed in on the
	// active console session.
	ErrNoInteractiveUser = errors.New("remotedesktop: no interactive user is signed in")
	// ErrTrayUnavailable indicates the Ruru tray process is not running or did
	// not connect to the remote desktop IPC pipe in time.
	ErrTrayUnavailable = errors.New("remotedesktop: Ruru tray process is not available in the user session")
	// ErrInvalidUserSID indicates a Windows SID string is invalid or too broad
	// for the remote desktop named pipe ACL.
	ErrInvalidUserSID = errors.New("remotedesktop: invalid or overly broad user SID")
)

// DesktopSession is an active IPC channel from the session 0 service to the
// user-session tray process that performs GDI screen capture and SendInput.
type DesktopSession interface {
	// RequestFrame asks the tray to capture the desktop and return an encoded
	// v1 binary FrameMessage (0x01). When forceKeyframe is true the tray resets
	// its tile differ so all tiles are sent.
	RequestFrame(ctx context.Context, forceKeyframe bool) ([]byte, error)
	// SendInput forwards a validated v1 binary input message (0x02..0x05) to
	// the tray for SendInput injection.
	SendInput(ctx context.Context, rawInput []byte) error
	// Done is closed when the tray disconnects or the IPC channel ends.
	Done() <-chan struct{}
	// Close ends the IPC session and signals the tray to stop.
	Close() error
}

// DesktopConnector establishes a DesktopSession with the user-session tray.
type DesktopConnector interface {
	Connect(ctx context.Context) (DesktopSession, error)
}

// BuildRemotePipeSDDL constructs a protected SDDL security descriptor string
// that grants full access (GA) to SYSTEM (SY) and read/write pipe access
// (0x0012018b) exclusively to userSID. It rejects empty, malformed, or broad
// well-known SIDs (such as Everyone, Authenticated Users, or Builtin groups).
func BuildRemotePipeSDDL(userSID string) (string, error) {
	sid := strings.TrimSpace(userSID)
	if !isStrictUserSID(sid) {
		return "", fmt.Errorf("%w: %q", ErrInvalidUserSID, sid)
	}
	return "D:P(A;;GA;;;SY)(A;;" + remotePipeUserAccessHex + ";;;" + sid + ")", nil
}

// isStrictUserSID accepts only strict numeric Windows local/domain user SIDs
// (S-1-5-21-<d>-<d>-<d>-<rid>) and Entra ID user SIDs
// (S-1-12-1-<d>-<d>-<d>-<rid>), preventing SDDL injection or broad group grants.
func isStrictUserSID(sid string) bool {
	if len(sid) == 0 || len(sid) > 128 {
		return false
	}
	var rest string
	switch {
	case strings.HasPrefix(sid, "S-1-5-21-"):
		rest = strings.TrimPrefix(sid, "S-1-5-21-")
	case strings.HasPrefix(sid, "S-1-12-1-"):
		rest = strings.TrimPrefix(sid, "S-1-12-1-")
	default:
		return false
	}
	parts := strings.Split(rest, "-")
	// Domain/machine user SIDs have 3 authority sub-IDs plus 1 RID = 4 parts.
	if len(parts) < 4 || len(parts) > 8 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 10 {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

// WriteIPCMessage writes a length-prefixed binary IPC message (4-byte big
// endian length followed by payload) to w.
func WriteIPCMessage(w io.Writer, payload []byte) error {
	if len(payload) == 0 || len(payload) > MaxIPCMessageBytes {
		return fmt.Errorf("%w: invalid IPC payload length %d", ErrInvalidMessage, len(payload))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload))) // #nosec G115 -- payload length is checked <= MaxIPCMessageBytes (2 MiB), well within uint32.
	if err := writeAll(w, hdr[:]); err != nil {
		return err
	}
	return writeAll(w, payload)
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// ReadIPCMessage reads a length-prefixed binary IPC message from r, enforcing
// MaxIPCMessageBytes.
func ReadIPCMessage(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxIPCMessageBytes {
		return nil, fmt.Errorf("%w: IPC message length %d out of range", ErrInvalidMessage, n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// EncodeCaptureRequest encodes a service-to-tray capture request.
func EncodeCaptureRequest(forceKeyframe bool) []byte {
	var flags byte
	if forceKeyframe {
		flags = CaptureFlagKeyframe
	}
	return []byte{IPCMsgCaptureRequest, flags}
}

// DecodeCaptureRequest decodes a service-to-tray capture request.
func DecodeCaptureRequest(data []byte) (bool, error) {
	if len(data) != 2 || data[0] != IPCMsgCaptureRequest {
		return false, ErrInvalidMessage
	}
	if data[1]&^CaptureFlagKeyframe != 0 {
		return false, ErrInvalidMessage
	}
	return data[1]&CaptureFlagKeyframe != 0, nil
}

// EncodeCaptureError encodes a tray-to-service capture failure message.
func EncodeCaptureError(msg string) []byte {
	clean := strings.TrimSpace(msg)
	if clean == "" {
		clean = "desktop capture failed"
	}
	if len(clean) > 512 {
		clean = clean[:512]
	}
	buf := make([]byte, 1+len(clean))
	buf[0] = IPCMsgCaptureError
	copy(buf[1:], clean)
	return buf
}

// DecodeCaptureError decodes a tray-to-service capture failure message.
func DecodeCaptureError(data []byte) (string, error) {
	if len(data) < 2 || data[0] != IPCMsgCaptureError {
		return "", ErrInvalidMessage
	}
	return string(data[1:]), nil
}

type ipcFrameResult struct {
	raw []byte
	err error
}

// PipeDesktopSession implements DesktopSession over any full-duplex
// io.ReadWriteCloser (a Windows named pipe in production or net.Pipe in tests).
type PipeDesktopSession struct {
	rw        io.ReadWriteCloser
	writeMu   sync.Mutex
	reqMu     sync.Mutex
	frameCh   chan ipcFrameResult
	doneCh    chan struct{}
	closeOnce sync.Once
}

// NewPipeDesktopSession wraps an established IPC pipe connection and starts
// its background reader loop.
func NewPipeDesktopSession(rw io.ReadWriteCloser) *PipeDesktopSession {
	s := &PipeDesktopSession{
		rw:      rw,
		frameCh: make(chan ipcFrameResult, 1),
		doneCh:  make(chan struct{}),
	}
	go s.readLoop()
	return s
}

func (s *PipeDesktopSession) readLoop() {
	defer close(s.doneCh)
	for {
		msg, err := ReadIPCMessage(s.rw)
		if err != nil {
			return
		}
		if len(msg) == 0 {
			return
		}
		switch msg[0] {
		case MsgTypeFrame:
			select {
			case s.frameCh <- ipcFrameResult{raw: msg}:
			default:
			}
		case IPCMsgCaptureError:
			errText, decErr := DecodeCaptureError(msg)
			if decErr != nil {
				errText = "desktop capture failed"
			}
			select {
			case s.frameCh <- ipcFrameResult{err: errors.New(errText)}:
			default:
			}
		case MsgTypeSessionStatus:
			st, decErr := DecodeSessionStatus(msg)
			if decErr == nil && st.Status == StatusEnded {
				return
			}
		}
	}
}

// RequestFrame asks the tray for the next binary FrameMessage (0x01).
func (s *PipeDesktopSession) RequestFrame(ctx context.Context, forceKeyframe bool) ([]byte, error) {
	s.reqMu.Lock()
	defer s.reqMu.Unlock()

	select {
	case <-s.doneCh:
		return nil, ErrTrayUnavailable
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	s.writeMu.Lock()
	err := WriteIPCMessage(s.rw, EncodeCaptureRequest(forceKeyframe))
	s.writeMu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTrayUnavailable, err)
	}

	select {
	case res := <-s.frameCh:
		if res.err != nil {
			return nil, res.err
		}
		return res.raw, nil
	case <-s.doneCh:
		return nil, ErrTrayUnavailable
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// SendInput forwards a validated binary input message (0x02..0x05) to the tray.
func (s *PipeDesktopSession) SendInput(ctx context.Context, rawInput []byte) error {
	select {
	case <-s.doneCh:
		return ErrTrayUnavailable
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	s.writeMu.Lock()
	err := WriteIPCMessage(s.rw, rawInput)
	s.writeMu.Unlock()
	return err
}

// Done is closed when the underlying IPC pipe closes or the tray sends StatusEnded.
func (s *PipeDesktopSession) Done() <-chan struct{} {
	return s.doneCh
}

// Close notifies the tray with StatusEnded and closes the underlying pipe.
func (s *PipeDesktopSession) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.writeMu.Lock()
		_ = WriteIPCMessage(s.rw, EncodeSessionStatus(StatusEnded))
		s.writeMu.Unlock()
		closeErr = s.rw.Close()
	})
	return closeErr
}

// ServeDesktopIPC runs the user-session tray side of the remote desktop IPC
// channel. It reads capture requests and input events from rw, performs screen
// capture + 64x64 JPEG tile diffing via capturer, injects mouse/keyboard input
// via input, and stops cleanly when ctx is cancelled, StatusEnded arrives, or
// rw closes.
func ServeDesktopIPC(ctx context.Context, rw io.ReadWriteCloser, capturer Capturer, input InputApplier) error {
	if capturer == nil {
		capturer = NewOSCapturer()
	}
	if input == nil {
		input = NewOSInputApplier()
	}

	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = rw.Close()
		case <-stopWatch:
		}
	}()

	differ := NewTileDiffer()
	var screenW, screenH int

	for {
		msg, err := ReadIPCMessage(rw)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if len(msg) == 0 {
			continue
		}
		switch msg[0] {
		case IPCMsgCaptureRequest:
			forceKeyframe, decErr := DecodeCaptureRequest(msg)
			if decErr != nil {
				continue
			}
			if forceKeyframe {
				differ.Reset()
			}
			img, capErr := capturer.Capture()
			if capErr != nil {
				if wErr := WriteIPCMessage(rw, EncodeCaptureError(capErr.Error())); wErr != nil {
					return wErr
				}
				continue
			}
			frame, diffErr := differ.Diff(img)
			if diffErr != nil {
				if wErr := WriteIPCMessage(rw, EncodeCaptureError(diffErr.Error())); wErr != nil {
					return wErr
				}
				continue
			}
			screenW = int(frame.Width)
			screenH = int(frame.Height)
			rawFrame, encErr := EncodeFrame(frame)
			if encErr != nil {
				if wErr := WriteIPCMessage(rw, EncodeCaptureError(encErr.Error())); wErr != nil {
					return wErr
				}
				continue
			}
			if wErr := WriteIPCMessage(rw, rawFrame); wErr != nil {
				return wErr
			}

		case MsgTypeMouseMove, MsgTypeMouseButton, MsgTypeMouseWheel, MsgTypeKeyEvent:
			ev, decErr := DecodeInput(msg)
			if decErr != nil {
				continue
			}
			switch e := ev.(type) {
			case MouseMoveMessage:
				if screenW > 0 && screenH > 0 {
					_ = input.MouseMove(int(e.X), int(e.Y), screenW, screenH)
				}
			case MouseButtonMessage:
				if screenW > 0 && screenH > 0 {
					_ = input.MouseButton(e.Button, e.Down, int(e.X), int(e.Y), screenW, screenH)
				}
			case MouseWheelMessage:
				_ = input.MouseWheel(e.DeltaX, e.DeltaY)
			case KeyEventMessage:
				_ = input.KeyEvent(e.VKCode, e.Down)
			}

		case MsgTypeSessionStatus:
			st, decErr := DecodeSessionStatus(msg)
			if decErr == nil && st.Status == StatusEnded {
				return nil
			}
		}
	}
}

// inProcessPipeConnector connects Manager to a local Capturer and InputApplier
// over an in-memory net.Pipe using the exact same IPC framing as production.
type inProcessPipeConnector struct {
	capturer Capturer
	input    InputApplier
}

func (c *inProcessPipeConnector) Connect(ctx context.Context) (DesktopSession, error) {
	srvEnd, trayEnd := net.Pipe()
	go func() {
		defer func() { _ = trayEnd.Close() }()
		_ = ServeDesktopIPC(ctx, trayEnd, c.capturer, c.input)
	}()
	return NewPipeDesktopSession(srvEnd), nil
}
