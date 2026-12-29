//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package remotedesktop

import (
	"errors"
	"unsafe"
)

var procSendInput = modUser32.NewProc("SendInput")

const (
	inputMouse    = 0
	inputKeyboard = 1

	mouseEventFMove       = 0x0001
	mouseEventFLeftDown   = 0x0002
	mouseEventFLeftUp     = 0x0004
	mouseEventFRightDown  = 0x0008
	mouseEventFRightUp    = 0x0010
	mouseEventFMiddleDown = 0x0020
	mouseEventFMiddleUp   = 0x0040
	mouseEventFWheel      = 0x0800
	mouseEventFHWheel     = 0x1000
	mouseEventFAbsolute   = 0x8000

	keyEventFKeyUp = 0x0002
	wheelDelta     = 120
)

type mouseInput struct {
	Dx          int32
	Dy          int32
	MouseData   uint32
	DwFlags     uint32
	Time        uint32
	DwExtraInfo uintptr
}

type keybdInput struct {
	WVk         uint16
	WScan       uint16
	DwFlags     uint32
	Time        uint32
	DwExtraInfo uintptr
}

type winMouseInputUnion struct {
	Type uint32
	_    uint32
	Mi   mouseInput
}

type winKeybdInputUnion struct {
	Type uint32
	_    uint32
	Ki   keybdInput
	_    [8]byte // pad to match sizeof(INPUT) on 64-bit Windows (40 bytes)
}

// InputApplier injects validated mouse and keyboard events into the local desktop.
type InputApplier interface {
	MouseMove(x, y, screenW, screenH int) error
	MouseButton(button byte, down bool, x, y, screenW, screenH int) error
	MouseWheel(deltaX, deltaY int16) error
	KeyEvent(vkCode uint16, down bool) error
}

type winInputApplier struct{}

// NewOSInputApplier returns the Windows SendInput applier.
func NewOSInputApplier() InputApplier {
	return winInputApplier{}
}

func normalizeCoord(v, max int) int32 {
	if max <= 1 {
		return 0
	}
	if v < 0 {
		v = 0
	}
	if v >= max {
		v = max - 1
	}
	return int32((int64(v) * 65535) / int64(max-1)) // #nosec G115 -- result is scaled into [0, 65535], which fits int32.
}

func sendMouseInput(mi mouseInput) error {
	in := winMouseInputUnion{Type: inputMouse, Mi: mi}
	// #nosec G103 -- passing Go-owned INPUT struct to user32 SendInput
	n, _, err := procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in))
	if n == 0 {
		return err
	}
	return nil
}

func (winInputApplier) MouseMove(x, y, screenW, screenH int) error {
	return sendMouseInput(mouseInput{
		Dx:      normalizeCoord(x, screenW),
		Dy:      normalizeCoord(y, screenH),
		DwFlags: mouseEventFMove | mouseEventFAbsolute,
	})
}

func (winInputApplier) MouseButton(button byte, down bool, x, y, screenW, screenH int) error {
	var flag uint32
	switch button {
	case MouseButtonLeft:
		if down {
			flag = mouseEventFLeftDown
		} else {
			flag = mouseEventFLeftUp
		}
	case MouseButtonMiddle:
		if down {
			flag = mouseEventFMiddleDown
		} else {
			flag = mouseEventFMiddleUp
		}
	case MouseButtonRight:
		if down {
			flag = mouseEventFRightDown
		} else {
			flag = mouseEventFRightUp
		}
	default:
		return errors.New("remotedesktop: unsupported mouse button")
	}
	return sendMouseInput(mouseInput{
		Dx:      normalizeCoord(x, screenW),
		Dy:      normalizeCoord(y, screenH),
		DwFlags: mouseEventFMove | mouseEventFAbsolute | flag,
	})
}

func (winInputApplier) MouseWheel(deltaX, deltaY int16) error {
	if deltaY != 0 {
		if err := sendMouseInput(mouseInput{
			MouseData: uint32(int32(deltaY) * wheelDelta), // #nosec G115 -- Win32 MOUSEINPUT wheel data is a signed delta carried in a DWORD (two's complement).
			DwFlags:   mouseEventFWheel,
		}); err != nil {
			return err
		}
	}
	if deltaX != 0 {
		if err := sendMouseInput(mouseInput{
			MouseData: uint32(int32(deltaX) * wheelDelta), // #nosec G115 -- Win32 MOUSEINPUT wheel data is a signed delta carried in a DWORD (two's complement).
			DwFlags:   mouseEventFHWheel,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (winInputApplier) KeyEvent(vkCode uint16, down bool) error {
	if vkCode == 0 || vkCode > 254 {
		return errors.New("remotedesktop: invalid virtual key code")
	}
	var flags uint32
	if !down {
		flags = keyEventFKeyUp
	}
	in := winKeybdInputUnion{
		Type: inputKeyboard,
		Ki: keybdInput{
			WVk:     vkCode,
			DwFlags: flags,
		},
	}
	// #nosec G103 -- passing Go-owned INPUT struct to user32 SendInput
	n, _, err := procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in))
	if n == 0 {
		return err
	}
	return nil
}
