// SPDX-License-Identifier: AGPL-3.0-only
package remotedesktop

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Binary protocol message types (see docs/REMOTE_PROTOCOL.md).
const (
	MsgTypeFrame         byte = 0x01
	MsgTypeMouseMove     byte = 0x02
	MsgTypeMouseButton   byte = 0x03
	MsgTypeMouseWheel    byte = 0x04
	MsgTypeKeyEvent      byte = 0x05
	MsgTypeSessionStatus byte = 0x06
)

// Session status values for MsgTypeSessionStatus.
const (
	StatusAwaitingConsent byte = 1
	StatusAccepted        byte = 2
	StatusDenied          byte = 3
	StatusEnded           byte = 4
	StatusNoUserSession   byte = 5
	StatusTrayUnavailable byte = 6
)

// Mouse button codes for MsgTypeMouseButton.
const (
	MouseButtonLeft   byte = 0
	MouseButtonMiddle byte = 1
	MouseButtonRight  byte = 2
)

// Protocol safety bounds.
const (
	MaxScreenDim     = 16384
	MaxTilesPerFrame = 4096
	MaxTileJPEGBytes = 256 << 10
)

var (
	// ErrInvalidMessage is returned when a binary remote desktop message is malformed.
	ErrInvalidMessage = errors.New("remotedesktop: invalid protocol message")
)

// Tile is 1 changed 64x64 (or smaller edge) screen tile encoded as JPEG.
type Tile struct {
	X    uint16
	Y    uint16
	W    uint16
	H    uint16
	JPEG []byte
}

// FrameMessage carries full screen dimensions and a list of changed JPEG tiles.
type FrameMessage struct {
	Width  uint16
	Height uint16
	Tiles  []Tile
}

// MouseMoveMessage moves the remote cursor to (X, Y) in remote screen pixels.
type MouseMoveMessage struct {
	X uint16
	Y uint16
}

// MouseButtonMessage presses or releases a mouse button at (X, Y).
type MouseButtonMessage struct {
	Button byte
	Down   bool
	X      uint16
	Y      uint16
}

// MouseWheelMessage scrolls horizontally (DeltaX) and vertically (DeltaY).
type MouseWheelMessage struct {
	DeltaX int16
	DeltaY int16
}

// KeyEventMessage presses or releases a Windows virtual key code (1..254).
type KeyEventMessage struct {
	VKCode uint16
	Down   bool
}

// SessionStatusMessage notifies the console of consent or session lifecycle state.
type SessionStatusMessage struct {
	Status byte
}

// EncodeFrame serialises a FrameMessage into the v1 binary format.
func EncodeFrame(msg FrameMessage) ([]byte, error) {
	if msg.Width == 0 || msg.Height == 0 || int(msg.Width) > MaxScreenDim || int(msg.Height) > MaxScreenDim {
		return nil, fmt.Errorf("%w: invalid screen dimensions %dx%d", ErrInvalidMessage, msg.Width, msg.Height)
	}
	if len(msg.Tiles) > MaxTilesPerFrame {
		return nil, fmt.Errorf("%w: too many tiles (%d)", ErrInvalidMessage, len(msg.Tiles))
	}
	totalLen := 1 + 2 + 2 + 2
	for _, t := range msg.Tiles {
		if len(t.JPEG) > MaxTileJPEGBytes {
			return nil, fmt.Errorf("%w: tile jpeg too large (%d)", ErrInvalidMessage, len(t.JPEG))
		}
		totalLen += 2 + 2 + 2 + 2 + 4 + len(t.JPEG)
	}
	buf := make([]byte, totalLen)
	buf[0] = MsgTypeFrame
	binary.BigEndian.PutUint16(buf[1:3], msg.Width)
	binary.BigEndian.PutUint16(buf[3:5], msg.Height)
	binary.BigEndian.PutUint16(buf[5:7], uint16(len(msg.Tiles))) // #nosec G115 -- tile count is bounded by the capped screen size, far below 65535.
	off := 7
	for _, t := range msg.Tiles {
		binary.BigEndian.PutUint16(buf[off:off+2], t.X)
		binary.BigEndian.PutUint16(buf[off+2:off+4], t.Y)
		binary.BigEndian.PutUint16(buf[off+4:off+6], t.W)
		binary.BigEndian.PutUint16(buf[off+6:off+8], t.H)
		binary.BigEndian.PutUint32(buf[off+8:off+12], uint32(len(t.JPEG))) // #nosec G115 -- one 64 by 64 JPEG tile is far below 4 GiB.
		off += 12
		copy(buf[off:off+len(t.JPEG)], t.JPEG)
		off += len(t.JPEG)
	}
	return buf, nil
}

// DecodeFrame parses a v1 FrameMessage from raw binary bytes.
func DecodeFrame(data []byte) (FrameMessage, error) {
	if len(data) < 7 || data[0] != MsgTypeFrame {
		return FrameMessage{}, ErrInvalidMessage
	}
	w := binary.BigEndian.Uint16(data[1:3])
	h := binary.BigEndian.Uint16(data[3:5])
	if w == 0 || h == 0 || int(w) > MaxScreenDim || int(h) > MaxScreenDim {
		return FrameMessage{}, ErrInvalidMessage
	}
	count := int(binary.BigEndian.Uint16(data[5:7]))
	if count > MaxTilesPerFrame {
		return FrameMessage{}, ErrInvalidMessage
	}
	off := 7
	tiles := make([]Tile, 0, count)
	for i := 0; i < count; i++ {
		if off+12 > len(data) {
			return FrameMessage{}, ErrInvalidMessage
		}
		tx := binary.BigEndian.Uint16(data[off : off+2])
		ty := binary.BigEndian.Uint16(data[off+2 : off+4])
		tw := binary.BigEndian.Uint16(data[off+4 : off+6])
		th := binary.BigEndian.Uint16(data[off+6 : off+8])
		jlen := binary.BigEndian.Uint32(data[off+8 : off+12])
		off += 12
		if jlen > MaxTileJPEGBytes || off+int(jlen) > len(data) {
			return FrameMessage{}, ErrInvalidMessage
		}
		jpegBytes := make([]byte, jlen)
		copy(jpegBytes, data[off:off+int(jlen)])
		off += int(jlen)
		tiles = append(tiles, Tile{X: tx, Y: ty, W: tw, H: th, JPEG: jpegBytes})
	}
	if off != len(data) {
		return FrameMessage{}, ErrInvalidMessage
	}
	return FrameMessage{Width: w, Height: h, Tiles: tiles}, nil
}

// EncodeMouseMove serialises a MouseMoveMessage.
func EncodeMouseMove(msg MouseMoveMessage) []byte {
	buf := make([]byte, 5)
	buf[0] = MsgTypeMouseMove
	binary.BigEndian.PutUint16(buf[1:3], msg.X)
	binary.BigEndian.PutUint16(buf[3:5], msg.Y)
	return buf
}

// DecodeMouseMove parses a MouseMoveMessage.
func DecodeMouseMove(data []byte) (MouseMoveMessage, error) {
	if len(data) != 5 || data[0] != MsgTypeMouseMove {
		return MouseMoveMessage{}, ErrInvalidMessage
	}
	return MouseMoveMessage{
		X: binary.BigEndian.Uint16(data[1:3]),
		Y: binary.BigEndian.Uint16(data[3:5]),
	}, nil
}

// EncodeMouseButton serialises a MouseButtonMessage.
func EncodeMouseButton(msg MouseButtonMessage) []byte {
	buf := make([]byte, 7)
	buf[0] = MsgTypeMouseButton
	buf[1] = msg.Button
	if msg.Down {
		buf[2] = 1
	}
	binary.BigEndian.PutUint16(buf[3:5], msg.X)
	binary.BigEndian.PutUint16(buf[5:7], msg.Y)
	return buf
}

// DecodeMouseButton parses a MouseButtonMessage.
func DecodeMouseButton(data []byte) (MouseButtonMessage, error) {
	if len(data) != 7 || data[0] != MsgTypeMouseButton {
		return MouseButtonMessage{}, ErrInvalidMessage
	}
	if data[1] > MouseButtonRight || (data[2] != 0 && data[2] != 1) {
		return MouseButtonMessage{}, ErrInvalidMessage
	}
	return MouseButtonMessage{
		Button: data[1],
		Down:   data[2] == 1,
		X:      binary.BigEndian.Uint16(data[3:5]),
		Y:      binary.BigEndian.Uint16(data[5:7]),
	}, nil
}

// EncodeMouseWheel serialises a MouseWheelMessage.
func EncodeMouseWheel(msg MouseWheelMessage) []byte {
	buf := make([]byte, 5)
	buf[0] = MsgTypeMouseWheel
	binary.BigEndian.PutUint16(buf[1:3], uint16(msg.DeltaX)) // #nosec G115 -- signed wheel delta is sent as its two's complement bits on purpose.
	binary.BigEndian.PutUint16(buf[3:5], uint16(msg.DeltaY)) // #nosec G115 -- signed wheel delta is sent as its two's complement bits on purpose.
	return buf
}

// DecodeMouseWheel parses a MouseWheelMessage.
func DecodeMouseWheel(data []byte) (MouseWheelMessage, error) {
	if len(data) != 5 || data[0] != MsgTypeMouseWheel {
		return MouseWheelMessage{}, ErrInvalidMessage
	}
	return MouseWheelMessage{
		DeltaX: int16(binary.BigEndian.Uint16(data[1:3])), // #nosec G115 -- reads the two's complement bits of a signed wheel delta on purpose.
		DeltaY: int16(binary.BigEndian.Uint16(data[3:5])), // #nosec G115 -- reads the two's complement bits of a signed wheel delta on purpose.
	}, nil
}

// EncodeKeyEvent serialises a KeyEventMessage.
func EncodeKeyEvent(msg KeyEventMessage) []byte {
	buf := make([]byte, 4)
	buf[0] = MsgTypeKeyEvent
	binary.BigEndian.PutUint16(buf[1:3], msg.VKCode)
	if msg.Down {
		buf[3] = 1
	}
	return buf
}

// DecodeKeyEvent parses a KeyEventMessage.
func DecodeKeyEvent(data []byte) (KeyEventMessage, error) {
	if len(data) != 4 || data[0] != MsgTypeKeyEvent {
		return KeyEventMessage{}, ErrInvalidMessage
	}
	vk := binary.BigEndian.Uint16(data[1:3])
	if vk == 0 || vk > 254 || (data[3] != 0 && data[3] != 1) {
		return KeyEventMessage{}, ErrInvalidMessage
	}
	return KeyEventMessage{
		VKCode: vk,
		Down:   data[3] == 1,
	}, nil
}

// EncodeSessionStatus serialises a SessionStatusMessage.
func EncodeSessionStatus(status byte) []byte {
	return []byte{MsgTypeSessionStatus, status}
}

// DecodeSessionStatus parses a SessionStatusMessage.
func DecodeSessionStatus(data []byte) (SessionStatusMessage, error) {
	if len(data) != 2 || data[0] != MsgTypeSessionStatus {
		return SessionStatusMessage{}, ErrInvalidMessage
	}
	if data[1] < StatusAwaitingConsent || data[1] > StatusTrayUnavailable {
		return SessionStatusMessage{}, ErrInvalidMessage
	}
	return SessionStatusMessage{Status: data[1]}, nil
}

// DecodeInput decodes an incoming console-to-agent input message.
func DecodeInput(data []byte) (any, error) {
	if len(data) == 0 {
		return nil, ErrInvalidMessage
	}
	switch data[0] {
	case MsgTypeMouseMove:
		return DecodeMouseMove(data)
	case MsgTypeMouseButton:
		return DecodeMouseButton(data)
	case MsgTypeMouseWheel:
		return DecodeMouseWheel(data)
	case MsgTypeKeyEvent:
		return DecodeKeyEvent(data)
	default:
		return nil, ErrInvalidMessage
	}
}
