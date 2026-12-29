// SPDX-License-Identifier: AGPL-3.0-only
package remotedesktop

import (
	"bytes"
	"testing"
)

func TestProtocolEncodeDecodeAllMessageTypes(t *testing.T) {
	t.Parallel()

	// 1. FrameMessage
	frameIn := FrameMessage{
		Width:  1920,
		Height: 1080,
		Tiles: []Tile{
			{X: 0, Y: 0, W: 64, H: 64, JPEG: []byte{0xFF, 0xD8, 0x01, 0xFF, 0xD9}},
			{X: 64, Y: 128, W: 64, H: 32, JPEG: []byte{0xFF, 0xD8, 0x02, 0x03, 0xFF, 0xD9}},
		},
	}
	rawFrame, err := EncodeFrame(frameIn)
	if err != nil {
		t.Fatalf("EncodeFrame: %v", err)
	}
	frameOut, err := DecodeFrame(rawFrame)
	if err != nil {
		t.Fatalf("DecodeFrame: %v", err)
	}
	if frameOut.Width != 1920 || frameOut.Height != 1080 || len(frameOut.Tiles) != 2 {
		t.Fatalf("unexpected decoded frame: %+v", frameOut)
	}
	if !bytes.Equal(frameOut.Tiles[0].JPEG, frameIn.Tiles[0].JPEG) || !bytes.Equal(frameOut.Tiles[1].JPEG, frameIn.Tiles[1].JPEG) {
		t.Fatal("decoded tile JPEG bytes mismatch")
	}

	// 2. MouseMove
	mmRaw := EncodeMouseMove(MouseMoveMessage{X: 500, Y: 300})
	mmEv, err := DecodeInput(mmRaw)
	if err != nil {
		t.Fatalf("DecodeInput MouseMove: %v", err)
	}
	if mm, ok := mmEv.(MouseMoveMessage); !ok || mm.X != 500 || mm.Y != 300 {
		t.Fatalf("unexpected MouseMove: %#v", mmEv)
	}

	// 3. MouseButton
	mbRaw := EncodeMouseButton(MouseButtonMessage{Button: MouseButtonRight, Down: true, X: 120, Y: 240})
	mbEv, err := DecodeInput(mbRaw)
	if err != nil {
		t.Fatalf("DecodeInput MouseButton: %v", err)
	}
	if mb, ok := mbEv.(MouseButtonMessage); !ok || mb.Button != MouseButtonRight || !mb.Down || mb.X != 120 || mb.Y != 240 {
		t.Fatalf("unexpected MouseButton: %#v", mbEv)
	}

	// 4. MouseWheel (negative and positive deltas)
	mwRaw := EncodeMouseWheel(MouseWheelMessage{DeltaX: -2, DeltaY: 3})
	mwEv, err := DecodeInput(mwRaw)
	if err != nil {
		t.Fatalf("DecodeInput MouseWheel: %v", err)
	}
	if mw, ok := mwEv.(MouseWheelMessage); !ok || mw.DeltaX != -2 || mw.DeltaY != 3 {
		t.Fatalf("unexpected MouseWheel: %#v", mwEv)
	}

	// 5. KeyEvent
	keRaw := EncodeKeyEvent(KeyEventMessage{VKCode: 0x41, Down: true})
	keEv, err := DecodeInput(keRaw)
	if err != nil {
		t.Fatalf("DecodeInput KeyEvent: %v", err)
	}
	if ke, ok := keEv.(KeyEventMessage); !ok || ke.VKCode != 0x41 || !ke.Down {
		t.Fatalf("unexpected KeyEvent: %#v", keEv)
	}

	// 6. SessionStatus
	stRaw := EncodeSessionStatus(StatusDenied)
	stOut, err := DecodeSessionStatus(stRaw)
	if err != nil || stOut.Status != StatusDenied {
		t.Fatalf("DecodeSessionStatus: got %+v err=%v", stOut, err)
	}

	// 7. Reject malformed / out-of-range inputs.
	if _, err := DecodeFrame(rawFrame[:len(rawFrame)-2]); err == nil {
		t.Fatal("expected truncated frame to fail DecodeFrame")
	}
	if _, err := DecodeKeyEvent([]byte{MsgTypeKeyEvent, 0, 0, 1}); err == nil {
		t.Fatal("expected vk_code=0 to fail DecodeKeyEvent")
	}
	if _, err := DecodeMouseButton([]byte{MsgTypeMouseButton, 9, 1, 0, 0, 0, 0}); err == nil {
		t.Fatal("expected invalid button to fail DecodeMouseButton")
	}
	if _, err := DecodeInput([]byte{0xFF}); err == nil {
		t.Fatal("expected unknown input opcode to fail DecodeInput")
	}
}
