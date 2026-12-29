//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package remotedesktop

import "errors"

// InputApplier injects validated mouse and keyboard events into the local desktop.
type InputApplier interface {
	MouseMove(x, y, screenW, screenH int) error
	MouseButton(button byte, down bool, x, y, screenW, screenH int) error
	MouseWheel(deltaX, deltaY int16) error
	KeyEvent(vkCode uint16, down bool) error
}

type unsupportedInputApplier struct{}

// NewOSInputApplier returns a stub on non-Windows platforms.
func NewOSInputApplier() InputApplier {
	return unsupportedInputApplier{}
}

func (unsupportedInputApplier) MouseMove(_, _, _, _ int) error {
	return errors.New("remotedesktop: input injection is only supported on Windows in this release")
}

func (unsupportedInputApplier) MouseButton(_ byte, _ bool, _, _, _, _ int) error {
	return errors.New("remotedesktop: input injection is only supported on Windows in this release")
}

func (unsupportedInputApplier) MouseWheel(_, _ int16) error {
	return errors.New("remotedesktop: input injection is only supported on Windows in this release")
}

func (unsupportedInputApplier) KeyEvent(_ uint16, _ bool) error {
	return errors.New("remotedesktop: input injection is only supported on Windows in this release")
}
