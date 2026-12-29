//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package remotedesktop

import (
	"errors"
	"image"
)

// Capturer grabs a full-screen RGBA frame from the local desktop.
type Capturer interface {
	Capture() (*image.RGBA, error)
}

type unsupportedCapturer struct{}

// NewOSCapturer returns an unsupported stub on non-Windows platforms.
func NewOSCapturer() Capturer {
	return unsupportedCapturer{}
}

func (unsupportedCapturer) Capture() (*image.RGBA, error) {
	return nil, errors.New("remotedesktop: screen capture is only supported on Windows in this release")
}
