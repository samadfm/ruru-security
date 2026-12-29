//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only

package shield

import "context"

// WMIStatusReader is unavailable on non Windows platforms.
type WMIStatusReader struct{}

// NewWMIStatusReader returns a stub reader on non Windows platforms.
func NewWMIStatusReader() *WMIStatusReader {
	return &WMIStatusReader{}
}

// ReadStatus always returns ErrUnsupportedPlatform on non Windows hosts.
func (*WMIStatusReader) ReadStatus(context.Context) (DefenderStatus, error) {
	return DefenderStatus{}, ErrUnsupportedPlatform
}
