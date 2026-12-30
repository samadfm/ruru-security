//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package remotedesktop

import "context"

type unsupportedConnector struct{}

// NewOSDesktopConnector returns a stub connector on non-Windows platforms.
func NewOSDesktopConnector() DesktopConnector {
	return unsupportedConnector{}
}

func (unsupportedConnector) Connect(_ context.Context) (DesktopSession, error) {
	return nil, ErrTrayUnavailable
}
