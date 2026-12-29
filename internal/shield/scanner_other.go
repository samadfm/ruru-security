//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package shield

import (
	"context"

	"github.com/ruru-security/ruru/internal/ipc"
)

// ResolveMpCmdRunPath returns ErrUnsupportedPlatform on non-Windows hosts.
func ResolveMpCmdRunPath() (string, error) {
	return "", ErrUnsupportedPlatform
}

// ValidateCustomScanPath returns ErrUnsupportedPlatform on non-Windows hosts.
func ValidateCustomScanPath(_ string) (string, error) {
	return "", ErrUnsupportedPlatform
}

// ReadDefenderThreats returns ErrUnsupportedPlatform on non-Windows hosts.
func ReadDefenderThreats(_ context.Context) ([]ipc.ThreatDetection, error) {
	return nil, ErrUnsupportedPlatform
}
