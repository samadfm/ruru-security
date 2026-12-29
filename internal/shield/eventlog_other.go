//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package shield

import "context"

// ReadDefenderOperationalLog is only supported on Windows.
func ReadDefenderOperationalLog(context.Context) (DefenderLogSnapshot, error) {
	return DefenderLogSnapshot{}, ErrUnsupportedPlatform
}
