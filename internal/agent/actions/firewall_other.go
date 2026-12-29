// SPDX-License-Identifier: AGPL-3.0-only
//go:build !windows

// Package actions implements verified B-017 remote endpoint actions.
package actions

import (
	"context"
	"errors"
)

// CommandRunner runs a fixed absolute-path executable with fixed arguments.
type CommandRunner func(ctx context.Context, exe string, args ...string) ([]byte, error)

// FirewallExecutor is unsupported on non-Windows endpoints for Windows Defender Firewall.
type FirewallExecutor struct {
	Run CommandRunner
}

// EnableFirewall returns an unsupported error on non-Windows platforms.
func (e FirewallExecutor) EnableFirewall(_ context.Context) (string, error) {
	return "", errors.New("firewall.enable (Windows Defender Firewall) is only supported on Windows endpoints")
}
