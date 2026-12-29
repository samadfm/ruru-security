// SPDX-License-Identifier: AGPL-3.0-only
//go:build windows

// Package actions implements verified B-017 remote endpoint actions.
// Every action executes native OS APIs or absolute-path system binaries with
// compile-time fixed arguments only — never a shell, never user input.
package actions

import (
	"context"
	"fmt"
	"os/exec"
	"strings"

	"github.com/ruru-security/ruru/internal/agent"
)

// CommandRunner runs a fixed absolute-path executable with fixed arguments.
type CommandRunner func(ctx context.Context, exe string, args ...string) ([]byte, error)

// FirewallExecutor turns on all Windows Defender Firewall profiles using
// netsh.exe from the system directory with fixed arguments only.
type FirewallExecutor struct {
	Run CommandRunner
}

// EnableFirewall turns on Domain, Private, and Public Windows Defender Firewall
// profiles idempotently and returns a plain-English summary.
func (e FirewallExecutor) EnableFirewall(ctx context.Context) (string, error) {
	run := e.Run
	netshPath, err := agent.ResolveSystemBinary("netsh")
	if err != nil {
		return "", fmt.Errorf("resolve netsh path: %w", err)
	}
	if run == nil {
		run = func(c context.Context, exe string, args ...string) ([]byte, error) {
			// #nosec G204 -- exe is resolved via systemBinary, args are fixed constants.
			return exec.CommandContext(c, exe, args...).CombinedOutput()
		}
	}
	beforeOut, _ := run(ctx, netshPath, "advfirewall", "show", "allprofiles", "state")
	out, err := run(ctx, netshPath, "advfirewall", "set", "allprofiles", "state", "on")
	if err != nil {
		return "", fmt.Errorf("enable Windows Firewall failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	afterOut, _ := run(ctx, netshPath, "advfirewall", "show", "allprofiles", "state")
	beforeOn := strings.Count(strings.ToUpper(string(beforeOut)), "ON")
	afterOn := strings.Count(strings.ToUpper(string(afterOut)), "ON")
	return fmt.Sprintf("Windows Defender Firewall enabled for all profiles (profiles ON: before=%d, after=%d).", beforeOn, afterOn), nil
}
