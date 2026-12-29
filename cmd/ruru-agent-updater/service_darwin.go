//go:build darwin

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"time"

	"github.com/ruru-security/ruru/internal/updater"
)

func defaultUpdaterInstallDir() string { return "/usr/local/bin" }
func defaultUpdaterDataDir() string    { return "/var/lib/ruru/agent" }
func defaultServiceController() updater.ServiceController {
	// macOS uses launchd, not systemd. Return a no-op controller for now.
	return &updater.DarwinServiceController{Label: "com.ruru.agent"}
}

func maybeRunWindowsService(_, _ string, _ time.Duration) (bool, error) {
	return false, nil
}
