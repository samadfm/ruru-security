//go:build linux

// SPDX-License-Identifier: AGPL-3.0-only
package main

import "github.com/ruru-security/ruru/internal/updater"

func defaultAgentUpdaterControl() updater.UpdaterServiceControl {
	return &updater.LinuxServiceController{UnitName: "ruru-agent-updater.service"}
}
