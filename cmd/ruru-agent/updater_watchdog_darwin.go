//go:build darwin

// SPDX-License-Identifier: AGPL-3.0-only
package main

import "github.com/ruru-security/ruru/internal/updater"

func defaultAgentUpdaterControl() updater.UpdaterServiceControl {
	return &updater.DarwinServiceController{Label: "com.ruru.agent-updater"}
}
