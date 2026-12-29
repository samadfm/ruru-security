//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import "github.com/ruru-security/ruru/internal/updater"

func defaultAgentUpdaterControl() updater.UpdaterServiceControl {
	return &updater.WindowsServiceController{ServiceName: "RuruAgentUpdater"}
}
