// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"log"
	"time"

	"github.com/ruru-security/ruru/internal/updater"
)

// runUpdaterWatchdogCheck runs the B-047 10-minute updater heartbeat watchdog:
// if a newly swapped ruru-agent-updater has not answered IPC within 10 minutes,
// it restores ruru-agent-updater.prev and restarts the updater service.
func runUpdaterWatchdogCheck(ctx context.Context, dataDir string, ctrl updater.UpdaterServiceControl, now time.Time) (updater.WatchdogOutcome, error) {
	if dataDir == "" || ctrl == nil {
		return updater.WatchdogOutcome{}, nil
	}
	wd := &updater.UpdaterWatchdog{
		DataDir:    dataDir,
		Controller: ctrl,
		Timeout:    updater.UpdaterHeartbeatTimeout,
	}
	out, err := wd.CheckAndRecoverUpdater(ctx, now)
	if err != nil {
		log.Printf("ruru-agent: updater watchdog check error: %v", err)
		return out, err
	}
	if out.Recovered {
		log.Printf("ruru-agent: updater watchdog restored ruru-agent-updater.prev and restarted updater after 10m timeout")
	}
	return out, nil
}
