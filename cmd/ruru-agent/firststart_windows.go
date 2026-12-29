//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"fmt"

	"github.com/ruru-security/ruru/internal/agent/servicemonitor"
	"github.com/ruru-security/ruru/internal/updater"
)

func initServiceMonitor(cfg *SyncConfig) {
	if cfg.ServiceMonitor != nil {
		return
	}
	// Create service controller for the agent service
	ctrl := &updater.WindowsServiceController{
		ServiceName: "RuruAgent",
	}
	sm, err := servicemonitor.NewServiceMonitor(servicemonitor.ServiceMonitorConfig{
		DataDir:       cfg.DataDir,
		Controller:    ctrl,
		CheckInterval: servicemonitor.DefaultCheckInterval,
		Now:           cfg.Now,
		OnRepair: func(repairType, detail string) {
			if cfg.OnError != nil {
				cfg.OnError(fmt.Errorf("agent service repair: %s: %s", repairType, detail))
			}
			// Also report to server via audit log
			if cfg.StatusCache != nil {
				// The repair will be included in the next report via status cache
			}
		},
		OnError: cfg.OnError,
	})
	if err != nil {
		if cfg.OnError != nil {
			cfg.OnError(fmt.Errorf("init service monitor: %w", err))
		}
		return
	}
	cfg.ServiceMonitor = sm
}
