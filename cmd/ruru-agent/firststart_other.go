//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

func initServiceMonitor(cfg *SyncConfig) {
	// No-op on non-Windows platforms
}
