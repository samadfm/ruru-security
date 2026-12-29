//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import "errors"

var errServiceWindowsOnly = errors.New("Windows service commands are only supported on Windows; use systemd on Linux")

func defaultServerDataDir() string {
	return "/var/lib/ruru"
}

func isWindowsService() (bool, error) { return false, nil }
func runAsService(Config) error       { return errServiceWindowsOnly }
func installService() error           { return errServiceWindowsOnly }
func uninstallService() error         { return errServiceWindowsOnly }
func startService() error             { return errServiceWindowsOnly }
func stopService() error              { return errServiceWindowsOnly }
