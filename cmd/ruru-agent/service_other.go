//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import "errors"

var errWindowsOnly = errors.New("Windows Service Control Manager commands are only supported on Windows")

func isWindowsService() (bool, error) {
	return false, nil
}

func runAsService() error {
	return errWindowsOnly
}

func installService() error {
	return errWindowsOnly
}

func startService() error {
	return errWindowsOnly
}

func stopService() error {
	return errWindowsOnly
}

func uninstallService() error {
	return errWindowsOnly
}
