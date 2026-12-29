//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

// detectDeviceRole treats every non Windows device as a workstation for now.
func detectDeviceRole() (isServer, isCritical bool) { return false, false }
