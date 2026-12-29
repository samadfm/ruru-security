// SPDX-License-Identifier: AGPL-3.0-only
//go:build !windows
// +build !windows

package agent

import (
	"errors"
)

// systemBinary returns the absolute path to a system binary on non-Windows platforms.
// Supported names: "bash", "systemctl", "launchctl", "sw_vers", "system_profiler",
// "df", "fdesetup", "pkgutil", "plutil", "defaults", "csrutil", "spctl", "softwareupdate", "sysctl",
// "nft", "ufw", "firewall-cmd", "iptables".
func systemBinary(name string) (string, error) {
	switch name {
	case "bash":
		return "/bin/bash", nil
	case "systemctl":
		return "/usr/bin/systemctl", nil
	case "launchctl":
		return "/bin/launchctl", nil
	case "sw_vers":
		return "/usr/bin/sw_vers", nil
	case "system_profiler":
		return "/usr/bin/system_profiler", nil
	case "df":
		return "/bin/df", nil
	case "fdesetup":
		return "/usr/bin/fdesetup", nil
	case "pkgutil":
		return "/usr/sbin/pkgutil", nil
	case "plutil":
		return "/usr/bin/plutil", nil
	case "defaults":
		return "/usr/bin/defaults", nil
	case "csrutil":
		return "/usr/bin/csrutil", nil
	case "spctl":
		return "/usr/bin/spctl", nil
	case "softwareupdate":
		return "/usr/sbin/softwareupdate", nil
	case "sysctl":
		return "/usr/sbin/sysctl", nil
	case "nft":
		return "/usr/sbin/nft", nil
	case "ufw":
		return "/usr/sbin/ufw", nil
	case "firewall-cmd":
		return "/usr/bin/firewall-cmd", nil
	case "iptables":
		return "/usr/sbin/iptables", nil
	default:
		return "", errors.New("unsupported system binary: " + name)
	}
}

// wingetPath is not available on non-Windows platforms.
func wingetPath() (string, error) {
	return "", errors.New("winget is only available on Windows")
}

// SystemBinaryForTest allows tests to override systemBinary.
var SystemBinaryForTest func(string) (string, error)

// WingetPathForTest allows tests to override wingetPath.
var WingetPathForTest func() (string, error)

// systemBinaryForTest calls the test override if set, otherwise the real implementation.
func systemBinaryForTest(name string) (string, error) {
	if SystemBinaryForTest != nil {
		return SystemBinaryForTest(name)
	}
	return systemBinary(name)
}

// wingetPathForTest calls the test override if set, otherwise the real implementation.
func wingetPathForTest() (string, error) {
	if WingetPathForTest != nil {
		return WingetPathForTest()
	}
	return wingetPath()
}

// ResolveSystemBinary returns the absolute path for a system binary.
// It uses the test override if set, otherwise the real implementation.
// This is a public helper for tests and other packages.
func ResolveSystemBinary(name string) (string, error) {
	return systemBinaryForTest(name)
}

// ResolveWingetPath returns the absolute path for winget.exe.
// Not available on non-Windows platforms.
func ResolveWingetPath() (string, error) {
	return "", errors.New("winget is only available on Windows")
}
