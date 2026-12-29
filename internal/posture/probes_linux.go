// SPDX-License-Identifier: AGPL-3.0-only
//go:build linux

package posture

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"time"
)

// NewLinuxProbeReader creates a read only probe reader for Linux posture data.
func NewLinuxProbeReader() ProbeReader {
	return linuxProbeReader{fsys: os.DirFS("/"), active: systemdFirewallStates}
}

// NewPlatformProbeReader returns the posture reader for the current platform.
func NewPlatformProbeReader() ProbeReader { return NewLinuxProbeReader() }

func systemdFirewallStates() ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, systemctlPath(), "is-active", "nftables.service", "ufw.service", "firewalld.service").Output()
	if err != nil {
		if _, ok := err.(*exec.ExitError); ok {
			return strings.Fields(string(out)), nil
		}
		return nil, err
	}
	return strings.Fields(string(out)), nil
}

// systemctlPath returns an absolute systemctl path so the probe never depends on PATH.
func systemctlPath() string {
	if _, err := os.Stat("/usr/bin/systemctl"); err == nil {
		return "/usr/bin/systemctl"
	}
	return "/bin/systemctl"
}
