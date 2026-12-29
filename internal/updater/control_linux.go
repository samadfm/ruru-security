//go:build linux

// SPDX-License-Identifier: AGPL-3.0-only
package updater

import (
	"context"
	"fmt"
	"os/exec"
	"time"
)

// LinuxServiceController implements ServiceController using fixed /usr/bin/systemctl.
type LinuxServiceController struct {
	UnitName    string
	HealthCheck func(ctx context.Context, expectedVersion string) error
}

func (c *LinuxServiceController) unitName() string {
	if c.UnitName != "" {
		return c.UnitName
	}
	return "ruru-agent.service"
}

func (c *LinuxServiceController) RequestTrayExit(_ context.Context) error { return nil }

func (c *LinuxServiceController) StopAgent(ctx context.Context, timeout time.Duration) error {
	tCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// #nosec G204 -- fixed absolute systemctl binary and controlled unit name.
	return exec.CommandContext(tCtx, "/usr/bin/systemctl", "stop", c.unitName()).Run()
}

func (c *LinuxServiceController) StartAgent(ctx context.Context) error {
	tCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// #nosec G204 -- fixed absolute systemctl binary and controlled unit name.
	return exec.CommandContext(tCtx, "/usr/bin/systemctl", "start", c.unitName()).Run()
}

// StopUpdater stops ruru-agent-updater.service (implements UpdaterServiceControl).
func (c *LinuxServiceController) StopUpdater(ctx context.Context, timeout time.Duration) error {
	cp := *c
	cp.UnitName = "ruru-agent-updater.service"
	return cp.StopAgent(ctx, timeout)
}

// StartUpdater starts ruru-agent-updater.service (implements UpdaterServiceControl).
func (c *LinuxServiceController) StartUpdater(ctx context.Context) error {
	cp := *c
	cp.UnitName = "ruru-agent-updater.service"
	return cp.StartAgent(ctx)
}

func (c *LinuxServiceController) WaitHealthy(ctx context.Context, expectedVersion string, timeout time.Duration) error {
	if c.HealthCheck == nil {
		return nil
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := c.HealthCheck(ctx, expectedVersion); err == nil {
			return nil
		} else {
			lastErr = err
		}
		time.Sleep(5 * time.Second)
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("agent %s did not pass health check within %s", expectedVersion, timeout)
}
