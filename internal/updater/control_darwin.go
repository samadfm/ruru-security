//go:build darwin

// SPDX-License-Identifier: AGPL-3.0-only
package updater

import (
	"context"
	"fmt"
	"os/exec"
	"time"
)

// DarwinServiceController implements ServiceController using launchctl.
type DarwinServiceController struct {
	Label       string
	HealthCheck func(ctx context.Context, expectedVersion string) error
}

func (c *DarwinServiceController) label() string {
	if c.Label != "" {
		return c.Label
	}
	return "com.ruru.agent"
}

func (c *DarwinServiceController) RequestTrayExit(_ context.Context) error { return nil }

func (c *DarwinServiceController) StopAgent(ctx context.Context, timeout time.Duration) error {
	tCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// #nosec G204 -- fixed absolute launchctl binary and controlled label.
	return exec.CommandContext(tCtx, "/bin/launchctl", "stop", c.label()).Run()
}

func (c *DarwinServiceController) StartAgent(ctx context.Context) error {
	tCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// #nosec G204 -- fixed absolute launchctl binary and controlled label.
	return exec.CommandContext(tCtx, "/bin/launchctl", "start", c.label()).Run()
}

// StopUpdater stops ruru-agent-updater (implements UpdaterServiceControl).
func (c *DarwinServiceController) StopUpdater(ctx context.Context, timeout time.Duration) error {
	cp := *c
	cp.Label = "com.ruru.agent-updater"
	return cp.StopAgent(ctx, timeout)
}

// StartUpdater starts ruru-agent-updater (implements UpdaterServiceControl).
func (c *DarwinServiceController) StartUpdater(ctx context.Context) error {
	cp := *c
	cp.Label = "com.ruru.agent-updater"
	return cp.StartAgent(ctx)
}

func (c *DarwinServiceController) WaitHealthy(ctx context.Context, expectedVersion string, timeout time.Duration) error {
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
