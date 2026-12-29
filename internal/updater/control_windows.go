//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package updater

import (
	"context"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	wmEndSession = 0x0016
)

var (
	modUser32        = windows.NewLazySystemDLL("user32.dll")
	procFindWindowW  = modUser32.NewProc("FindWindowW")
	procPostMessageW = modUser32.NewProc("PostMessageW")
)

// WindowsServiceController implements ServiceController using the Windows SCM
// API and native tray window messaging (B-047 R2.4, zero PowerShell).
type WindowsServiceController struct {
	ServiceName string
	HealthCheck func(ctx context.Context, expectedVersion string) error
}

func (c *WindowsServiceController) serviceName() string {
	if c.ServiceName != "" {
		return c.ServiceName
	}
	return "RuruAgent"
}

func (c *WindowsServiceController) RequestTrayExit(_ context.Context) error {
	cls, err := windows.UTF16PtrFromString("RuruTrayWindowClass")
	if err != nil {
		return err
	}
	// #nosec G103 -- passing UTF-16 class name to Win32 FindWindowW.
	hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(cls)), 0)
	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmEndSession, 1, 0)
	}
	return nil
}

func (c *WindowsServiceController) StopAgent(ctx context.Context, timeout time.Duration) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(c.serviceName())
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State == svc.Stopped {
		return nil
	}
	_, _ = s.Control(svc.Stop)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		st, err = s.Query()
		if err != nil || st.State == svc.Stopped {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	// R2.4: terminate if service did not reach SERVICE_STOPPED within 30s.
	if st.ProcessId != 0 {
		if h, oerr := windows.OpenProcess(windows.PROCESS_TERMINATE, false, st.ProcessId); oerr == nil {
			_ = windows.TerminateProcess(h, 1)
			_ = windows.CloseHandle(h)
			time.Sleep(2 * time.Second)
		}
	}
	st, err = s.Query()
	if err == nil && st.State == svc.Stopped {
		return nil
	}
	return fmt.Errorf("service %s did not reach SERVICE_STOPPED within %s", c.serviceName(), timeout)
}

func (c *WindowsServiceController) StartAgent(_ context.Context) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(c.serviceName())
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	return s.Start()
}

// StopUpdater stops RuruAgentUpdater (implements UpdaterServiceControl).
func (c *WindowsServiceController) StopUpdater(ctx context.Context, timeout time.Duration) error {
	cp := *c
	cp.ServiceName = "RuruAgentUpdater"
	return cp.StopAgent(ctx, timeout)
}

// StartUpdater starts RuruAgentUpdater (implements UpdaterServiceControl).
func (c *WindowsServiceController) StartUpdater(ctx context.Context) error {
	cp := *c
	cp.ServiceName = "RuruAgentUpdater"
	return cp.StartAgent(ctx)
}

func (c *WindowsServiceController) WaitHealthy(ctx context.Context, expectedVersion string, timeout time.Duration) error {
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
