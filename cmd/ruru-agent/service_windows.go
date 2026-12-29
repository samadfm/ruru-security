//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/ruru-security/ruru/internal/guard"
	"github.com/ruru-security/ruru/internal/ipc"
	"github.com/ruru-security/ruru/internal/shield"
)

const serviceStopTimeout = 4 * time.Second

type agentService struct {
	collector *Collector
	elog      *eventlog.Log
	pipeName  string
	runFn     func(ctx context.Context, cache *statusCache) // optional test override

	// Test-only fields: never populated from config, only set in unit tests.
	disableTokenVerify bool // test-only: disable client token verification
	disableRateLimit   bool // test-only: disable connection rate limiting
}

func (s *agentService) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	dataDir := defaultAgentDataDir()
	// Add agent data directory to allowed roots for path validation.
	guard.AddAllowedRoot(dataDir)
	guard.AddAllowedRoot(filepath.Join(dataDir, "quarantine"))
	cache := newStatusCache(dataDir)

	scanMgr := shield.NewScanManager(ctx)
	cache.SetCooldownProvider(scanMgr.Cooldowns)
	scanMgr.OnProgress = func(p *ipc.ScanProgress) {
		cache.SetActiveScan(p)
	}
	scanMgr.OnComplete = func(res ipc.ScanResult, threats []ipc.ThreatDetection) {
		cache.RecordScanComplete(res, threats)
	}
	scanMgr.OnLogSnapshot = func(snap shield.DefenderLogSnapshot) {
		cache.SetDefenderLog(snap)
	}
	go func() {
		lCtx, lCancel := context.WithTimeout(ctx, 5*time.Second)
		defer lCancel()
		if logSnap, err := shield.ReadDefenderOperationalLog(lCtx); err == nil {
			cache.SetDefenderLog(logSnap)
		}
	}()

	ownerKeyProxy := &ownerKeyActionProxy{}
	remoteDesktopProxy := &remoteDesktopActionProxy{}
	pipeSrv := &ipc.Tier0PipeServer{
		PipeName: s.pipeName,
		SDDL:     ipc.DefaultUserPipeSDDL,
		Dispatcher: &ipc.Tier0Dispatcher{
			Registry:             ipc.NewRegistry(),
			GetStatus:            cache.Snapshot,
			ScanActions:          scanMgr,
			OwnerKeyActions:      ownerKeyProxy,
			RemoteDesktopActions: remoteDesktopProxy,
		},
		DisableTokenVerify: s.disableTokenVerify,
		DisableRateLimit:   s.disableRateLimit,
	}
	pipeStarted := false
	if err := pipeSrv.Start(ctx); err != nil {
		if s.elog != nil {
			_ = s.elog.Warning(1, fmt.Sprintf("ruru-agent Tier 0 status pipe unavailable: %v", err))
		}
	} else {
		pipeStarted = true
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		if s.runFn != nil {
			s.runFn(ctx, cache)
			return
		}
		if s.collector != nil {
			s.collector.OnSnapshot = func(snap SnapshotRecord) {
				cache.UpdateSnapshot(snap, false)
			}
		}
		if hasEnrollmentOrIdentity(dataDir) {
			runner, err := BootstrapAndStartSync(ctx, SyncConfig{
				DataDir:     dataDir,
				Collector:   s.collector,
				StatusCache: cache,
				OnError: func(err error) {
					if s.elog != nil {
						_ = s.elog.Error(1, fmt.Sprintf("ruru-agent sync error: %v", err))
					}
				},
			})
			if err == nil {
				ownerKeyProxy.Set(runner.OwnerKeyActions())
				defer ownerKeyProxy.Set(nil)
				remoteDesktopProxy.Set(runner.RemoteDesktopActions())
				defer remoteDesktopProxy.Set(nil)
				defer runner.Close()
				if runErr := runner.Run(ctx); runErr != nil && ctx.Err() == nil && s.elog != nil {
					_ = s.elog.Error(1, fmt.Sprintf("ruru-agent sync stopped: %v", runErr))
				}
				return
			}
			if s.elog != nil {
				_ = s.elog.Error(1, fmt.Sprintf("ruru-agent enrollment/sync init failed (falling back to local collection): %v", err))
			}
		}
		s.collector.RunLoop(ctx, DefaultCheckInterval, func(err error) {
			if s.elog != nil {
				_ = s.elog.Error(1, fmt.Sprintf("ruru-agent collection error: %v", err))
			}
		})
	}()

	changes <- svc.Status{State: svc.Running, Accepts: accepted}

	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending, WaitHint: 5000}
			cancel()
			stoppedAll := make(chan struct{})
			go func() {
				if pipeStarted {
					pipeSrv.Close()
				}
				if s.collector != nil {
					_ = s.collector.Close()
				}
				<-done
				close(stoppedAll)
			}()
			select {
			case <-stoppedAll:
			case <-time.After(serviceStopTimeout):
			}
			return false, 0
		default:
			if s.elog != nil {
				_ = s.elog.Warning(1, fmt.Sprintf("ruru-agent ignoring unexpected service control request #%d", c.Cmd))
			}
		}
	}
	cancel()
	if pipeStarted {
		pipeSrv.Close()
	}
	return false, 0
}

func isWindowsService() (bool, error) {
	return svc.IsWindowsService()
}

func runAsService() error {
	elog, _ := eventlog.Open(ServiceName)
	if elog != nil {
		defer func() {
			_ = elog.Close()
		}()
	}

	collector, err := NewDefaultCollector(defaultLogDir())
	if err != nil {
		if elog != nil {
			_ = elog.Error(1, fmt.Sprintf("ruru-agent startup failed: %v", err))
		}
		return err
	}

	return svc.Run(ServiceName, &agentService{
		collector: collector,
		elog:      elog,
	})
}

func installService() error {
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}
	exePath, err = filepath.Abs(exePath)
	if err != nil {
		return fmt.Errorf("resolve absolute executable path: %w", err)
	}

	logDir := defaultLogDir()
	parentDir := filepath.Dir(logDir)
	if err := ensureSecureLogDir(parentDir); err != nil {
		return fmt.Errorf("secure agent data directory: %w", err)
	}
	if err := ensureSecureLogDir(logDir); err != nil {
		return fmt.Errorf("secure agent log directory: %w", err)
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Service Control Manager (run elevated): %w", err)
	}
	defer func() {
		_ = m.Disconnect()
	}()

	if existing, err := m.OpenService(ServiceName); err == nil {
		_ = existing.Close()
		return fmt.Errorf("service %s is already installed", ServiceName)
	}

	cfg := mgr.Config{
		DisplayName:      ServiceDisplayName,
		Description:      ServiceDescription,
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
	}
	s, err := m.CreateService(ServiceName, exePath, cfg)
	if err != nil {
		return fmt.Errorf("create service %s: %w", ServiceName, err)
	}
	defer func() {
		_ = s.Close()
	}()

	recovery := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}
	if err := s.SetRecoveryActions(recovery, 86400); err != nil {
		return fmt.Errorf("configure recovery actions: %w", err)
	}

	if err := eventlog.InstallAsEventCreate(ServiceName, eventlog.Error|eventlog.Warning|eventlog.Info); err != nil {
		// Non-fatal if event source already exists from a prior lab install.
		_ = err
	}

	return nil
}

func startService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Service Control Manager (run elevated): %w", err)
	}
	defer func() {
		_ = m.Disconnect()
	}()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("open service %s: %w", ServiceName, err)
	}
	defer func() {
		_ = s.Close()
	}()

	if err := s.Start(); err != nil {
		return fmt.Errorf("start service %s: %w", ServiceName, err)
	}
	return nil
}

func stopService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Service Control Manager (run elevated): %w", err)
	}
	defer func() {
		_ = m.Disconnect()
	}()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("open service %s: %w", ServiceName, err)
	}
	defer func() {
		_ = s.Close()
	}()

	return stopServiceHandle(s)
}

func stopServiceHandle(s *mgr.Service) error {
	status, err := s.Control(svc.Stop)
	if err != nil {
		return fmt.Errorf("send stop signal to %s: %w", ServiceName, err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for status.State != svc.Stopped {
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for service %s to stop (state=%d)", ServiceName, status.State)
		}
		time.Sleep(300 * time.Millisecond)
		status, err = s.Query()
		if err != nil {
			return fmt.Errorf("query service %s status: %w", ServiceName, err)
		}
	}
	return nil
}

func uninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Service Control Manager (run elevated): %w", err)
	}
	defer func() {
		_ = m.Disconnect()
	}()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("open service %s: %w", ServiceName, err)
	}
	defer func() {
		_ = s.Close()
	}()

	if status, qErr := s.Query(); qErr == nil && status.State != svc.Stopped {
		if err := stopServiceHandle(s); err != nil {
			return errors.Join(errors.New("stop service before uninstall"), err)
		}
	}

	if err := s.Delete(); err != nil {
		return fmt.Errorf("delete service %s: %w", ServiceName, err)
	}
	_ = eventlog.Remove(ServiceName)
	return nil
}
