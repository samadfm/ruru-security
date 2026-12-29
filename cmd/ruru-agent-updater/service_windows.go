//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"time"

	"golang.org/x/sys/windows/svc"

	"github.com/ruru-security/ruru/internal/updater"
)

func defaultUpdaterInstallDir() string { return `C:\Program Files\Ruru\Agent` }
func defaultUpdaterDataDir() string    { return `C:\ProgramData\Ruru\Agent` }
func defaultServiceController() updater.ServiceController {
	return &updater.WindowsServiceController{ServiceName: "RuruAgent"}
}

type updaterWindowsService struct {
	installDir string
	dataDir    string
	poll       time.Duration
}

func (s *updaterWindowsService) Execute(_ []string, r <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = runUpdaterLoop(ctx, s.installDir, s.dataDir, s.poll)
	}()
	status <- svc.Status{State: svc.Running, Accepts: accepted}

	for req := range r {
		switch req.Cmd {
		case svc.Interrogate:
			status <- req.CurrentStatus
		case svc.Stop, svc.Shutdown:
			status <- svc.Status{State: svc.StopPending}
			cancel()
			<-done
			return false, 0
		}
	}
	cancel()
	<-done
	return false, 0
}

func maybeRunWindowsService(installDir, dataDir string, poll time.Duration) (bool, error) {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		return false, nil
	}
	return true, svc.Run("RuruAgentUpdater", &updaterWindowsService{
		installDir: installDir,
		dataDir:    dataDir,
		poll:       poll,
	})
}
