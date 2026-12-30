//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"io"
	"time"

	"github.com/ruru-security/ruru/internal/agent/remotedesktop"
)

const remotePipePollInterval = 300 * time.Millisecond

// wakeRemoteWorker signals the background remote desktop IPC worker to try
// connecting to the service named pipe immediately.
func (a *trayApp) wakeRemoteWorker() {
	if a == nil || a.remoteWake == nil {
		return
	}
	select {
	case a.remoteWake <- struct{}{}:
	default:
	}
}

// setActiveRemotePipe records the currently connected remote desktop IPC pipe.
func (a *trayApp) setActiveRemotePipe(rw io.ReadWriteCloser) {
	a.remotePipeMu.Lock()
	a.activeRemotePipe = rw
	a.remotePipeMu.Unlock()
}

// closeActiveRemotePipe notifies the service with StatusEnded and closes the
// active remote desktop IPC pipe if one is open. Called by Disconnect now so
// capture and input injection stop immediately on the tray side as well.
func (a *trayApp) closeActiveRemotePipe() {
	a.remotePipeMu.Lock()
	rw := a.activeRemotePipe
	a.activeRemotePipe = nil
	a.remotePipeMu.Unlock()
	if rw != nil {
		_ = remotedesktop.WriteIPCMessage(rw, remotedesktop.EncodeSessionStatus(remotedesktop.StatusEnded))
		_ = rw.Close()
	}
}

// runRemoteDesktopWorker runs in the logged-in user's tray session, connecting
// to the session 0 RuruAgent service's ACL-restricted named pipe whenever a
// remote desktop session starts and serving GDI capture and SendInput.
func (a *trayApp) runRemoteDesktopWorker(stopCh <-chan struct{}) {
	for {
		select {
		case <-stopCh:
			a.closeActiveRemotePipe()
			return
		default:
		}

		rw, err := remotedesktop.DialRemoteDesktopPipe(remotedesktop.RemotePipeClientOptions{
			PipeName:    remotedesktop.DefaultRemotePipeName,
			ServiceName: "RuruAgent",
		})
		if err != nil {
			timer := time.NewTimer(remotePipePollInterval)
			select {
			case <-stopCh:
				timer.Stop()
				return
			case <-a.remoteWake:
				timer.Stop()
			case <-timer.C:
			}
			continue
		}

		a.setActiveRemotePipe(rw)
		ctx, cancel := context.WithCancel(context.Background())
		doneWatch := make(chan struct{})
		go func() {
			select {
			case <-stopCh:
				cancel()
			case <-doneWatch:
			}
		}()

		_ = remotedesktop.ServeDesktopIPC(ctx, rw, remotedesktop.NewOSCapturer(), remotedesktop.NewOSInputApplier())

		close(doneWatch)
		cancel()
		a.setActiveRemotePipe(nil)
		_ = rw.Close()
		a.wakePoll()

		timer := time.NewTimer(200 * time.Millisecond)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
