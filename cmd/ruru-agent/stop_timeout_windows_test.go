//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"

	"github.com/ruru-security/ruru/internal/ipc"
)

// TestAgentWindowsServiceStopsWithin5SecondsAndServesTier0Pipe verifies BOTH:
//   - agentService.Execute serves live status over its Tier 0 named pipe while running.
//   - Sending svc.Stop while the agent loop is mid-scan returns from Execute in < 5 s.
func TestAgentWindowsServiceStopsWithin5SecondsAndServesTier0Pipe(t *testing.T) {
	pipeName := `\\.\pipe\ruru-agent-svc-test-` + ipc.NewRequestID()
	reqs := make(chan svc.ChangeRequest, 4)
	changes := make(chan svc.Status, 8)
	scanRunning := make(chan struct{}, 1)

	svcImpl := &agentService{
		pipeName: pipeName,
		runFn: func(ctx context.Context, cache *statusCache) {
			cache.UpdateSnapshot(SnapshotRecord{
				Hostname: "LIVE-SVC-PC",
			}, true)
			select {
			case scanRunning <- struct{}{}:
			default:
			}
			// Simulate a slow loop that respects ctx cancellation cleanly.
			<-ctx.Done()
		},
		disableTokenVerify: true,
		disableRateLimit:   true,
	}

	execDone := make(chan struct{})
	go func() {
		defer close(execDone)
		svcImpl.Execute(nil, reqs, changes)
	}()

	// Wait for svc.Running transition.
	running := false
	deadline := time.After(3 * time.Second)
	for !running {
		select {
		case st := <-changes:
			if st.State == svc.Running {
				running = true
			}
		case <-deadline:
			t.Fatal("agentService did not reach svc.Running within 3s")
		}
	}
	<-scanRunning

	// Verify Tier 0 pipe is live and returns status. The pipe listener starts
	// in its own goroutine and CI runs packages in parallel, so retry for up to
	// 10 s instead of failing on the first slow answer.
	var st ipc.SystemStatus
	var err error
	queryDeadline := time.Now().Add(10 * time.Second)
	for {
		st, err = ipc.QuerySystemStatus(ipc.ClientOptions{
			PipeName:          pipeName,
			ExpectedServerPID: uint32(os.Getpid()),
			Timeout:           2 * time.Second,
		})
		if err == nil || time.Now().After(queryDeadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("QuerySystemStatus from running agentService: %v", err)
	}
	if st.Hostname != "LIVE-SVC-PC" || !st.Enrolled {
		t.Fatalf("unexpected service status: %+v", st)
	}

	// Send svc.Stop and assert Execute returns within 5 seconds.
	stopStart := time.Now()
	reqs <- svc.ChangeRequest{Cmd: svc.Stop}
	select {
	case <-execDone:
	case <-time.After(5 * time.Second):
		t.Fatal("agentService.Execute did not return within 5s after svc.Stop")
	}
	if elapsed := time.Since(stopStart); elapsed >= 5*time.Second {
		t.Fatalf("agentService stop took %v, want < 5s", elapsed)
	}
}
