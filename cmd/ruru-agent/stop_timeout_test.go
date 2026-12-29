// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/agent/inventory"
	"github.com/ruru-security/ruru/internal/agent/report"
	"github.com/ruru-security/ruru/internal/shield"
)

type slowBlockingDefender struct {
	started chan struct{}
	release chan struct{}
}

func (s *slowBlockingDefender) ReadStatus(_ context.Context) (shield.DefenderStatus, error) {
	select {
	case s.started <- struct{}{}:
	default:
	}
	// Deliberately ignore ctx (simulating a hung Windows WMI COM call).
	<-s.release
	return shield.DefenderStatus{RealTimeProtectionEnabled: true}, nil
}

type slowBlockingInventory struct {
	started chan struct{}
	release chan struct{}
}

func (s *slowBlockingInventory) CollectSnapshot() (inventory.Snapshot, error) {
	select {
	case s.started <- struct{}{}:
	default:
	}
	<-s.release
	return inventory.Snapshot{}, nil
}

func (s *slowBlockingInventory) CollectHealth() (inventory.HealthSummary, error) {
	return inventory.HealthSummary{WithinBudget: true}, nil
}

// TestAgentStopsWithin5SecondsMidScanAndMidReport verifies cancelling
// the agent context mid-Defender/inventory scan OR mid-HTTP report returns well
// within 5 seconds even when underlying WMI/registry/HTTP calls hang for 30 s.
func TestAgentStopsWithin5SecondsMidScanAndMidReport(t *testing.T) {
	t.Parallel()

	// 1. Mid-Defender WMI scan cancellation.
	defStarted := make(chan struct{}, 1)
	defRelease := make(chan struct{})
	t.Cleanup(func() { close(defRelease) })

	col := &Collector{
		DefenderReader: &slowBlockingDefender{started: defStarted, release: defRelease},
		Now:            time.Now,
	}
	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		_ = col.Collect(ctx1)
	}()
	<-defStarted
	t0 := time.Now()
	cancel1()
	select {
	case <-done1:
	case <-time.After(3 * time.Second):
		t.Fatal("Collector.Collect did not stop within 3s when Defender WMI scan blocked")
	}
	if d := time.Since(t0); d >= 5*time.Second {
		t.Fatalf("Collector.Collect took %v to stop, want < 5s", d)
	}

	// 2. Mid-inventory scan cancellation in AgentSyncRunner.collectReport.
	invStarted := make(chan struct{}, 1)
	invRelease := make(chan struct{})
	t.Cleanup(func() { close(invRelease) })

	runner := &AgentSyncRunner{
		cfg: SyncConfig{
			Collector:         &Collector{Now: time.Now},
			InventoryProvider: &slowBlockingInventory{started: invStarted, release: invRelease},
			Now:               time.Now,
		},
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() {
		_, err := runner.collectReport(ctx2)
		done2 <- err
	}()
	<-invStarted
	t1 := time.Now()
	cancel2()
	select {
	case <-done2:
	case <-time.After(3 * time.Second):
		t.Fatal("collectReport did not stop within 3s when CollectSnapshot blocked")
	}
	if d := time.Since(t1); d >= 5*time.Second {
		t.Fatalf("collectReport took %v to stop, want < 5s", d)
	}

	// 3. Mid-HTTP report upload cancellation in report.Loop.Run.
	httpStarted := make(chan struct{}, 1)
	httpRelease := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agent/v1/policy" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"device_id":"d1","status":"active","modules":{}}`))
			return
		}
		select {
		case httpStarted <- struct{}{}:
		default:
		}
		select {
		case <-httpRelease:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() {
		close(httpRelease)
		srv.Close()
	})

	loop := &report.Loop{
		Client: &report.Client{
			HTTP: srv.Client(),
			Base: srv.URL,
		},
		Interval: time.Minute,
		Collect: func(_ context.Context) (report.Report, error) {
			return report.Report{Hostname: "TEST-PC"}, nil
		},
	}
	ctx3, cancel3 := context.WithCancel(context.Background())
	done3 := make(chan error, 1)
	go func() {
		done3 <- loop.Run(ctx3)
	}()
	<-httpStarted
	t2 := time.Now()
	cancel3()
	select {
	case <-done3:
	case <-time.After(3 * time.Second):
		t.Fatal("report.Loop.Run did not stop within 3s when HTTP report blocked")
	}
	if d := time.Since(t2); d >= 5*time.Second {
		t.Fatalf("report.Loop.Run took %v to stop, want < 5s", d)
	}
}
