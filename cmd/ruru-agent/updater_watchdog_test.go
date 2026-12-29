// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/updater"
)

type stubAgentUpdaterCtrl struct {
	stops  int
	starts int
}

func (s *stubAgentUpdaterCtrl) StopUpdater(_ context.Context, _ time.Duration) error {
	s.stops++
	return nil
}
func (s *stubAgentUpdaterCtrl) StartUpdater(_ context.Context) error {
	s.starts++
	return nil
}

// TestAgentUpdaterWatchdogRestoresPrevAfter10Minutes verifies B-047 4d6 item 2:
// ruru-agent's wired watchdog restores ruru-agent-updater.prev and restarts the
// updater service if no IPC heartbeat arrives within 10 minutes of a self-update.
func TestAgentUpdaterWatchdogRestoresPrevAfter10Minutes(t *testing.T) {
	installDir := t.TempDir()
	dataDir := t.TempDir()
	stageDir := filepath.Join(installDir, ".staging")
	_ = os.MkdirAll(stageDir, 0o700)

	target := filepath.Join(installDir, "ruru-agent-updater.exe")
	prev := target + ".prev"
	staged := filepath.Join(stageDir, "ruru-agent-updater.exe.new")
	_ = os.WriteFile(target, []byte("updater-good-v1"), 0o600)
	_ = os.WriteFile(staged, []byte("updater-broken-v2"), 0o600)

	ctrl := &stubAgentUpdaterCtrl{}
	wd := &updater.UpdaterWatchdog{DataDir: dataDir, Controller: ctrl}
	t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	if err := wd.ApplyUpdaterSelfUpdate(context.Background(), updater.StagedComponent{
		Component:  "ruru-agent-updater",
		StagedPath: staged,
		TargetPath: target,
		PrevPath:   prev,
	}, "2.0.0", t0); err != nil {
		t.Fatalf("ApplyUpdaterSelfUpdate: %v", err)
	}

	// Before 10m -> pending.
	out, err := runUpdaterWatchdogCheck(context.Background(), dataDir, ctrl, t0.Add(9*time.Minute))
	if err != nil || !out.Pending || out.Recovered {
		t.Fatalf("at 9m = (%+v, %v), want Pending=true", out, err)
	}

	// At 10m -> recovers .prev and restarts updater.
	out, err = runUpdaterWatchdogCheck(context.Background(), dataDir, ctrl, t0.Add(10*time.Minute))
	if err != nil || !out.Recovered {
		t.Fatalf("at 10m = (%+v, %v), want Recovered=true", out, err)
	}
	if b, _ := os.ReadFile(target); string(b) != "updater-good-v1" {
		t.Fatalf("updater binary after watchdog recovery = %q, want updater-good-v1", string(b))
	}
	if ctrl.stops < 2 || ctrl.starts < 2 {
		t.Fatalf("expected stop+start on recovery, got stops=%d starts=%d", ctrl.stops, ctrl.starts)
	}
}
