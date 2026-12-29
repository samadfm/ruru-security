// SPDX-License-Identifier: AGPL-3.0-only
package updater

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type fakeUpdaterControl struct {
	stops  int
	starts int
}

func (f *fakeUpdaterControl) StopUpdater(_ context.Context, _ time.Duration) error {
	f.stops++
	return nil
}
func (f *fakeUpdaterControl) StartUpdater(_ context.Context) error {
	f.starts++
	return nil
}

func TestUpdaterSelfUpdateHealthyAnd10MinuteRollback(t *testing.T) {
	installDir := t.TempDir()
	dataDir := t.TempDir()
	stageDir := filepath.Join(installDir, ".staging")
	_ = os.MkdirAll(stageDir, 0o700)

	target := filepath.Join(installDir, "ruru-agent-updater.exe")
	prev := target + ".prev"
	staged := filepath.Join(stageDir, "ruru-agent-updater.exe.new")

	_ = os.WriteFile(target, []byte("updater-v1"), 0o600)
	_ = os.WriteFile(staged, []byte("updater-v2"), 0o600)

	ctrl := &fakeUpdaterControl{}
	wd := &UpdaterWatchdog{DataDir: dataDir, Controller: ctrl}

	t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	comp := StagedComponent{Component: "ruru-agent-updater", StagedPath: staged, TargetPath: target, PrevPath: prev}

	// 1. Apply updater self-update: v2 moved in, v1 kept in .prev.
	if err := wd.ApplyUpdaterSelfUpdate(context.Background(), comp, "2.0.0", t0); err != nil {
		t.Fatalf("ApplyUpdaterSelfUpdate: %v", err)
	}
	if b, _ := os.ReadFile(target); string(b) != "updater-v2" {
		t.Fatalf("target = %q, want updater-v2", string(b))
	}
	if b, _ := os.ReadFile(prev); string(b) != "updater-v1" {
		t.Fatalf("prev = %q, want updater-v1", string(b))
	}

	// At t+5m with no heartbeat -> still pending.
	out5, err := wd.CheckAndRecoverUpdater(context.Background(), t0.Add(5*time.Minute))
	if err != nil || !out5.Pending || out5.Recovered {
		t.Fatalf("at 5m = (%+v, %v), want Pending=true", out5, err)
	}

	// At t+10m with still no heartbeat -> restores updater-v1 from .prev and restarts.
	out10, err := wd.CheckAndRecoverUpdater(context.Background(), t0.Add(10*time.Minute))
	if err != nil || !out10.Recovered {
		t.Fatalf("at 10m = (%+v, %v), want Recovered=true", out10, err)
	}
	if b, _ := os.ReadFile(target); string(b) != "updater-v1" {
		t.Fatalf("target after 10m recovery = %q, want updater-v1", string(b))
	}

	// 2. Healthy self-update: heartbeat arrives at t+1m -> clears swap state and keeps v3.
	_ = os.WriteFile(staged, []byte("updater-v3"), 0o600)
	if err := wd.ApplyUpdaterSelfUpdate(context.Background(), comp, "3.0.0", t0); err != nil {
		t.Fatalf("ApplyUpdaterSelfUpdate v3: %v", err)
	}
	if err := WriteUpdaterHeartbeat(dataDir, "3.0.0", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	outOK, err := wd.CheckAndRecoverUpdater(context.Background(), t0.Add(2*time.Minute))
	if err != nil || !outOK.Healthy {
		t.Fatalf("healthy updater outcome = (%+v, %v), want Healthy=true", outOK, err)
	}
	if b, _ := os.ReadFile(target); string(b) != "updater-v3" {
		t.Fatalf("target after healthy swap = %q, want updater-v3", string(b))
	}
}
