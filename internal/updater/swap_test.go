// SPDX-License-Identifier: AGPL-3.0-only
package updater

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/release"
)

type fakeServiceController struct {
	trayExitCalls int
	stopCalls     int
	startCalls    int
	healthErr     error
}

func (f *fakeServiceController) RequestTrayExit(_ context.Context) error {
	f.trayExitCalls++
	return nil
}
func (f *fakeServiceController) StopAgent(_ context.Context, _ time.Duration) error {
	f.stopCalls++
	return nil
}
func (f *fakeServiceController) StartAgent(_ context.Context) error {
	f.startCalls++
	return nil
}
func (f *fakeServiceController) WaitHealthy(_ context.Context, _ string, _ time.Duration) error {
	return f.healthErr
}

func TestSwapperHappyPathAndRollbackWithQuarantine(t *testing.T) {
	installDir := t.TempDir()
	dataDir := t.TempDir()
	stageDir := filepath.Join(installDir, ".staging")
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		t.Fatal(err)
	}

	targetBin := filepath.Join(installDir, "ruru-agent.exe")
	prevBin := targetBin + ".prev"
	stagedBin := filepath.Join(stageDir, "ruru-agent.exe.new")

	if err := os.WriteFile(targetBin, []byte("v1-binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagedBin, []byte("v2-binary"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctrl := &fakeServiceController{}
	swapper := &Swapper{
		DataDir:       dataDir,
		Controller:    ctrl,
		StopTimeout:   time.Second,
		HealthTimeout: time.Second,
	}

	journal := SwapJournal{
		Phase:          PhaseStaged,
		ReleaseID:      "rel-2",
		KeyID:          "k1",
		ReleaseCounter: 2,
		Version:        "2.0.0",
		Components: []StagedComponent{{
			Component:  "ruru-agent",
			StagedPath: stagedBin,
			TargetPath: targetBin,
			PrevPath:   prevBin,
		}},
		StartedAt: time.Now().UTC(),
	}
	nextVer := release.VerifierState{MaxCounterByKey: map[string]uint64{"k1": 2}}

	// 1. Happy path: v2 swapped in, v1 preserved in .prev, VerifierState updated.
	res, err := swapper.ApplyAndVerify(context.Background(), journal, nextVer)
	if err != nil || res.RolledBack {
		t.Fatalf("happy swap failed: res=%+v err=%v", res, err)
	}
	if ctrl.trayExitCalls != 1 || ctrl.stopCalls != 1 || ctrl.startCalls != 1 {
		t.Fatalf("unexpected controller calls: %+v", ctrl)
	}
	gotCur, _ := os.ReadFile(targetBin)
	gotPrev, _ := os.ReadFile(prevBin)
	if string(gotCur) != "v2-binary" || string(gotPrev) != "v1-binary" {
		t.Fatalf("files after swap: cur=%q prev=%q", string(gotCur), string(gotPrev))
	}
	st, err := LoadState(filepath.Join(dataDir, "updater-state.json"))
	if err != nil || st.Verifier.MaxCounterByKey["k1"] != 2 {
		t.Fatalf("state after swap: %+v err=%v", st, err)
	}

	// 2. Unhealthy v3: rolls back to v2, quarantines counter 3, and reports rollback.
	if err := os.WriteFile(stagedBin, []byte("v3-broken-binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctrl.healthErr = errors.New("no check-in within 5 minutes")
	var reported *RollbackReport
	swapper.ReportRollback = func(_ context.Context, rep RollbackReport) error {
		cp := rep
		reported = &cp
		return nil
	}
	journalV3 := journal
	journalV3.ReleaseID = "rel-3"
	journalV3.ReleaseCounter = 3
	journalV3.Version = "3.0.0"

	res3, err := swapper.ApplyAndVerify(context.Background(), journalV3, release.VerifierState{MaxCounterByKey: map[string]uint64{"k1": 3}})
	if err != nil || !res3.RolledBack {
		t.Fatalf("expected rollback on failed health check: res=%+v err=%v", res3, err)
	}
	gotAfterRB, _ := os.ReadFile(targetBin)
	if string(gotAfterRB) != "v2-binary" {
		t.Fatalf("target binary after rollback = %q, want v2-binary", string(gotAfterRB))
	}
	if reported == nil || reported.ReleaseCounter != 3 || reported.ReleaseID != "rel-3" {
		t.Fatalf("expected rollback report for rel-3, got %+v", reported)
	}
	stAfterRB, err := LoadState(filepath.Join(dataDir, "updater-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, q := stAfterRB.IsQuarantined("k1", 3); !q {
		t.Fatal("counter 3 must be quarantined after rollback")
	}
	if stAfterRB.Verifier.MaxCounterByKey["k1"] != 2 {
		t.Fatalf("verifier floor must remain 2 after rollback, got %d", stAfterRB.Verifier.MaxCounterByKey["k1"])
	}
}

func TestSwapperRecoverOnStartupRollsBackUnhealthySwappedJournal(t *testing.T) {
	installDir := t.TempDir()
	dataDir := t.TempDir()
	targetBin := filepath.Join(installDir, "ruru-agent.exe")
	prevBin := targetBin + ".prev"
	_ = os.WriteFile(targetBin, []byte("v4-crashed"), 0o600)
	_ = os.WriteFile(prevBin, []byte("v2-good"), 0o600)

	j := SwapJournal{
		Phase:          PhaseSwapped,
		ReleaseID:      "rel-4",
		KeyID:          "k1",
		ReleaseCounter: 4,
		Version:        "4.0.0",
		Components: []StagedComponent{{
			Component:  "ruru-agent",
			TargetPath: targetBin,
			PrevPath:   prevBin,
		}},
	}
	if err := WriteSwapJournal(filepath.Join(dataDir, "swap_state.json"), j); err != nil {
		t.Fatal(err)
	}

	ctrl := &fakeServiceController{healthErr: errors.New("crashed after power loss")}
	swapper := &Swapper{DataDir: dataDir, Controller: ctrl, StopTimeout: time.Second, HealthTimeout: time.Second}

	res, err := swapper.RecoverOnStartup(context.Background())
	if err != nil || res == nil || !res.RolledBack {
		t.Fatalf("RecoverOnStartup = (%+v, %v), want RolledBack=true", res, err)
	}
	got, _ := os.ReadFile(targetBin)
	if string(got) != "v2-good" {
		t.Fatalf("binary after startup recovery rollback = %q, want v2-good", string(got))
	}
}
