// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/agent/report"
	"github.com/ruru-security/ruru/internal/ipc"
	"github.com/ruru-security/ruru/internal/posture"
	"github.com/ruru-security/ruru/internal/shield"
)

// TestStatusCacheF2EmptySupportDefaultsAndF3SetClear verifies F2 and F3:
//   - F2: support contact defaults are empty (never fake placeholder numbers/URLs).
//   - F3: ComputerState 0x02 (restart required), 0x04 (manual steps required),
//     and DefenderLogSnapshot.RestartRequired are recomputed on every refresh so
//     both set AND clear transitions work cleanly.
func TestStatusCacheF2EmptySupportDefaultsAndF3SetClear(t *testing.T) {
	cache := newStatusCache("")

	// F2: default support fields must be empty.
	initSnap := cache.Snapshot()
	if initSnap.SupportName != "" || initSnap.SupportPhone != "" || initSnap.SupportURL != "" {
		t.Fatalf("F2 violation: expected empty default support fields, got name=%q phone=%q url=%q",
			initSnap.SupportName, initSnap.SupportPhone, initSnap.SupportURL)
	}
	if initSnap.State != ipc.StateProtected {
		t.Fatalf("initial state (within startup grace) = %s, want protected", initSnap.State)
	}

	// F3a: ComputerState 0x02 sets RestartRequired -> ActionNeeded, then 0x00 clears it -> Protected.
	cache.UpdateSnapshot(SnapshotRecord{
		Defender: DefenderSnap{
			Status: &shield.DefenderStatus{
				RealTimeProtectionEnabled: true,
				ComputerState:             0x02,
			},
		},
	}, true)
	st := cache.Snapshot()
	if !st.RestartRequired || st.ManualStepsRequired || st.State != ipc.StateActionNeeded {
		t.Fatalf("ComputerState 0x02: restart=%v manual=%v state=%s", st.RestartRequired, st.ManualStepsRequired, st.State)
	}

	cache.UpdateSnapshot(SnapshotRecord{
		Defender: DefenderSnap{
			Status: &shield.DefenderStatus{
				RealTimeProtectionEnabled: true,
				ComputerState:             0x00,
			},
		},
	}, true)
	st = cache.Snapshot()
	if st.RestartRequired || st.ManualStepsRequired || st.State != ipc.StateProtected {
		t.Fatalf("ComputerState 0x00 clear failed: restart=%v manual=%v state=%s", st.RestartRequired, st.ManualStepsRequired, st.State)
	}

	// F3b: ComputerState 0x04 sets ManualStepsRequired (NOT RestartRequired) -> ActionNeeded, then 0x00 clears it.
	cache.UpdateSnapshot(SnapshotRecord{
		Defender: DefenderSnap{
			Status: &shield.DefenderStatus{
				RealTimeProtectionEnabled: true,
				ComputerState:             0x04,
			},
		},
	}, true)
	st = cache.Snapshot()
	if st.RestartRequired || !st.ManualStepsRequired || st.State != ipc.StateActionNeeded {
		t.Fatalf("ComputerState 0x04: restart=%v manual=%v state=%s", st.RestartRequired, st.ManualStepsRequired, st.State)
	}

	cache.UpdateSnapshot(SnapshotRecord{
		Defender: DefenderSnap{
			Status: &shield.DefenderStatus{
				RealTimeProtectionEnabled: true,
				ComputerState:             0x00,
			},
		},
	}, true)
	st = cache.Snapshot()
	if st.RestartRequired || st.ManualStepsRequired || st.State != ipc.StateProtected {
		t.Fatalf("ComputerState 0x04 clear failed: restart=%v manual=%v state=%s", st.RestartRequired, st.ManualStepsRequired, st.State)
	}

	// F3c: DefenderLogSnapshot.RestartRequired sets and then clears cleanly.
	cache.SetDefenderLog(shield.DefenderLogSnapshot{RestartRequired: true})
	st = cache.Snapshot()
	if !st.RestartRequired || st.State != ipc.StateActionNeeded {
		t.Fatalf("SetDefenderLog(true): restart=%v state=%s", st.RestartRequired, st.State)
	}
	cache.SetDefenderLog(shield.DefenderLogSnapshot{RestartRequired: false})
	st = cache.Snapshot()
	if st.RestartRequired || st.State != ipc.StateProtected {
		t.Fatalf("SetDefenderLog(false) clear failed: restart=%v state=%s", st.RestartRequired, st.State)
	}

	// G1: Defender real-time protection turned off with no third-party AV must show ActionNeeded.
	cache.UpdateSnapshot(SnapshotRecord{
		Defender: DefenderSnap{
			Status: &shield.DefenderStatus{
				RealTimeProtectionEnabled: false,
				ComputerState:             0x00,
			},
		},
	}, true)
	st = cache.Snapshot()
	if st.DefenderState != "Off" || st.State != ipc.StateActionNeeded {
		t.Fatalf("Defender real-time off: label=%q state=%s, want Off/action_needed", st.DefenderState, st.State)
	}
}

type stubAVProbeReader struct {
	defenderActive bool
}

func (r stubAVProbeReader) Read(_ posture.Probe) (any, error) {
	return nil, posture.ErrNotFound
}

func (r stubAVProbeReader) CheckRequirement(name string) (bool, error) {
	if name == posture.RequirementDefenderActive {
		return r.defenderActive, nil
	}
	return true, nil
}

type stubDefenderReader struct {
	st  shield.DefenderStatus
	err error
}

func (r stubDefenderReader) ReadStatus(_ context.Context) (shield.DefenderStatus, error) {
	return r.st, r.err
}

// TestStatusCacheG1ThirdPartyAVAndStartupGrace verifies G1 follow-ups:
//   - Third-party AV active (SecurityCenter2 RequirementDefenderActive=false) with
//     Defender in passive mode (RealTimeProtectionEnabled=false) stays StateProtected.
//   - Defender off with no active third-party replacement (RequirementDefenderActive=true)
//     maps to StateActionNeeded.
//   - Before the first snapshot, unknown Defender stays StateProtected for 10 minutes
//     from agent start and escalates to StateActionNeeded at 10 minutes (or immediately
//     if a Defender query fails).
func TestStatusCacheG1ThirdPartyAVAndStartupGrace(t *testing.T) {
	// 1. Third-party AV active via Collector.Collect -> tray stays Protected.
	collectorThirdParty := &Collector{
		PostureReader:  stubAVProbeReader{defenderActive: false},
		DefenderReader: stubDefenderReader{st: shield.DefenderStatus{RealTimeProtectionEnabled: false}},
		HostnameFn:     func() (string, error) { return "pc-3p-av", nil },
	}
	snap3p := collectorThirdParty.Collect(context.Background())
	if !snap3p.Defender.ThirdPartyAVActive {
		t.Fatalf("expected ThirdPartyAVActive=true when RequirementDefenderActive is false")
	}
	cache3p := newStatusCache("")
	cache3p.UpdateSnapshot(snap3p, true)
	st3p := cache3p.Snapshot()
	if st3p.State != ipc.StateProtected || st3p.DefenderState != "Third-party AV" {
		t.Fatalf("third-party AV active: state=%s label=%q, want protected / Third-party AV", st3p.State, st3p.DefenderState)
	}

	// 2. Defender off with NO third-party replacement -> ActionNeeded.
	collectorNoAV := &Collector{
		PostureReader:  stubAVProbeReader{defenderActive: true},
		DefenderReader: stubDefenderReader{st: shield.DefenderStatus{RealTimeProtectionEnabled: false}},
		HostnameFn:     func() (string, error) { return "pc-no-av", nil },
	}
	snapNoAV := collectorNoAV.Collect(context.Background())
	if snapNoAV.Defender.ThirdPartyAVActive {
		t.Fatalf("expected ThirdPartyAVActive=false when RequirementDefenderActive is true")
	}
	cacheNoAV := newStatusCache("")
	cacheNoAV.UpdateSnapshot(snapNoAV, true)
	stNoAV := cacheNoAV.Snapshot()
	if stNoAV.State != ipc.StateActionNeeded || stNoAV.DefenderState != "Off" {
		t.Fatalf("Defender off without replacement: state=%s label=%q, want action_needed / Off", stNoAV.State, stNoAV.DefenderState)
	}

	// 3. Startup grace with injected clock: green before 10 min, red at 10 min.
	now := time.Date(2026, 12, 7, 8, 0, 0, 0, time.UTC)
	graceCache := newStatusCacheWithClock("", func() time.Time { return now })
	if got := graceCache.Snapshot().State; got != ipc.StateProtected {
		t.Fatalf("t=0s state = %s, want protected", got)
	}
	now = now.Add(9*time.Minute + 59*time.Second)
	if got := graceCache.Snapshot().State; got != ipc.StateProtected {
		t.Fatalf("t=9m59s state = %s, want protected", got)
	}
	now = now.Add(time.Second)
	if got := graceCache.Snapshot().State; got != ipc.StateActionNeeded {
		t.Fatalf("t=10m00s state = %s, want action_needed", got)
	}

	// 4. Defender query failure escalates immediately even during the 10 min startup grace.
	failNow := time.Date(2026, 12, 7, 8, 0, 0, 0, time.UTC)
	failCache := newStatusCacheWithClock("", func() time.Time { return failNow })
	failNow = failNow.Add(time.Minute)
	failCache.UpdateSnapshot(SnapshotRecord{
		Defender: DefenderSnap{Error: "wmi query failed"},
	}, true)
	if got := failCache.Snapshot().State; got != ipc.StateActionNeeded {
		t.Fatalf("after Defender query failure at t=1m state = %s, want action_needed", got)
	}
}

// TestApplyPendingScanReportHonestItemsAndScanTypeFields verifies A1:
//   - Only includes "Items scanned: N" when ItemsKnown is true; otherwise says
//     "Items not reported by Defender" (never "Items scanned: 0").
//   - Sets LastQuickScan, LastFullScan, or LastCustomScan strictly by ScanType.
func TestApplyPendingScanReportHonestItemsAndScanTypeFields(t *testing.T) {
	// 1. Quick scan with ItemsKnown=false -> sets LastQuickScan only, no "Items scanned: 0".
	var repQuick report.Report
	applyPendingScanReport(&repQuick, &ipc.ScanResult{
		ScanID:       "q1",
		ScanType:     "quick",
		FinishedAt:   "2026-12-02T09:00:00Z",
		Outcome:      "clean",
		ItemsScanned: 0,
		ItemsKnown:   false,
	})
	if repQuick.Defender.LastQuickScan != "2026-12-02T09:00:00Z" || repQuick.Defender.LastFullScan != "" || repQuick.Defender.LastCustomScan != "" {
		t.Fatalf("quick scan timestamps wrong: %+v", repQuick.Defender)
	}
	if len(repQuick.Alerts) != 0 {
		t.Fatalf("clean scan created alert: %+v", repQuick.Alerts)
	}

	// 2. Full scan with ItemsKnown=true -> sets LastFullScan only, includes count.
	var repFull report.Report
	applyPendingScanReport(&repFull, &ipc.ScanResult{
		ScanID:       "f1",
		ScanType:     "full",
		FinishedAt:   "2026-12-02T09:10:00Z",
		Outcome:      "clean",
		ItemsScanned: 12345,
		ItemsKnown:   true,
	})
	if repFull.Defender.LastFullScan != "2026-12-02T09:10:00Z" || repFull.Defender.LastQuickScan != "" || repFull.Defender.LastCustomScan != "" {
		t.Fatalf("full scan timestamps wrong: %+v", repFull.Defender)
	}
	if len(repFull.Alerts) != 0 {
		t.Fatalf("clean scan created alert: %+v", repFull.Alerts)
	}

	// 3. Custom scan with threat and ItemsKnown=false -> sets LastCustomScan only, no "Items scanned: 0".
	var repCustom report.Report
	applyPendingScanReport(&repCustom, &ipc.ScanResult{
		ScanID:       "c1",
		ScanType:     "custom",
		Target:       `C:\Users\Sam\Downloads\eicar.com`,
		FinishedAt:   "2026-12-02T09:20:00Z",
		Outcome:      "threats_found",
		ThreatsFound: 1,
		ActionTaken:  "Quarantined",
		ItemsScanned: 0,
		ItemsKnown:   false,
	})
	if repCustom.Defender.LastCustomScan != "2026-12-02T09:20:00Z" || repCustom.Defender.LastQuickScan != "" || repCustom.Defender.LastFullScan != "" {
		t.Fatalf("custom scan timestamps wrong: %+v", repCustom.Defender)
	}
	if len(repCustom.Alerts) != 1 || strings.Contains(repCustom.Alerts[0].Detail, "Items scanned: 0") || !strings.Contains(repCustom.Alerts[0].Detail, "Items not reported by Defender") {
		t.Fatalf("custom scan threat detail wrong: %+v", repCustom.Alerts)
	}

	// 4. Signature update does not overwrite any scan timestamp.
	var repUpd report.Report
	applyPendingScanReport(&repUpd, &ipc.ScanResult{
		ScanID:     "u1",
		ScanType:   "signature_update",
		FinishedAt: "2026-12-02T09:30:00Z",
		Outcome:    "updated",
	})
	if repUpd.Defender.LastQuickScan != "" || repUpd.Defender.LastFullScan != "" || repUpd.Defender.LastCustomScan != "" {
		t.Fatalf("signature_update should not set scan timestamps: %+v", repUpd.Defender)
	}
}
