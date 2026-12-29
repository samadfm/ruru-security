// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"testing"
	"time"
)

func TestSelectOfferedReleasePolicyAndCanarySoak(t *testing.T) {
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	relV1 := AgentRelease{
		ID:             "rel-1",
		KeyID:          "k1",
		ReleaseCounter: 1,
		Version:        "1.0.0",
		ExpiresAt:      base.Add(180 * 24 * time.Hour),
		UploadedAt:     base.Add(-48 * time.Hour),
	}
	relV2 := AgentRelease{
		ID:             "rel-2",
		KeyID:          "k1",
		ReleaseCounter: 2,
		Version:        "2.0.0",
		ExpiresAt:      base.Add(180 * 24 * time.Hour),
		UploadedAt:     base.Add(-2 * time.Hour), // inside 24h canary soak
	}
	releases := []AgentRelease{relV1, relV2}
	devices := []string{"dev-a", "dev-b", "dev-c", "dev-d", "dev-e"}

	// 1. Paused policy offers nothing.
	if got := SelectOfferedRelease(base, ClientRolloutPolicy{Mode: RolloutModePaused}, releases, "dev-a", devices, "0.9.0"); got != nil {
		t.Fatalf("paused policy offered %+v", got)
	}

	// 2. Pinned policy offers pinned release even when newer release exists.
	gotPin := SelectOfferedRelease(base, ClientRolloutPolicy{Mode: RolloutModePinned, PinnedReleaseID: "rel-1"}, releases, "dev-e", devices, "0.9.0")
	if gotPin == nil || gotPin.ReleaseID != "rel-1" {
		t.Fatalf("pinned policy offered %+v, want rel-1", gotPin)
	}

	// 3. Automatic policy during 24h canary soak offers ONLY to canary device (dev-a).
	gotCanary := SelectOfferedRelease(base, ClientRolloutPolicy{Mode: RolloutModeAutomatic}, releases, "dev-a", devices, "1.0.0")
	if gotCanary == nil || gotCanary.ReleaseID != "rel-2" {
		t.Fatalf("canary device offer = %+v, want rel-2", gotCanary)
	}
	if gotNonCanary := SelectOfferedRelease(base, ClientRolloutPolicy{Mode: RolloutModeAutomatic}, releases, "dev-e", devices, "1.0.0"); gotNonCanary != nil {
		t.Fatalf("non-canary device during soak offered %+v, want nil", gotNonCanary)
	}

	// 4. After 24h soak, non-canary device receives rel-2.
	afterSoak := base.Add(25 * time.Hour)
	gotAfter := SelectOfferedRelease(afterSoak, ClientRolloutPolicy{Mode: RolloutModeAutomatic}, releases, "dev-e", devices, "1.0.0")
	if gotAfter == nil || gotAfter.ReleaseID != "rel-2" {
		t.Fatalf("non-canary after soak = %+v, want rel-2", gotAfter)
	}

	// 5. Device already on 2.0.0 receives nil.
	if gotSame := SelectOfferedRelease(afterSoak, ClientRolloutPolicy{Mode: RolloutModeAutomatic}, releases, "dev-e", devices, "2.0.0"); gotSame != nil {
		t.Fatalf("device already on version offered %+v, want nil", gotSame)
	}
}

func TestRollbackTrackerR26PauseRule(t *testing.T) {
	tr := NewRollbackTracker()

	// 1-canary SMB: single canary failure pauses immediately.
	pause, n := tr.RecordPostSwapRollback("rel-smb", "dev-1", true, 1)
	if !pause || n != 1 {
		t.Fatalf("1-canary SMB rollback = (%v, %d), want (true, 1)", pause, n)
	}

	// 3-canary fleet: 1st failure does NOT pause; duplicate from same device does NOT pause; 2nd distinct device pauses.
	if pause, n := tr.RecordPostSwapRollback("rel-fleet", "dev-1", true, 3); pause || n != 1 {
		t.Fatalf("fleet 1st failure = (%v, %d), want (false, 1)", pause, n)
	}
	if pause, n := tr.RecordPostSwapRollback("rel-fleet", "dev-1", true, 3); pause || n != 1 {
		t.Fatalf("fleet duplicate device failure = (%v, %d), want (false, 1)", pause, n)
	}
	if pause, n := tr.RecordPostSwapRollback("rel-fleet", "dev-2", false, 3); !pause || n != 2 {
		t.Fatalf("fleet 2nd distinct device failure = (%v, %d), want (true, 2)", pause, n)
	}
}
