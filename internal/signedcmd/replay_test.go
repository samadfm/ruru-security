// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"testing"
	"time"
)

func TestStateStoreReplayPruneClockAndCRL(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	st, err := OpenStateStore(dir)
	if err != nil {
		t.Fatal(err)
	}

	cid1 := "11111111-1111-4111-8111-111111111111"
	cid2 := "22222222-2222-4222-8222-222222222222"

	if st.HasExecuted(cid1) {
		t.Fatal("cid1 should not be executed yet")
	}
	if err := st.RecordExecuted(cid1, now.Add(10*time.Minute), now); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordExecuted(cid1, now.Add(10*time.Minute), now); err == nil {
		t.Fatal("expected duplicate RecordExecuted to fail")
	}
	if err := st.RecordExecuted(cid2, now.Add(48*time.Hour), now); err != nil {
		t.Fatal(err)
	}

	// Re-open from disk and confirm persistence.
	st2, err := OpenStateStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !st2.HasExecuted(cid1) || !st2.HasExecuted(cid2) {
		t.Fatal("expected persisted command IDs after reload")
	}

	// Advance time past cid1's expiry + 24h retention pad; cid1 pruned, cid2 kept.
	if err := st2.Prune(now.Add(26 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if st2.HasExecuted(cid1) {
		t.Fatal("expected expired cid1 to be pruned")
	}
	if !st2.HasExecuted(cid2) {
		t.Fatal("expected unexpired cid2 to remain")
	}

	// Clock rollback check (R2.7).
	if err := st2.UpdateLastTrustedUTC(now); err != nil {
		t.Fatal(err)
	}
	if err := CheckClockWindow(now.Add(-10*time.Minute), st2.Snapshot().LastTrustedUTC, now.Add(-15*time.Minute), now.Add(10*time.Minute)); err == nil {
		t.Fatal("expected clock rollback behind last_trusted_utc to fail")
	}
	if err := CheckClockWindow(now, st2.Snapshot().LastTrustedUTC, now.Add(-1*time.Minute), now.Add(10*time.Minute)); err != nil {
		t.Fatalf("expected valid clock window to pass: %v", err)
	}

	// CRL freshness check (R2.9).
	if err := CheckCRLFreshness(time.Time{}, now); err == nil {
		t.Fatal("expected missing CRL to fail freshness check")
	}
	if err := st2.UpdateCRL(1, []string{"revoked-key"}, []string{"del-1"}, now); err != nil {
		t.Fatal(err)
	}
	if !st2.IsRevoked("revoked-key", "") || !st2.IsRevoked("other", "del-1") {
		t.Fatal("expected revoked key and delegation to be detected")
	}
	if err := CheckCRLFreshness(st2.Snapshot().CRLFetchedAt, now.Add(8*24*time.Hour)); err == nil {
		t.Fatal("expected 8-day-old CRL to fail freshness check")
	}
	if err := CheckCRLFreshness(st2.Snapshot().CRLFetchedAt, now.Add(2*24*time.Hour)); err != nil {
		t.Fatalf("expected 2-day-old CRL to pass: %v", err)
	}
}
