//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package inventory

import (
	"testing"
	"time"
)

func TestWUAUpdateHelpers(t *testing.T) {
	ts := oleDateToUTC(46000.0)
	if ts.Year() != 2025 {
		t.Fatalf("oleDateToUTC(46000) = %v, want year 2025", ts)
	}
	if !oleDateToUTC(0).IsZero() {
		t.Fatal("oleDateToUTC(0) should be zero")
	}
	if got := extractKBFromTitle("2026-12 Cumulative Update for Windows 11 (KB5048685)"); got != "KB5048685" {
		t.Fatalf("extractKBFromTitle = %q, want KB5048685", got)
	}
	if got := normalizeUpdateSeverity("CRITICAL"); got != "Critical" {
		t.Fatalf("normalizeUpdateSeverity = %q, want Critical", got)
	}
	if got := normalizeUpdateSeverity(""); got != "Unspecified" {
		t.Fatalf("normalizeUpdateSeverity empty = %q, want Unspecified", got)
	}
	// Verify SanitizeSnapshot preserves and cleans PendingUpdates.
	snap := SanitizeSnapshot(Snapshot{
		CollectedAt: time.Now().UTC(),
		PendingUpdates: []PendingUpdate{
			{KB: "KB5048685", Title: "Security <script> Update", Severity: "Critical", AgeDays: 14},
		},
	})
	if len(snap.PendingUpdates) != 1 || snap.PendingUpdates[0].KB != "KB5048685" || snap.PendingUpdates[0].AgeDays != 14 {
		t.Fatalf("SanitizeSnapshot dropped pending updates: %+v", snap.PendingUpdates)
	}
}
