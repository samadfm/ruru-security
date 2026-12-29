//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package posture

import (
	"os"
	"sort"
	"testing"
)

// TestLivePostureScore evaluates all 10 embedded posture checks against this
// live Windows machine when RURU_LIVE_POSTURE=1 is set.
func TestLivePostureScore(t *testing.T) {
	if os.Getenv("RURU_LIVE_POSTURE") != "1" {
		t.Skip("set RURU_LIVE_POSTURE=1 to run live Windows posture score check on this PC")
	}

	checks, err := LoadEmbeddedChecks()
	if err != nil {
		t.Fatalf("LoadEmbeddedChecks failed: %v", err)
	}

	reader := NewWindowsProbeReader()
	results := make([]Result, 0, len(checks))
	for _, c := range checks {
		res := EvaluateCheck(c, reader)
		results = append(results, res)
		t.Logf("%-14s %-14s weight=%-2d actual=%-24v err=%q  (%s)",
			res.CheckID, res.State, res.Weight, res.Actual, res.Error, c.Title)
	}

	summary := CalculateScore(results)
	t.Logf("Total score: %d/100 (pass=%d fail=%d unknown=%d not_applicable=%d incomplete_warning=%v)",
		summary.TotalScore, summary.Passed, summary.Failed, summary.Unknown, summary.NotApplicable, summary.IncompleteWarning)

	groups := make([]string, 0, len(summary.GroupScores))
	for g := range summary.GroupScores {
		groups = append(groups, string(g))
	}
	sort.Strings(groups)
	for _, g := range groups {
		gs := summary.GroupScores[Group(g)]
		t.Logf("  group %-11s score=%3d (has=%v pass=%d fail=%d unknown=%d n/a=%d)",
			g, gs.Score, gs.HasScore, gs.Passed, gs.Failed, gs.Unknown, gs.NotApplicable)
	}

	if !summary.HasTotalScore {
		t.Fatalf("expected HasTotalScore=true on live Windows host, summary=%+v", summary)
	}
}
