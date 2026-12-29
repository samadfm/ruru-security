// SPDX-License-Identifier: AGPL-3.0-only
package health

import (
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/posture/rules"
)

func TestEvaluateKinds(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	oneHundred, ninety := 100, 90
	eight := 8
	tests := []struct {
		name    string
		rule    rules.Rule
		devices []Device
		signals Signals
		want    string
	}{
		{"device check", makeRule("device_check", "RURU-POS-1"), []Device{device("a", "windows11", now, "RURU-POS-1", "pass")}, Signals{}, "passing"},
		{"percent pass", makeRule("fleet_percent_pass", "RURU-POS-1", "RURU-POS-2"), []Device{device("a", "windows11", now, "RURU-POS-1", "pass")}, Signals{}, "passing"},
		{"any check pass", makeRule("fleet_all_pass_any_of", "RURU-POS-1", "RURU-POS-2"), []Device{device("a", "windows11", now, "RURU-POS-2", "pass")}, Signals{}, "passing"},
		{"last seen", ruleWith("fleet_max_age_days", nil, nil, "last_seen", &eight, nil), []Device{{ID: "a", Platform: "windows11", LastSeen: now.Add(-time.Hour)}}, Signals{}, "passing"},
		{"open detections", ruleWith("fleet_count_zero", nil, nil, "open_detections", nil, nil), []Device{{ID: "a", Platform: "windows11"}}, Signals{}, "passing"},
	}
	for i := range tests {
		tests[i].rule.Evaluate.PassAt = &oneHundred
		tests[i].rule.Evaluate.WarnAt = &ninety
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := Evaluate([]rules.Rule{tt.rule}, tt.devices, tt.signals, Options{Now: now})
			if got := report.Rules[0].Status; got != tt.want {
				t.Fatalf("status = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEvaluateStaleDesktopAndLaptopFail(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	rule := makeRule("fleet_percent_pass", "RURU-POS-1")
	devices := []Device{
		device("desktop", "windows11", now.Add(-25*time.Hour), "RURU-POS-1", "pass"),
		{ID: "laptop", Platform: "windows11", Laptop: true, Results: map[string]CheckResult{"RURU-POS-1": {Status: "pass", MeasuredAt: now.Add(-73 * time.Hour)}}},
	}
	got := Evaluate([]rules.Rule{rule}, devices, Signals{}, Options{Now: now}).Rules[0]
	if got.Status != "failing" || got.Counts.Stale != 2 || got.Counts.Passing != 0 || len(got.AffectedDeviceIDs) != 2 {
		t.Fatalf("unexpected stale result: %+v", got)
	}
}

func TestEvaluateCoveragePlannedAndPlatformExclusion(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	active := makeRule("fleet_percent_pass", "RURU-POS-1")
	active.ScopePlatforms = []string{"windows11"}
	planned := active
	planned.ID = "RURU-HR-0002"
	planned.Status = "planned"
	report := Evaluate([]rules.Rule{active, planned}, []Device{{ID: "linux", Platform: "linux"}}, Signals{}, Options{Now: now})
	if report.Rules[0].Status != "not_measured" || report.Rules[0].Counts.InScope != 0 {
		t.Fatalf("Linux device affected Windows rule: %+v", report.Rules[0])
	}
	if report.Rules[1].Status != "planned" || len(report.Formula.Inputs) != 0 || report.Score != 0 {
		t.Fatalf("planned or unmeasured rule was scored: %+v", report)
	}
}

func TestEvaluateUnmeasuredDeviceDoesNotEnterScore(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	rule := makeRule("fleet_percent_pass", "RURU-POS-1")
	report := Evaluate([]rules.Rule{rule}, []Device{{ID: "unmeasured", Platform: "windows11"}}, Signals{}, Options{Now: now})
	if report.Rules[0].Status != "not_measured" || report.Rules[0].Counts.InScope != 1 || report.Rules[0].Counts.Measured != 0 {
		t.Fatalf("unexpected unmeasured result: %+v", report.Rules[0])
	}
	if report.Score != 0 || len(report.Formula.Inputs) != 0 || report.Formula.Possible != 0 {
		t.Fatalf("unmeasured rule affected score: %+v", report)
	}
}

func TestEvaluateOneFreshFortyNineStaleScoreIsLow(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	rule := makeRule("fleet_percent_pass", "RURU-POS-1")
	devices := []Device{device("fresh", "windows11", now, "RURU-POS-1", "pass")}
	for i := 0; i < 49; i++ {
		devices = append(devices, device(string(rune('a'+i)), "windows11", now.Add(-48*time.Hour), "RURU-POS-1", "pass"))
	}
	report := Evaluate([]rules.Rule{rule}, devices, Signals{}, Options{Now: now})
	if report.Score >= 10 || report.Rules[0].Counts.Stale != 49 || report.Rules[0].Counts.Passing != 1 {
		t.Fatalf("stale fleet did not score low: %+v", report)
	}
}

func TestEvaluateScoreArithmetic(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	pass := makeRule("fleet_percent_pass", "RURU-POS-1")
	pass.ID, pass.Severity = "RURU-HR-0001", "critical"
	warn := makeRule("fleet_percent_pass", "RURU-POS-2")
	warn.ID, warn.Severity = "RURU-HR-0002", "medium"
	fail := makeRule("fleet_percent_pass", "RURU-POS-3")
	fail.ID, fail.Severity = "RURU-HR-0003", "low"
	devices := []Device{
		device("a", "windows11", now, "RURU-POS-1", "pass", "RURU-POS-2", "pass", "RURU-POS-3", "fail"),
		device("b", "windows11", now, "RURU-POS-1", "pass", "RURU-POS-2", "fail", "RURU-POS-3", "fail"),
	}
	passAt, warnAt := 100, 50
	warn.Evaluate.PassAt, warn.Evaluate.WarnAt = &passAt, &warnAt
	report := Evaluate([]rules.Rule{pass, warn, fail}, devices, Signals{}, Options{Now: now})
	// Weights are 4, 2 and 1. Full and half credit produce 10 of 14 points.
	if report.Score != 71 || report.Formula.Earned != 10 || report.Formula.Possible != 14 {
		t.Fatalf("score arithmetic mismatch: %+v", report)
	}
}

func TestLoadEmbeddedRules(t *testing.T) {
	loaded, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 10 {
		t.Fatalf("loaded %d rules, want 10", len(loaded))
	}
}

func makeRule(kind string, checks ...string) rules.Rule {
	passAt, warnAt := 100, 90
	return ruleWith(kind, checks, &passAt, "", nil, &warnAt)
}

func ruleWith(kind string, checks []string, passAt *int, signal string, maxDays, warnAt *int) rules.Rule {
	return rules.Rule{
		ID: "RURU-HR-0001", Status: "active", Severity: "high", ScopePlatforms: []string{"windows10", "windows11", "linux"},
		Evaluate: rules.Evaluation{Kind: kind, Checks: checks, PassAt: passAt, WarnAt: warnAt, Signal: signal, MaxDays: maxDays},
	}
}

func device(id, platform string, measuredAt time.Time, pairs ...string) Device {
	results := make(map[string]CheckResult)
	for i := 0; i+1 < len(pairs); i += 2 {
		results[pairs[i]] = CheckResult{Status: pairs[i+1], MeasuredAt: measuredAt}
	}
	return Device{ID: id, Platform: platform, Results: results}
}
