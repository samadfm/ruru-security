// SPDX-License-Identifier: AGPL-3.0-only
package health

import (
	"sort"
	"time"

	"github.com/ruru-security/ruru/internal/posture/rules"
)

// Device contains the health data available for one managed device.
type Device struct {
	ID       string
	Platform string
	Laptop   bool
	LastSeen time.Time
	Results  map[string]CheckResult
}

// CheckResult is the latest known result for a posture check.
type CheckResult struct {
	Status     string
	MeasuredAt time.Time
}

// Signals contains tenant wide data that is not tied to one device.
type Signals struct {
	OpenDetections int
}

// Options controls evaluation time and result freshness limits.
type Options struct {
	Now        time.Time
	DesktopTTL time.Duration
	LaptopTTL  time.Duration
}

// Counts reports device coverage and outcomes for one rule.
type Counts struct {
	InScope  int `json:"in_scope"`
	Measured int `json:"measured"`
	Passing  int `json:"passing"`
	Stale    int `json:"stale"`
}

// RuleResult contains the fleet outcome and affected devices for one rule.
type RuleResult struct {
	ID                string   `json:"id"`
	Status            string   `json:"status"`
	AffectedDeviceIDs []string `json:"affected_device_ids"`
	Counts            Counts   `json:"counts"`
}

// ScoreInput records the weight and credit used for one scored rule.
type ScoreInput struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Weight   int    `json:"weight"`
	Status   string `json:"status"`
	Credit   int    `json:"credit"`
}

// ScoreFormula describes the values used to calculate the tenant score.
type ScoreFormula struct {
	Inputs   []ScoreInput `json:"inputs"`
	Earned   int          `json:"earned"`
	Possible int          `json:"possible"`
}

// Report contains all rule outcomes and the tenant hygiene score.
type Report struct {
	Rules   []RuleResult `json:"rules"`
	Score   int          `json:"score"`
	Formula ScoreFormula `json:"formula"`
}

// Evaluate computes rule statuses and a weighted tenant score without side effects.
func Evaluate(ruleSet []rules.Rule, devices []Device, signals Signals, opt Options) Report {
	if opt.DesktopTTL <= 0 {
		opt.DesktopTTL = 24 * time.Hour
	}
	if opt.LaptopTTL <= 0 {
		opt.LaptopTTL = 72 * time.Hour
	}
	orderedDevices := append([]Device(nil), devices...)
	sort.SliceStable(orderedDevices, func(i, j int) bool { return orderedDevices[i].ID < orderedDevices[j].ID })
	orderedRules := append([]rules.Rule(nil), ruleSet...)
	sort.SliceStable(orderedRules, func(i, j int) bool { return orderedRules[i].ID < orderedRules[j].ID })

	report := Report{}
	for _, rule := range orderedRules {
		result := evaluateRule(rule, orderedDevices, signals, opt)
		report.Rules = append(report.Rules, result)
		if rule.Status != "active" || result.Status == "not_measured" {
			continue
		}
		weight := severityWeight(rule.Severity)
		credit := 0
		switch result.Status {
		case "passing":
			credit = 2
		case "warning":
			credit = 1
		}
		report.Formula.Inputs = append(report.Formula.Inputs, ScoreInput{
			RuleID: rule.ID, Severity: rule.Severity, Weight: weight, Status: result.Status, Credit: credit,
		})
		report.Formula.Possible += weight * 2
		report.Formula.Earned += weight * credit
	}
	if report.Formula.Possible > 0 {
		report.Score = (100*report.Formula.Earned + report.Formula.Possible/2) / report.Formula.Possible
	}
	return report
}

func evaluateRule(rule rules.Rule, devices []Device, signals Signals, opt Options) RuleResult {
	out := RuleResult{ID: rule.ID, Status: "not_measured", AffectedDeviceIDs: []string{}}
	if rule.Status == "planned" {
		out.Status = "planned"
		return out
	}
	if rule.Evaluate.Kind == "fleet_count_zero" {
		for _, device := range devices {
			if inScope(rule, device.Platform) {
				out.Counts.InScope++
			}
		}
		if out.Counts.InScope == 0 {
			return out
		}
		out.Counts.Measured = out.Counts.InScope
		if signals.OpenDetections == 0 {
			out.Counts.Passing = out.Counts.InScope
			out.Status = "passing"
		} else {
			out.Status = "failing"
		}
		return out
	}
	if rule.Evaluate.Kind == "fleet_max_age_days" {
		for _, device := range devices {
			if !inScope(rule, device.Platform) {
				continue
			}
			out.Counts.InScope++
			if device.LastSeen.IsZero() {
				continue
			}
			out.Counts.Measured++
			if opt.Now.Sub(device.LastSeen) > time.Duration(valueOrZero(rule.Evaluate.MaxDays))*24*time.Hour {
				out.Counts.Stale++
				out.AffectedDeviceIDs = append(out.AffectedDeviceIDs, device.ID)
			} else {
				out.Counts.Passing++
			}
		}
		if out.Counts.Measured == 0 {
			return out
		}
		if out.Counts.Passing == out.Counts.Measured {
			out.Status = "passing"
		} else {
			out.Status = "failing"
		}
		return out
	}

	passing := 0
	for _, device := range devices {
		if !inScope(rule, device.Platform) {
			continue
		}
		out.Counts.InScope++
		measured, stale, passed := deviceOutcome(rule, device, opt)
		if !measured {
			continue
		}
		out.Counts.Measured++
		if stale {
			out.Counts.Stale++
		}
		if passed && !stale {
			passing++
			out.Counts.Passing++
		} else {
			out.AffectedDeviceIDs = append(out.AffectedDeviceIDs, device.ID)
		}
	}
	if out.Counts.Measured == 0 {
		return out
	}

	switch rule.Evaluate.Kind {
	case "fleet_percent_pass":
		percent := passing * 100 / out.Counts.Measured
		if rule.Evaluate.PassAt != nil && percent >= *rule.Evaluate.PassAt {
			out.Status = "passing"
		} else if rule.Evaluate.WarnAt != nil && percent >= *rule.Evaluate.WarnAt {
			out.Status = "warning"
		} else {
			out.Status = "failing"
		}
	default: // device_check and fleet_all_pass_any_of require every measured device to pass.
		if passing == out.Counts.Measured {
			out.Status = "passing"
		} else {
			out.Status = "failing"
		}
	}
	return out
}

func deviceOutcome(rule rules.Rule, device Device, opt Options) (measured, stale, passed bool) {
	var newest time.Time
	anyPass := false
	for _, id := range rule.Evaluate.Checks {
		result, ok := device.Results[id]
		if !ok {
			continue
		}
		measured = true
		if result.MeasuredAt.After(newest) {
			newest = result.MeasuredAt
		}
		if result.Status == "pass" {
			anyPass = true
		}
	}
	if !measured {
		return false, false, false
	}
	ttl := opt.DesktopTTL
	if device.Laptop {
		ttl = opt.LaptopTTL
	}
	stale = newest.IsZero() || opt.Now.Sub(newest) > ttl
	if rule.Evaluate.Kind == "fleet_all_pass_any_of" {
		passed = anyPass
	} else {
		// Every listed check that has a result must pass.
		passed = true
		for _, id := range rule.Evaluate.Checks {
			if result, ok := device.Results[id]; ok && result.Status != "pass" {
				passed = false
			}
		}
	}
	return measured, stale, passed
}

func inScope(rule rules.Rule, platform string) bool {
	for _, candidate := range rule.ScopePlatforms {
		if candidate == platform {
			return true
		}
	}
	return false
}

func severityWeight(severity string) int {
	switch severity {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func valueOrZero(value *int) int {
	if value == nil {
		return 0
	}
	return *value
}
