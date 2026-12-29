// SPDX-License-Identifier: AGPL-3.0-only
package posture

import (
	"fmt"
	"math"
	"reflect"
	"runtime"
)

// ProbeReader abstracts live OS reads and requirement checks so the evaluator
// can be tested deterministically without touching Windows WMI or Registry.
type ProbeReader interface {
	Read(probe Probe) (any, error)
	CheckRequirement(name string) (bool, error)
}

// EvaluateCheck executes preconditions, reads the probe through reader, and
// evaluates the returned value against check.Expect.
func EvaluateCheck(check Check, reader ProbeReader) Result {
	res := Result{
		CheckID: check.ID,
		Group:   check.Group,
		Weight:  check.Weight,
		State:   check.OnProbeError,
	}

	if err := ValidateCheck(check); err != nil {
		res.Error = err.Error()
		return res
	}
	if reader == nil {
		res.Error = "probe reader is nil"
		return res
	}

	for _, req := range check.Requires {
		ok, err := reader.CheckRequirement(req)
		if err != nil {
			res.State = check.OnProbeError
			res.Error = fmt.Sprintf("requirement %s: %v", req, err)
			return res
		}
		if !ok {
			res.State = StateNotApplicable
			return res
		}
	}

	val, err := reader.Read(check.Probe)
	if err != nil {
		res.State = check.OnProbeError
		res.Error = err.Error()
		return res
	}
	res.Actual = val

	state, err := EvaluateValue(check, val)
	if err != nil {
		res.State = check.OnProbeError
		res.Error = err.Error()
		return res
	}
	res.State = state
	return res
}

// EvaluateChecks runs only checks declared for the current operating system.
func EvaluateChecks(checks []Check, reader ProbeReader) []Result {
	return evaluateChecksForPlatform(checks, reader, runtimePlatform())
}

func evaluateChecksForPlatform(checks []Check, reader ProbeReader, platform string) []Result {
	results := make([]Result, 0, len(checks))
	for _, check := range checks {
		if checkSupportsPlatform(check, platform) {
			results = append(results, EvaluateCheck(check, reader))
		}
	}
	return results
}

func runtimePlatform() string {
	if runtime.GOOS == "linux" {
		return "linux"
	}
	if runtime.GOOS == "windows" {
		return "windows10"
	}
	return runtime.GOOS
}

func checkSupportsPlatform(check Check, platform string) bool {
	for _, p := range check.Platforms {
		if p == platform || (platform == "windows10" && p == "windows11") {
			return true
		}
	}
	return false
}

// EvaluateValue compares a single probed value (or slice of values for wmi_all)
// against check.Expect per posture/FORMAT.md v0.2 sections 2 and 3.
func EvaluateValue(check Check, value any) (State, error) {
	if check.Probe.Type == ProbeWMIAll {
		items, ok := toAnySlice(value)
		if !ok {
			return check.OnProbeError, fmt.Errorf("wmi_all expected slice value, got %T", value)
		}
		// FORMAT.md v0.2 section 2: 0 instances evaluates to on_probe_error, never vacuous pass.
		if len(items) == 0 {
			return check.OnProbeError, nil
		}
		for _, item := range items {
			st, err := evaluateScalar(check.Expect, check.OnProbeError, item)
			if err != nil {
				return check.OnProbeError, err
			}
			if st != StatePass {
				return st, nil
			}
		}
		return StatePass, nil
	}

	return evaluateScalar(check.Expect, check.OnProbeError, value)
}

func evaluateScalar(expect Expect, onError State, value any) (State, error) {
	if isMissingValue(value) {
		if expect.MissingIs == StatePass || expect.MissingIs == StateFail {
			return expect.MissingIs, nil
		}
		return onError, nil
	}

	switch expect.Operator {
	case OpTrue:
		b, ok := value.(bool)
		if !ok {
			return onError, fmt.Errorf("operator true requires bool, got %T", value)
		}
		if b {
			return StatePass, nil
		}
		return StateFail, nil

	case OpFalse:
		b, ok := value.(bool)
		if !ok {
			return onError, fmt.Errorf("operator false requires bool, got %T", value)
		}
		if !b {
			return StatePass, nil
		}
		return StateFail, nil

	case OpEquals:
		if valuesEqual(value, expect.Value) {
			return StatePass, nil
		}
		return StateFail, nil

	case OpNotEquals:
		if !valuesEqual(value, expect.Value) {
			return StatePass, nil
		}
		return StateFail, nil

	case OpIn:
		list, ok := toAnySlice(expect.Value)
		if !ok {
			return onError, fmt.Errorf("operator in requires slice expected value, got %T", expect.Value)
		}
		for _, candidate := range list {
			if valuesEqual(value, candidate) {
				return StatePass, nil
			}
		}
		return StateFail, nil

	case OpLTE:
		got, ok1 := toFloat64(value)
		want, ok2 := toFloat64(expect.Value)
		if !ok1 || !ok2 {
			return onError, fmt.Errorf("operator lte requires numeric values, got %T and %T", value, expect.Value)
		}
		if got <= want {
			return StatePass, nil
		}
		return StateFail, nil

	case OpGTE:
		got, ok1 := toFloat64(value)
		want, ok2 := toFloat64(expect.Value)
		if !ok1 || !ok2 {
			return onError, fmt.Errorf("operator gte requires numeric values, got %T and %T", value, expect.Value)
		}
		if got >= want {
			return StatePass, nil
		}
		return StateFail, nil

	default:
		return onError, fmt.Errorf("unsupported operator %q", expect.Operator)
	}
}

func isMissingValue(v any) bool {
	if v == nil {
		return true
	}
	if s, ok := v.(MissingSentinel); ok && s == Missing {
		return true
	}
	if s, ok := v.(string); ok && s == string(Missing) {
		return true
	}
	return false
}

func toAnySlice(v any) ([]any, bool) {
	if v == nil {
		return nil, false
	}
	if s, ok := v.([]any); ok {
		return s, true
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Slice && rv.Kind() != reflect.Array {
		return nil, false
	}
	out := make([]any, rv.Len())
	for i := 0; i < rv.Len(); i++ {
		out[i] = rv.Index(i).Interface()
	}
	return out, true
}

func toFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int8:
		return float64(n), true
	case int16:
		return float64(n), true
	case int32:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint8:
		return float64(n), true
	case uint16:
		return float64(n), true
	case uint32:
		return float64(n), true
	case uint64:
		return float64(n), true
	case float32:
		return float64(n), true
	case float64:
		return n, true
	default:
		return 0, false
	}
}

func valuesEqual(a, b any) bool {
	if af, okA := toFloat64(a); okA {
		if bf, okB := toFloat64(b); okB {
			return af == bf
		}
	}
	return reflect.DeepEqual(a, b)
}

// CalculateScore computes total and per group security scores from check
// results using posture/FORMAT.md section 4:
// round(100 * sum(weight of pass) / sum(weight of pass and fail)).
func CalculateScore(results []Result) ScoreSummary {
	summary := ScoreSummary{
		GroupScores: make(map[Group]GroupScore),
	}

	type weightTotals struct {
		pass int
		fail int
	}

	var totalPass, totalFail int
	groupWeights := make(map[Group]*weightTotals)

	for _, r := range results {
		gs := summary.GroupScores[r.Group]
		gw := groupWeights[r.Group]
		if gw == nil {
			gw = &weightTotals{}
			groupWeights[r.Group] = gw
		}

		switch r.State {
		case StatePass:
			summary.Passed++
			gs.Passed++
			totalPass += r.Weight
			gw.pass += r.Weight
		case StateFail:
			summary.Failed++
			gs.Failed++
			totalFail += r.Weight
			gw.fail += r.Weight
		case StateUnknown:
			summary.Unknown++
			gs.Unknown++
		case StateNotApplicable:
			summary.NotApplicable++
			gs.NotApplicable++
		}
		summary.GroupScores[r.Group] = gs
	}

	if totalDenom := totalPass + totalFail; totalDenom > 0 {
		summary.TotalScore = int(math.Round(100 * float64(totalPass) / float64(totalDenom)))
		summary.HasTotalScore = true
	}

	for g, gw := range groupWeights {
		gs := summary.GroupScores[g]
		if denom := gw.pass + gw.fail; denom > 0 {
			gs.Score = int(math.Round(100 * float64(gw.pass) / float64(denom)))
			gs.HasScore = true
		}
		summary.GroupScores[g] = gs
	}

	summary.IncompleteWarning = summary.Unknown > UnknownWarningThreshold
	return summary
}

// RunFixtures validates every check and feeds every fixture in Check.Tests to
// EvaluateValue, returning any validation errors or state mismatches.
func RunFixtures(checks []Check) []FixtureFailure {
	var failures []FixtureFailure
	for _, c := range checks {
		if err := ValidateCheck(c); err != nil {
			failures = append(failures, FixtureFailure{
				CheckID:      c.ID,
				FixtureIndex: -1,
				Err:          err,
			})
			continue
		}
		for i, fx := range c.Tests {
			got, err := EvaluateValue(c, fx.Given)
			if err != nil || got != fx.Want {
				failures = append(failures, FixtureFailure{
					CheckID:      c.ID,
					FixtureIndex: i,
					Given:        fx.Given,
					Want:         fx.Want,
					Got:          got,
					Err:          err,
				})
			}
		}
	}
	return failures
}
