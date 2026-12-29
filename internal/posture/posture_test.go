// SPDX-License-Identifier: AGPL-3.0-only
package posture

import (
	"errors"
	"testing"
)

type fakeProbeReader struct {
	readVal    any
	readErr    error
	readCalled bool
	reqs       map[string]bool
	reqErr     error
}

func (f *fakeProbeReader) Read(Probe) (any, error) {
	f.readCalled = true
	return f.readVal, f.readErr
}

func (f *fakeProbeReader) CheckRequirement(name string) (bool, error) {
	if f.reqErr != nil {
		return false, f.reqErr
	}
	return f.reqs[name], nil
}

func mustLoadEmbedded(t *testing.T) []Check {
	t.Helper()
	checks, err := LoadEmbeddedChecks()
	if err != nil {
		t.Fatalf("LoadEmbeddedChecks failed: %v", err)
	}
	return checks
}

func TestBuiltinChecksFixturesAllPass(t *testing.T) {
	t.Parallel()

	checks := mustLoadEmbedded(t)
	if len(checks) != 26 {
		t.Fatalf("LoadEmbeddedChecks() returned %d checks, want 26", len(checks))
	}
	failures := RunFixtures(checks)
	for _, f := range failures {
		t.Errorf("fixture failure %s[%d] given=%v want=%s got=%s err=%v",
			f.CheckID, f.FixtureIndex, f.Given, f.Want, f.Got, f.Err)
	}
}

func TestEvaluateChecksFiltersByPlatformBeforeReading(t *testing.T) {
	reader := &fakeProbeReader{readVal: true}
	checks := []Check{
		{ID: "RURU-POS-1001", Platforms: []string{"linux"}},
		{ID: "RURU-POS-0001", Platforms: []string{"windows10", "windows11"}},
	}
	got := evaluateChecksForPlatform(checks, reader, "linux")
	if len(got) != 1 || got[0].CheckID != "RURU-POS-1001" {
		t.Fatalf("Linux evaluations = %#v, want only Linux check", got)
	}
	if reader.readCalled {
		t.Fatal("unsupported Windows check reached the probe reader")
	}
}

func TestAllOperatorsAndNumericInterop(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		expect Expect
		given  any
		want   State
	}{
		{"equals_int_uint16", Expect{Operator: OpEquals, Value: 1}, uint16(1), StatePass},
		{"equals_mismatch", Expect{Operator: OpEquals, Value: 1}, uint16(0), StateFail},
		{"not_equals_pass", Expect{Operator: OpNotEquals, Value: 1}, 2, StatePass},
		{"not_equals_fail", Expect{Operator: OpNotEquals, Value: 1}, 1, StateFail},
		{"in_pass", Expect{Operator: OpIn, Value: []string{"a", "b"}}, "b", StatePass},
		{"in_fail", Expect{Operator: OpIn, Value: []string{"a", "b"}}, "c", StateFail},
		{"lte_equal", Expect{Operator: OpLTE, Value: 3}, uint32(3), StatePass},
		{"lte_over", Expect{Operator: OpLTE, Value: 3}, uint32(4), StateFail},
		{"gte_equal", Expect{Operator: OpGTE, Value: 10}, 10.0, StatePass},
		{"gte_under", Expect{Operator: OpGTE, Value: 10}, 9, StateFail},
		{"true_pass", Expect{Operator: OpTrue}, true, StatePass},
		{"true_fail", Expect{Operator: OpTrue}, false, StateFail},
		{"false_pass", Expect{Operator: OpFalse}, false, StatePass},
		{"false_fail", Expect{Operator: OpFalse}, true, StateFail},
		{"missing_is_pass", Expect{Operator: OpEquals, Value: 1, MissingIs: StatePass}, Missing, StatePass},
		{"missing_is_fail", Expect{Operator: OpEquals, Value: 1, MissingIs: StateFail}, "missing", StateFail},
		{"missing_default_error_state", Expect{Operator: OpEquals, Value: 1}, Missing, StateUnknown},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := Check{
				Probe:        Probe{Type: ProbeBuiltin, Name: "test_probe"},
				Expect:       tc.expect,
				OnProbeError: StateUnknown,
			}
			got, err := EvaluateValue(c, tc.given)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("EvaluateValue(%v) = %s, want %s", tc.given, got, tc.want)
			}
		})
	}
}

func TestWMIAllEmptyNeverVacuouslyPasses(t *testing.T) {
	t.Parallel()

	c := Check{
		Probe:        Probe{Type: ProbeWMIAll, Namespace: `ROOT\StandardCimv2`, Class: "MSFT_NetFirewallProfile", Property: "Enabled"},
		Expect:       Expect{Operator: OpEquals, Value: 1},
		OnProbeError: StateUnknown,
	}

	got, err := EvaluateValue(c, []int{})
	if err != nil {
		t.Fatalf("unexpected error on empty slice: %v", err)
	}
	if got != StateUnknown {
		t.Fatalf("empty wmi_all returned %s, want %s (must never vacuously pass)", got, StateUnknown)
	}

	// Numeric uint16 slice matching int(1) should pass when all elements equal 1.
	got, err = EvaluateValue(c, []uint16{1, 1, 1})
	if err != nil || got != StatePass {
		t.Fatalf("wmi_all uint16{1,1,1} = (%s, %v), want (pass, nil)", got, err)
	}

	// Single failing profile fails the whole check.
	got, err = EvaluateValue(c, []uint16{1, 2, 1})
	if err != nil || got != StateFail {
		t.Fatalf("wmi_all uint16{1,2,1} = (%s, %v), want (fail, nil)", got, err)
	}
}

func TestEvaluateCheckRequiresAndProbeErrors(t *testing.T) {
	t.Parallel()

	checks := mustLoadEmbedded(t)
	defenderCheck := checks[0] // RURU-POS-0001 has requires: [defender_is_active_av]

	// When third party AV is active, requirement is false -> not_applicable without calling Read.
	r1 := &fakeProbeReader{
		readVal: false,
		reqs:    map[string]bool{RequirementDefenderActive: false},
	}
	res1 := EvaluateCheck(defenderCheck, r1)
	if res1.State != StateNotApplicable {
		t.Fatalf("state = %s, want not_applicable", res1.State)
	}
	if r1.readCalled {
		t.Fatalf("probe Read should not be called when requirement is false")
	}

	// When requirement check fails with error -> on_probe_error.
	r2 := &fakeProbeReader{reqErr: errors.New("wmi unavailable")}
	res2 := EvaluateCheck(defenderCheck, r2)
	if res2.State != StateUnknown {
		t.Fatalf("state = %s, want unknown on requirement error", res2.State)
	}

	// When probe Read returns error -> check.OnProbeError (test not_applicable override).
	naCheck := checks[8] // RURU-POS-0009
	naCheck.OnProbeError = StateNotApplicable
	r3 := &fakeProbeReader{readErr: errors.New("missing feature")}
	res3 := EvaluateCheck(naCheck, r3)
	if res3.State != StateNotApplicable {
		t.Fatalf("state = %s, want not_applicable on probe error", res3.State)
	}

	// Happy path: Defender active and RealTimeProtectionEnabled == true.
	r4 := &fakeProbeReader{
		readVal: true,
		reqs:    map[string]bool{RequirementDefenderActive: true},
	}
	res4 := EvaluateCheck(defenderCheck, r4)
	if res4.State != StatePass {
		t.Fatalf("state = %s, want pass (err=%s)", res4.State, res4.Error)
	}
}

func TestValidateCheckSecurityRules(t *testing.T) {
	t.Parallel()

	valid := mustLoadEmbedded(t)[0]
	if err := ValidateCheck(valid); err != nil {
		t.Fatalf("valid check failed validation: %v", err)
	}

	badNamespace := valid
	badNamespace.Probe.Namespace = `ROOT\EvilNamespace`
	if err := ValidateCheck(badNamespace); err == nil {
		t.Errorf("expected disallowed WMI namespace to fail validation")
	}

	badClass := valid
	badClass.Probe.Class = "Win32_OS; DROP"
	if err := ValidateCheck(badClass); err == nil {
		t.Errorf("expected WQL injection in class to fail validation")
	}

	badWhereKey := valid
	badWhereKey.Probe.Where = map[string]string{"Name OR 1=1": "x"}
	if err := ValidateCheck(badWhereKey); err == nil {
		t.Errorf("expected invalid WMI where key to fail validation")
	}

	badHive := valid
	badHive.Probe = Probe{Type: ProbeRegistryValue, Hive: "HKCU", Path: `Software\Test`, Name: "Val"}
	if err := ValidateCheck(badHive); err == nil {
		t.Errorf("expected non HKLM registry hive to fail validation")
	}

	missingRegFixture := valid
	missingRegFixture.Probe = Probe{Type: ProbeRegistryValue, Hive: "HKLM", Path: `Software\Test`, Name: "Val"}
	missingRegFixture.Expect = Expect{Operator: OpEquals, Value: 1, MissingIs: StatePass}
	missingRegFixture.Tests = []Fixture{{Given: 1, Want: StatePass}, {Given: 0, Want: StateFail}}
	if err := ValidateCheck(missingRegFixture); err == nil {
		t.Errorf("expected registry_value check without missing fixture to fail validation")
	}

	weakAutoFix := valid
	weakAutoFix.Fix.Automatic = FixIPC
	weakAutoFix.Fix.Strengthens = false
	if err := ValidateCheck(weakAutoFix); err == nil {
		t.Errorf("expected IPC fix with strengthens=false to fail validation")
	}
}

func TestEscapeWQLString(t *testing.T) {
	t.Parallel()

	got := EscapeWQLString(`foo'bar\baz`)
	want := `foo\'bar\\baz`
	if got != want {
		t.Fatalf("EscapeWQLString = %q, want %q", got, want)
	}
}

func TestCalculateScoreAndIncompleteWarning(t *testing.T) {
	t.Parallel()

	results := []Result{
		{CheckID: "RURU-POS-0001", Group: GroupProtection, Weight: 10, State: StatePass},
		{CheckID: "RURU-POS-0003", Group: GroupProtection, Weight: 8, State: StateFail},
		{CheckID: "RURU-POS-0002", Group: GroupUpdates, Weight: 7, State: StateNotApplicable},
		{CheckID: "RURU-POS-0004", Group: GroupNetwork, Weight: 9, State: StatePass},
		{CheckID: "RURU-POS-0009", Group: GroupNetwork, Weight: 7, State: StateUnknown},
		{CheckID: "RURU-POS-0010", Group: GroupNetwork, Weight: 6, State: StateUnknown},
		{CheckID: "RURU-POS-0005", Group: GroupData, Weight: 8, State: StateUnknown},
	}

	// Pass weight = 10 + 9 = 19, Fail weight = 8 -> 100 * 19 / 27 = 70.37 -> rounds to 70.
	// Unknown count = 3 -> IncompleteWarning must be false (threshold is > 3).
	sum := CalculateScore(results)
	if !sum.HasTotalScore || sum.TotalScore != 70 {
		t.Fatalf("TotalScore = (%d, %v), want (70, true)", sum.TotalScore, sum.HasTotalScore)
	}
	if sum.IncompleteWarning {
		t.Fatalf("IncompleteWarning = true for 3 unknowns, want false")
	}

	prot := sum.GroupScores[GroupProtection]
	// Protection: 10 / 18 = 55.55 -> rounds to 56.
	if !prot.HasScore || prot.Score != 56 {
		t.Fatalf("Protection score = (%d, %v), want (56, true)", prot.Score, prot.HasScore)
	}

	upd := sum.GroupScores[GroupUpdates]
	if upd.HasScore || upd.NotApplicable != 1 {
		t.Fatalf("Updates group should have HasScore=false and NotApplicable=1, got %+v", upd)
	}

	// Adding a 4th unknown must trigger IncompleteWarning.
	results = append(results, Result{CheckID: "RURU-POS-0008", Group: GroupUpdates, Weight: 8, State: StateUnknown})
	sum2 := CalculateScore(results)
	if !sum2.IncompleteWarning {
		t.Fatalf("IncompleteWarning = false for 4 unknowns, want true")
	}

	// All unknown/not_applicable -> HasTotalScore must be false (no divide by zero).
	emptySum := CalculateScore([]Result{{CheckID: "RURU-POS-0001", Group: GroupProtection, Weight: 10, State: StateUnknown}})
	if emptySum.HasTotalScore {
		t.Fatalf("expected HasTotalScore=false when no pass/fail results exist")
	}
}
