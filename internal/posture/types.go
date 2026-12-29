// SPDX-License-Identifier: AGPL-3.0-only
package posture

// Group identifies the scoring category of a posture check per posture/FORMAT.md.
type Group string

// Supported posture check groups.
const (
	GroupProtection Group = "protection"
	GroupUpdates    Group = "updates"
	GroupAccounts   Group = "accounts"
	GroupNetwork    Group = "network"
	GroupData       Group = "data"
	GroupBackup     Group = "backup"
)

// Valid reports whether g is a recognised posture group.
func (g Group) Valid() bool {
	switch g {
	case GroupProtection, GroupUpdates, GroupAccounts, GroupNetwork, GroupData, GroupBackup:
		return true
	default:
		return false
	}
}

// State represents the outcome of evaluating a posture check.
type State string

// Supported posture check states.
const (
	StatePass          State = "pass"
	StateFail          State = "fail"
	StateUnknown       State = "unknown"
	StateNotApplicable State = "not_applicable"
)

// Valid reports whether s is a recognised posture state.
func (s State) Valid() bool {
	switch s {
	case StatePass, StateFail, StateUnknown, StateNotApplicable:
		return true
	default:
		return false
	}
}

// ProbeType identifies which read mechanism a check uses.
type ProbeType string

// Supported declarative probe types per posture/FORMAT.md section 2.
const (
	ProbeWMIProperty   ProbeType = "wmi_property"
	ProbeWMIAll        ProbeType = "wmi_all"
	ProbeRegistryValue ProbeType = "registry_value"
	ProbeBuiltin       ProbeType = "builtin"
)

// Operator identifies the comparison applied to a probed value.
type Operator string

// Supported expect operators per posture/FORMAT.md section 3.
const (
	OpEquals    Operator = "equals"
	OpNotEquals Operator = "not_equals"
	OpIn        Operator = "in"
	OpLTE       Operator = "lte"
	OpGTE       Operator = "gte"
	OpTrue      Operator = "true"
	OpFalse     Operator = "false"
)

// FixMode indicates whether a check supports an automated IPC fix.
type FixMode string

// Supported automatic fix modes.
const (
	FixNone FixMode = "none"
	FixIPC  FixMode = "ipc"
)

// RequirementDefenderActive is the v0.2 precondition requiring Microsoft Defender
// to be the active antivirus (not superseded by a third party AV in SecurityCenter2).
const RequirementDefenderActive = "defender_is_active_av"

// MissingSentinel represents a missing registry value returned by a registry probe.
type MissingSentinel string

// Missing marks an absent registry value.
const Missing MissingSentinel = "missing"

// Check defines a single declarative posture hardening check matching posture/FORMAT.md v0.2.
type Check struct {
	ID           string    `yaml:"id"`
	Version      int       `yaml:"version"`
	Title        string    `yaml:"title"`
	PlainTitle   string    `yaml:"plain_title"`
	BusinessRisk string    `yaml:"business_risk"`
	Group        Group     `yaml:"group"`
	Weight       int       `yaml:"weight"`
	Platforms    []string  `yaml:"platforms"`
	Probe        Probe     `yaml:"probe"`
	Expect       Expect    `yaml:"expect"`
	OnProbeError State     `yaml:"on_probe_error"`
	Requires     []string  `yaml:"requires"`
	Reason       string    `yaml:"reason"`
	Fix          Fix       `yaml:"fix"`
	References   []string  `yaml:"references"`
	Notes        string    `yaml:"notes"`
	Tests        []Fixture `yaml:"tests"`
}

// Probe specifies what system property or builtin function to read.
type Probe struct {
	Type      ProbeType         `yaml:"type"`
	Namespace string            `yaml:"namespace"`
	Class     string            `yaml:"class"`
	Property  string            `yaml:"property"`
	Where     map[string]string `yaml:"where"`
	Hive      string            `yaml:"hive"`
	Path      string            `yaml:"path"`
	Name      string            `yaml:"name"`
}

// Expect describes what probed value constitutes a pass.
type Expect struct {
	Operator  Operator `yaml:"operator"`
	Value     any      `yaml:"value"`
	MissingIs State    `yaml:"missing_is"`
}

// Fix describes manual guidance and whether an IPC fix exists in the Go fix table.
type Fix struct {
	Manual          []string `yaml:"manual"`
	Automatic       FixMode  `yaml:"automatic"`
	Strengthens     bool     `yaml:"strengthens"`
	TamperSensitive bool     `yaml:"tamper_sensitive"`
}

// Fixture is a unit test case feeding a synthetic probed value to the evaluator.
type Fixture struct {
	Given any   `yaml:"given"`
	Want  State `yaml:"want"`
}

// Result records the outcome of evaluating a single Check.
type Result struct {
	CheckID string
	Group   Group
	Weight  int
	State   State
	Actual  any
	Error   string
}

// GroupScore holds the aggregated score and counts for one posture group.
type GroupScore struct {
	Score         int
	HasScore      bool
	Passed        int
	Failed        int
	Unknown       int
	NotApplicable int
}

// ScoreSummary holds total and per group security posture scores per FORMAT.md section 4.
type ScoreSummary struct {
	TotalScore        int
	HasTotalScore     bool
	GroupScores       map[Group]GroupScore
	Passed            int
	Failed            int
	Unknown           int
	NotApplicable     int
	IncompleteWarning bool
}

// FixtureFailure records a mismatch or validation error reported by RunFixtures.
type FixtureFailure struct {
	CheckID      string
	FixtureIndex int
	Given        any
	Want         State
	Got          State
	Err          error
}
