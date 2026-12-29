// SPDX-License-Identifier: AGPL-3.0-only
package posture

import (
	"fmt"
	"regexp"
	"strings"
)

const (
	// MaxTitleLen is the maximum character length of Check.Title per FORMAT.md.
	MaxTitleLen = 80
	// MaxReasonLen is the maximum character length of Check.Reason per FORMAT.md.
	MaxReasonLen = 600
	// UnknownWarningThreshold triggers IncompleteWarning when unknown count exceeds 3.
	UnknownWarningThreshold = 3
)

var (
	reCheckID      = regexp.MustCompile(`^RURU-POS-[0-9]{4}$`)
	reWQLIdent     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	reBuiltinIdent = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
)

func sentenceCount(text string) int {
	count := 0
	for _, r := range text {
		if r == '.' || r == '!' || r == '?' {
			count++
		}
	}
	return count
}

// allowedWMINamespaces lists the exact WMI namespaces permitted by FORMAT.md v0.2 section 2.
var allowedWMINamespaces = map[string]bool{
	`ROOT\Microsoft\Windows\Defender`: true,
	`ROOT\StandardCimv2`:              true,
	`ROOT\CIMV2`:                      true,
	`ROOT\SecurityCenter2`:            true,
}

// allowedRequirements lists the preconditions recognised by FORMAT.md v0.2 section 1.
var allowedRequirements = map[string]bool{
	RequirementDefenderActive: true,
}

// EscapeWQLString escapes backslashes and single quotes for safe inclusion
// inside a WQL single quoted string literal.
func EscapeWQLString(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `'`, `\'`)
	return v
}

// ValidateCheck enforces all schema and loader security rules from posture/FORMAT.md v0.2.
func ValidateCheck(c Check) error {
	if !reCheckID.MatchString(c.ID) {
		return fmt.Errorf("invalid check id %q", c.ID)
	}
	if c.Version < 1 {
		return fmt.Errorf("%s: version must be >= 1", c.ID)
	}
	if len(c.Title) == 0 || len(c.Title) > MaxTitleLen {
		return fmt.Errorf("%s: title length %d out of range 1..%d", c.ID, len(c.Title), MaxTitleLen)
	}
	if c.PlainTitle != "" && (len([]rune(c.PlainTitle)) > 60) {
		return fmt.Errorf("%s: plain_title exceeds 60 characters", c.ID)
	}
	if c.BusinessRisk != "" {
		if len([]rune(c.BusinessRisk)) > 280 || sentenceCount(c.BusinessRisk) > 2 {
			return fmt.Errorf("%s: business_risk must be at most 280 characters and 2 sentences", c.ID)
		}
	}
	if !c.Group.Valid() {
		return fmt.Errorf("%s: invalid group %q", c.ID, c.Group)
	}
	if c.Weight < 1 || c.Weight > 10 {
		return fmt.Errorf("%s: weight %d out of range 1..10", c.ID, c.Weight)
	}
	if len(c.Platforms) == 0 {
		return fmt.Errorf("%s: at least one platform is required", c.ID)
	}
	for _, p := range c.Platforms {
		if p != "windows10" && p != "windows11" && p != "linux" && p != "macos13" && p != "macos14" && p != "macos15" {
			return fmt.Errorf("%s: unsupported platform %q", c.ID, p)
		}
	}
	if c.OnProbeError != StateUnknown && c.OnProbeError != StateNotApplicable {
		return fmt.Errorf("%s: on_probe_error must be unknown or not_applicable, got %q", c.ID, c.OnProbeError)
	}
	for _, req := range c.Requires {
		if !allowedRequirements[req] {
			return fmt.Errorf("%s: unknown requirement %q", c.ID, req)
		}
	}
	if len(c.Reason) == 0 || len(c.Reason) > MaxReasonLen {
		return fmt.Errorf("%s: reason length %d out of range 1..%d", c.ID, len(c.Reason), MaxReasonLen)
	}
	if len(c.Fix.Manual) == 0 {
		return fmt.Errorf("%s: fix.manual must list at least one step", c.ID)
	}
	if c.Fix.Automatic != FixNone && c.Fix.Automatic != FixIPC {
		return fmt.Errorf("%s: invalid fix.automatic %q", c.ID, c.Fix.Automatic)
	}
	if c.Fix.Automatic == FixIPC && !c.Fix.Strengthens {
		return fmt.Errorf("%s: automatic IPC fix requires strengthens=true", c.ID)
	}

	if err := validateProbe(c.ID, c.Probe); err != nil {
		return err
	}
	if err := validateExpect(c.ID, c.Expect); err != nil {
		return err
	}
	if err := validateFixtures(c); err != nil {
		return err
	}
	return nil
}

func validateProbe(checkID string, p Probe) error {
	switch p.Type {
	case ProbeWMIProperty, ProbeWMIAll:
		if !allowedWMINamespaces[p.Namespace] {
			return fmt.Errorf("%s: WMI namespace %q is not in the allow list", checkID, p.Namespace)
		}
		if !reWQLIdent.MatchString(p.Class) {
			return fmt.Errorf("%s: invalid WMI class identifier %q", checkID, p.Class)
		}
		if !reWQLIdent.MatchString(p.Property) {
			return fmt.Errorf("%s: invalid WMI property identifier %q", checkID, p.Property)
		}
		for k := range p.Where {
			if !reWQLIdent.MatchString(k) {
				return fmt.Errorf("%s: invalid WMI where key %q", checkID, k)
			}
		}
		return nil
	case ProbeRegistryValue:
		if p.Hive != "HKLM" {
			return fmt.Errorf("%s: registry probe hive must be HKLM, got %q", checkID, p.Hive)
		}
		if strings.TrimSpace(p.Path) == "" || strings.TrimSpace(p.Name) == "" {
			return fmt.Errorf("%s: registry probe requires path and name", checkID)
		}
		return nil
	case ProbeBuiltin:
		if !reBuiltinIdent.MatchString(p.Name) {
			return fmt.Errorf("%s: invalid builtin probe name %q", checkID, p.Name)
		}
		return nil
	default:
		return fmt.Errorf("%s: unsupported probe type %q", checkID, p.Type)
	}
}

func validateExpect(checkID string, e Expect) error {
	switch e.Operator {
	case OpEquals, OpNotEquals, OpIn, OpLTE, OpGTE, OpTrue, OpFalse:
	default:
		return fmt.Errorf("%s: unsupported expect operator %q", checkID, e.Operator)
	}
	if e.MissingIs != "" && e.MissingIs != StatePass && e.MissingIs != StateFail {
		return fmt.Errorf("%s: missing_is must be pass or fail, got %q", checkID, e.MissingIs)
	}
	return nil
}

func validateFixtures(c Check) error {
	var hasPass, hasFail, hasMissing bool
	for _, f := range c.Tests {
		if !f.Want.Valid() {
			return fmt.Errorf("%s: invalid fixture want state %q", c.ID, f.Want)
		}
		if f.Want == StatePass {
			hasPass = true
		}
		if f.Want == StateFail {
			hasFail = true
		}
		if isMissingValue(f.Given) {
			hasMissing = true
		}
	}
	if !hasPass || !hasFail {
		return fmt.Errorf("%s: tests must include at least 1 pass and 1 fail fixture", c.ID)
	}
	if c.Probe.Type == ProbeRegistryValue && !hasMissing {
		return fmt.Errorf("%s: registry_value checks must include a missing fixture", c.ID)
	}
	return nil
}
