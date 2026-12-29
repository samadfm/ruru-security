// SPDX-License-Identifier: AGPL-3.0-only
package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/ruru-security/ruru/internal/posture"
	postureassets "github.com/ruru-security/ruru/posture"
	"go.yaml.in/yaml/v3"
)

// Rule is one server side health rule.
type Rule struct {
	ID                string      `yaml:"id"`
	Version           int         `yaml:"version"`
	Status            string      `yaml:"status"`
	Severity          string      `yaml:"severity"`
	Category          string      `yaml:"category"`
	PlainTitle        string      `yaml:"plain_title"`
	BusinessRisk      string      `yaml:"business_risk"`
	Evaluate          Evaluation  `yaml:"evaluate"`
	RequiresTelemetry []string    `yaml:"requires_telemetry"`
	ScopePlatforms    []string    `yaml:"scope_platforms"`
	Remediation       Remediation `yaml:"remediation"`
	InsurerQuestion   string      `yaml:"insurer_question"`
}

// Evaluation describes one supported, fixed evaluation kind.
type Evaluation struct {
	Kind    string   `yaml:"kind"`
	Checks  []string `yaml:"checks"`
	PassAt  *int     `yaml:"pass_at"`
	WarnAt  *int     `yaml:"warn_at"`
	Signal  string   `yaml:"signal"`
	MaxDays *int     `yaml:"max_days"`
}

// Remediation names manual instructions from an existing check.
type Remediation struct {
	ManualFromCheck string `yaml:"manual_from_check"`
}

var ruleIDPattern = regexp.MustCompile(`^RURU-HR-[0-9]{4}$`)

// Load returns all validated embedded health rules in filename order.
func Load() ([]Rule, error) {
	checks, err := posture.LoadEmbeddedChecks()
	if err != nil {
		return nil, fmt.Errorf("rules: load posture checks: %w", err)
	}
	checkIDs := make(map[string]bool, len(checks))
	for _, c := range checks {
		checkIDs[c.ID] = true
	}
	return LoadFS(postureassets.RulesFS, "rules", checkIDs)
}

// LoadFS strictly loads and validates YAML rules from dir against available checks.
func LoadFS(fsys fs.FS, dir string, checkIDs map[string]bool) ([]Rule, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("rules: read directory: %w", err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".yaml") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return nil, errors.New("rules: no YAML rule files")
	}
	capabilities := make(map[string]bool, len(checkIDs)+3)
	for id := range checkIDs {
		capabilities["check:"+id] = true
	}
	for _, s := range []string{"last_seen", "agent_version", "open_detections"} {
		capabilities[s] = true
	}
	seen := make(map[string]bool, len(names))
	rules := make([]Rule, 0, len(names))
	for _, name := range names {
		b, err := fs.ReadFile(fsys, path.Join(dir, name))
		if err != nil {
			return nil, err
		}
		if len(b) == 0 || len(b) > 64*1024 {
			return nil, fmt.Errorf("rules: %s has invalid size", name)
		}
		var r Rule
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&r); err != nil {
			return nil, fmt.Errorf("rules: decode %s: %w", name, err)
		}
		var extra any
		if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("rules: %s has multiple YAML documents", name)
		}
		if err := validate(r, checkIDs, capabilities); err != nil {
			return nil, fmt.Errorf("rules: %s: %w", name, err)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("rules: duplicate id %s", r.ID)
		}
		seen[r.ID] = true
		rules = append(rules, r)
	}
	return rules, nil
}

func validate(r Rule, checkIDs, capabilities map[string]bool) error {
	if !ruleIDPattern.MatchString(r.ID) {
		return fmt.Errorf("invalid id %q", r.ID)
	}
	if r.Version < 1 {
		return errors.New("version must be positive")
	}
	if r.Status != "active" && r.Status != "planned" {
		return fmt.Errorf("invalid status %q", r.Status)
	}
	if !oneOf(r.Severity, "low", "medium", "high", "critical") {
		return fmt.Errorf("invalid severity %q", r.Severity)
	}
	if !oneOf(r.Category, "viruses", "updates", "data", "accounts", "network", "visibility") {
		return fmt.Errorf("invalid category %q", r.Category)
	}
	if n := len([]rune(r.PlainTitle)); n == 0 || n > 60 {
		return fmt.Errorf("plain_title length %d out of range", n)
	}
	if n := len([]rune(r.BusinessRisk)); n == 0 || n > 280 || sentenceCount(r.BusinessRisk) > 2 {
		return errors.New("business_risk must be nonempty, at most 280 characters and 2 sentences")
	}
	if len(r.ScopePlatforms) == 0 {
		return errors.New("scope_platforms is required")
	}
	for _, p := range r.ScopePlatforms {
		if !oneOf(p, "windows10", "windows11", "linux", "macos13", "macos14", "macos15") {
			return fmt.Errorf("unsupported platform %q", p)
		}
	}
	for _, id := range r.Evaluate.Checks {
		if !checkIDs[id] && r.Status != "planned" {
			return fmt.Errorf("unknown check %q", id)
		}
	}
	switch r.Evaluate.Kind {
	case "device_check":
		if len(r.Evaluate.Checks) != 1 {
			return errors.New("device_check requires exactly one check")
		}
	case "fleet_percent_pass":
		if len(r.Evaluate.Checks) == 0 || r.Evaluate.PassAt == nil || r.Evaluate.WarnAt == nil || *r.Evaluate.PassAt < 0 || *r.Evaluate.PassAt > 100 || *r.Evaluate.WarnAt < 0 || *r.Evaluate.WarnAt > 100 || *r.Evaluate.WarnAt > *r.Evaluate.PassAt {
			return errors.New("fleet_percent_pass requires checks and valid pass_at/warn_at")
		}
	case "fleet_all_pass_any_of":
		if len(r.Evaluate.Checks) == 0 {
			return errors.New("fleet_all_pass_any_of requires checks")
		}
	case "fleet_max_age_days":
		if (r.Evaluate.Signal != "last_seen" && r.Evaluate.Signal != "agent_version_age") || r.Evaluate.MaxDays == nil || *r.Evaluate.MaxDays < 0 {
			return errors.New("fleet_max_age_days requires last_seen or agent_version_age and max_days")
		}
	case "fleet_count_zero":
		if r.Evaluate.Signal != "open_detections" {
			return errors.New("fleet_count_zero requires open_detections")
		}
	default:
		return fmt.Errorf("invalid evaluation kind %q", r.Evaluate.Kind)
	}
	for _, item := range r.RequiresTelemetry {
		if !capabilities[item] && r.Status != "planned" {
			return fmt.Errorf("unknown telemetry %q", item)
		}
	}
	if r.Remediation.ManualFromCheck != "" && !checkIDs[r.Remediation.ManualFromCheck] && r.Status != "planned" {
		return fmt.Errorf("unknown remediation check %q", r.Remediation.ManualFromCheck)
	}
	return nil
}

func oneOf(value string, options ...string) bool {
	for _, option := range options {
		if value == option {
			return true
		}
	}
	return false
}
func sentenceCount(s string) int {
	n := 0
	for _, r := range s {
		if r == '.' || r == '!' || r == '?' {
			n++
		}
	}
	return n
}
