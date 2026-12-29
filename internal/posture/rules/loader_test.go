// SPDX-License-Identifier: AGPL-3.0-only
package rules

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ruru-security/ruru/internal/posture"
)

func TestLoadHasTenDayOneRules(t *testing.T) {
	rules, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 10 {
		t.Fatalf("loaded %d rules, want 10", len(rules))
	}
}

const validRule = `id: RURU-HR-9000
version: 1
status: active
severity: medium
category: updates
plain_title: Updates are installed
business_risk: Missing updates can expose company files. Work may be interrupted.
evaluate:
  kind: device_check
  checks: [RURU-POS-0001]
requires_telemetry: [check:RURU-POS-0001]
scope_platforms: [windows10]
remediation: {}
insurer_question: null
`

func loadOne(yaml string) error {
	returnErr := fstest.MapFS{"rule.yaml": &fstest.MapFile{Data: []byte(yaml)}}
	_, err := LoadFS(fs.FS(returnErr), ".", map[string]bool{"RURU-POS-0001": true})
	return err
}

func TestLoadFSRejectsInvalidRules(t *testing.T) {
	tests := []struct{ name, content string }{
		{"missing check", strings.Replace(validRule, "RURU-POS-0001", "RURU-POS-9999", 1)},
		{"unknown field", validRule + "surprise: true\n"},
		{"bad kind", strings.Replace(validRule, "device_check", "execute_command", 1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := loadOne(tt.content); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestPlannedRuleMayRequireMissingTelemetry(t *testing.T) {
	yaml := strings.Replace(validRule, "status: active", "status: planned", 1)
	yaml = strings.Replace(yaml, "check:RURU-POS-0001", "future_signal", 1)
	if err := loadOne(yaml); err != nil {
		t.Fatalf("planned rule rejected: %v", err)
	}
}

func TestJargonAbsentFromOwnerText(t *testing.T) {
	deny := regexp.MustCompile(`(?i)\b(CVE|WMI|NRPT|ASR|GPO|SMB|NLA|UAC|registry|PowerShell|DKIM|DMARC)\b`)
	checks, err := posture.LoadEmbeddedChecks()
	if err != nil {
		t.Fatal(err)
	}
	rules, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range checks {
		for name, value := range map[string]string{"plain_title": c.PlainTitle, "business_risk": c.BusinessRisk} {
			if deny.MatchString(value) {
				t.Errorf("%s %s contains jargon: %s", c.ID, name, deny.FindString(value))
			}
		}
	}
	for _, r := range rules {
		for name, value := range map[string]string{"plain_title": r.PlainTitle, "business_risk": r.BusinessRisk} {
			if deny.MatchString(value) {
				t.Errorf("%s %s contains jargon: %s", r.ID, name, deny.FindString(value))
			}
		}
	}
}

func TestCheckTextLimits(t *testing.T) {
	checks, err := posture.LoadEmbeddedChecks()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range checks {
		if len([]rune(c.PlainTitle)) > 60 || len([]rune(c.BusinessRisk)) > 280 {
			t.Errorf("%s text exceeds configured limit", c.ID)
		}
	}
}

func TestCheckValidatorEnforcesOwnerTextLimits(t *testing.T) {
	checks, err := posture.LoadEmbeddedChecks()
	if err != nil {
		t.Fatal(err)
	}
	check := checks[0]
	check.PlainTitle = strings.Repeat("x", 61)
	if err := posture.ValidateCheck(check); err == nil {
		t.Fatal("overlong plain_title was accepted")
	}
	check = checks[0]
	check.BusinessRisk = strings.Repeat("x", 281)
	if err := posture.ValidateCheck(check); err == nil {
		t.Fatal("overlong business_risk was accepted")
	}
	check = checks[0]
	check.BusinessRisk = "First sentence. Second sentence. Third sentence."
	if err := posture.ValidateCheck(check); err == nil {
		t.Fatal("business_risk with three sentences was accepted")
	}
}
