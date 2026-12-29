// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"
	"strings"

	"github.com/ruru-security/ruru/internal/health"
	"github.com/ruru-security/ruru/internal/posture/rules"
	"github.com/ruru-security/ruru/internal/server/auth"
)

type healthRuleResponse struct {
	ID                string            `json:"id"`
	Status            string            `json:"status"`
	PlainTitle        string            `json:"plain_title"`
	BusinessRisk      string            `json:"business_risk"`
	Severity          string            `json:"severity"`
	Category          string            `json:"category"`
	ManualFromCheck   string            `json:"manual_from_check,omitempty"`
	Counts            health.Counts     `json:"counts"`
	AffectedDeviceIDs []string          `json:"affected_device_ids"`
	InsurerQuestion   string            `json:"insurer_question,omitempty"`
	Exemptions        []HealthExemption `json:"exemptions,omitempty"`
}

type healthCoverage struct {
	DevicesTotal int `json:"devices_total"`
	Measured     int `json:"measured"`
	RulesActive  int `json:"rules_active"`
	RulesPlanned int `json:"planned"`
}

type healthResponse struct {
	Score      int                  `json:"score"`
	Formula    health.ScoreFormula  `json:"formula"`
	Rules      []healthRuleResponse `json:"rules"`
	Coverage   healthCoverage       `json:"coverage"`
	Exemptions []HealthExemption    `json:"exemptions"`
}

func (s *Server) handleFleetHealth(w http.ResponseWriter, r *http.Request) {
	_, admin, ok := auth.PrincipalFromContext(r.Context())
	if !ok || admin == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	clients, err := s.deps.Store.ListClients(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list clients")
		return
	}
	now := s.serverNow()
	devices := make([]Device, 0)
	exemptions := make([]HealthExemption, 0)
	clientsByID := make(map[string]string, len(clients))
	for _, client := range clients {
		if !admin.CanAccessTenant(client.ID) {
			continue
		}
		clientsByID[client.ID] = client.Name
		clientDevices, err := s.deps.Store.ListDevices(r.Context(), client.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to list devices")
			return
		}
		devices = append(devices, clientDevices...)
		clientExemptions, err := s.deps.Store.ListHealthExemptions(r.Context(), client.ID, now)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to list health exemptions")
			return
		}
		exemptions = append(exemptions, clientExemptions...)
	}
	writeJSON(w, http.StatusOK, s.buildHealthResponseWithExemptions(devices, exemptions, clientsByID))
}

func (s *Server) handleClientHealth(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	client, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	devices, err := s.deps.Store.ListDevices(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list devices")
		return
	}
	exemptions, err := s.deps.Store.ListHealthExemptions(r.Context(), clientID, s.serverNow())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list health exemptions")
		return
	}
	writeJSON(w, http.StatusOK, s.buildHealthResponseWithExemptions(devices, exemptions, map[string]string{client.ID: client.Name}))
}

// buildHealthResponse is a test helper for creating a health response without exemptions.
// It is used by tests in health_test.go.
func (s *Server) buildHealthResponse(stored []Device) healthResponse {
	return s.buildHealthResponseWithExemptions(stored, nil, nil)
}

func (s *Server) buildHealthResponseWithExemptions(stored []Device, rawExemptions []HealthExemption, clientsByID map[string]string) healthResponse {
	now := s.serverNow()
	devices := make([]health.Device, 0, len(stored))
	devicesByID := make(map[string]string, len(stored))
	measuredDevices := 0
	for _, device := range stored {
		devicesByID[device.ID] = device.Hostname
		platform := healthPlatform(device.OSName)
		results := make(map[string]health.CheckResult, len(device.PostureChecks))
		for _, check := range device.PostureChecks {
			if check.State == "not_applicable" {
				continue
			}
			status := check.State
			if status != "pass" && status != "fail" {
				status = "unknown"
			}
			results[check.ID] = health.CheckResult{Status: status, MeasuredAt: device.LastSeen}
		}
		if len(results) > 0 {
			measuredDevices++
		}
		devices = append(devices, health.Device{ID: device.ID, Platform: platform, LastSeen: device.LastSeen, Results: results})
	}
	// Exemptions NEVER change device check results, rule status, or the health score (B-053 #1).
	report := health.Evaluate(s.healthRules, devices, health.Signals{OpenDetections: 0}, health.Options{Now: now})
	rulesByID := make(map[string]rules.Rule, len(s.healthRules))
	active, planned := 0, 0
	for _, rule := range s.healthRules {
		rulesByID[rule.ID] = rule
		if rule.Status == "planned" {
			planned++
		} else {
			active++
		}
	}
	enrichedExemptions := s.enrichHealthExemptions(rawExemptions, clientsByID, devicesByID)
	byRule := make(map[string][]HealthExemption)
	for _, ex := range enrichedExemptions {
		byRule[ex.RuleID] = append(byRule[ex.RuleID], ex)
	}
	out := healthResponse{
		Score:      report.Score,
		Formula:    report.Formula,
		Rules:      make([]healthRuleResponse, 0, len(report.Rules)),
		Coverage:   healthCoverage{DevicesTotal: len(stored), Measured: measuredDevices, RulesActive: active, RulesPlanned: planned},
		Exemptions: enrichedExemptions,
	}
	for _, result := range report.Rules {
		rule := rulesByID[result.ID]
		out.Rules = append(out.Rules, healthRuleResponse{
			ID: result.ID, Status: result.Status, PlainTitle: rule.PlainTitle, BusinessRisk: rule.BusinessRisk,
			Severity: rule.Severity, Category: rule.Category, Counts: result.Counts,
			ManualFromCheck:   rule.Remediation.ManualFromCheck,
			AffectedDeviceIDs: result.AffectedDeviceIDs, InsurerQuestion: rule.InsurerQuestion,
			Exemptions: byRule[result.ID],
		})
	}
	return out
}

func healthPlatform(osName string) string {
	name := strings.ToLower(strings.TrimSpace(osName))
	switch {
	case name == "":
		return ""
	case strings.Contains(name, "windows 10"):
		return "windows10"
	case strings.Contains(name, "windows"):
		return "windows11"
	default:
		// Ruru agents run on Windows and Linux only, so any other reported OS
		// name (Ubuntu, Debian, Fedora, Rocky and so on) is a Linux device.
		return "linux"
	}
}
