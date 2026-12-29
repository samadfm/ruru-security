// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

func TestAIRiskCatalogShapeAndUniqueIDs(t *testing.T) {
	if len(aiRiskCatalog) < 15 {
		t.Fatalf("AI risk catalog has %d controls, want at least 15", len(aiRiskCatalog))
	}

	expectedDomains := []string{
		"Discrimination and toxicity",
		"Privacy and security",
		"Misinformation",
		"Malicious actors and misuse",
		"Human computer interaction",
		"Socioeconomic and environmental",
		"AI system safety failures and limitations",
	}
	if len(aiRiskCatalogDomains) != len(expectedDomains) {
		t.Fatalf("catalog has %d risk domains, want %d", len(aiRiskCatalogDomains), len(expectedDomains))
	}
	validDomains := make(map[string]bool, len(expectedDomains))
	for i, domain := range expectedDomains {
		if aiRiskCatalogDomains[i] != domain {
			t.Errorf("risk domain %d = %q, want %q", i, aiRiskCatalogDomains[i], domain)
		}
		validDomains[domain] = true
	}

	validSeverity := map[string]bool{"low": true, "medium": true, "high": true}
	seenIDs := make(map[string]bool, len(aiRiskCatalog))
	domainCounts := make(map[string]int, len(expectedDomains))
	sawManual := false
	sawAgentCheck := false
	for _, control := range aiRiskCatalog {
		if control.ID == "" {
			t.Error("catalog control has an empty id")
			continue
		}
		if seenIDs[control.ID] {
			t.Errorf("catalog control id %q is duplicated", control.ID)
		}
		seenIDs[control.ID] = true
		if strings.TrimSpace(control.Title) == "" {
			t.Errorf("control %q has no title", control.ID)
		}
		if !validDomains[control.RiskDomain] {
			t.Errorf("control %q has unknown risk domain %q", control.ID, control.RiskDomain)
		}
		domainCounts[control.RiskDomain]++
		if !validSeverity[control.Severity] {
			t.Errorf("control %q has invalid severity %q", control.ID, control.Severity)
		}
		if strings.TrimSpace(control.Remediation) == "" {
			t.Errorf("control %q has no remediation text", control.ID)
		}
		if strings.TrimSpace(control.Check) == "" {
			t.Errorf("control %q has no check method", control.ID)
		}
		if control.Check == "manual" {
			sawManual = true
		} else {
			sawAgentCheck = true
		}
	}
	for _, domain := range expectedDomains {
		if domainCounts[domain] == 0 {
			t.Errorf("risk domain %q has no controls", domain)
		}
	}
	if !sawManual {
		t.Error("catalog has no manual controls")
	}
	if !sawAgentCheck {
		t.Error("catalog has no agent checked controls")
	}
}

func TestAIRiskCatalogEveryCheckIDExists(t *testing.T) {
	knownChecks := make(map[string]bool, len(aiPostureControls))
	for _, control := range aiPostureControls {
		knownChecks[control.ID] = true
	}
	for _, control := range aiRiskCatalog {
		if control.Check == "manual" {
			continue
		}
		if !knownChecks[control.Check] {
			t.Errorf("control %q uses check id %q which is not in aiPostureControls", control.ID, control.Check)
		}
	}
}

func TestAIRiskControlsEndpoint(t *testing.T) {
	srv := &Server{}
	viewer := &auth.Admin{ID: "viewer", Role: auth.RoleViewer, TenantIDs: []string{"tenant-a"}}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/ai-posture/controls", nil)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleAIRiskControls(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("AI risk controls status = %d: %s", rec.Code, rec.Body.String())
	}
	var body aiRiskControlsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode AI risk controls: %v", err)
	}
	if len(body.Controls) != len(aiRiskCatalog) {
		t.Fatalf("endpoint returned %d controls, catalog has %d", len(body.Controls), len(aiRiskCatalog))
	}
	if len(body.Controls) < 15 {
		t.Fatalf("endpoint returned %d controls, want at least 15", len(body.Controls))
	}
	if len(body.RiskDomains) != 7 {
		t.Fatalf("endpoint returned %d risk domains, want 7", len(body.RiskDomains))
	}
	if body.SourceURL != "" {
		t.Errorf("source_url = %q, want empty", body.SourceURL)
	}
	if body.SourceName != "MIT AI Risk Repository" {
		t.Errorf("source_name = %q, want MIT AI Risk Repository", body.SourceName)
	}
	if body.Controls[0].ID == "" || body.Controls[0].RiskDomain == "" || body.Controls[0].Severity == "" || body.Controls[0].Check == "" || body.Controls[0].Remediation == "" {
		t.Errorf("first control is missing a required field: %+v", body.Controls[0])
	}

	unauthRec := httptest.NewRecorder()
	srv.handleAIRiskControls(unauthRec, httptest.NewRequest(http.MethodGet, "/api/v1/ai-posture/controls", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated AI risk controls status = %d, want 401", unauthRec.Code)
	}

	none := &auth.Admin{ID: "none", Role: auth.RoleNone}
	noneReq := httptest.NewRequest(http.MethodGet, "/api/v1/ai-posture/controls", nil)
	noneReq = noneReq.WithContext(auth.WithPrincipal(noneReq.Context(), &auth.Session{}, none))
	noneRec := httptest.NewRecorder()
	srv.handleAIRiskControls(noneRec, noneReq)
	if noneRec.Code != http.StatusForbidden {
		t.Fatalf("admin with no role AI risk controls status = %d, want 403", noneRec.Code)
	}

	disabled := &auth.Admin{ID: "disabled", Role: auth.RoleOwner, Disabled: true}
	disabledReq := httptest.NewRequest(http.MethodGet, "/api/v1/ai-posture/controls", nil)
	disabledReq = disabledReq.WithContext(auth.WithPrincipal(disabledReq.Context(), &auth.Session{}, disabled))
	disabledRec := httptest.NewRecorder()
	srv.handleAIRiskControls(disabledRec, disabledReq)
	if disabledRec.Code != http.StatusForbidden {
		t.Fatalf("disabled admin AI risk controls status = %d, want 403", disabledRec.Code)
	}
}

func TestAIRiskControlsRouteIsAuthenticatedGet(t *testing.T) {
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	routed, err := NewServer(Dependencies{Store: NewMemStore(), Auth: authSvc})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	found := false
	for _, route := range routed.RegisteredRoutes() {
		if route.Path == "/api/v1/ai-posture/controls" {
			found = route.Method == http.MethodGet && route.AuthProtected
		}
	}
	if !found {
		t.Fatal("AI risk controls route must be an authenticated GET")
	}
}
