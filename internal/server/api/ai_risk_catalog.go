// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// AI risk domain names from the MIT AI Risk Repository taxonomy.
const (
	aiRiskDomainDiscrimination = "Discrimination and toxicity"
	aiRiskDomainPrivacy        = "Privacy and security"
	aiRiskDomainMisinformation = "Misinformation"
	aiRiskDomainMalicious      = "Malicious actors and misuse"
	aiRiskDomainInteraction    = "Human computer interaction"
	aiRiskDomainSocioeconomic  = "Socioeconomic and environmental"
	aiRiskDomainSafety         = "AI system safety failures and limitations"
)

// aiRiskRepositoryURL is the source site for the MIT AI Risk Repository.
const aiRiskRepositoryURL = ""

// aiRiskCatalogDomains keeps the 7 risk domains in a fixed display order.
var aiRiskCatalogDomains = []string{
	aiRiskDomainDiscrimination,
	aiRiskDomainPrivacy,
	aiRiskDomainMisinformation,
	aiRiskDomainMalicious,
	aiRiskDomainInteraction,
	aiRiskDomainSocioeconomic,
	aiRiskDomainSafety,
}

// aiRiskControl is one control in Ruru's own AI risk catalog. Check holds an
// existing agent posture check id, or "manual" when the control needs a person
// to confirm it. All wording is Ruru's own; the risk domain names come from
// the MIT AI Risk Repository.
type aiRiskControl struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	RiskDomain  string `json:"risk_domain"`
	Severity    string `json:"severity"`
	Check       string `json:"check"`
	Remediation string `json:"remediation"`
}

// aiRiskControlsResponse is the payload for GET /api/v1/ai-posture/controls.
type aiRiskControlsResponse struct {
	RiskDomains []string        `json:"risk_domains"`
	Controls    []aiRiskControl `json:"controls"`
	SourceName  string          `json:"source_name"`
	SourceURL   string          `json:"source_url"`
}

// aiRiskCatalog is Ruru's own list of AI risk controls. Agent check ids point
// at controls in aiPostureControls so results can be joined by control id.
var aiRiskCatalog = []aiRiskControl{
	{
		ID:          "GOV-01",
		Title:       "Local AI runtime inventory",
		RiskDomain:  aiRiskDomainPrivacy,
		Severity:    "high",
		Check:       "GOV-01",
		Remediation: "Review the list of local AI tools on each computer and remove any that the business has not approved.",
	},
	{
		ID:          "DAT-04",
		Title:       "AI data minimisation",
		RiskDomain:  aiRiskDomainPrivacy,
		Severity:    "high",
		Check:       "DAT-04",
		Remediation: "Turn off cloud data sharing and model training options in local AI tools unless the business has approved them.",
	},
	{
		ID:          "AGT-01",
		Title:       "Least privilege for local AI agents",
		RiskDomain:  aiRiskDomainPrivacy,
		Severity:    "high",
		Check:       "AGT-01",
		Remediation: "Run AI agent processes under a standard user account instead of an administrator or root account.",
	},
	{
		ID:          "AGT-10",
		Title:       "AI secrets isolation",
		RiskDomain:  aiRiskDomainPrivacy,
		Severity:    "high",
		Check:       "AGT-10",
		Remediation: "Move plaintext model API keys out of readable AI configuration files and into a secret store.",
	},
	{
		ID:          "ACC-06",
		Title:       "Exposed AI services",
		RiskDomain:  aiRiskDomainPrivacy,
		Severity:    "high",
		Check:       "ACC-06",
		Remediation: "Bind local model APIs to the loopback address only so other computers on the network cannot reach them.",
	},
	{
		ID:          "DAT-01",
		Title:       "AI data location",
		RiskDomain:  aiRiskDomainPrivacy,
		Severity:    "medium",
		Check:       "DAT-01",
		Remediation: "Keep model files on local storage and out of cloud sync folders.",
	},
	{
		ID:          "ACC-02",
		Title:       "Unauthorized AI access",
		RiskDomain:  aiRiskDomainPrivacy,
		Severity:    "high",
		Check:       "ACC-02",
		Remediation: "Require a credential on every local model API so it does not accept anonymous connections.",
	},
	{
		ID:          "SUP-05",
		Title:       "Plugin and MCP server vetting",
		RiskDomain:  aiRiskDomainMalicious,
		Severity:    "high",
		Check:       "SUP-05",
		Remediation: "Review the MCP servers configured in AI code assistants and remove any server the business has not approved.",
	},
	{
		ID:          "SUP-02",
		Title:       "Third-party AI service vetting",
		RiskDomain:  aiRiskDomainMalicious,
		Severity:    "medium",
		Check:       "SUP-02",
		Remediation: "Review the AI cloud endpoints configured on each computer and remove any that are not approved for business use.",
	},
	{
		ID:          "GOV-02",
		Title:       "AI inventory completeness",
		RiskDomain:  aiRiskDomainMalicious,
		Severity:    "medium",
		Check:       "GOV-02",
		Remediation: "Make sure every local AI tool that runs on a computer appears in the inventory so nothing runs unnoticed.",
	},
	{
		ID:          "MAN-01",
		Title:       "Model source verification",
		RiskDomain:  aiRiskDomainMalicious,
		Severity:    "high",
		Check:       "manual",
		Remediation: "Download model files only from the vendor or another trusted source, and check the file hash before installing them.",
	},
	{
		ID:          "AGT-02",
		Title:       "Agent tool-use approval",
		RiskDomain:  aiRiskDomainSafety,
		Severity:    "high",
		Check:       "AGT-02",
		Remediation: "Turn on approval before action in AI agent settings so no tool runs without a person agreeing to it.",
	},
	{
		ID:          "GOV-03",
		Title:       "AI runtime retirement",
		RiskDomain:  aiRiskDomainSafety,
		Severity:    "medium",
		Check:       "GOV-03",
		Remediation: "Compare the local AI runtime versions with the supported list and remove versions that no longer receive fixes.",
	},
	{
		ID:          "MAN-02",
		Title:       "Output accuracy spot check",
		RiskDomain:  aiRiskDomainSafety,
		Severity:    "medium",
		Check:       "manual",
		Remediation: "Keep a short list of questions with known answers and retest the AI tool after every update.",
	},
	{
		ID:          "MAN-03",
		Title:       "Clear AI disclosure to users",
		RiskDomain:  aiRiskDomainInteraction,
		Severity:    "medium",
		Check:       "manual",
		Remediation: "Tell customers and staff when they are dealing with an AI and give them a simple way to reach a person.",
	},
	{
		ID:          "MAN-04",
		Title:       "Staff training on AI limits",
		RiskDomain:  aiRiskDomainInteraction,
		Severity:    "medium",
		Check:       "manual",
		Remediation: "Run a short training session each year on what the AI tool can and cannot do and where to report a problem.",
	},
	{
		ID:          "MAN-05",
		Title:       "Fact check before publishing AI content",
		RiskDomain:  aiRiskDomainMisinformation,
		Severity:    "high",
		Check:       "manual",
		Remediation: "Have a person check facts and sources before AI written content goes to customers or the public.",
	},
	{
		ID:          "MAN-06",
		Title:       "Label AI generated content",
		RiskDomain:  aiRiskDomainMisinformation,
		Severity:    "medium",
		Check:       "manual",
		Remediation: "Mark AI generated images, audio and text as AI generated when people could otherwise mistake them for real.",
	},
	{
		ID:          "MAN-07",
		Title:       "AI cost and usage limits",
		RiskDomain:  aiRiskDomainSocioeconomic,
		Severity:    "low",
		Check:       "manual",
		Remediation: "Set a monthly spend and usage limit for each AI tool and review the bill so a runaway job does not surprise the business.",
	},
	{
		ID:          "MAN-08",
		Title:       "Bias and fairness review",
		RiskDomain:  aiRiskDomainDiscrimination,
		Severity:    "high",
		Check:       "manual",
		Remediation: "Before an AI tool helps with decisions about people, have a person review its results for unfair treatment and record the review.",
	},
	{
		ID:          "MAN-09",
		Title:       "Human review of sensitive decisions",
		RiskDomain:  aiRiskDomainDiscrimination,
		Severity:    "high",
		Check:       "manual",
		Remediation: "Keep a person in the loop for decisions about people, such as hiring or credit, and tell people how to ask for a review.",
	},
}

// adminCanReadAIRiskCatalog reports whether an authenticated admin may read the
// read-only AI risk catalog. The catalog has no tenant data, but it still
// requires a recognised console role.
func adminCanReadAIRiskCatalog(admin *auth.Admin) bool {
	if admin == nil || admin.Disabled {
		return false
	}
	if admin.Role.Valid() {
		return true
	}
	for _, role := range admin.TenantRoles {
		if role.IsClientRole() {
			return true
		}
	}
	return false
}

// handleAIRiskControls serves the read-only AI risk catalog. It has no tenant
// data and no write path, so no CSRF token, audit entry or passkey step up is
// needed.
func (s *Server) handleAIRiskControls(w http.ResponseWriter, r *http.Request) {
	_, admin, ok := auth.PrincipalFromContext(r.Context())
	if !ok || admin == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !adminCanReadAIRiskCatalog(admin) {
		writeError(w, http.StatusForbidden, "insufficient role for this action")
		return
	}
	writeJSON(w, http.StatusOK, aiRiskControlsResponse{
		RiskDomains: aiRiskCatalogDomains,
		Controls:    aiRiskCatalog,
		SourceName:  "MIT AI Risk Repository",
		SourceURL:   aiRiskRepositoryURL,
	})
}
