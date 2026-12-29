// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"
	"sort"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// aiPostureControl defines one read-only AI posture control from the AI
// Risk Repository. Control codes (GOV-01, SUP-05, etc.) are cited as
// references only; all wording is Ruru's own.
type aiPostureControl struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Group     string `json:"group"`
	Weight    int    `json:"weight"`
	FixText   string `json:"fix_text"`
	Reference string `json:"reference"`
}

// aiPostureDeviceResult is the per-device result for one AI posture control.
type aiPostureControlResult struct {
	ControlID string `json:"control_id"`
	State     string `json:"state"` // pass, fail, unknown
	Reason    string `json:"reason,omitempty"`
}

// aiPostureDevice is the per-device AI posture result.
type aiPostureDevice struct {
	DeviceID string                   `json:"device_id"`
	Hostname string                   `json:"hostname"`
	Results  []aiPostureControlResult `json:"results"`
}

type aiPostureResponse struct {
	Controls []aiPostureControl `json:"controls"`
	Devices  []aiPostureDevice  `json:"devices"`
}

// aiPostureControls is the full AI posture pack: 12 read-only controls.
// Wording is Ruru's own; control codes cite the AI Risk Repository.
var aiPostureControls = []aiPostureControl{
	{
		ID:        "GOV-01",
		Title:     "Local AI runtime inventory",
		Group:     "governance",
		Weight:    3,
		FixText:   "Review the list of local AI runtimes on each device and remove any that are not approved for business use.",
		Reference: "AI Risk Repository control GOV-01",
	},
	{
		ID:        "SUP-05",
		Title:     "Plugin and MCP server vetting",
		Group:     "supply_chain",
		Weight:    3,
		FixText:   "Review MCP server configurations in AI code assistants and remove any unvetted servers.",
		Reference: "AI Risk Repository control SUP-05",
	},
	{
		ID:        "DAT-04",
		Title:     "AI data minimisation",
		Group:     "data",
		Weight:    2,
		FixText:   "Turn off cloud data sharing and training opt-in settings in AI runtime configuration files.",
		Reference: "AI Risk Repository control DAT-04",
	},
	{
		ID:        "AGT-01",
		Title:     "Least privilege for local AI agents",
		Group:     "agents",
		Weight:    3,
		FixText:   "Run AI agent processes under a standard user account, not as administrator or root.",
		Reference: "AI Risk Repository control AGT-01",
	},
	{
		ID:        "AGT-10",
		Title:     "AI secrets isolation",
		Group:     "agents",
		Weight:    3,
		FixText:   "Move plaintext model API keys out of world-readable AI configuration files into a secret store.",
		Reference: "AI Risk Repository control AGT-10",
	},
	{
		ID:        "ACC-06",
		Title:     "Exposed AI services",
		Group:     "access",
		Weight:    3,
		FixText:   "Bind local model APIs to loopback addresses only so they are not reachable from the network.",
		Reference: "AI Risk Repository control ACC-06",
	},
	{
		ID:        "AGT-02",
		Title:     "Agent tool-use approval",
		Group:     "agents",
		Weight:    2,
		FixText:   "Enable require-approval-before-action in AI agent configuration so no action runs without user consent.",
		Reference: "AI Risk Repository control AGT-02",
	},
	{
		ID:        "DAT-01",
		Title:     "AI data location",
		Group:     "data",
		Weight:    2,
		FixText:   "Keep model files on local storage and out of cloud sync folders.",
		Reference: "AI Risk Repository control DAT-01",
	},
	{
		ID:        "GOV-02",
		Title:     "AI inventory completeness",
		Group:     "governance",
		Weight:    1,
		FixText:   "Ensure every detected AI runtime is reported in the telemetry so nothing runs undetected.",
		Reference: "AI Risk Repository control GOV-02",
	},
	{
		ID:        "SUP-02",
		Title:     "Third-party AI service vetting",
		Group:     "supply_chain",
		Weight:    2,
		FixText:   "Review configured AI cloud API endpoints and remove any that are not approved for business use.",
		Reference: "AI Risk Repository control SUP-02",
	},
	{
		ID:        "ACC-02",
		Title:     "Unauthorized AI access",
		Group:     "access",
		Weight:    3,
		FixText:   "Require authentication on local model APIs so they do not accept connections without a credential.",
		Reference: "AI Risk Repository control ACC-02",
	},
	{
		ID:        "GOV-03",
		Title:     "AI system decommission",
		Group:     "governance",
		Weight:    1,
		FixText:   "Compare detected AI runtime versions against supported versions and retire unsupported runtimes.",
		Reference: "AI Risk Repository control GOV-03",
	},
}

func (s *Server) handleClientAIPosture(w http.ResponseWriter, r *http.Request) {
	_, admin, ok := auth.PrincipalFromContext(r.Context())
	if !ok || admin == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	clientID := r.PathValue("clientID")
	_, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	devices, err := s.deps.Store.ListDevices(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list devices")
		return
	}

	// Build a lookup of device ID to its posture check states.
	checksByDevice := make(map[string]map[string]PostureCheckSummary, len(devices))
	for _, d := range devices {
		states := make(map[string]PostureCheckSummary, len(d.PostureChecks))
		for _, c := range d.PostureChecks {
			states[c.ID] = c
		}
		checksByDevice[d.ID] = states
	}

	deviceResults := make([]aiPostureDevice, 0, len(devices))
	for _, d := range devices {
		states := checksByDevice[d.ID]
		results := make([]aiPostureControlResult, 0, len(aiPostureControls))
		for _, ctrl := range aiPostureControls {
			state := "unknown"
			reason := "AI posture detection has not reported for this device yet."
			if check, ok := states[ctrl.ID]; ok {
				state = check.State
				if state == "" {
					state = "unknown"
				}
				if check.Reason != "" {
					reason = check.Reason
				}
			}
			results = append(results, aiPostureControlResult{
				ControlID: ctrl.ID,
				State:     state,
				Reason:    reason,
			})
		}
		sort.Slice(results, func(i, j int) bool {
			return results[i].ControlID < results[j].ControlID
		})
		deviceResults = append(deviceResults, aiPostureDevice{
			DeviceID: d.ID,
			Hostname: d.Hostname,
			Results:  results,
		})
	}
	sort.Slice(deviceResults, func(i, j int) bool {
		return deviceResults[i].Hostname < deviceResults[j].Hostname
	})

	writeJSON(w, http.StatusOK, aiPostureResponse{
		Controls: aiPostureControls,
		Devices:  deviceResults,
	})
}
