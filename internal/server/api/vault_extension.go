// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
)

const (
	// Extension ID format: 32 lowercase characters a-p (Chrome Web Store / Edge Add-ons format)
	extensionIDPattern = `^[a-p]{32}$`
)

var extensionIDRegex = regexp.MustCompile(extensionIDPattern)

// VaultExtensionSettings represents the Chrome/Edge extension IDs for vault browser extension deployment.
type VaultExtensionSettings struct {
	ChromeExtensionID string `json:"chrome_extension_id"`
	EdgeExtensionID   string `json:"edge_extension_id"`
}

func (s *Server) handleGetVaultExtensionSettings(w http.ResponseWriter, r *http.Request) {
	_, _, chromeExtID, edgeExtID, err := s.deps.Store.GetInstallationMeta(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load vault extension settings")
		return
	}
	writeJSON(w, http.StatusOK, VaultExtensionSettings{
		ChromeExtensionID: chromeExtID,
		EdgeExtensionID:   edgeExtID,
	})
}

func (s *Server) handleSaveVaultExtensionSettings(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only the owner can update vault extension settings")
		return
	}

	var req struct {
		ChromeExtensionID string                  `json:"chrome_extension_id"`
		EdgeExtensionID   string                  `json:"edge_extension_id"`
		StepUp            *auth.ActionStepUpProof `json:"stepup"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	chromeExtID := strings.ToLower(strings.TrimSpace(req.ChromeExtensionID))
	edgeExtID := strings.ToLower(strings.TrimSpace(req.EdgeExtensionID))

	if chromeExtID != "" && !extensionIDRegex.MatchString(chromeExtID) {
		writeError(w, http.StatusBadRequest, "chrome_extension_id must be 32 lowercase characters a-p or empty")
		return
	}
	if edgeExtID != "" && !extensionIDRegex.MatchString(edgeExtID) {
		writeError(w, http.StatusBadRequest, "edge_extension_id must be 32 lowercase characters a-p or empty")
		return
	}

	// Step-up for changing extension IDs (they control what code runs on devices)
	target := stepUpVaultExtensionV1{
		ChromeExtensionID: chromeExtID,
		EdgeExtensionID:   edgeExtID,
	}
	if !s.requireActionStepUp(w, r, StepUpActionVaultExtension, target, req.StepUp) {
		return
	}

	installName, _, _, _, err := s.deps.Store.GetInstallationMeta(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load installation metadata")
		return
	}
	if err := s.deps.Store.SetInstallationMeta(r.Context(), installName, nil, chromeExtID, edgeExtID); err != nil {
		writeError(w, http.StatusInternalServerError, "could not save vault extension settings")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.ID,
		Action: "vault_extension.update",
		Target: "installation",
		Details: map[string]string{
			"chrome_extension_id": maskExtensionID(chromeExtID),
			"edge_extension_id":   maskExtensionID(edgeExtID),
		},
		At: time.Now().UTC(),
	})

	writeJSON(w, http.StatusOK, VaultExtensionSettings{
		ChromeExtensionID: chromeExtID,
		EdgeExtensionID:   edgeExtID,
	})
}

// stepUpVaultExtensionV1 is the canonical target for vault extension step-up (B-017).
type stepUpVaultExtensionV1 struct {
	ChromeExtensionID string `json:"chrome_extension_id"`
	EdgeExtensionID   string `json:"edge_extension_id"`
}

func (t stepUpVaultExtensionV1) CanonicalJSON() ([]byte, error) {
	return json.Marshal(t)
}

func maskExtensionID(id string) string {
	if id == "" {
		return "(empty)"
	}
	if len(id) <= 8 {
		return "****"
	}
	return id[:4] + "****" + id[len(id)-4:]
}
