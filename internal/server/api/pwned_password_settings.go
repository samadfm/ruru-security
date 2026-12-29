// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
	"log/slog"
)

// handleGetPwnedPasswordSettings returns the current pwned password settings.
func (s *Server) handleGetPwnedPasswordSettings(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only the owner can view pwned password settings")
		return
	}

	settings, err := s.deps.Store.GetPwnedPasswordSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load pwned password settings")
		return
	}

	writeJSON(w, http.StatusOK, settings)
}

// handleSavePwnedPasswordSettings updates the pwned password settings.
func (s *Server) handleSavePwnedPasswordSettings(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only the owner can update pwned password settings")
		return
	}

	var req struct {
		Mode       string                  `json:"mode"`
		FilterPath string                  `json:"filter_path"`
		StepUp     *auth.ActionStepUpProof `json:"stepup"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "online" && mode != "offline" && mode != "off" {
		writeError(w, http.StatusBadRequest, "mode must be online, offline, or off")
		return
	}
	if mode == "offline" && strings.TrimSpace(req.FilterPath) == "" {
		writeError(w, http.StatusBadRequest, "filter_path is required for offline mode")
		return
	}

	target := stepUpPwnedPasswordSettingsV1{
		Mode:       mode,
		FilterPath: strings.TrimSpace(req.FilterPath),
	}
	if !s.requireActionStepUp(w, r, StepUpActionPwnedPasswordSettings, target, req.StepUp) {
		return
	}

	settings := PwnedPasswordSettings{
		Mode:       mode,
		FilterPath: strings.TrimSpace(req.FilterPath),
	}
	if err := s.deps.Store.SetPwnedPasswordSettings(r.Context(), settings, adm.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "could not save pwned password settings")
		return
	}

	// Update the live pwned password checker
	pwnedCfg := auth.PwnedPasswordConfig{
		Mode:       auth.PwnedPasswordMode(settings.Mode),
		FilterPath: settings.FilterPath,
		Logger:     slog.Default(),
	}
	if err := s.deps.Auth.ConfigurePwnedChecker(pwnedCfg); err != nil {
		writeError(w, http.StatusInternalServerError, "could not configure pwned password checker")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.Email,
		Action: "pwned_password_settings.update",
		Target: mode,
		Details: map[string]string{
			"filter_path": settings.FilterPath,
		},
		At: time.Now().UTC(),
	})

	writeJSON(w, http.StatusOK, settings)
}
