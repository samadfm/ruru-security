// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"

	"github.com/ruru-security/ruru/internal/posture"
)

type postureCatalogueCheck struct {
	ID        string              `json:"id"`
	Version   int                 `json:"version"`
	Title     string              `json:"title"`
	Group     string              `json:"group"`
	Platforms []string            `json:"platforms"`
	Reason    string              `json:"reason"`
	Fix       postureCatalogueFix `json:"fix"`
}

type postureCatalogueFix struct {
	Manual []string `json:"manual"`
}

func (s *Server) handlePostureCatalogue(w http.ResponseWriter, _ *http.Request) {
	checks, err := posture.LoadEmbeddedChecks()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load posture catalogue")
		return
	}
	result := make([]postureCatalogueCheck, 0, len(checks))
	for _, check := range checks {
		result = append(result, postureCatalogueCheck{
			ID: check.ID, Version: check.Version, Title: check.Title,
			Group: string(check.Group), Platforms: check.Platforms,
			Reason: check.Reason, Fix: postureCatalogueFix{Manual: check.Fix.Manual},
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"checks": result})
}
