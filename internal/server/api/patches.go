// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"sort"
	"strings"

	"github.com/ruru-security/ruru/internal/server/auth"
)

func (s *Server) handleClientPatches(w http.ResponseWriter, r *http.Request) {
	cid := r.PathValue("clientID")
	c, err := s.deps.Store.GetClient(r.Context(), cid)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	resp, err := s.buildPatchesResponse(r.Context(), "client", []Client{c})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load patch data")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleFleetPatches(w http.ResponseWriter, r *http.Request) {
	_, admin, ok := auth.PrincipalFromContext(r.Context())
	if !ok || admin == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	allClients, err := s.deps.Store.ListClients(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list clients")
		return
	}
	allowed := make([]Client, 0, len(allClients))
	for _, c := range allClients {
		if admin.CanAccessTenant(c.ID) {
			allowed = append(allowed, c)
		}
	}
	scope := "fleet"
	if admin.Role != auth.RoleOwner && admin.Role != auth.RoleMSPAdmin && len(allowed) <= 1 {
		scope = "client"
	}
	resp, err := s.buildPatchesResponse(r.Context(), scope, allowed)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load patch data")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) buildPatchesResponse(ctx context.Context, scope string, clients []Client) (PatchesResponse, error) {
	resp := PatchesResponse{
		Scope:   scope,
		Clients: make([]ClientPatchTotals, 0, len(clients)),
		Items:   []PatchReportItem{},
	}

	for _, c := range clients {
		devs, err := s.deps.Store.ListDevices(ctx, c.ID)
		if err != nil {
			return resp, err
		}
		ct := ClientPatchTotals{
			ClientID:     c.ID,
			ClientName:   c.Name,
			DevicesTotal: len(devs),
		}
		resp.Totals.DevicesTotal += len(devs)

		for _, d := range devs {
			itemCount := len(d.PendingUpdateItems)
			pendingTotal := d.PendingUpdates
			if itemCount > pendingTotal {
				pendingTotal = itemCount
			}
			if pendingTotal > 0 {
				ct.DevicesNeedingPatches++
				resp.Totals.DevicesNeedingPatches++
				ct.PendingUpdatesTotal += pendingTotal
				resp.Totals.PendingUpdatesTotal += pendingTotal
			}
			for _, u := range d.PendingUpdateItems {
				sev := normalizePatchSeverity(u.Severity)
				switch sev {
				case "Critical":
					ct.CriticalCount++
					resp.Totals.CriticalCount++
				case "Important":
					ct.ImportantCount++
					resp.Totals.ImportantCount++
				case "Moderate":
					resp.Totals.ModerateCount++
				case "Low":
					resp.Totals.LowCount++
				}
				if u.AgeDays > ct.OldestAgeDays {
					ct.OldestAgeDays = u.AgeDays
				}
				if u.AgeDays > resp.Totals.OldestAgeDays {
					resp.Totals.OldestAgeDays = u.AgeDays
				}
				resp.Items = append(resp.Items, PatchReportItem{
					ClientID:    c.ID,
					ClientName:  c.Name,
					DeviceID:    d.ID,
					Hostname:    d.Hostname,
					OSName:      d.OSName,
					OSVersion:   d.OSVersion,
					Online:      d.Online,
					KB:          u.KB,
					Title:       u.Title,
					Severity:    sev,
					PublishedAt: u.PublishedAt,
					AgeDays:     u.AgeDays,
				})
			}
		}
		resp.Clients = append(resp.Clients, ct)
	}

	// Sort items: highest severity first, then oldest age descending, then hostname.
	sort.Slice(resp.Items, func(i, j int) bool {
		si, sj := patchSeverityRank(resp.Items[i].Severity), patchSeverityRank(resp.Items[j].Severity)
		if si != sj {
			return si < sj
		}
		if resp.Items[i].AgeDays != resp.Items[j].AgeDays {
			return resp.Items[i].AgeDays > resp.Items[j].AgeDays
		}
		return resp.Items[i].Hostname < resp.Items[j].Hostname
	})
	return resp, nil
}

func normalizePatchSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "Critical"
	case "important":
		return "Important"
	case "moderate":
		return "Moderate"
	case "low":
		return "Low"
	default:
		return "Unspecified"
	}
}

func patchSeverityRank(sev string) int {
	switch sev {
	case "Critical":
		return 0
	case "Important":
		return 1
	case "Moderate":
		return 2
	case "Low":
		return 3
	default:
		return 4
	}
}
