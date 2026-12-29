// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"sort"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
)

func (s *Server) handleClientDetections(w http.ResponseWriter, r *http.Request) {
	cid := r.PathValue("clientID")
	c, err := s.deps.Store.GetClient(r.Context(), cid)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	resp, err := s.buildDetectionsResponse(r.Context(), "client", []Client{c})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load detections")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleFleetDetections(w http.ResponseWriter, r *http.Request) {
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
	resp, err := s.buildDetectionsResponse(r.Context(), scope, allowed)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load detections")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) buildDetectionsResponse(ctx context.Context, scope string, clients []Client) (DetectionsResponse, error) {
	resp := DetectionsResponse{
		Scope: scope,
		Items: []DetectionReportItem{},
	}
	for _, c := range clients {
		devs, err := s.deps.Store.ListDevices(ctx, c.ID)
		if err != nil {
			return resp, err
		}
		// B-031: stored history first, then any snapshot rows not yet stored.
		hosts := make(map[string]string, len(devs))
		for _, d := range devs {
			hosts[d.ID] = d.Hostname
		}
		seen := map[string]bool{}
		history, herr := s.deps.Store.ListDeviceDetections(ctx, c.ID, maxDetectionHistory)
		if herr == nil {
			for _, h := range history {
				ts := h.DetectedAt.UTC().Format(time.RFC3339)
				seen[h.DeviceID+"|"+ts+"|"+h.ThreatName+"|"+h.ResourcePath] = true
				resp.Items = append(resp.Items, DetectionReportItem{
					ClientID:     c.ID,
					ClientName:   c.Name,
					DeviceID:     h.DeviceID,
					Hostname:     hosts[h.DeviceID],
					DetectedAt:   ts,
					ThreatName:   h.ThreatName,
					ResourcePath: h.ResourcePath,
					ActionTaken:  h.ActionTaken,
					Severity:     h.Severity,
				})
			}
		}
		for _, d := range devs {
			for _, det := range d.Detections {
				// F4: require valid RFC3339 timestamp, normalize to UTC, drop invalid rows.
				ts, err := time.Parse(time.RFC3339Nano, det.DetectedAt)
				if err != nil {
					ts, err = time.Parse(time.RFC3339, det.DetectedAt)
					if err != nil {
						continue
					}
				}
				if seen[d.ID+"|"+ts.UTC().Format(time.RFC3339)+"|"+det.ThreatName+"|"+det.ResourcePath] {
					continue
				}
				// F1: preserve empty Severity/ActionTaken rather than inventing values.
				resp.Items = append(resp.Items, DetectionReportItem{
					ClientID:     c.ID,
					ClientName:   c.Name,
					DeviceID:     d.ID,
					Hostname:     d.Hostname,
					DetectedAt:   ts.UTC().Format(time.RFC3339),
					ThreatName:   det.ThreatName,
					ResourcePath: det.ResourcePath,
					ActionTaken:  det.ActionTaken,
					Severity:     det.Severity,
				})
			}
		}
	}
	// F4: sort newest detections first by parsed time.Time.
	sort.Slice(resp.Items, func(i, j int) bool {
		ti, _ := time.Parse(time.RFC3339, resp.Items[i].DetectedAt)
		tj, _ := time.Parse(time.RFC3339, resp.Items[j].DetectedAt)
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return resp.Items[i].Hostname < resp.Items[j].Hostname
	})
	resp.Total = len(resp.Items)
	return resp, nil
}
