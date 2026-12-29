// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/csv"
	"errors"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// HTTP Handlers ---------------------------------------------------------------

// handleListUsageExports lists usage exports for a client (per month).
func (s *Server) handleListUsageExports(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	limit := 100
	if l := r.URL.Query().Get("limit"); l != "" {
		if v, err := strconv.Atoi(l); err == nil && v > 0 && v <= 500 {
			limit = v
		}
	}
	exports, err := s.deps.Store.ListUsageExports(r.Context(), clientID, limit)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list usage exports")
		return
	}
	// Enrich with client name
	client, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err == nil {
		for i := range exports {
			exports[i].ClientName = client.Name
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"exports": exports})
}

// handleExportUsageCSV exports usage data as CSV for MSP billing.
// MSP-scoped (requires MSP role), returns all clients' usage for a given month.
// If year/month not provided, defaults to last completed calendar month.
func (s *Server) handleExportUsageCSV(w http.ResponseWriter, r *http.Request) {
	if !requireMSPRole(w, r) {
		return
	}
	now := time.Now().UTC()
	year := now.Year()
	month := int(now.Month())
	if yearStr := r.URL.Query().Get("year"); yearStr != "" {
		if v, err := strconv.Atoi(yearStr); err == nil && v >= 2020 && v <= 2100 {
			year = v
		}
	}
	if monthStr := r.URL.Query().Get("month"); monthStr != "" {
		if v, err := strconv.Atoi(monthStr); err == nil && v >= 1 && v <= 12 {
			month = v
		}
	}

	// Get all clients accessible to this MSP
	_, admin, ok := auth.PrincipalFromContext(r.Context())
	if !ok || admin == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	clients, err := s.deps.Store.ListClients(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load clients")
		return
	}

	var rows [][]string
	// CSV header
	rows = append(rows, []string{
		"Client ID", "Client Name", "Period Year", "Period Month",
		"Protected Devices Peak", "Protected Devices Average",
		"Edition Type", "Features In Use", "Total Devices", "Computed At",
	})

	for _, c := range clients {
		if !admin.CanAccessTenant(c.ID) {
			continue
		}
		exports, err := s.deps.Store.ListUsageExports(r.Context(), c.ID, 12)
		if err != nil {
			continue
		}
		for _, exp := range exports {
			if exp.PeriodYear == year && exp.PeriodMonth == month {
				features := strings.Join(exp.FeaturesInUse, "; ")
				rows = append(rows, []string{
					exp.ClientID,
					c.Name,
					strconv.Itoa(exp.PeriodYear),
					strconv.Itoa(exp.PeriodMonth),
					strconv.Itoa(exp.ProtectedDevicesPeak),
					strconv.Itoa(exp.ProtectedDevicesAvg),
					exp.EditionType,
					features,
					strconv.Itoa(exp.TotalDevices),
					exp.ComputedAt.Format(time.RFC3339),
				})
				break
			}
		}
	}

	filename := "usage-export-" + strconv.Itoa(year) + "-" + strconv.Itoa(month) + ".csv"
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	csvWriter := csv.NewWriter(w)
	if err := csvWriter.WriteAll(rows); err != nil {
		log.Printf("CSV write error: %v", err)
	}
	csvWriter.Flush()
}

// handleComputeUsageExport computes and stores a usage export for a client for a given month.
// MSP-scoped (requires MSP role). This is called manually or via scheduled job.
func (s *Server) handleComputeUsageExport(w http.ResponseWriter, r *http.Request) {
	if !requireMSPRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var body struct {
		Year  int `json:"year"`
		Month int `json:"month"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	now := time.Now().UTC()
	if body.Year == 0 {
		body.Year = now.Year()
	}
	if body.Month == 0 {
		body.Month = int(now.Month())
	}
	if body.Year < 2020 || body.Year > 2100 || body.Month < 1 || body.Month > 12 {
		writeError(w, http.StatusBadRequest, "invalid year or month")
		return
	}

	// Verify client exists
	client, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	// Compute usage data for the month
	export, err := s.computeUsageForMonth(r.Context(), clientID, client, body.Year, body.Month)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to compute usage")
		return
	}

	// Upsert the usage export
	created, err := s.deps.Store.UpsertUsageExport(r.Context(), export)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save usage export")
		return
	}

	writeJSON(w, http.StatusOK, created)
}

// computeUsageForMonth computes the usage export data for a client for a given month.
// Protected device calculation is an approximation because the system only stores
// the device's last_seen timestamp, not full hourly online history.
// - Peak = count of devices whose last_seen falls within the calendar month.
// - Average = same as peak (historical tracking needed for true average).
// This may undercount devices that were online during the month but checked in
// before or after. The UI surfaces this approximation.
func (s *Server) computeUsageForMonth(ctx context.Context, clientID string, client Client, year, month int) (UsageExport, error) {
	// Determine the start and end of the month
	start := time.Date(year, time.Month(month), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0).Add(-time.Second)

	// Get all devices for this client
	devices, err := s.deps.Store.ListDevices(ctx, clientID)
	if err != nil {
		return UsageExport{}, err
	}

	// Count protected devices (devices with agent online at any point during the month)
	// Approximation: uses last_seen timestamp only. Devices online during the month
	// but with last_seen outside the month are not counted. True peak/average
	// requires historical online tracking (separate feature).
	totalDevices := len(devices)
	protectedDevicesPeak := 0
	featuresInUse := make(map[string]bool)

	for _, d := range devices {
		if d.Online || !d.LastSeen.IsZero() {
			// Check if device was seen during the month
			if d.LastSeen.After(start) && d.LastSeen.Before(end) {
				protectedDevicesPeak++
			}
		}
		// Collect features in use from device modules
		for module, enabled := range d.Modules {
			if enabled {
				featuresInUse[module] = true
			}
		}
	}

	// Determine edition type from client
	editionType := "business"
	if strings.EqualFold(client.Edition, "home") || client.IsSelf {
		editionType = "home"
	}

	// Convert features map to slice
	features := make([]string, 0, len(featuresInUse))
	for f := range featuresInUse {
		features = append(features, f)
	}
	sort.Strings(features)

	return UsageExport{
		ClientID:             clientID,
		ClientName:           client.Name,
		PeriodYear:           year,
		PeriodMonth:          month,
		ProtectedDevicesPeak: protectedDevicesPeak,
		ProtectedDevicesAvg:  protectedDevicesPeak, // Approximation
		EditionType:          editionType,
		FeaturesInUse:        features,
		TotalDevices:         totalDevices,
		ComputedAt:           time.Now().UTC(),
	}, nil
}

// requireMSPRole checks if the current user has MSP owner or admin role.
func requireMSPRole(w http.ResponseWriter, r *http.Request) bool {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return false
	}
	if adm.Role != auth.RoleOwner && adm.Role != auth.RoleMSPAdmin {
		writeError(w, http.StatusForbidden, "MSP owner or admin role required")
		return false
	}
	return true
}
