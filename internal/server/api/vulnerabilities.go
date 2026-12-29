// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/vuln"
	"github.com/ruru-security/ruru/internal/signedcmd"
	"github.com/ruru-security/ruru/internal/version"
)

const (
	CVEActionSoftwareUpgrade = "software.upgrade"
	DefaultCVECommandTTL     = 15 * time.Minute
)

func (s *Server) handleClientCVEs(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	client, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	severityFilter := r.URL.Query().Get("severity")
	exploitedOnly := r.URL.Query().Get("exploited") == "true"

	resp, err := s.buildCVEClientResponse(r.Context(), clientID, client.Name, severityFilter, exploitedOnly)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load CVE data")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleFleetCVEs(w http.ResponseWriter, r *http.Request) {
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
	allowedIDs := make([]string, 0, len(allClients))
	for _, c := range allClients {
		if admin.CanAccessTenant(c.ID) {
			allowed = append(allowed, c)
			allowedIDs = append(allowedIDs, c.ID)
		}
	}

	severityFilter := r.URL.Query().Get("severity")
	exploitedOnly := r.URL.Query().Get("exploited") == "true"

	resp, err := s.buildCVEFleetResponse(r.Context(), allowed, allowedIDs, severityFilter, exploitedOnly)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load fleet CVE data")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDeviceCVEs(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	deviceID := r.PathValue("deviceID")

	_, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	d, err := s.deps.Store.GetDevice(r.Context(), clientID, deviceID)
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}

	severityFilter := r.URL.Query().Get("severity")
	exploitedOnly := r.URL.Query().Get("exploited") == "true"

	resp, err := s.buildCVEDeviceResponse(r.Context(), clientID, deviceID, &d, severityFilter, exploitedOnly)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load device CVE data")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCVEAffectedDevices(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	cveID := strings.TrimSpace(r.PathValue("cveID"))

	_, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	resp, err := s.buildCVEAffectedDevicesResponse(r.Context(), clientID, cveID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load affected devices")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) buildCVEDeviceResponse(ctx context.Context, clientID, deviceID string, d *Device, severityFilter string, exploitedOnly bool) (CVEDeviceResponse, error) {
	matches, err := s.deps.Store.GetDeviceCVEMatches(ctx, clientID, deviceID, severityFilter, exploitedOnly)
	if err != nil {
		return CVEDeviceResponse{}, err
	}

	snapshot, _ := s.deps.Store.GetOSVSnapshot(ctx, clientID)

	// Fetch catalogues once to avoid N+1 queries
	catEntries, _ := s.deps.Store.ListSoftwareCatalogue(ctx, s.InstallationUUID())
	clientEntries, _ := s.deps.Store.ListClientSoftwareCatalogue(ctx, clientID)

	// Build items
	items := make([]CVEDeviceReportItem, 0, len(matches))
	totals := CVEDeviceTotals{}

	for _, m := range matches {
		// Check if this package is in the client's allowed catalogue (updatable)
		updatable := isPackageUpdatableWithCatalogues(catEntries, clientEntries, m.PackageName, m.PackageVersion)

		item := CVEDeviceReportItem{
			ClientID:         clientID,
			ClientName:       "", // Will be filled by caller if needed
			DeviceID:         deviceID,
			Hostname:         d.Hostname,
			OSName:           d.OSName,
			OSVersion:        d.OSVersion,
			Online:           d.Online,
			PackageName:      m.PackageName,
			PackageVersion:   m.PackageVersion,
			PackagePublisher: m.PackagePublisher,
			CVEID:            m.CVEID,
			OSVID:            m.OSVID,
			Severity:         m.Severity,
			CVSSScore:        m.CVSSScore,
			Exploited:        m.Exploited,
			Summary:          m.Summary,
			DetectedAt:       m.DetectedAt.Format(time.RFC3339),
			Updatable:        updatable,
		}
		items = append(items, item)

		// Update totals
		switch m.Severity {
		case "Critical":
			totals.CriticalCount++
		case "High":
			totals.HighCount++
		case "Medium":
			totals.MediumCount++
		case "Low":
			totals.LowCount++
		}
		if m.Exploited {
			totals.ExploitedCount++
		}
		if updatable {
			totals.UpdatableCount++
		}
	}
	totals.TotalCVEMatches = len(items)

	// Convert to vuln types for sorting
	vulnMatches := make([]vuln.DeviceCVEMatch, len(matches))
	for i, m := range matches {
		vulnMatches[i] = vuln.DeviceCVEMatch(m)
	}
	vuln.SortCVEMatches(vulnMatches)
	// Copy back sorted order
	for i, m := range vulnMatches {
		matches[i] = DeviceCVEMatch(m)
	}

	snapshotInfo := CVESnapshotInfo{}
	if snapshot != nil {
		snapshotInfo = CVESnapshotInfo{SnapshotVersion: snapshot.SnapshotVersion, SnapshotSHA256: snapshot.SnapshotSHA256, EntryCount: snapshot.EntryCount, DownloadedAt: snapshot.DownloadedAt, IsActive: snapshot.IsActive}
	}
	return CVEDeviceResponse{
		DeviceID:  deviceID,
		Hostname:  d.Hostname,
		OSName:    d.OSName,
		OSVersion: d.OSVersion,
		Online:    d.Online,
		Totals:    totals,
		Items:     items,
		Snapshot:  snapshotInfo,
	}, nil
}

func (s *Server) buildCVEClientResponse(ctx context.Context, clientID, clientName, severityFilter string, exploitedOnly bool) (CVEClientResponse, error) {
	summaries, err := s.deps.Store.GetClientCVESummary(ctx, clientID, clientID, severityFilter, exploitedOnly)
	if err != nil {
		return CVEClientResponse{}, err
	}

	snapshot, _ := s.deps.Store.GetOSVSnapshot(ctx, clientID)

	items := make([]CVEClientReportItem, 0, len(summaries))
	totals := CVEClientTotals{}

	for _, s := range summaries {
		item := CVEClientReportItem{
			ClientID:             clientID,
			ClientName:           clientName,
			CVEID:                s.CVEID,
			OSVID:                s.OSVID,
			MaxSeverity:          s.MaxSeverity,
			AnyExploited:         s.AnyExploited,
			AffectedDeviceCount:  s.AffectedDeviceCount,
			UpdatableDeviceCount: s.UpdatableDeviceCount,
			Summary:              s.Summary,
		}
		items = append(items, item)

		totals.DevicesTotal += s.AffectedDeviceCount // Will be corrected below
		totals.TotalCVEMatches += s.AffectedDeviceCount
		switch s.MaxSeverity {
		case "Critical":
			totals.CriticalCount += s.AffectedDeviceCount
		case "High":
			totals.HighCount += s.AffectedDeviceCount
		case "Medium":
			totals.MediumCount += s.AffectedDeviceCount
		case "Low":
			totals.LowCount += s.AffectedDeviceCount
		}
		if s.AnyExploited {
			totals.ExploitedCount += s.AffectedDeviceCount
		}
		totals.UpdatableCount += s.UpdatableDeviceCount
	}

	// Get actual device count for this client
	devs, err := s.deps.Store.ListDevices(ctx, clientID)
	if err == nil {
		totals.DevicesTotal = len(devs)
		totals.DevicesWithCVEs = totals.DevicesTotal // Placeholder; would need distinct device query
	}

	// Convert to vuln types for sorting
	vulnSummaries := make([]vuln.ClientCVESummary, len(summaries))
	for i, s := range summaries {
		vulnSummaries[i] = vuln.ClientCVESummary(s)
	}
	vuln.SortClientCVESummaries(vulnSummaries)
	// Copy back sorted order
	for i, s := range vulnSummaries {
		summaries[i] = ClientCVESummary(s)
	}

	snapshotInfo := CVESnapshotInfo{}
	if snapshot != nil {
		snapshotInfo = CVESnapshotInfo{SnapshotVersion: snapshot.SnapshotVersion, SnapshotSHA256: snapshot.SnapshotSHA256, EntryCount: snapshot.EntryCount, DownloadedAt: snapshot.DownloadedAt, IsActive: snapshot.IsActive}
	}
	return CVEClientResponse{
		Scope:    "client",
		Totals:   totals,
		Items:    items,
		Snapshot: snapshotInfo,
	}, nil
}

func (s *Server) buildCVEFleetResponse(ctx context.Context, clients []Client, clientIDs []string, severityFilter string, exploitedOnly bool) (CVEFleetResponse, error) {
	summaries, err := s.deps.Store.GetFleetCVESummary(ctx, s.InstallationUUID(), severityFilter, exploitedOnly, clientIDs)
	if err != nil {
		return CVEFleetResponse{}, err
	}

	snapshot, _ := s.deps.Store.GetOSVSnapshot(ctx, s.InstallationUUID())

	items := make([]CVEClientReportItem, 0, len(summaries))
	totals := CVEFleetTotals{}

	clientNames := make(map[string]string)
	for _, c := range clients {
		clientNames[c.ID] = c.Name
	}

	for _, s := range summaries {
		item := CVEClientReportItem{
			ClientID:             s.ClientID,
			ClientName:           clientNames[s.ClientID],
			CVEID:                s.CVEID,
			OSVID:                s.OSVID,
			MaxSeverity:          s.MaxSeverity,
			AnyExploited:         s.AnyExploited,
			AffectedDeviceCount:  s.AffectedDeviceCount,
			UpdatableDeviceCount: s.UpdatableDeviceCount,
			Summary:              s.Summary,
		}
		items = append(items, item)

		totals.TotalCVEMatches += s.AffectedDeviceCount
		switch s.MaxSeverity {
		case "Critical":
			totals.CriticalCount += s.AffectedDeviceCount
		case "High":
			totals.HighCount += s.AffectedDeviceCount
		case "Medium":
			totals.MediumCount += s.AffectedDeviceCount
		case "Low":
			totals.LowCount += s.AffectedDeviceCount
		}
		if s.AnyExploited {
			totals.ExploitedCount += s.AffectedDeviceCount
		}
		totals.UpdatableCount += s.UpdatableDeviceCount
	}

	// Count unique clients and devices
	devs, _ := s.deps.Store.ListDevices(ctx, "")
	if devs != nil {
		totals.DevicesTotal = len(devs)
	}
	totals.ClientsWithCVEs = len(clientIDs)

	// Convert to vuln types for sorting
	vulnSummaries := make([]vuln.ClientCVESummary, len(summaries))
	for i, s := range summaries {
		vulnSummaries[i] = vuln.ClientCVESummary(s)
	}
	vuln.SortClientCVESummaries(vulnSummaries)
	// Copy back sorted order
	for i, s := range vulnSummaries {
		summaries[i] = ClientCVESummary(s)
	}

	snapshotInfo := CVESnapshotInfo{}
	if snapshot != nil {
		snapshotInfo = CVESnapshotInfo{SnapshotVersion: snapshot.SnapshotVersion, SnapshotSHA256: snapshot.SnapshotSHA256, EntryCount: snapshot.EntryCount, DownloadedAt: snapshot.DownloadedAt, IsActive: snapshot.IsActive}
	}
	return CVEFleetResponse{
		Scope:    "fleet",
		Totals:   totals,
		Items:    items,
		Snapshot: snapshotInfo,
	}, nil
}

func (s *Server) buildCVEAffectedDevicesResponse(ctx context.Context, clientID, cveID string) (CVEAffectedDevicesResponse, error) {
	matches, err := s.deps.Store.GetCVEAffectedDevices(ctx, clientID, clientID, cveID)
	if err != nil {
		return CVEAffectedDevicesResponse{}, err
	}

	snapshot, _ := s.deps.Store.GetOSVSnapshot(ctx, clientID)

	// Fetch catalogues once to avoid N+1 queries
	catEntries, _ := s.deps.Store.ListSoftwareCatalogue(ctx, s.InstallationUUID())
	clientEntries, _ := s.deps.Store.ListClientSoftwareCatalogue(ctx, clientID)

	var cveSeverity, cveOSVID, cveSummary string
	var cveExploited bool

	devices := make([]CVEAffectedDevice, 0, len(matches))
	for _, m := range matches {
		if cveSeverity == "" {
			cveSeverity = m.Severity
			cveOSVID = m.OSVID
			cveExploited = m.Exploited
			cveSummary = m.Summary
		}

		updatable := isPackageUpdatableWithCatalogues(catEntries, clientEntries, m.PackageName, m.PackageVersion)

		// Get hostname
		hostname := ""
		if d, err := s.deps.Store.GetDevice(ctx, clientID, m.DeviceID); err == nil {
			hostname = d.Hostname
		}

		devices = append(devices, CVEAffectedDevice{
			DeviceID:         m.DeviceID,
			Hostname:         hostname,
			PackageName:      m.PackageName,
			PackageVersion:   m.PackageVersion,
			PackagePublisher: m.PackagePublisher,
			Severity:         m.Severity,
			Exploited:        m.Exploited,
			Updatable:        updatable,
		})
	}

	snapshotInfo := CVESnapshotInfo{}
	if snapshot != nil {
		snapshotInfo = CVESnapshotInfo{SnapshotVersion: snapshot.SnapshotVersion, SnapshotSHA256: snapshot.SnapshotSHA256, EntryCount: snapshot.EntryCount, DownloadedAt: snapshot.DownloadedAt, IsActive: snapshot.IsActive}
	}
	return CVEAffectedDevicesResponse{
		CVEID:     cveID,
		OSVID:     cveOSVID,
		Severity:  cveSeverity,
		Exploited: cveExploited,
		Summary:   cveSummary,
		Devices:   devices,
		Snapshot:  snapshotInfo,
	}, nil
}

// isPackageUpdatableWithCatalogues checks if a package is updatable using pre-fetched catalogues.
func isPackageUpdatableWithCatalogues(catEntries []SoftwareCatalogueEntry, clientEntries []ClientSoftwareCatalogueEntry, packageName, packageVersion string) bool {
	allowedCatalogueIDs := make(map[string]bool)
	for _, e := range clientEntries {
		allowedCatalogueIDs[e.CatalogueID] = true
	}

	for _, ce := range catEntries {
		if allowedCatalogueIDs[ce.ID] {
			if strings.EqualFold(ce.PackageID, packageName) ||
				strings.EqualFold(ce.DisplayName, packageName) {
				if version.Compare(ce.Version, packageVersion) > 0 {
					return true
				}
			}
		}
	}
	return false
}

// handleCreateSoftwareUpgradeCommand creates a signed command to upgrade software via winget.
func (s *Server) handleCreateSoftwareUpgradeCommand(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var req struct {
		Targets         []string `json:"targets"`
		PackageID       string   `json:"package_id"`
		Source          string   `json:"source"`
		TargetVersion   string   `json:"target_version"`
		InstallerSHA256 string   `json:"installer_sha256"`
		TTLSeconds      int      `json:"ttl_seconds,omitempty"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if len(req.Targets) == 0 {
		writeError(w, http.StatusBadRequest, "at least one target device is required")
		return
	}
	req.PackageID = strings.TrimSpace(req.PackageID)
	req.Source = strings.TrimSpace(req.Source)
	req.TargetVersion = strings.TrimSpace(req.TargetVersion)
	req.InstallerSHA256 = strings.TrimSpace(req.InstallerSHA256)

	if req.PackageID == "" || req.Source == "" || req.TargetVersion == "" || req.InstallerSHA256 == "" {
		writeError(w, http.StatusBadRequest, "package_id, source, target_version, and installer_sha256 are required")
		return
	}

	// Verify this package is allowed for this client and a newer version exists in catalogue
	catEntries, err := s.deps.Store.ListSoftwareCatalogue(r.Context(), s.InstallationUUID())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not verify catalogue")
		return
	}

	var matchedCatalogueID string
	for _, ce := range catEntries {
		if (ce.PackageID == req.PackageID || ce.DisplayName == req.PackageID) &&
			ce.Source == req.Source &&
			ce.Version == req.TargetVersion &&
			ce.InstallerSHA256 == req.InstallerSHA256 {
			matchedCatalogueID = ce.ID
			break
		}
	}
	if matchedCatalogueID == "" {
		writeError(w, http.StatusForbidden, "package version not found in catalogue")
		return
	}

	// Check if this catalogue entry is allowed for the client
	clientEntries, err := s.deps.Store.ListClientSoftwareCatalogue(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not verify client catalogue")
		return
	}
	allowed := false
	for _, e := range clientEntries {
		if e.CatalogueID == matchedCatalogueID {
			allowed = true
			break
		}
	}
	if !allowed {
		writeError(w, http.StatusForbidden, "package is not in the client's allowed catalogue")
		return
	}

	// Step-up required for software.upgrade (modifies device state)
	target := stepUpSoftwareUpgradeV1{
		ClientID:      clientID,
		PackageID:     req.PackageID,
		Source:        req.Source,
		TargetVersion: req.TargetVersion,
		TargetCount:   len(req.Targets),
	}
	if !s.requireActionStepUp(w, r, StepUpActionSoftwareUpgrade, target, nil) {
		return
	}

	ttl := DefaultCVECommandTTL
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	now := time.Now().UTC()
	cmdID, err := newRandomUUIDv4()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not generate command_id")
		return
	}
	nonce, err := newRandomNonceHex()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not generate nonce")
		return
	}

	params := map[string]any{
		"package_id":       req.PackageID,
		"source":           req.Source,
		"target_version":   req.TargetVersion,
		"installer_sha256": req.InstallerSHA256,
	}
	paramsJSON, _ := json.Marshal(params)

	env := signedcmd.Envelope{
		V:              signedcmd.EnvelopeVersion,
		CommandID:      cmdID,
		InstallationID: s.InstallationUUID(),
		ClientID:       clientID,
		Targets:        req.Targets,
		Action:         CVEActionSoftwareUpgrade,
		Params:         paramsJSON,
		IssuedAt:       now.Format(time.RFC3339),
		NotBefore:      now.Format(time.RFC3339),
		ExpiresAt:      now.Add(ttl).Format(time.RFC3339),
		Nonce:          nonce,
	}
	reqSigs, polErr := s.applySignaturePolicy(r.Context(), &env, signedcmd.DeviceContext{ClientID: clientID})
	if polErr != nil {
		writePolicyError(w, polErr)
		return
	}
	if err := signedcmd.ValidateEnvelope(env); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	jcs, err := env.CanonicalSigningPayload()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	challenge, err := env.SigningChallenge()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	rec, err := s.deps.Store.CreateSignedCommand(r.Context(), SignedCommandRecord{
		CommandID:          cmdID,
		ClientID:           clientID,
		Action:             env.Action,
		Targets:            env.Targets,
		Envelope:           env,
		RequiredSignatures: reqSigs,
		CreatedBy:          adm.ID,
		CreatedAt:          now,
		ExpiresAt:          now.Add(ttl),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create signed command")
		return
	}
	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "command.created",
		Target:   cmdID,
		Details: map[string]string{
			"command_action":      env.Action,
			"target_count":        fmt.Sprintf("%d", len(env.Targets)),
			"required_signatures": fmt.Sprintf("%d", reqSigs),
			"package_id":          req.PackageID,
			"source":              req.Source,
			"target_version":      req.TargetVersion,
			"source_ip":           s.clientIPForAudit(r),
		},
		At: now,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"command":           rec,
		"canonical_payload": string(jcs),
		"challenge_b64url":  base64.RawURLEncoding.EncodeToString(challenge[:]),
	})
}

type stepUpSoftwareUpgradeV1 struct {
	ClientID      string `json:"client_id"`
	PackageID     string `json:"package_id"`
	Source        string `json:"source"`
	TargetVersion string `json:"target_version"`
	TargetCount   int    `json:"target_count"`
}

const StepUpActionSoftwareUpgrade = "software.upgrade"
