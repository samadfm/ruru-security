// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/signedcmd"
	"github.com/ruru-security/ruru/internal/softwarepolicy"
)

const DefaultSoftwareCommandTTL = 10 * time.Minute

// handleListSoftwareCatalogue returns all vetted catalogue entries for the installation.
func (s *Server) handleListSoftwareCatalogue(w http.ResponseWriter, r *http.Request) {
	entries, err := s.deps.Store.ListSoftwareCatalogue(r.Context(), s.InstallationUUID())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list software catalogue")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// handleGetSoftwareCatalogueEntry returns a single catalogue entry by ID.
func (s *Server) handleGetSoftwareCatalogueEntry(w http.ResponseWriter, r *http.Request) {
	entryID := strings.TrimSpace(r.PathValue("entryID"))
	entry, err := s.deps.Store.GetSoftwareCatalogueEntry(r.Context(), entryID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "catalogue entry not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get catalogue entry")
		return
	}
	writeJSON(w, http.StatusOK, entry)
}

// handleCreateSoftwareCatalogueEntry creates a new vetted catalogue entry (MSP Owner only).
func (s *Server) handleCreateSoftwareCatalogueEntry(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only the owner can create catalogue entries")
		return
	}
	var req struct {
		PackageID       string `json:"package_id"`
		Source          string `json:"source"`
		Version         string `json:"version"`
		InstallerSHA256 string `json:"installer_sha256"`
		DisplayName     string `json:"display_name"`
		Publisher       string `json:"publisher,omitempty"`
		Description     string `json:"description,omitempty"`
		IsEnabled       bool   `json:"is_enabled"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	req.PackageID = strings.TrimSpace(req.PackageID)
	req.Source = strings.TrimSpace(req.Source)
	req.Version = strings.TrimSpace(req.Version)
	req.InstallerSHA256 = strings.TrimSpace(req.InstallerSHA256)
	req.DisplayName = strings.TrimSpace(req.DisplayName)
	req.Publisher = strings.TrimSpace(req.Publisher)
	req.Description = strings.TrimSpace(req.Description)

	if req.PackageID == "" || len(req.PackageID) > 256 {
		writeError(w, http.StatusBadRequest, "package_id is required (max 256 chars)")
		return
	}
	if req.Source != "winget" && req.Source != "msstore" {
		writeError(w, http.StatusBadRequest, "source must be winget or msstore")
		return
	}
	if req.Version == "" || len(req.Version) > 64 {
		writeError(w, http.StatusBadRequest, "version is required (max 64 chars)")
		return
	}
	if len(req.InstallerSHA256) != 64 {
		writeError(w, http.StatusBadRequest, "installer_sha256 must be 64 hex characters")
		return
	}
	for _, c := range req.InstallerSHA256 {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			writeError(w, http.StatusBadRequest, "installer_sha256 must be lowercase hex")
			return
		}
	}
	if req.DisplayName == "" || len(req.DisplayName) > 256 {
		writeError(w, http.StatusBadRequest, "display_name is required (max 256 chars)")
		return
	}
	if len(req.Publisher) > 256 {
		writeError(w, http.StatusBadRequest, "publisher max 256 chars")
		return
	}
	if len(req.Description) > 1024 {
		writeError(w, http.StatusBadRequest, "description max 1024 chars")
		return
	}

	now := s.serverNow()
	entry := SoftwareCatalogueEntry{
		TenantID:        "", // installation-scoped
		PackageID:       req.PackageID,
		Source:          req.Source,
		Version:         req.Version,
		InstallerSHA256: req.InstallerSHA256,
		DisplayName:     req.DisplayName,
		Publisher:       req.Publisher,
		Description:     req.Description,
		IsEnabled:       req.IsEnabled,
		CreatedBy:       adm.ID,
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	created, err := s.deps.Store.CreateSoftwareCatalogueEntry(r.Context(), entry, adm.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create catalogue entry")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.ID,
		Action: "software.catalogue.create",
		Target: created.ID,
		Details: map[string]string{
			"package_id": created.PackageID,
			"source":     created.Source,
			"version":    created.Version,
			"source_ip":  s.clientIPForAudit(r),
		},
		At: now,
	})

	writeJSON(w, http.StatusCreated, created)
}

// handleUpdateSoftwareCatalogueEntry updates a catalogue entry (MSP Owner only).
func (s *Server) handleUpdateSoftwareCatalogueEntry(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only the owner can update catalogue entries")
		return
	}
	entryID := strings.TrimSpace(r.PathValue("entryID"))
	var req struct {
		PackageID       string `json:"package_id,omitempty"`
		Source          string `json:"source,omitempty"`
		Version         string `json:"version,omitempty"`
		InstallerSHA256 string `json:"installer_sha256,omitempty"`
		DisplayName     string `json:"display_name,omitempty"`
		Publisher       string `json:"publisher,omitempty"`
		Description     string `json:"description,omitempty"`
		IsEnabled       *bool  `json:"is_enabled,omitempty"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	entry, err := s.deps.Store.GetSoftwareCatalogueEntry(r.Context(), entryID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "catalogue entry not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not load catalogue entry")
		return
	}

	if req.PackageID != "" {
		if len(strings.TrimSpace(req.PackageID)) > 256 {
			writeError(w, http.StatusBadRequest, "package_id max 256 chars")
			return
		}
		entry.PackageID = strings.TrimSpace(req.PackageID)
	}
	if req.Source != "" {
		if req.Source != "winget" && req.Source != "msstore" {
			writeError(w, http.StatusBadRequest, "source must be winget or msstore")
			return
		}
		entry.Source = req.Source
	}
	if req.Version != "" {
		if len(strings.TrimSpace(req.Version)) > 64 {
			writeError(w, http.StatusBadRequest, "version max 64 chars")
			return
		}
		entry.Version = strings.TrimSpace(req.Version)
	}
	if req.InstallerSHA256 != "" {
		if len(req.InstallerSHA256) != 64 {
			writeError(w, http.StatusBadRequest, "installer_sha256 must be 64 hex characters")
			return
		}
		for _, c := range req.InstallerSHA256 {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				writeError(w, http.StatusBadRequest, "installer_sha256 must be lowercase hex")
				return
			}
		}
		entry.InstallerSHA256 = req.InstallerSHA256
	}
	if req.DisplayName != "" {
		if len(strings.TrimSpace(req.DisplayName)) > 256 {
			writeError(w, http.StatusBadRequest, "display_name max 256 chars")
			return
		}
		entry.DisplayName = strings.TrimSpace(req.DisplayName)
	}
	if req.Publisher != "" {
		if len(strings.TrimSpace(req.Publisher)) > 256 {
			writeError(w, http.StatusBadRequest, "publisher max 256 chars")
			return
		}
		entry.Publisher = strings.TrimSpace(req.Publisher)
	}
	if req.Description != "" {
		if len(strings.TrimSpace(req.Description)) > 1024 {
			writeError(w, http.StatusBadRequest, "description max 1024 chars")
			return
		}
		entry.Description = strings.TrimSpace(req.Description)
	}
	if req.IsEnabled != nil {
		entry.IsEnabled = *req.IsEnabled
	}

	updated, err := s.deps.Store.UpdateSoftwareCatalogueEntry(r.Context(), entry, adm.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not update catalogue entry")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.ID,
		Action: "software.catalogue.update",
		Target: entryID,
		Details: map[string]string{
			"source_ip": s.clientIPForAudit(r),
		},
		At: s.serverNow(),
	})

	writeJSON(w, http.StatusOK, updated)
}

// handleDeleteSoftwareCatalogueEntry deletes a catalogue entry (MSP Owner only).
func (s *Server) handleDeleteSoftwareCatalogueEntry(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only the owner can delete catalogue entries")
		return
	}
	entryID := strings.TrimSpace(r.PathValue("entryID"))
	if err := s.deps.Store.DeleteSoftwareCatalogueEntry(r.Context(), entryID); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "catalogue entry not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not delete catalogue entry")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.ID,
		Action: "software.catalogue.delete",
		Target: entryID,
		Details: map[string]string{
			"source_ip": s.clientIPForAudit(r),
		},
		At: s.serverNow(),
	})

	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": entryID})
}

// handleListClientSoftwareCatalogue returns allowed catalogue entries for a Client.
func (s *Server) handleListClientSoftwareCatalogue(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	entries, err := s.deps.Store.ListClientSoftwareCatalogue(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list client catalogue")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// handleAddClientSoftwareCatalogueEntry adds a catalogue entry to a Client's allowed list.
func (s *Server) handleAddClientSoftwareCatalogueEntry(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role == auth.RoleViewer {
		writeError(w, http.StatusForbidden, "viewer role cannot modify client catalogue")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var req struct {
		CatalogueID string `json:"catalogue_id"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	req.CatalogueID = strings.TrimSpace(req.CatalogueID)
	if req.CatalogueID == "" {
		writeError(w, http.StatusBadRequest, "catalogue_id is required")
		return
	}

	entry, err := s.deps.Store.AddClientSoftwareCatalogueEntry(r.Context(), clientID, req.CatalogueID, adm.ID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client or catalogue entry not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not add catalogue entry to client")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.ID,
		Action:   "software.catalogue.client_add",
		Target:   entry.ID,
		Details: map[string]string{
			"catalogue_id": req.CatalogueID,
			"source_ip":    s.clientIPForAudit(r),
		},
		At: s.serverNow(),
	})

	writeJSON(w, http.StatusCreated, entry)
}

// handleRemoveClientSoftwareCatalogueEntry removes a catalogue entry from a Client's allowed list.
func (s *Server) handleRemoveClientSoftwareCatalogueEntry(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role == auth.RoleViewer {
		writeError(w, http.StatusForbidden, "viewer role cannot modify client catalogue")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	entryID := strings.TrimSpace(r.PathValue("entryID"))

	if err := s.deps.Store.RemoveClientSoftwareCatalogueEntry(r.Context(), clientID, entryID); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "entry not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not remove catalogue entry from client")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.ID,
		Action:   "software.catalogue.client_remove",
		Target:   entryID,
		Details: map[string]string{
			"source_ip": s.clientIPForAudit(r),
		},
		At: s.serverNow(),
	})

	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": entryID})
}

// handleCreateSoftwareInstallCommand creates a signed command to install software on target devices.
func (s *Server) handleCreateSoftwareInstallCommand(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	if !s.clientFeatureEnabled(r.Context(), clientID, "software_install") {
		writeError(w, http.StatusForbidden, "software install is switched off for this Client")
		return
	}
	var req struct {
		Targets         []string                `json:"targets"`
		PackageID       string                  `json:"package_id"`
		Source          string                  `json:"source"`
		Version         string                  `json:"version"`
		InstallerSHA256 string                  `json:"installer_sha256"`
		TTLSeconds      int                     `json:"ttl_seconds,omitempty"`
		StepUp          *auth.ActionStepUpProof `json:"stepup,omitempty"`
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
	req.Version = strings.TrimSpace(req.Version)
	req.InstallerSHA256 = strings.TrimSpace(req.InstallerSHA256)

	if req.PackageID == "" || req.Source == "" || req.Version == "" || req.InstallerSHA256 == "" {
		writeError(w, http.StatusBadRequest, "package_id, source, version, and installer_sha256 are required")
		return
	}

	// Verify this package is allowed for this client
	// First find the catalogue entry matching the request
	catEntries, err := s.deps.Store.ListSoftwareCatalogue(r.Context(), s.InstallationUUID())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not verify catalogue")
		return
	}
	var matchedCatalogueID string
	for _, ce := range catEntries {
		if ce.PackageID == req.PackageID && ce.Source == req.Source && ce.Version == req.Version && ce.InstallerSHA256 == req.InstallerSHA256 {
			matchedCatalogueID = ce.ID
			break
		}
	}
	if matchedCatalogueID == "" {
		writeError(w, http.StatusForbidden, "package not found in catalogue")
		return
	}

	// Now check if this catalogue entry is allowed for the client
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

	// Step-up required for software.install (modifies device state)
	targetIDs, err := normalizeStepUpTargets(req.Targets)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Verify each target device belongs to this client before any command is
	// created. The server must never sign an install command for a device
	// outside the client.
	for _, deviceID := range targetIDs {
		if _, err := s.deps.Store.GetDevice(r.Context(), clientID, deviceID); err != nil {
			if errors.Is(err, ErrNotFound) {
				writeError(w, http.StatusNotFound, "device not found in this client")
				return
			}
			writeError(w, http.StatusInternalServerError, "could not verify target devices")
			return
		}
	}

	target := stepUpSoftwareInstallV1{
		ClientID:        clientID,
		PackageID:       req.PackageID,
		Source:          req.Source,
		Version:         req.Version,
		InstallerSHA256: strings.ToLower(strings.TrimSpace(req.InstallerSHA256)),
		TargetCount:     len(targetIDs),
		TargetIDs:       targetIDs,
	}
	if !s.requireActionStepUp(w, r, StepUpActionSoftwareInstall, target, req.StepUp) {
		return
	}

	ttl := DefaultSoftwareCommandTTL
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
		"version":          req.Version,
		"installer_sha256": req.InstallerSHA256,
	}
	paramsJSON, _ := json.Marshal(params)

	env := signedcmd.Envelope{
		V:              signedcmd.EnvelopeVersion,
		CommandID:      cmdID,
		InstallationID: s.InstallationUUID(),
		ClientID:       clientID,
		Targets:        targetIDs,
		Action:         signedcmd.ActionSoftwareInstall,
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
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	challenge, err := env.SigningChallenge()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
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
		Actor:    adm.ID,
		Action:   "command.created",
		Target:   cmdID,
		Details: map[string]string{
			"command_action":      env.Action,
			"target_count":        fmt.Sprintf("%d", len(env.Targets)),
			"required_signatures": fmt.Sprintf("%d", reqSigs),
			"package_id":          req.PackageID,
			"source":              req.Source,
			"version":             req.Version,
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

// handleCreateSoftwareUninstallCommand creates a signed command to uninstall software from target devices.
var (
	softwarePackageIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}(\.[A-Za-z0-9][A-Za-z0-9.+_-]{0,127})+$`)
	softwareVersionPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$`)
)

// softwareUninstallString builds the only uninstall command the server will sign.
// It never accepts free text from the caller.
func softwareUninstallString(packageID, version string) string {
	return "winget uninstall --id " + packageID + " --version " + version + " --disable-interactivity"
}

func (s *Server) handleCreateSoftwareUninstallCommand(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	if !s.clientFeatureEnabled(r.Context(), clientID, "software_install") {
		writeError(w, http.StatusForbidden, "software install is switched off for this Client")
		return
	}

	var req struct {
		Targets         []string                `json:"targets"`
		PackageID       string                  `json:"package_id,omitempty"`
		Version         string                  `json:"version,omitempty"`
		UninstallString string                  `json:"uninstall_string,omitempty"`
		Source          string                  `json:"source,omitempty"`
		MSIProductCode  string                  `json:"msi_product_code,omitempty"`
		DisplayName     string                  `json:"display_name,omitempty"`
		Publisher       string                  `json:"publisher,omitempty"`
		TTLSeconds      int                     `json:"ttl_seconds,omitempty"`
		StepUp          *auth.ActionStepUpProof `json:"stepup,omitempty"`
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
	req.Version = strings.TrimSpace(req.Version)
	req.UninstallString = strings.TrimSpace(req.UninstallString)
	req.Source = strings.ToLower(strings.TrimSpace(req.Source))
	req.MSIProductCode = strings.TrimSpace(req.MSIProductCode)
	req.DisplayName = strings.TrimSpace(req.DisplayName)
	req.Publisher = strings.TrimSpace(req.Publisher)

	isInventoryPath := req.Source != "" || req.MSIProductCode != "" || req.DisplayName != ""

	// Validate target device IDs (non-empty, UUID, no duplicates) before any
	// store lookup so malformed targets are rejected with 400 instead of 404.
	targetIDs, err := normalizeStepUpTargets(req.Targets)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var (
		stepUpPkgID string
		params      map[string]any
		auditPkgID  string
	)

	if isInventoryPath {
		if req.UninstallString != "" {
			writeError(w, http.StatusBadRequest, "uninstall_string is not allowed for inventory uninstall")
			return
		}
		if req.Source != softwarepolicy.SourceMSI && req.Source != softwarepolicy.SourceWinget {
			writeError(w, http.StatusBadRequest, "source must be msi or winget")
			return
		}
		if req.DisplayName == "" || len(req.DisplayName) > 256 {
			writeError(w, http.StatusBadRequest, "display_name is required (max 256 chars)")
			return
		}
		if len(req.Publisher) > 256 {
			writeError(w, http.StatusBadRequest, "publisher max 256 chars")
			return
		}
		if len(req.Version) > 64 {
			writeError(w, http.StatusBadRequest, "version max 64 chars")
			return
		}

		normGUID := ""
		if req.Source == softwarepolicy.SourceMSI {
			var validGUID bool
			normGUID, validGUID = softwarepolicy.NormalizeMSIGUID(req.MSIProductCode)
			if !validGUID {
				writeError(w, http.StatusBadRequest, "msi_product_code must be a valid MSI product code GUID")
				return
			}
			stepUpPkgID = normGUID
			auditPkgID = normGUID
		} else {
			if !softwarepolicy.IsValidWingetID(req.PackageID) {
				writeError(w, http.StatusBadRequest, "package_id has an invalid format")
				return
			}
			stepUpPkgID = req.PackageID
			auditPkgID = req.PackageID
		}

		if denied, reason := softwarepolicy.CheckUninstallDenied(softwarepolicy.ProgramIdentity{
			DisplayName: req.DisplayName,
			Publisher:   req.Publisher,
			PackageID:   req.PackageID,
		}, nil); denied {
			writeError(w, http.StatusBadRequest, reason)
			return
		}

		// Verify each target device belongs to this client AND has the matching
		// inventory entry, and re-check the deny list against the stored entry.
		for _, deviceID := range targetIDs {
			dev, err := s.deps.Store.GetDevice(r.Context(), clientID, deviceID)
			if err != nil {
				if errors.Is(err, ErrNotFound) {
					writeError(w, http.StatusNotFound, "device not found in this client")
					return
				}
				writeError(w, http.StatusInternalServerError, "could not verify target devices")
				return
			}
			matched, found := findInventoryMatch(dev.Software, req.Source, normGUID, req.DisplayName, req.Publisher, req.Version)
			if !found {
				writeError(w, http.StatusBadRequest, "program not found in device software inventory")
				return
			}
			if denied, reason := softwarepolicy.CheckUninstallDenied(softwarepolicy.ProgramIdentity{
				DisplayName:     matched.Name,
				Publisher:       matched.Publisher,
				PackageID:       req.PackageID,
				RegistryKey:     matched.RegistryKey,
				SystemComponent: matched.SystemComponent,
			}, nil); denied {
				writeError(w, http.StatusBadRequest, reason)
				return
			}
		}

		params = map[string]any{
			"source":       req.Source,
			"display_name": req.DisplayName,
			"publisher":    req.Publisher,
			"version":      req.Version,
		}
		if req.Source == softwarepolicy.SourceMSI {
			params["msi_product_code"] = normGUID
		} else {
			params["package_id"] = req.PackageID
		}
	} else {
		if req.PackageID == "" || req.Version == "" {
			writeError(w, http.StatusBadRequest, "package_id and version are required")
			return
		}
		if !softwarePackageIDPattern.MatchString(req.PackageID) || !softwareVersionPattern.MatchString(req.Version) {
			writeError(w, http.StatusBadRequest, "package_id or version has an invalid format")
			return
		}
		if denied, reason := softwarepolicy.CheckUninstallDenied(softwarepolicy.ProgramIdentity{
			PackageID: req.PackageID,
		}, nil); denied {
			writeError(w, http.StatusBadRequest, reason)
			return
		}
		// The uninstall command is always built here. A caller supplied string is
		// accepted only if it is identical, so it can never differ from what was approved.
		derived := softwareUninstallString(req.PackageID, req.Version)
		if req.UninstallString != "" && req.UninstallString != derived {
			writeError(w, http.StatusBadRequest, "uninstall_string does not match the approved command")
			return
		}
		req.UninstallString = derived

		// Verify each target device belongs to this client before any command is
		// created. The server must never sign an uninstall command for a device
		// outside the client.
		for _, deviceID := range targetIDs {
			if _, err := s.deps.Store.GetDevice(r.Context(), clientID, deviceID); err != nil {
				if errors.Is(err, ErrNotFound) {
					writeError(w, http.StatusNotFound, "device not found in this client")
					return
				}
				writeError(w, http.StatusInternalServerError, "could not verify target devices")
				return
			}
		}
		stepUpPkgID = req.PackageID
		auditPkgID = req.PackageID
		params = map[string]any{
			"package_id":       req.PackageID,
			"version":          req.Version,
			"uninstall_string": req.UninstallString,
		}
	}

	target := stepUpSoftwareUninstallV1{
		ClientID:    clientID,
		PackageID:   stepUpPkgID,
		Version:     req.Version,
		TargetCount: len(targetIDs),
		TargetIDs:   targetIDs,
	}
	if !s.requireActionStepUp(w, r, StepUpActionSoftwareUninstall, target, req.StepUp) {
		return
	}

	ttl := DefaultSoftwareCommandTTL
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

	paramsJSON, _ := json.Marshal(params)

	env := signedcmd.Envelope{
		V:              signedcmd.EnvelopeVersion,
		CommandID:      cmdID,
		InstallationID: s.InstallationUUID(),
		ClientID:       clientID,
		Targets:        targetIDs,
		Action:         signedcmd.ActionSoftwareUninstall,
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
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	challenge, err := env.SigningChallenge()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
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
		Actor:    adm.ID,
		Action:   "command.created",
		Target:   cmdID,
		Details: map[string]string{
			"command_action":      env.Action,
			"target_count":        fmt.Sprintf("%d", len(env.Targets)),
			"required_signatures": fmt.Sprintf("%d", reqSigs),
			"package_id":          auditPkgID,
			"version":             req.Version,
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

func findInventoryMatch(items []SoftwareSummary, source, msiGUID, displayName, publisher, version string) (SoftwareSummary, bool) {
	for _, sw := range items {
		if !strings.EqualFold(strings.TrimSpace(sw.Name), displayName) {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(sw.Publisher), publisher) {
			continue
		}
		if strings.TrimSpace(sw.Version) != version {
			continue
		}
		if strings.ToLower(strings.TrimSpace(sw.InstallSource)) != source {
			continue
		}
		if source == softwarepolicy.SourceMSI {
			norm, ok := softwarepolicy.NormalizeMSIGUID(sw.MSIProductCode)
			if !ok || norm != msiGUID {
				continue
			}
		}
		return sw, true
	}
	return SoftwareSummary{}, false
}

// handleListSoftwareCommandResults returns detailed software command results for a device.
func (s *Server) handleListSoftwareCommandResults(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	deviceID := strings.TrimSpace(r.PathValue("deviceID"))
	results, err := s.deps.Store.ListSoftwareCommandResults(r.Context(), clientID, deviceID, 50)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client or device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list software command results")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

// Step-up target types for software install/uninstall
type stepUpSoftwareInstallV1 struct {
	ClientID        string   `json:"client_id"`
	PackageID       string   `json:"package_id"`
	Source          string   `json:"source"`
	Version         string   `json:"version"`
	InstallerSHA256 string   `json:"installer_sha256"`
	TargetCount     int      `json:"target_count"`
	TargetIDs       []string `json:"target_ids"`
}

type stepUpSoftwareUninstallV1 struct {
	ClientID    string   `json:"client_id"`
	PackageID   string   `json:"package_id"`
	Version     string   `json:"version"`
	TargetCount int      `json:"target_count"`
	TargetIDs   []string `json:"target_ids"`
}

const (
	StepUpActionSoftwareInstall   = "software.install"
	StepUpActionSoftwareUninstall = "software.uninstall"
)
