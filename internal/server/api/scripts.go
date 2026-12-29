// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// --- Script Library (MSP-scoped with tenant filtering) ---

// Script library list (MSP-scoped: Owner/MSPAdmin see all, client roles see allowed tenants)
func (s *Server) handleListScriptLibrary(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var items []ScriptLibraryRecord
	var err error
	if adm.IsMSPScope() {
		items, err = s.deps.Store.ListScriptLibrary(r.Context())
	} else {
		items, err = s.deps.Store.ListScriptLibraryForTenants(r.Context(), adm.AccessibleTenantIDs())
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list script library")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"scripts": items})
}

// Script library get (MSP-scoped: any admin with tenant access)
func (s *Server) handleGetScriptLibrary(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	scriptID := r.PathValue("scriptID")
	rec, err := s.deps.Store.GetScriptLibrary(r.Context(), scriptID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "script not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get script library entry")
		return
	}
	if !adm.IsMSPScope() && !adm.CanAccessTenant(rec.TenantID) {
		writeError(w, http.StatusForbidden, "access denied")
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// Script library create (MSP-scoped: requires write access to specified tenant)
func (s *Server) handleCreateScriptLibrary(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description,omitempty"`
		ScriptType  string `json:"script_type"`
		TenantID    string `json:"tenant_id,omitempty"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Description = strings.TrimSpace(req.Description)
	req.ScriptType = strings.TrimSpace(req.ScriptType)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if len(req.Name) > 128 {
		writeError(w, http.StatusBadRequest, "name exceeds 128 characters")
		return
	}
	if len(req.Description) > 2000 {
		writeError(w, http.StatusBadRequest, "description exceeds 2000 characters")
		return
	}
	if req.ScriptType != "powershell" && req.ScriptType != "bash" {
		writeError(w, http.StatusBadRequest, "script_type must be powershell or bash")
		return
	}

	var tenantID string
	if req.TenantID != "" {
		tenantID = req.TenantID
	} else if adm.IsMSPScope() && len(adm.TenantIDs) > 0 {
		tenantID = adm.TenantIDs[0]
	} else {
		writeError(w, http.StatusBadRequest, "tenant_id is required")
		return
	}

	if !adm.CanWriteTenant(tenantID) {
		writeError(w, http.StatusForbidden, "insufficient permissions to create script in this tenant")
		return
	}

	rec, err := s.deps.Store.CreateScriptLibrary(r.Context(), ScriptLibraryRecord{
		TenantID:    tenantID,
		Name:        req.Name,
		Description: req.Description,
		ScriptType:  req.ScriptType,
		IsBuiltin:   false,
		CreatedBy:   adm.Email,
		CreatedByID: adm.ID,
		CreatedAt:   time.Now().UTC(),
	})
	if err != nil {
		if errors.Is(err, ErrConflict) {
			writeError(w, http.StatusConflict, "script with this name already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not create script library entry")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: tenantID,
		Actor:    adm.ID,
		Action:   "script.created",
		Target:   rec.ID,
		Details: map[string]string{
			"name":        rec.Name,
			"script_type": rec.ScriptType,
		},
		At: time.Now().UTC(),
	})
	writeJSON(w, http.StatusCreated, rec)
}

// Script library update (MSP-scoped: requires write access to script's tenant)
func (s *Server) handleUpdateScriptLibrary(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	scriptID := r.PathValue("scriptID")
	rec, err := s.deps.Store.GetScriptLibrary(r.Context(), scriptID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "script not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get script library entry")
		return
	}
	if !adm.CanWriteTenant(rec.TenantID) {
		writeError(w, http.StatusForbidden, "insufficient permissions to update script")
		return
	}
	var req struct {
		Name        string `json:"name,omitempty"`
		Description string `json:"description,omitempty"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Name != "" {
		req.Name = strings.TrimSpace(req.Name)
		if len(req.Name) > 128 {
			writeError(w, http.StatusBadRequest, "name exceeds 128 characters")
			return
		}
	}
	if req.Description != "" {
		req.Description = strings.TrimSpace(req.Description)
		if len(req.Description) > 2000 {
			writeError(w, http.StatusBadRequest, "description exceeds 2000 characters")
			return
		}
	}

	rec, err = s.deps.Store.UpdateScriptLibrary(r.Context(), scriptID, req.Name, req.Description)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "script not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not update script library entry")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: rec.TenantID,
		Actor:    adm.ID,
		Action:   "script.updated",
		Target:   scriptID,
		At:       time.Now().UTC(),
	})
	writeJSON(w, http.StatusOK, rec)
}

// Script library delete (MSP-scoped: requires write access to script's tenant)
func (s *Server) handleDeleteScriptLibrary(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	scriptID := r.PathValue("scriptID")
	rec, err := s.deps.Store.GetScriptLibrary(r.Context(), scriptID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "script not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get script library entry")
		return
	}
	if !adm.CanWriteTenant(rec.TenantID) {
		writeError(w, http.StatusForbidden, "insufficient permissions to delete script")
		return
	}
	err = s.deps.Store.DeleteScriptLibrary(r.Context(), scriptID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "script not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not delete script library entry")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: rec.TenantID,
		Actor:    adm.ID,
		Action:   "script.deleted",
		Target:   scriptID,
		At:       time.Now().UTC(),
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": scriptID})
}

// Script versions list (MSP-scoped: any admin with tenant access)
func (s *Server) handleListScriptVersions(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	scriptID := r.PathValue("scriptID")
	rec, err := s.deps.Store.GetScriptLibrary(r.Context(), scriptID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "script not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get script library entry")
		return
	}
	if !adm.IsMSPScope() && !adm.CanAccessTenant(rec.TenantID) {
		writeError(w, http.StatusForbidden, "access denied")
		return
	}
	var items []ScriptVersionRecord
	var err2 error
	if adm.IsMSPScope() {
		items, err2 = s.deps.Store.ListScriptVersions(r.Context(), scriptID)
	} else {
		items, err2 = s.deps.Store.ListScriptVersionsForTenant(r.Context(), scriptID, rec.TenantID)
	}
	if err2 != nil {
		writeError(w, http.StatusInternalServerError, "could not list script versions")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"versions": items})
}

// Script version create (MSP-scoped: requires write access to script's tenant)
func (s *Server) handleCreateScriptVersion(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	scriptID := r.PathValue("scriptID")
	script, err := s.deps.Store.GetScriptLibrary(r.Context(), scriptID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "script not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get script library entry")
		return
	}
	if !adm.CanWriteTenant(script.TenantID) {
		writeError(w, http.StatusForbidden, "insufficient permissions to create script version")
		return
	}
	var req struct {
		Content      string          `json:"content"`
		ParamsSchema json.RawMessage `json:"params_schema,omitempty"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Content = strings.TrimSpace(req.Content)
	if req.Content == "" {
		writeError(w, http.StatusBadRequest, "content is required")
		return
	}
	if len(req.Content) > 200000 {
		writeError(w, http.StatusBadRequest, "content exceeds 200000 characters")
		return
	}
	if len(req.ParamsSchema) == 0 {
		req.ParamsSchema = json.RawMessage(`{}`)
	}

	// content_sha256 is always server-computed from req.Content to ensure consistency.
	// Any client-provided value is ignored.
	hash := sha256.Sum256([]byte(req.Content))
	contentSHA256 := hex.EncodeToString(hash[:])

	rec, err := s.deps.Store.CreateScriptVersion(r.Context(), ScriptVersionRecord{
		ScriptID:      scriptID,
		TenantID:      script.TenantID,
		Content:       req.Content,
		ContentSHA256: contentSHA256,
		ParamsSchema:  req.ParamsSchema,
		CreatedBy:     adm.Email,
		CreatedByID:   adm.ID,
		CreatedAt:     time.Now().UTC(),
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "script not found")
			return
		}
		if errors.Is(err, ErrConflict) {
			writeError(w, http.StatusConflict, "version already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not create script version")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.ID,
		Action: "script_library.version_create",
		Target: scriptID,
		Details: map[string]string{
			"version":        fmt.Sprintf("%d", rec.Version),
			"content_sha256": contentSHA256,
		},
		At: time.Now().UTC(),
	})
	writeJSON(w, http.StatusCreated, rec)
}

// Script version get (MSP-scoped: any admin with tenant access)
func (s *Server) handleGetScriptVersion(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	scriptID := r.PathValue("scriptID")
	versionStr := r.PathValue("version")
	version := 0
	// #nosec G104 -- versionStr is validated by version < 1 check, invalid input defaults to 0.
	fmt.Sscanf(versionStr, "%d", &version)
	if version < 1 {
		writeError(w, http.StatusBadRequest, "invalid version")
		return
	}
	script, err := s.deps.Store.GetScriptLibrary(r.Context(), scriptID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "script not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get script library entry")
		return
	}
	if !adm.IsMSPScope() && !adm.CanAccessTenant(script.TenantID) {
		writeError(w, http.StatusForbidden, "access denied")
		return
	}
	rec, err := s.deps.Store.GetScriptVersion(r.Context(), scriptID, version)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "script version not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get script version")
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// Client script library list (Client-scoped, shows allowed scripts for this client)
func (s *Server) handleListClientScriptLibrary(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	items, err := s.deps.Store.ListClientScriptLibrary(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list client script library")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"scripts": items})
}

// --- Script Execution (Client-scoped) ---

type CreateScriptRunRequest struct {
	Targets    []string                `json:"targets"`
	ScriptID   string                  `json:"script_id"`
	Version    int                     `json:"version"`
	Params     map[string]any          `json:"params,omitempty"`
	TTLSeconds int                     `json:"ttl_seconds,omitempty"`
	StepUp     *auth.ActionStepUpProof `json:"stepup,omitempty"`
}

func (s *Server) handleCreateScriptRunCommand(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}

	clientID := r.PathValue("clientID")
	var req CreateScriptRunRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if len(req.Targets) == 0 || len(req.Targets) > 1000 {
		writeError(w, http.StatusBadRequest, "targets count must be between 1 and 1000")
		return
	}
	if strings.TrimSpace(req.ScriptID) == "" {
		writeError(w, http.StatusBadRequest, "script_id is required")
		return
	}
	if req.Version < 1 {
		writeError(w, http.StatusBadRequest, "version must be >= 1")
		return
	}
	if req.Params == nil {
		req.Params = map[string]any{}
	}

	// Verify each target device belongs to this client
	for _, deviceID := range req.Targets {
		_, err := s.deps.Store.GetDevice(r.Context(), clientID, deviceID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("device %s not found in this client", deviceID))
				return
			}
			writeError(w, http.StatusInternalServerError, "could not verify target devices")
			return
		}
	}

	// Verify script exists and belongs to this tenant (or is builtin)
	script, err := s.deps.Store.GetScriptLibrary(r.Context(), req.ScriptID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "script not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not verify script")
		return
	}
	if script.TenantID != clientID && !script.IsBuiltin {
		writeError(w, http.StatusForbidden, "script not available for this client")
		return
	}

	// Verify version exists and get its content
	versionRec, err := s.deps.Store.GetScriptVersion(r.Context(), req.ScriptID, req.Version)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "script version not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not verify script version")
		return
	}
	// Verify version belongs to the script
	if versionRec.ScriptID != req.ScriptID {
		writeError(w, http.StatusForbidden, "script version does not belong to script")
		return
	}

	// Verify step-up for script execution (weakens protection by running arbitrary code)
	targetIDs, err := normalizeStepUpTargets(req.Targets)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	paramsSHA256, err := canonicalScriptParamsSHA256(req.Params)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid script params")
		return
	}
	stepTarget := stepUpScriptRunV1{
		ClientID:     strings.TrimSpace(clientID),
		ScriptID:     strings.TrimSpace(req.ScriptID),
		Version:      req.Version,
		TargetCount:  len(targetIDs),
		TargetIDs:    targetIDs,
		ParamsSHA256: paramsSHA256,
	}
	if !s.requireActionStepUp(w, r, StepUpActionScriptRun, stepTarget, req.StepUp) {
		return
	}

	ttl := 10 * time.Minute
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	if ttl > signedcmd.MaxActionTTL {
		ttl = signedcmd.MaxActionTTL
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

	paramsJSON, _ := json.Marshal(map[string]any{
		"script_id":      req.ScriptID,
		"version":        req.Version,
		"params":         req.Params,
		"content":        versionRec.Content,
		"content_sha256": versionRec.ContentSHA256,
		"script_type":    script.ScriptType,
	})

	env := signedcmd.Envelope{
		V:              signedcmd.EnvelopeVersion,
		CommandID:      cmdID,
		InstallationID: s.InstallationUUID(),
		ClientID:       clientID,
		Targets:        targetIDs,
		Action:         signedcmd.ActionScriptRun,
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
			"script_id":           req.ScriptID,
			"script_version":      fmt.Sprintf("%d", req.Version),
		},
		At: now,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"command":           rec,
		"canonical_payload": string(jcs),
		"challenge_b64url":  base64.RawURLEncoding.EncodeToString(challenge[:]),
	})
}

func (s *Server) handleListScriptExecutions(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	items, err := s.deps.Store.ListScriptExecutions(r.Context(), clientID, 50)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list script executions")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"executions": items})
}

func (s *Server) handleListDeviceScriptExecutions(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	deviceID := r.PathValue("deviceID")
	items, err := s.deps.Store.ListDeviceScriptExecutions(r.Context(), clientID, deviceID, 50)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list device script executions")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"executions": items})
}
