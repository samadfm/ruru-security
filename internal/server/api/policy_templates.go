// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/agent/settings"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// builtinTemplateLockedMsg is the refusal message returned when a client tries
// to update, delete or roll back a built-in policy template. Built-in templates
// are owned by the system and cannot be modified; only custom templates may be
// edited or deleted.
const builtinTemplateLockedMsg = "Built in templates are locked"

// validatePolicySettings validates that settings conform to DesiredPolicyV2 schema
// and rejects unknown fields.
func validatePolicySettings(raw json.RawMessage) error {
	var policy settings.DesiredPolicyV2
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&policy); err != nil {
		return fmt.Errorf("invalid policy settings: %w", err)
	}
	return nil
}

// PolicyTemplateRequest is the input for creating/updating a policy template.
type PolicyTemplateRequest struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Settings    json.RawMessage `json:"settings,omitempty"`
}

// PolicyTemplateRollbackRequest requests a rollback to a previous version.
type PolicyTemplateRollbackRequest struct {
	TargetVersion int64  `json:"target_version"`
	ChangeSummary string `json:"change_summary"`
}

// ClientPolicyAssignmentRequest assigns a template to a Client.
type ClientPolicyAssignmentRequest struct {
	TemplateID      string                  `json:"template_id"`
	TemplateVersion int64                   `json:"template_version"`
	StepUp          *auth.ActionStepUpProof `json:"stepup,omitempty"`
}

// DevicePolicyOverrideRequest overrides the template for a specific device.
type DevicePolicyOverrideRequest struct {
	TemplateID      string                  `json:"template_id"`
	TemplateVersion int64                   `json:"template_version"`
	StepUp          *auth.ActionStepUpProof `json:"stepup,omitempty"`
}

func (s *Server) handleListPolicyTemplates(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role == auth.RoleViewer {
		writeError(w, http.StatusForbidden, "viewer role cannot list policy templates")
		return
	}

	templates, err := s.deps.Store.ListPolicyTemplates(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list policy templates")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"templates": templates})
}

func (s *Server) handleGetPolicyTemplate(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role == auth.RoleViewer {
		writeError(w, http.StatusForbidden, "viewer role cannot view policy templates")
		return
	}

	templateID := r.PathValue("templateID")
	t, err := s.deps.Store.GetPolicyTemplate(r.Context(), templateID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "policy template not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get policy template")
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) handleCreatePolicyTemplate(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only owner can create policy templates")
		return
	}

	var req PolicyTemplateRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if len(name) > 128 {
		writeError(w, http.StatusBadRequest, "name too long (max 128 characters)")
		return
	}
	desc := strings.TrimSpace(req.Description)
	if len(desc) > 2000 {
		writeError(w, http.StatusBadRequest, "description too long (max 2000 characters)")
		return
	}

	settings := req.Settings
	if len(settings) == 0 {
		settings = json.RawMessage(`{}`)
	}
	var obj map[string]any
	if err := json.Unmarshal(settings, &obj); err != nil || obj == nil {
		writeError(w, http.StatusBadRequest, "settings must be a JSON object")
		return
	}
	if err := validatePolicySettings(settings); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	id, err := newRandomUUIDv4()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not generate template ID")
		return
	}

	now := time.Now().UTC()
	t := PolicyTemplate{
		ID:          id,
		Name:        name,
		Description: desc,
		IsBuiltin:   false,
		CreatedBy:   adm.ID,
		CreatedAt:   now,
		UpdatedAt:   now,
		Version:     1,
		Settings:    settings,
	}

	created, err := s.deps.Store.CreatePolicyTemplate(r.Context(), t, settings, adm.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create policy template")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.ID,
		Action: "policy_template.created",
		Target: created.ID,
		Details: map[string]string{
			"name": name,
		},
		At: now,
	})

	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdatePolicyTemplate(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only owner can update policy templates")
		return
	}

	templateID := r.PathValue("templateID")
	var req PolicyTemplateRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if len(name) > 128 {
		writeError(w, http.StatusBadRequest, "name too long (max 128 characters)")
		return
	}
	desc := strings.TrimSpace(req.Description)
	if len(desc) > 2000 {
		writeError(w, http.StatusBadRequest, "description too long (max 2000 characters)")
		return
	}

	changeSummary := strings.TrimSpace(r.URL.Query().Get("change_summary"))
	if changeSummary == "" {
		writeError(w, http.StatusBadRequest, "change_summary query parameter is required")
		return
	}
	if len(changeSummary) > 500 {
		writeError(w, http.StatusBadRequest, "change_summary too long (max 500 characters)")
		return
	}

	settings := req.Settings
	if len(settings) == 0 {
		settings = json.RawMessage(`{}`)
	}
	var obj map[string]any
	if err := json.Unmarshal(settings, &obj); err != nil || obj == nil {
		writeError(w, http.StatusBadRequest, "settings must be a JSON object")
		return
	}
	if err := validatePolicySettings(settings); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	existing, err := s.deps.Store.GetPolicyTemplate(r.Context(), templateID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "policy template not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get policy template")
		return
	}
	if existing.IsBuiltin {
		writeError(w, http.StatusForbidden, builtinTemplateLockedMsg)
		return
	}

	existing.Name = name
	existing.Description = desc

	updated, err := s.deps.Store.UpdatePolicyTemplate(r.Context(), existing, settings, changeSummary, adm.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not update policy template")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.ID,
		Action: "policy_template.updated",
		Target: updated.ID,
		Details: map[string]string{
			"name":           name,
			"version":        fmt.Sprintf("%d", updated.Version),
			"change_summary": changeSummary,
		},
		At: time.Now().UTC(),
	})

	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeletePolicyTemplate(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only owner can delete policy templates")
		return
	}

	templateID := r.PathValue("templateID")
	tpl, err := s.deps.Store.GetPolicyTemplate(r.Context(), templateID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "policy template not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get policy template")
		return
	}
	if tpl.IsBuiltin {
		writeError(w, http.StatusForbidden, builtinTemplateLockedMsg)
		return
	}

	err = s.deps.Store.DeletePolicyTemplate(r.Context(), templateID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "policy template not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not delete policy template")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.Email,
		Action: "policy_template.deleted",
		Target: templateID,
		At:     time.Now().UTC(),
	})

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListPolicyTemplateVersions(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role == auth.RoleViewer {
		writeError(w, http.StatusForbidden, "viewer role cannot list policy template versions")
		return
	}

	templateID := r.PathValue("templateID")
	versions, err := s.deps.Store.ListPolicyTemplateVersions(r.Context(), templateID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "policy template not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not list policy template versions")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"versions": versions})
}

func (s *Server) handleGetPolicyTemplateVersion(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role == auth.RoleViewer {
		writeError(w, http.StatusForbidden, "viewer role cannot view policy template versions")
		return
	}

	templateID := r.PathValue("templateID")
	versionStr := r.PathValue("version")
	version, err := parseInt64(versionStr)
	if err != nil || version < 1 {
		writeError(w, http.StatusBadRequest, "invalid version")
		return
	}

	v, err := s.deps.Store.GetPolicyTemplateVersion(r.Context(), templateID, version)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "policy template version not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get policy template version")
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleRollbackPolicyTemplate(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only owner can rollback policy templates")
		return
	}

	templateID := r.PathValue("templateID")
	var req PolicyTemplateRollbackRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.TargetVersion < 1 {
		writeError(w, http.StatusBadRequest, "target_version must be >= 1")
		return
	}
	changeSummary := strings.TrimSpace(req.ChangeSummary)
	if changeSummary == "" {
		writeError(w, http.StatusBadRequest, "change_summary is required")
		return
	}
	if len(changeSummary) > 500 {
		writeError(w, http.StatusBadRequest, "change_summary too long (max 500 characters)")
		return
	}

	// Get the target version settings
	targetVersion, err := s.deps.Store.GetPolicyTemplateVersion(r.Context(), templateID, req.TargetVersion)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "target version not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get target version")
		return
	}

	// Get current template
	current, err := s.deps.Store.GetPolicyTemplate(r.Context(), templateID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "policy template not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get policy template")
		return
	}
	if current.IsBuiltin {
		writeError(w, http.StatusForbidden, builtinTemplateLockedMsg)
		return
	}

	// Update with target version settings and new version number
	rollbackSummary := fmt.Sprintf("Rollback to version %d: %s", req.TargetVersion, changeSummary)
	updated, err := s.deps.Store.UpdatePolicyTemplate(r.Context(), current, targetVersion.Settings, rollbackSummary, adm.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not rollback policy template")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.Email,
		Action: "policy_template.rolled_back",
		Target: current.ID,
		Details: map[string]string{
			"from_version":   fmt.Sprintf("%d", current.Version-1),
			"to_version":     fmt.Sprintf("%d", req.TargetVersion),
			"change_summary": changeSummary,
		},
		At: time.Now().UTC(),
	})

	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleGetClientPolicyAssignment(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	clientID := r.PathValue("clientID")
	// Check scope
	if !adm.IsMSPScope() {
		if !adm.CanAccessTenant(clientID) {
			writeError(w, http.StatusForbidden, "client not in scope")
			return
		}
	}

	a, err := s.deps.Store.GetClientPolicyAssignment(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			// No assignment yet - return empty
			writeJSON(w, http.StatusOK, map[string]any{"assigned": false})
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get client policy assignment")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"assigned": true, "assignment": a})
}

type ClientPolicyAssignmentResponse struct {
	Assignment         ClientPolicyAssignment  `json:"assignment"`
	PolicyApplyCommand *PolicyApplyCommandInfo `json:"policy_apply_command,omitempty"`
}

type PolicyApplyCommandInfo struct {
	CommandID        string `json:"command_id"`
	CanonicalPayload string `json:"canonical_payload"`
	ChallengeB64URL  string `json:"challenge_b64url"`
}

func (s *Server) handleSetClientPolicyAssignment(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}

	clientID := r.PathValue("clientID")
	// Check scope
	if !adm.IsMSPScope() {
		if !adm.CanAccessTenant(clientID) {
			writeError(w, http.StatusForbidden, "client not in scope")
			return
		}
	}

	var req ClientPolicyAssignmentRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.TemplateID == "" {
		writeError(w, http.StatusBadRequest, "template_id is required")
		return
	}
	if req.TemplateVersion < 1 {
		writeError(w, http.StatusBadRequest, "template_version must be >= 1")
		return
	}

	// Verify template exists and is accessible
	_, err := s.deps.Store.GetPolicyTemplate(r.Context(), req.TemplateID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "policy template not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not verify policy template")
		return
	}

	// Get active devices for this client to compute device IDs SHA-256 for step-up binding
	devices, err := s.deps.Store.ListDevices(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list devices")
		return
	}
	activeDeviceIDs := make([]string, 0)
	for _, d := range devices {
		if d.Status == "active" {
			activeDeviceIDs = append(activeDeviceIDs, strings.ToLower(strings.TrimSpace(d.ID)))
		}
	}
	sort.Strings(activeDeviceIDs)
	deviceIDsJSON, _ := json.Marshal(activeDeviceIDs)
	hash := sha256.Sum256(deviceIDsJSON)
	deviceIDsSHA256 := hex.EncodeToString(hash[:])

	// Build canonical step-up target and verify step-up proof before any store write
	target := stepUpPolicyAssignV1{
		ClientID:        strings.TrimSpace(clientID),
		TemplateID:      strings.TrimSpace(req.TemplateID),
		TemplateVersion: req.TemplateVersion,
		DeviceIDsSHA256: deviceIDsSHA256,
	}
	if !s.requireActionStepUp(w, r, StepUpActionPolicyAssign, target, req.StepUp) {
		return
	}

	a, err := s.deps.Store.SetClientPolicyAssignment(r.Context(), clientID, req.TemplateID, req.TemplateVersion, adm.ID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "could not set client policy assignment")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "client.policy_assigned",
		Target:   req.TemplateID,
		Details: map[string]string{
			"template_version": fmt.Sprintf("%d", req.TemplateVersion),
		},
		At: time.Now().UTC(),
	})

	// Create signed policy.apply command for all devices in this client
	env, challengeB64, err := s.createPolicyApplyCommandsForClient(r.Context(), clientID, req.TemplateID, req.TemplateVersion)
	var cmdInfo *PolicyApplyCommandInfo
	if err == nil && env != nil {
		payload, _ := env.CanonicalSigningPayload()
		cmdInfo = &PolicyApplyCommandInfo{
			CommandID:        env.CommandID,
			CanonicalPayload: string(payload),
			ChallengeB64URL:  challengeB64,
		}
		// Store the signed command for signature collection
		reqSigs, polErr := s.applySignaturePolicy(r.Context(), env, signedcmd.DeviceContext{ClientID: clientID})
		if polErr != nil {
			writePolicyError(w, polErr)
			return
		}
		now := time.Now().UTC()
		_, err = s.deps.Store.CreateSignedCommand(r.Context(), SignedCommandRecord{
			CommandID:          env.CommandID,
			ClientID:           clientID,
			Action:             env.Action,
			Targets:            env.Targets,
			Envelope:           *env,
			RequiredSignatures: reqSigs,
			CreatedBy:          adm.ID,
			CreatedAt:          now,
			ExpiresAt:          now.Add(signedcmd.MaxPolicyTTL),
		})
		if err != nil {
			_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
				ClientID: clientID,
				Actor:    "system",
				Action:   "policy.apply.command_failed",
				Details: map[string]string{
					"template_id":      req.TemplateID,
					"template_version": fmt.Sprintf("%d", req.TemplateVersion),
					"error":            err.Error(),
				},
				At: time.Now().UTC(),
			})
			cmdInfo = nil
		} else {
			_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
				ClientID: clientID,
				Actor:    "system",
				Action:   "policy.apply.command_created",
				Target:   env.CommandID,
				Details: map[string]string{
					"command_action":   signedcmd.ActionPolicyApply,
					"template_id":      req.TemplateID,
					"template_version": fmt.Sprintf("%d", req.TemplateVersion),
					"target_count":     fmt.Sprintf("%d", len(env.Targets)),
				},
				At: time.Now().UTC(),
			})
		}
	} else if err != nil {
		_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
			ClientID: clientID,
			Actor:    "system",
			Action:   "policy.apply.command_failed",
			Details: map[string]string{
				"template_id":      req.TemplateID,
				"template_version": fmt.Sprintf("%d", req.TemplateVersion),
				"error":            err.Error(),
			},
			At: time.Now().UTC(),
		})
	}

	resp := ClientPolicyAssignmentResponse{
		Assignment:         a,
		PolicyApplyCommand: cmdInfo,
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGetDevicePolicyOverride(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	clientID := r.PathValue("clientID")
	deviceID := r.PathValue("deviceID")
	// First get the device to check scope
	device, err := s.deps.Store.GetDevice(r.Context(), clientID, deviceID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get device")
		return
	}

	// Check scope
	if !adm.IsMSPScope() {
		if !adm.CanAccessTenant(device.TenantID) {
			writeError(w, http.StatusForbidden, "device not in scope")
			return
		}
	}

	o, err := s.deps.Store.GetDevicePolicyOverride(r.Context(), deviceID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeJSON(w, http.StatusOK, map[string]any{"overridden": false})
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get device policy override")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"overridden": true, "override": o})
}

func (s *Server) handleSetDevicePolicyOverride(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}

	clientID := r.PathValue("clientID")
	deviceID := r.PathValue("deviceID")
	device, err := s.deps.Store.GetDevice(r.Context(), clientID, deviceID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get device")
		return
	}

	// Check scope
	if !adm.IsMSPScope() {
		if !adm.CanAccessTenant(device.TenantID) {
			writeError(w, http.StatusForbidden, "device not in scope")
			return
		}
	}

	var req DevicePolicyOverrideRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.TemplateID == "" {
		writeError(w, http.StatusBadRequest, "template_id is required")
		return
	}
	if req.TemplateVersion < 1 {
		writeError(w, http.StatusBadRequest, "template_version must be >= 1")
		return
	}

	// Verify template exists
	_, err = s.deps.Store.GetPolicyTemplate(r.Context(), req.TemplateID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "policy template not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not verify policy template")
		return
	}

	// Build canonical step-up target and verify step-up proof before any store write
	target := stepUpPolicyOverrideSetV1{
		ClientID:        strings.TrimSpace(device.TenantID),
		DeviceID:        strings.ToLower(strings.TrimSpace(deviceID)),
		TemplateID:      strings.TrimSpace(req.TemplateID),
		TemplateVersion: req.TemplateVersion,
	}
	if !s.requireActionStepUp(w, r, StepUpActionPolicyOverrideSet, target, req.StepUp) {
		return
	}

	type DevicePolicyOverrideResponse struct {
		Override           DevicePolicyOverride    `json:"override"`
		PolicyApplyCommand *PolicyApplyCommandInfo `json:"policy_apply_command,omitempty"`
	}

	o, err := s.deps.Store.SetDevicePolicyOverride(r.Context(), deviceID, req.TemplateID, req.TemplateVersion, adm.ID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "could not set device policy override")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: device.TenantID,
		Actor:    adm.Email,
		Action:   "device.policy_overridden",
		Target:   deviceID,
		Details: map[string]string{
			"template_id":      req.TemplateID,
			"template_version": fmt.Sprintf("%d", req.TemplateVersion),
		},
		At: time.Now().UTC(),
	})

	// Create signed policy.apply command for this device
	env, challengeB64, err := s.createPolicyApplyCommandForDevice(r.Context(), device.TenantID, deviceID, req.TemplateID, req.TemplateVersion)
	var cmdInfo *PolicyApplyCommandInfo
	if err == nil && env != nil {
		payload, _ := env.CanonicalSigningPayload()
		cmdInfo = &PolicyApplyCommandInfo{
			CommandID:        env.CommandID,
			CanonicalPayload: string(payload),
			ChallengeB64URL:  challengeB64,
		}
		// Store the signed command for signature collection
		reqSigs, polErr := s.applySignaturePolicy(r.Context(), env, signedcmd.DeviceContext{ClientID: device.TenantID})
		if polErr != nil {
			writePolicyError(w, polErr)
			return
		}
		now := time.Now().UTC()
		_, err = s.deps.Store.CreateSignedCommand(r.Context(), SignedCommandRecord{
			CommandID:          env.CommandID,
			ClientID:           device.TenantID,
			Action:             env.Action,
			Targets:            env.Targets,
			Envelope:           *env,
			RequiredSignatures: reqSigs,
			CreatedBy:          adm.ID,
			CreatedAt:          now,
			ExpiresAt:          now.Add(signedcmd.MaxPolicyTTL),
		})
		if err != nil {
			_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
				ClientID: device.TenantID,
				Actor:    "system",
				Action:   "policy.apply.command_failed",
				Details: map[string]string{
					"template_id":      req.TemplateID,
					"template_version": fmt.Sprintf("%d", req.TemplateVersion),
					"device_id":        deviceID,
					"error":            err.Error(),
				},
				At: time.Now().UTC(),
			})
			cmdInfo = nil
		} else {
			_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
				ClientID: device.TenantID,
				Actor:    "system",
				Action:   "policy.apply.command_created",
				Target:   env.CommandID,
				Details: map[string]string{
					"command_action":   signedcmd.ActionPolicyApply,
					"template_id":      req.TemplateID,
					"template_version": fmt.Sprintf("%d", req.TemplateVersion),
					"device_id":        deviceID,
				},
				At: time.Now().UTC(),
			})
		}
	} else if err != nil {
		_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
			ClientID: device.TenantID,
			Actor:    "system",
			Action:   "policy.apply.command_failed",
			Details: map[string]string{
				"template_id":      req.TemplateID,
				"template_version": fmt.Sprintf("%d", req.TemplateVersion),
				"device_id":        deviceID,
				"error":            err.Error(),
			},
			At: time.Now().UTC(),
		})
	}

	resp := DevicePolicyOverrideResponse{
		Override:           o,
		PolicyApplyCommand: cmdInfo,
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDeleteDevicePolicyOverride(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}

	clientID := r.PathValue("clientID")
	deviceID := r.PathValue("deviceID")
	device, err := s.deps.Store.GetDevice(r.Context(), clientID, deviceID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not get device")
		return
	}

	// Check scope
	if !adm.IsMSPScope() {
		if !adm.CanAccessTenant(device.TenantID) {
			writeError(w, http.StatusForbidden, "device not in scope")
			return
		}
	}

	// Build canonical step-up target and verify step-up proof before any store write
	var req DevicePolicyOverrideRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	target := stepUpPolicyOverrideDeleteV1{
		ClientID: strings.TrimSpace(device.TenantID),
		DeviceID: strings.ToLower(strings.TrimSpace(deviceID)),
	}
	if !s.requireActionStepUp(w, r, StepUpActionPolicyOverrideDelete, target, req.StepUp) {
		return
	}

	err = s.deps.Store.DeleteDevicePolicyOverride(r.Context(), deviceID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "no override to remove")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not remove device policy override")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: device.TenantID,
		Actor:    adm.Email,
		Action:   "device.policy_override_removed",
		Target:   deviceID,
		At:       time.Now().UTC(),
	})

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func parseInt64(s string) (int64, error) {
	var v int64
	_, err := fmt.Sscanf(s, "%d", &v)
	return v, err
}

// createPolicyApplyCommandsForClient creates a signed policy.apply command envelope
// for all active devices in a client. Returns the envelope and signing challenge
// for the caller to obtain a signature (e.g., via console passkey flow).
func (s *Server) createPolicyApplyCommandsForClient(ctx context.Context, clientID, templateID string, templateVersion int64) (*signedcmd.Envelope, string, error) {
	// Get the template version with settings
	version, err := s.deps.Store.GetPolicyTemplateVersion(ctx, templateID, templateVersion)
	if err != nil {
		return nil, "", err
	}

	// Get all devices for this client
	devices, err := s.deps.Store.ListDevices(ctx, clientID)
	if err != nil {
		return nil, "", err
	}

	// Filter to active devices only
	var targets []string
	for _, d := range devices {
		if d.Status == "active" {
			targets = append(targets, d.ID)
		}
	}
	if len(targets) == 0 {
		return nil, "", fmt.Errorf("no active devices in client")
	}
	sort.Strings(targets)

	// Create signed command envelope
	now := time.Now().UTC()
	cmdID, err := newRandomUUIDv4()
	if err != nil {
		return nil, "", err
	}
	nonce, err := newRandomNonceHex()
	if err != nil {
		return nil, "", err
	}

	policyParams := settings.PolicyApplyParams{
		TemplateID:      templateID,
		TemplateVersion: templateVersion,
		Policy:          version.Settings,
	}
	paramsJSON, _ := json.Marshal(policyParams)

	env := signedcmd.Envelope{
		V:              signedcmd.EnvelopeVersion,
		CommandID:      cmdID,
		InstallationID: s.InstallationUUID(),
		ClientID:       clientID,
		Targets:        targets,
		Action:         signedcmd.ActionPolicyApply,
		Params:         paramsJSON,
		IssuedAt:       now.Format(time.RFC3339),
		NotBefore:      now.Format(time.RFC3339),
		ExpiresAt:      now.Add(signedcmd.MaxPolicyTTL).Format(time.RFC3339),
		Nonce:          nonce,
		// #nosec G115 -- templateVersion is a positive version number, safe to convert to uint64.
		PolicyVersion: uint64(templateVersion),
	}

	// Return envelope and challenge for signing
	challenge, err := env.SigningChallenge()
	if err != nil {
		return nil, "", err
	}
	challengeB64 := base64.RawURLEncoding.EncodeToString(challenge[:])

	return &env, challengeB64, nil
}

// createPolicyApplyCommandForDevice creates a signed policy.apply command envelope
// for a single device. Returns the envelope and signing challenge for the caller
// to obtain a signature (e.g., via console passkey flow).
func (s *Server) createPolicyApplyCommandForDevice(ctx context.Context, clientID, deviceID, templateID string, templateVersion int64) (*signedcmd.Envelope, string, error) {
	version, err := s.deps.Store.GetPolicyTemplateVersion(ctx, templateID, templateVersion)
	if err != nil {
		return nil, "", err
	}

	now := time.Now().UTC()
	cmdID, err := newRandomUUIDv4()
	if err != nil {
		return nil, "", err
	}
	nonce, err := newRandomNonceHex()
	if err != nil {
		return nil, "", err
	}

	policyParams := settings.PolicyApplyParams{
		TemplateID:      templateID,
		TemplateVersion: templateVersion,
		Policy:          version.Settings,
	}
	paramsJSON, _ := json.Marshal(policyParams)

	env := signedcmd.Envelope{
		V:              signedcmd.EnvelopeVersion,
		CommandID:      cmdID,
		InstallationID: s.InstallationUUID(),
		ClientID:       clientID,
		Targets:        []string{deviceID},
		Action:         signedcmd.ActionPolicyApply,
		Params:         paramsJSON,
		IssuedAt:       now.Format(time.RFC3339),
		NotBefore:      now.Format(time.RFC3339),
		ExpiresAt:      now.Add(signedcmd.MaxPolicyTTL).Format(time.RFC3339),
		Nonce:          nonce,
		// #nosec G115 -- templateVersion is a positive version number, safe to convert to uint64.
		PolicyVersion: uint64(templateVersion),
	}

	challenge, err := env.SigningChallenge()
	if err != nil {
		return nil, "", err
	}
	challengeB64 := base64.RawURLEncoding.EncodeToString(challenge[:])

	return &env, challengeB64, nil
}
