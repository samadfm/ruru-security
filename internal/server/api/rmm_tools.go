// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// RMM remote background tools (B-100/B-101). All actions arrive at the agent as
// signed commands; the server never runs anything on a device on its own.
// Read-only tools (list, read, browse) need no step-up. Destructive tools
// (process.kill, service.restart) require a fresh passkey step-up.

// --- Request types ---

type rmmProcessListRequest struct {
	Targets           []string                `json:"targets"`
	ProcessNameFilter string                  `json:"process_name_filter,omitempty"`
	TTLSeconds        int                     `json:"ttl_seconds,omitempty"`
	StepUp            *auth.ActionStepUpProof `json:"stepup,omitempty"`
}

type rmmProcessKillRequest struct {
	Targets     []string                `json:"targets"`
	ProcessName string                  `json:"process_name"`
	TTLSeconds  int                     `json:"ttl_seconds,omitempty"`
	StepUp      *auth.ActionStepUpProof `json:"stepup,omitempty"`
}

type rmmServiceListRequest struct {
	Targets           []string                `json:"targets"`
	ServiceNameFilter string                  `json:"service_name_filter,omitempty"`
	TTLSeconds        int                     `json:"ttl_seconds,omitempty"`
	StepUp            *auth.ActionStepUpProof `json:"stepup,omitempty"`
}

type rmmServiceRestartRequest struct {
	Targets     []string                `json:"targets"`
	ServiceName string                  `json:"service_name"`
	TTLSeconds  int                     `json:"ttl_seconds,omitempty"`
	StepUp      *auth.ActionStepUpProof `json:"stepup,omitempty"`
}

type rmmEventLogReadRequest struct {
	Targets    []string                `json:"targets"`
	LogName    string                  `json:"log_name"`
	MaxEntries int                     `json:"max_entries,omitempty"`
	TTLSeconds int                     `json:"ttl_seconds,omitempty"`
	StepUp     *auth.ActionStepUpProof `json:"stepup,omitempty"`
}

type rmmFileBrowseRequest struct {
	Targets    []string                `json:"targets"`
	Path       string                  `json:"path"`
	TTLSeconds int                     `json:"ttl_seconds,omitempty"`
	StepUp     *auth.ActionStepUpProof `json:"stepup,omitempty"`
}

// --- Validation helpers ---

func validateRMMTargets(targets []string) ([]string, error) {
	if len(targets) == 0 || len(targets) > 1000 {
		return nil, errors.New("targets count must be between 1 and 1000")
	}
	return normalizeStepUpTargets(targets)
}

func verifyRMMTargets(ctx context.Context, s *Server, clientID string, targets []string) error {
	for _, deviceID := range targets {
		_, err := s.deps.Store.GetDevice(ctx, clientID, deviceID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return fmt.Errorf("device %s not found in this client", deviceID)
			}
			return errors.New("could not verify target devices")
		}
	}
	return nil
}

func rmmCommandDetails(action string, targetCount int, extra map[string]string) map[string]string {
	details := map[string]string{
		"command_action":      action,
		"target_count":        fmt.Sprintf("%d", targetCount),
		"required_signatures": fmt.Sprintf("%d", 1),
	}
	for k, v := range extra {
		details[k] = v
	}
	return details
}

// --- createSignedRMMAutoCommand builds and stores a signed command for an RMM
// tool action, then audits the creation. Caller has already validated targets,
// permissions, and (for destructive actions) the step-up proof. ---
func (s *Server) createRMMCommand(w http.ResponseWriter, r *http.Request, adm *auth.Admin, clientID string, action string, targets []string, params map[string]any, ttl time.Duration, details map[string]string) {
	ctx := r.Context()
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

	paramsJSON, err := json.Marshal(params)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not encode command params")
		return
	}

	env := signedcmd.Envelope{
		V:              signedcmd.EnvelopeVersion,
		CommandID:      cmdID,
		InstallationID: s.InstallationUUID(),
		ClientID:       clientID,
		Targets:        targets,
		Action:         action,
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

	rec, err := s.deps.Store.CreateSignedCommand(ctx, SignedCommandRecord{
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
	_ = s.deps.Store.AppendAudit(ctx, AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "command.created",
		Target:   cmdID,
		Details:  rmmCommandDetails(action, len(targets), details),
		At:       now,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"command":           rec,
		"canonical_payload": string(jcs),
		"challenge_b64url":  base64.RawURLEncoding.EncodeToString(challenge[:]),
	})
}

// --- Handlers ---

// handleListProcesses creates a process.list signed command for the target
// devices. Read-only: no passkey step-up required.
func (s *Server) handleListProcesses(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var req rmmProcessListRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	targets, err := validateRMMTargets(req.Targets)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := verifyRMMTargets(r.Context(), s, clientID, targets); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	params := map[string]any{}
	if req.ProcessNameFilter != "" {
		params["process_name_filter"] = req.ProcessNameFilter
	}
	ttl := 10 * time.Minute
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	if ttl > signedcmd.MaxActionTTL {
		ttl = signedcmd.MaxActionTTL
	}
	details := map[string]string{}
	if req.ProcessNameFilter != "" {
		details["process_name_filter"] = req.ProcessNameFilter
	}
	s.createRMMCommand(w, r, adm, clientID, signedcmd.ActionProcessList, targets, params, ttl, details)
}

// handleKillProcess creates a process.kill signed command. Requires passkey
// step-up: stopping a process weakens device protection.
func (s *Server) handleKillProcess(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var req rmmProcessKillRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	targets, err := validateRMMTargets(req.Targets)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := verifyRMMTargets(r.Context(), s, clientID, targets); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	processName := strings.TrimSpace(req.ProcessName)
	if processName == "" || len(processName) > 200 {
		writeError(w, http.StatusBadRequest, "process_name is required (max 200 characters)")
		return
	}
	target := stepUpProcessKillV1{
		ClientID:    clientID,
		ProcessName: processName,
		TargetCount: len(targets),
		TargetIDs:   targets,
	}
	if !s.requireActionStepUp(w, r, StepUpActionProcessKill, target, req.StepUp) {
		return
	}
	params := map[string]any{"process_name": processName}
	ttl := 10 * time.Minute
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	if ttl > signedcmd.MaxActionTTL {
		ttl = signedcmd.MaxActionTTL
	}
	s.createRMMCommand(w, r, adm, clientID, signedcmd.ActionProcessKill, targets, params, ttl, map[string]string{"process_name": processName})
}

// handleListServices creates a service.list signed command. Read-only: no step-up.
func (s *Server) handleListServices(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var req rmmServiceListRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	targets, err := validateRMMTargets(req.Targets)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := verifyRMMTargets(r.Context(), s, clientID, targets); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	params := map[string]any{}
	if req.ServiceNameFilter != "" {
		params["service_name_filter"] = req.ServiceNameFilter
	}
	ttl := 10 * time.Minute
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	if ttl > signedcmd.MaxActionTTL {
		ttl = signedcmd.MaxActionTTL
	}
	details := map[string]string{}
	if req.ServiceNameFilter != "" {
		details["service_name_filter"] = req.ServiceNameFilter
	}
	s.createRMMCommand(w, r, adm, clientID, signedcmd.ActionServiceList, targets, params, ttl, details)
}

// handleRestartService creates a service.restart signed command. Requires passkey
// step-up: restarting a service can interrupt device protection.
func (s *Server) handleRestartService(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var req rmmServiceRestartRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	targets, err := validateRMMTargets(req.Targets)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := verifyRMMTargets(r.Context(), s, clientID, targets); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	serviceName := strings.TrimSpace(req.ServiceName)
	if serviceName == "" || len(serviceName) > 200 {
		writeError(w, http.StatusBadRequest, "service_name is required (max 200 characters)")
		return
	}
	target := stepUpServiceRestartV1{
		ClientID:    clientID,
		ServiceName: serviceName,
		TargetCount: len(targets),
		TargetIDs:   targets,
	}
	if !s.requireActionStepUp(w, r, StepUpActionServiceRestart, target, req.StepUp) {
		return
	}
	params := map[string]any{"service_name": serviceName}
	ttl := 10 * time.Minute
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	if ttl > signedcmd.MaxActionTTL {
		ttl = signedcmd.MaxActionTTL
	}
	s.createRMMCommand(w, r, adm, clientID, signedcmd.ActionServiceRestart, targets, params, ttl, map[string]string{"service_name": serviceName})
}

// handleReadEventLog creates an eventlog.read signed command. Read-only: no step-up.
func (s *Server) handleReadEventLog(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var req rmmEventLogReadRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	targets, err := validateRMMTargets(req.Targets)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := verifyRMMTargets(r.Context(), s, clientID, targets); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	logName := strings.TrimSpace(req.LogName)
	if logName == "" || len(logName) > 128 {
		writeError(w, http.StatusBadRequest, "log_name is required (max 128 characters)")
		return
	}
	maxEntries := req.MaxEntries
	if maxEntries < 1 || maxEntries > 1000 {
		writeError(w, http.StatusBadRequest, "max_entries must be between 1 and 1000")
		return
	}
	params := map[string]any{"log_name": logName, "max_entries": maxEntries}
	ttl := 10 * time.Minute
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	if ttl > signedcmd.MaxActionTTL {
		ttl = signedcmd.MaxActionTTL
	}
	s.createRMMCommand(w, r, adm, clientID, signedcmd.ActionEventLogRead, targets, params, ttl, map[string]string{"log_name": logName})
}

// handleBrowseFiles creates a file.browse signed command. Read-only: no step-up.
// The path is validated by the agent; the server only forwards it inside a
// signed command the agent verifies.
func (s *Server) handleBrowseFiles(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var req rmmFileBrowseRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	targets, err := validateRMMTargets(req.Targets)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := verifyRMMTargets(r.Context(), s, clientID, targets); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	path := strings.TrimSpace(req.Path)
	if path == "" || len(path) > 4096 {
		writeError(w, http.StatusBadRequest, "path is required (max 4096 characters)")
		return
	}
	params := map[string]any{"path": path}
	ttl := 10 * time.Minute
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	if ttl > signedcmd.MaxActionTTL {
		ttl = signedcmd.MaxActionTTL
	}
	s.createRMMCommand(w, r, adm, clientID, signedcmd.ActionFileBrowse, targets, params, ttl, map[string]string{"path": path})
}

// handleListRMMResults returns command results for RMM tool actions on one
// device. RLS on command_results keeps reads inside the caller's tenant.
func (s *Server) handleListRMMResults(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	deviceID := strings.TrimSpace(r.PathValue("deviceID"))
	if clientID == "" || deviceID == "" {
		writeError(w, http.StatusBadRequest, "client and device are required")
		return
	}
	if !adm.IsMSPScope() && !adm.CanAccessTenant(clientID) {
		writeError(w, http.StatusForbidden, "access denied")
		return
	}
	items, err := s.deps.Store.ListRMMCommandResults(r.Context(), clientID, deviceID, parseLimit(r.URL.Query().Get("limit"), 50, 100))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list RMM command results")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": items})
}
