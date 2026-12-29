// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

const (
	// homePortalRateLimit bounds mutating Home portal device actions per signed-in
	// Home customer tenant so a single family cannot flood the step-up and command
	// creation path.
	homePortalRateLimit       = 10
	homePortalRateLimitWindow = time.Minute
)

// homePortalRateLimiter is a simple in-memory rate limiter for Home portal
// mutating endpoints, keyed by the signed-in Home customer's tenant ID.
type homePortalRateLimiter struct {
	mu      sync.Mutex
	counts  map[string]int
	resets  map[string]time.Time
	window  time.Duration
	maxReqs int
}

func newHomePortalRateLimiter() *homePortalRateLimiter {
	return &homePortalRateLimiter{
		counts:  make(map[string]int),
		resets:  make(map[string]time.Time),
		window:  homePortalRateLimitWindow,
		maxReqs: homePortalRateLimit,
	}
}

func (rl *homePortalRateLimiter) Allow(tenantID string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	resetTime, ok := rl.resets[tenantID]
	if !ok || now.After(resetTime) {
		rl.counts[tenantID] = 1
		rl.resets[tenantID] = now.Add(rl.window)
		return true
	}
	if rl.counts[tenantID] >= rl.maxReqs {
		return false
	}
	rl.counts[tenantID]++
	return true
}

// homePortalRateLimiter is created once per server and shared across requests.
// It is wired in NewServer (below) so every Home portal mutating endpoint is
// rate limited per Home customer tenant.
var homePortalLimiter = newHomePortalRateLimiter()

// withHomePortalRateLimit returns middleware that rate limits Home portal
// mutating endpoints per signed-in Home customer tenant.
func (s *Server) withHomePortalRateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, tenantID, ok := auth.HomeCustomerPrincipalFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if !homePortalLimiter.Allow(tenantID) {
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded (10 requests/minute)")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// homePortalStepUpBeginRequest is the body of POST /api/v1/home/portal/stepup/begin.
type homePortalStepUpBeginRequest struct {
	ActionType string          `json:"action_type"`
	Payload    json.RawMessage `json:"payload"`
}

// homePortalStepUpBegin starts a passkey step-up for a Home customer device
// action. It binds the challenge to the signed-in Home customer's tenant and
// session so the same assertion cannot be reused by another family.
func (s *Server) handleHomePortalStepUpBegin(w http.ResponseWriter, r *http.Request) {
	sess, tenantID, ok := auth.HomeCustomerPrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var req homePortalStepUpBeginRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if strings.TrimSpace(req.ActionType) == "" {
		writeError(w, http.StatusBadRequest, "action_type is required")
		return
	}
	// A Home session may only start Home actions, and only for its own tenant.
	if req.ActionType != StepUpActionHomeWindowsUpdateInstall && req.ActionType != StepUpActionHomeSoftwareUninstall {
		writeError(w, http.StatusBadRequest, "invalid step-up action or target payload")
		return
	}
	var tenantProbe struct {
		TenantID string `json:"tenant_id"`
	}
	if err := json.Unmarshal(req.Payload, &tenantProbe); err != nil || strings.TrimSpace(tenantProbe.TenantID) != tenantID {
		writeError(w, http.StatusBadRequest, "invalid step-up action or target payload")
		return
	}
	target, err := buildServerStepUpTarget(req.ActionType, req.Payload)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid step-up action or target payload")
		return
	}
	id, ch, _, err := s.deps.Auth.BeginActionStepUpTarget(r.Context(), tenantID, sess.ID, req.ActionType, 1, target)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"stepup_id": id,
		"challenge": base64.RawURLEncoding.EncodeToString(ch),
	})
}

// requireHomeCustomerActionStepUp verifies a passkey step-up proof for a Home
// customer device action. The HomeCustomerAuth is looked up from the
// session's tenant so the assertion is verified against the right family's
// passkey.
func (s *Server) requireHomeCustomerActionStepUp(w http.ResponseWriter, r *http.Request, actionType string, target any, proof *auth.ActionStepUpProof) bool {
	sess, tenantID, ok := auth.HomeCustomerPrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return false
	}
	if proof == nil || strings.TrimSpace(proof.StepUpID) == "" {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":       "step_up_required",
			"code":        "step_up_required",
			"action_type": actionType,
		})
		return false
	}
	homeAuth, err := s.deps.Store.GetHomeCustomerAuth(r.Context(), tenantID)
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":       "step_up_verification_failed",
			"code":        "step_up_failed",
			"action_type": actionType,
		})
		return false
	}
	if err := s.deps.Auth.VerifyHomeCustomerActionStepUp(r.Context(), proof.StepUpID, tenantID, sess.ID, actionType, 1, target, proof.Assertion, homeAuth.Passkeys, homeAuth.Email); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":       "step_up_verification_failed",
			"code":        "step_up_failed",
			"action_type": actionType,
		})
		return false
	}
	return true
}

// homePortalUpdateWindowsRequest is the body of POST
// /api/v1/home/portal/devices/{deviceID}/update-windows.
type homePortalUpdateWindowsRequest struct {
	KB           string                  `json:"kb"`
	Title        string                  `json:"title,omitempty"`
	Severity     string                  `json:"severity,omitempty"`
	RebootPolicy string                  `json:"reboot_policy,omitempty"`
	TTLSeconds   int                     `json:"ttl_seconds,omitempty"`
	StepUp       *auth.ActionStepUpProof `json:"stepup,omitempty"`
}

// handleHomePortalUpdateWindows creates a windows_update.install signed command
// for a single device owned by the signed-in Home customer.
func (s *Server) handleHomePortalUpdateWindows(w http.ResponseWriter, r *http.Request) {
	_, tenantID, ok := auth.HomeCustomerPrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	deviceID := strings.TrimSpace(r.PathValue("deviceID"))
	if deviceID == "" {
		writeError(w, http.StatusBadRequest, "device ID is required")
		return
	}
	var req homePortalUpdateWindowsRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	kb := strings.TrimSpace(strings.ToUpper(req.KB))
	if kb == "" || !isValidKBFormat(kb) {
		writeError(w, http.StatusBadRequest, "kb is required and must match format KB followed by digits only (e.g., KB5048685)")
		return
	}
	title := strings.TrimSpace(req.Title)
	if len(title) > 512 {
		writeError(w, http.StatusBadRequest, "title exceeds 512 characters")
		return
	}
	severity := strings.TrimSpace(req.Severity)
	if len(severity) > 64 {
		writeError(w, http.StatusBadRequest, "severity exceeds 64 characters")
		return
	}
	rebootPolicy := strings.TrimSpace(strings.ToLower(req.RebootPolicy))
	if rebootPolicy == "" {
		rebootPolicy = "if_required"
	}
	if rebootPolicy != "never" && rebootPolicy != "if_required" && rebootPolicy != "always" {
		writeError(w, http.StatusBadRequest, "reboot_policy must be never, if_required, or always")
		return
	}
	// The device must belong to the signed-in Home customer's tenant. The store
	// filters by tenant_id so a family can never target another family's device.
	if _, err := s.deps.Store.GetDevice(r.Context(), tenantID, deviceID); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "device not found in this account")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not verify target device")
		return
	}
	// Step-up required for windows_update.install (runs code on the device).
	target := stepUpHomeWindowsUpdateInstallV1{
		TenantID:    tenantID,
		DeviceID:    deviceID,
		KB:          kb,
		TargetCount: 1,
		TargetIDs:   []string{deviceID},
	}
	if !s.requireHomeCustomerActionStepUp(w, r, StepUpActionHomeWindowsUpdateInstall, target, req.StepUp) {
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

	params := map[string]any{
		"kb":            kb,
		"title":         title,
		"severity":      severity,
		"reboot_policy": rebootPolicy,
	}
	paramsJSON, _ := json.Marshal(params)

	env := signedcmd.Envelope{
		V:              signedcmd.EnvelopeVersion,
		CommandID:      cmdID,
		InstallationID: s.InstallationUUID(),
		ClientID:       tenantID,
		Targets:        []string{deviceID},
		Action:         signedcmd.ActionWindowsUpdateInstall,
		Params:         paramsJSON,
		IssuedAt:       now.Format(time.RFC3339),
		NotBefore:      now.Format(time.RFC3339),
		ExpiresAt:      now.Add(ttl).Format(time.RFC3339),
		Nonce:          nonce,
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
	reqSigs := signedcmd.RequiredSignatures(env, signedcmd.DeviceContext{ClientID: tenantID})

	_, adm, _ := auth.PrincipalFromContext(r.Context())
	actor := ""
	createdBy := ""
	if adm != nil {
		actor = adm.Email
		createdBy = adm.ID
	}
	rec, err := s.deps.Store.CreateSignedCommand(r.Context(), SignedCommandRecord{
		CommandID:          cmdID,
		ClientID:           tenantID,
		Action:             env.Action,
		Targets:            []string{deviceID},
		Envelope:           env,
		RequiredSignatures: reqSigs,
		CreatedBy:          createdBy,
		CreatedAt:          now,
		ExpiresAt:          now.Add(ttl),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create signed command")
		return
	}
	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: tenantID,
		Actor:    actor,
		Action:   "command.created",
		Target:   cmdID,
		Details: map[string]string{
			"command_action":      env.Action,
			"target_count":        fmt.Sprintf("%d", len(env.Targets)),
			"required_signatures": fmt.Sprintf("%d", reqSigs),
			"kb":                  kb,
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

// homePortalRemoveAppRequest is the body of POST
// /api/v1/home/portal/devices/{deviceID}/remove-app.
type homePortalRemoveAppRequest struct {
	PackageID       string                  `json:"package_id"`
	Version         string                  `json:"version"`
	UninstallString string                  `json:"uninstall_string"`
	TTLSeconds      int                     `json:"ttl_seconds,omitempty"`
	StepUp          *auth.ActionStepUpProof `json:"stepup,omitempty"`
}

// handleHomePortalRemoveApp creates a software.uninstall signed command for a
// single device owned by the signed-in Home customer. The uninstall command is
// always derived from package_id and version; the caller may not supply a free
// text uninstall string.
func (s *Server) handleHomePortalRemoveApp(w http.ResponseWriter, r *http.Request) {
	_, tenantID, ok := auth.HomeCustomerPrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	deviceID := strings.TrimSpace(r.PathValue("deviceID"))
	if deviceID == "" {
		writeError(w, http.StatusBadRequest, "device ID is required")
		return
	}
	var req homePortalRemoveAppRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.PackageID = strings.TrimSpace(req.PackageID)
	req.Version = strings.TrimSpace(req.Version)
	req.UninstallString = strings.TrimSpace(req.UninstallString)
	if req.PackageID == "" || req.Version == "" {
		writeError(w, http.StatusBadRequest, "package_id and version are required")
		return
	}
	if !softwarePackageIDPattern.MatchString(req.PackageID) || !softwareVersionPattern.MatchString(req.Version) {
		writeError(w, http.StatusBadRequest, "package_id or version has an invalid format")
		return
	}
	// The uninstall command is always built here. A caller supplied string is
	// accepted only if it is identical, so it can never differ from what was
	// approved.
	derived := softwareUninstallString(req.PackageID, req.Version)
	if req.UninstallString != "" && req.UninstallString != derived {
		writeError(w, http.StatusBadRequest, "uninstall_string does not match the approved command")
		return
	}
	req.UninstallString = derived

	// The device must belong to the signed-in Home customer's tenant.
	if _, err := s.deps.Store.GetDevice(r.Context(), tenantID, deviceID); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "device not found in this account")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not verify target device")
		return
	}
	// Step-up required for software.uninstall (modifies device state).
	target := stepUpHomeSoftwareUninstallV1{
		TenantID:    tenantID,
		DeviceID:    deviceID,
		PackageID:   req.PackageID,
		Version:     req.Version,
		TargetCount: 1,
		TargetIDs:   []string{deviceID},
	}
	if !s.requireHomeCustomerActionStepUp(w, r, StepUpActionHomeSoftwareUninstall, target, req.StepUp) {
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
		"version":          req.Version,
		"uninstall_string": req.UninstallString,
	}
	paramsJSON, _ := json.Marshal(params)

	env := signedcmd.Envelope{
		V:              signedcmd.EnvelopeVersion,
		CommandID:      cmdID,
		InstallationID: s.InstallationUUID(),
		ClientID:       tenantID,
		Targets:        []string{deviceID},
		Action:         signedcmd.ActionSoftwareUninstall,
		Params:         paramsJSON,
		IssuedAt:       now.Format(time.RFC3339),
		NotBefore:      now.Format(time.RFC3339),
		ExpiresAt:      now.Add(ttl).Format(time.RFC3339),
		Nonce:          nonce,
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
	reqSigs := signedcmd.RequiredSignatures(env, signedcmd.DeviceContext{ClientID: tenantID})

	_, adm, _ := auth.PrincipalFromContext(r.Context())
	actor := ""
	createdBy := ""
	if adm != nil {
		actor = adm.Email
		createdBy = adm.ID
	}
	rec, err := s.deps.Store.CreateSignedCommand(r.Context(), SignedCommandRecord{
		CommandID:          cmdID,
		ClientID:           tenantID,
		Action:             env.Action,
		Targets:            []string{deviceID},
		Envelope:           env,
		RequiredSignatures: reqSigs,
		CreatedBy:          createdBy,
		CreatedAt:          now,
		ExpiresAt:          now.Add(ttl),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create signed command")
		return
	}
	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: tenantID,
		Actor:    actor,
		Action:   "command.created",
		Target:   cmdID,
		Details: map[string]string{
			"command_action":      env.Action,
			"target_count":        fmt.Sprintf("%d", len(env.Targets)),
			"required_signatures": fmt.Sprintf("%d", reqSigs),
			"package_id":          req.PackageID,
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
