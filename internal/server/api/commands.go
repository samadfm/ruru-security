// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// InstallationUUID returns a stable UUID v4-formatted identifier for this
// installation derived from the pinned installation CA SPKI hash (or a fixed
// test fallback when CA is nil in unit tests).
func (s *Server) InstallationUUID() string {
	if s.deps.CA == nil || s.deps.CA.Cert == nil {
		return "22222222-2222-4222-8222-222222222222"
	}
	pin := s.deps.CA.Pin()
	var b [16]byte
	copy(b[:], pin[:16])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func newRandomUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func newRandomNonceHex() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// isActionAllowedByFeatureFlags checks if the given action is allowed based on
// the current feature flags. Returns false if the action requires a feature flag
// that is disabled.
func isActionAllowedByFeatureFlags(action string, flags FeatureFlags, params json.RawMessage) bool {
	switch action {
	case signedcmd.ActionSoftwareInstall, signedcmd.ActionSoftwareUninstall, signedcmd.ActionSoftwareUpgrade:
		return flags.SoftwareInstall
	case signedcmd.ActionShadowCopyRestore:
		return flags.RansomwareRestore
	case signedcmd.ActionPolicyApply:
		// Only require ApplicationControl flag when app_control.managed is true
		var p struct {
			AppControl struct {
				Managed bool `json:"managed"`
			} `json:"app_control"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		if p.AppControl.Managed {
			return flags.ApplicationControl
		}
		return true
	default:
		// Actions not tied to a feature flag are always allowed
		return true
	}
}

func (s *Server) handleGetCommandTrust(w http.ResponseWriter, r *http.Request) {
	roots, err := s.deps.Store.ListRootAuthenticators(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list root authenticators")
		return
	}
	dels, err := s.deps.Store.ListCommandDelegations(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list command delegations")
		return
	}
	latestCRL, err := s.deps.Store.GetLatestCommandCRL(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load revocation list")
		return
	}
	var crlVer uint64
	if latestCRL != nil {
		crlVer = latestCRL.CRLVersion
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"installation_id":     s.InstallationUUID(),
		"root_authenticators": roots,
		"delegations":         dels,
		"allowed_origins":     s.effectiveAllowedOrigins(),
		"crl_version":         crlVer,
	})
}

func (s *Server) handleRegisterRootAuthenticator(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only the owner can register root authenticators")
		return
	}
	var body struct {
		signedcmd.RootAuthenticator
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req := body.RootAuthenticator
	req.KeyID = strings.TrimSpace(req.KeyID)
	if req.KeyID == "" {
		writeError(w, http.StatusBadRequest, "key_id is required")
		return
	}
	_, alg, err := signedcmd.ParseSPKIPublicKey(req.PublicKeySPKI)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Algorithm = alg
	// Pinning a new root changes who can approve commands on every device, so a fresh
	// passkey approval bound to this exact key is required.
	if !s.requireActionStepUp(w, r, StepUpActionRootRegister, stepUpRootRegisterV1{KeyID: req.KeyID, PublicKeySPKI: strings.TrimSpace(req.PublicKeySPKI)}, body.StepUp) {
		return
	}
	// A root key always belongs to the admin who registers it, so the admin count
	// that drives the signature policy cannot be shaped by a caller supplied id.
	req.AdminID = adm.ID
	if err := s.deps.Store.RegisterRootAuthenticator(r.Context(), req); err != nil {
		if errors.Is(err, ErrInvalidTransition) {
			writeError(w, http.StatusConflict, "this key id is already registered with a different key")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not save root authenticator")
		return
	}
	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.ID,
		Action: "command.root_register",
		Target: req.KeyID,
		Details: map[string]string{
			"algorithm": req.Algorithm,
			"admin_id":  req.AdminID,
		},
		At: time.Now().UTC(),
	})
	writeJSON(w, http.StatusCreated, req)
}

func (s *Server) handleSaveCommandDelegation(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only the owner can save command delegations")
		return
	}
	var rec signedcmd.DelegationRecord
	if err := decodeJSONStrict(r, &rec); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	roots, err := s.deps.Store.ListRootAuthenticators(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load root authenticators")
		return
	}
	trust := signedcmd.TrustStore{
		InstallationID: s.InstallationUUID(),
		Roots:          roots,
		WebAuthn:       signedcmd.WebAuthnPolicy{AllowedOrigins: s.effectiveAllowedOrigins()},
	}
	if _, _, err := signedcmd.VerifyDelegation(rec, trust, time.Now().UTC(), 0); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.deps.Store.SaveCommandDelegation(r.Context(), rec); err != nil {
		writeError(w, http.StatusInternalServerError, "could not save delegation")
		return
	}
	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.ID,
		Action: "command.delegation_save",
		Target: rec.DelegationID,
		Details: map[string]string{
			"admin_id": rec.AdminID,
			"key_id":   rec.KeyID,
		},
		At: time.Now().UTC(),
	})
	writeJSON(w, http.StatusCreated, rec)
}

func (s *Server) handlePublishCommandCRL(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only the owner can publish a revocation list")
		return
	}
	var crl signedcmd.RevocationList
	if err := decodeJSONStrict(r, &crl); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	roots, err := s.deps.Store.ListRootAuthenticators(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load root authenticators")
		return
	}
	var prevVer uint64
	if latest, _ := s.deps.Store.GetLatestCommandCRL(r.Context()); latest != nil {
		prevVer = latest.CRLVersion
	}
	trust := signedcmd.TrustStore{
		InstallationID: s.InstallationUUID(),
		Roots:          roots,
		WebAuthn:       signedcmd.WebAuthnPolicy{AllowedOrigins: s.effectiveAllowedOrigins()},
	}
	if _, err := signedcmd.VerifyRevocationList(crl, trust, prevVer, 0); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rec, err := s.deps.Store.PublishCommandCRL(r.Context(), crl, time.Now().UTC())
	if err != nil {
		if errors.Is(err, ErrInvalidTransition) {
			writeError(w, http.StatusConflict, "crl_version must be strictly greater than current version")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not publish revocation list")
		return
	}
	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.Email,
		Action: "command.crl_publish",
		Target: strconv.FormatUint(rec.CRLVersion, 10),
		At:     time.Now().UTC(),
	})
	writeJSON(w, http.StatusCreated, rec)
}

func (s *Server) handleListSignedCommands(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	items, err := s.deps.Store.ListSignedCommands(r.Context(), clientID, 50)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list signed commands")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"commands": commandsWithChallenge(items)})
}

// commandsWithChallenge adds the signing challenge to commands that still wait for
// signatures, so a second admin can sign from the list without recreating the command.
func commandsWithChallenge(items []SignedCommandRecord) []map[string]any {
	out := make([]map[string]any, 0, len(items))
	for _, rec := range items {
		raw, err := json.Marshal(rec)
		if err != nil {
			continue
		}
		entry := map[string]any{}
		if json.Unmarshal(raw, &entry) != nil {
			continue
		}
		if rec.Status == CommandStatusPendingSignatures {
			if ch, cErr := rec.Envelope.SigningChallenge(); cErr == nil {
				entry["challenge_b64url"] = base64.RawURLEncoding.EncodeToString(ch[:])
			}
		}
		out = append(out, entry)
	}
	return out
}

// dedicatedEndpointActions are created only through their own endpoints.
var dedicatedEndpointActions = map[string]bool{
	signedcmd.ActionScriptRun:            true,
	signedcmd.ActionSoftwareInstall:      true,
	signedcmd.ActionSoftwareUninstall:    true,
	signedcmd.ActionSoftwareUpgrade:      true,
	signedcmd.ActionWindowsUpdateInstall: true,
	signedcmd.ActionPolicyApply:          true,
	signedcmd.ActionProcessKill:          true,
	signedcmd.ActionServiceRestart:       true,
	signedcmd.ActionShadowCopyRestore:    true,
	signedcmd.ActionBitLockerEnable:      true,
	signedcmd.ActionBitLockerDisable:     true,
}

func (s *Server) handleCreateSignedCommand(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	clientID := r.PathValue("clientID")
	var req struct {
		Targets       []string        `json:"targets"`
		Action        string          `json:"action"`
		Params        json.RawMessage `json:"params"`
		TTLSeconds    int             `json:"ttl_seconds,omitempty"`
		PolicyVersion uint64          `json:"policy_version,omitempty"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.Params) == 0 {
		req.Params = json.RawMessage(`{}`)
	}
	// Check feature flags for Preview actions before creating the command.
	action := strings.TrimSpace(req.Action)
	// These actions have their own endpoints with their own step up, library and catalogue checks.
	// Creating them here would skip those checks.
	if dedicatedEndpointActions[action] {
		writeError(w, http.StatusBadRequest, "this action must be started from its own page")
		return
	}
	flags, err := s.deps.Store.GetFeatureFlags(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read feature flags")
		return
	}
	if !isActionAllowedByFeatureFlags(action, flags, req.Params) {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	ttl := 10 * time.Minute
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

	env := signedcmd.Envelope{
		V:              signedcmd.EnvelopeVersion,
		CommandID:      cmdID,
		InstallationID: s.InstallationUUID(),
		ClientID:       clientID,
		Targets:        req.Targets,
		Action:         action,
		Params:         req.Params,
		IssuedAt:       now.Format(time.RFC3339),
		NotBefore:      now.Format(time.RFC3339),
		ExpiresAt:      now.Add(ttl).Format(time.RFC3339),
		Nonce:          nonce,
		PolicyVersion:  req.PolicyVersion,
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
	// Verify each target device belongs to this client before any command is
	// created. The server must never sign an RMM command for a device outside
	// the client's tenant: a target owned by another tenant (or unknown) is
	// refused with 404 so the caller cannot probe devices outside their tenant.
	for _, target := range req.Targets {
		if _, err := s.deps.Store.GetDevice(r.Context(), clientID, target); err != nil {
			if errors.Is(err, ErrNotFound) {
				writeError(w, http.StatusNotFound, "device not found in this client")
				return
			}
			writeError(w, http.StatusInternalServerError, "could not verify target devices")
			return
		}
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
		Actor:    adm.Email,
		Action:   "command.created",
		Target:   cmdID,
		Details: map[string]string{
			"command_action":      env.Action,
			"target_count":        strconv.Itoa(len(env.Targets)),
			"required_signatures": strconv.Itoa(reqSigs),
		},
		At: now,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"command":           rec,
		"canonical_payload": string(jcs),
		"challenge_b64url":  base64.RawURLEncoding.EncodeToString(challenge[:]),
	})
}

func (s *Server) handleSignCommand(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	clientID := r.PathValue("clientID")
	commandID := r.PathValue("commandID")
	var sig signedcmd.Signature
	if err := decodeJSONStrict(r, &sig); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(sig.KeyID) == "" || strings.TrimSpace(sig.AuthenticatorData) == "" ||
		strings.TrimSpace(sig.ClientDataJSON) == "" || strings.TrimSpace(sig.Signature) == "" {
		writeError(w, http.StatusBadRequest, "key_id, authenticator_data, client_data_json, and signature are required")
		return
	}
	sig.AdminID = adm.ID
	// A browser never supplies a delegation record. Dropping it keeps a made up one from being stored next to a real signature.
	sig.Delegation = nil

	// The server checks the assertion before it stores it, so a forged or foreign
	// signature never moves a command towards ready. The agent still verifies it again.
	if status, msg := s.checkSignAssertion(r.Context(), clientID, commandID, adm.ID, sig); status != 0 {
		writeError(w, status, msg)
		return
	}

	// Server relays WebAuthn assertions and never mints signatures.
	rec, err := s.deps.Store.AddCommandSignature(r.Context(), clientID, commandID, sig)
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			writeError(w, http.StatusNotFound, "command not found")
		case errors.Is(err, ErrInvalidTransition):
			writeError(w, http.StatusConflict, "command cannot accept this signature")
		default:
			writeError(w, http.StatusInternalServerError, "could not attach signature")
		}
		return
	}
	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "command.signed",
		Target:   commandID,
		Details: map[string]string{
			"admin_id": adm.ID,
			"key_id":   sig.KeyID,
			"status":   rec.Status,
		},
		At: time.Now().UTC(),
	})
	if rec.Status == CommandStatusReady {
		s.notifyDelayedCommand(r.Context(), clientID, adm.ID, adm.Email, adm.Email, rec)
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleCancelSignedCommand(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	clientID := r.PathValue("clientID")
	commandID := r.PathValue("commandID")
	rec, err := s.deps.Store.CancelSignedCommand(r.Context(), clientID, commandID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "command not found")
			return
		}
		if errors.Is(err, ErrInvalidTransition) {
			writeError(w, http.StatusConflict, "command can no longer be cancelled")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not cancel command")
		return
	}
	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "command.cancelled",
		Target:   commandID,
		At:       time.Now().UTC(),
	})
	writeJSON(w, http.StatusOK, rec)
}

// checkSignAssertion verifies the passkey assertion for a command against the pinned
// root key. It returns 0 when the assertion is good, otherwise an HTTP status and a
// plain message. The key must be pinned and must belong to the admin who is signing.
func (s *Server) checkSignAssertion(ctx context.Context, clientID, commandID, adminID string, sig signedcmd.Signature) (int, string) {
	rec, err := s.deps.Store.GetSignedCommand(ctx, clientID, commandID)
	if errors.Is(err, ErrNotFound) {
		return http.StatusNotFound, "command not found"
	}
	if err != nil {
		return http.StatusInternalServerError, "could not load command"
	}
	if rec.Status != CommandStatusPendingSignatures {
		return http.StatusConflict, "this command is no longer waiting for signatures"
	}
	if !rec.ExpiresAt.IsZero() && !time.Now().UTC().Before(rec.ExpiresAt) {
		return http.StatusConflict, "this command has expired"
	}
	if delayedSigningWindowClosed(rec, time.Now().UTC()) {
		return http.StatusConflict, "this command waited too long for a signature, so its safety delay would be cut short. Create it again."
	}
	roots, err := s.deps.Store.ListRootAuthenticators(ctx)
	if err != nil {
		return http.StatusInternalServerError, "could not list root authenticators"
	}
	var root *signedcmd.RootAuthenticator
	for i := range roots {
		if roots[i].KeyID == sig.KeyID {
			root = &roots[i]
			break
		}
	}
	if root == nil {
		return http.StatusBadRequest, "this passkey is not registered for remote actions. Register it in Account first."
	}
	if root.AdminID == "" || root.AdminID != adminID {
		return http.StatusForbidden, "this passkey belongs to another admin"
	}
	pub, _, err := signedcmd.ParseSPKIPublicKey(root.PublicKeySPKI)
	if err != nil {
		return http.StatusBadRequest, "the registered passkey is not valid"
	}
	challenge, err := rec.Envelope.SigningChallenge()
	if err != nil {
		return http.StatusBadRequest, "command cannot be signed"
	}
	if _, err := signedcmd.VerifyWebAuthnAssertion(sig, pub, challenge, signedcmd.WebAuthnPolicy{AllowedOrigins: s.effectiveAllowedOrigins()}, 0); err != nil {
		return http.StatusBadRequest, "the passkey signature is not valid for this command"
	}
	return 0, ""
}
