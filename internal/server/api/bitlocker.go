// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// BitLocker policy settings that can be configured in policy templates.
const (
	BitLockerEncryptionMethodAES128     = "AES_128"
	BitLockerEncryptionMethodAES256     = "AES_256"
	BitLockerEncryptionMethodXTSAES128  = "XTS_AES_128"
	BitLockerEncryptionMethodXTSAES256  = "XTS_AES_256"
	BitLockerEncryptionMethodAES128Diff = "AES_128_DIFFUSER"
	BitLockerEncryptionMethodAES256Diff = "AES_256_DIFFUSER"
)

var validBitLockerEncMethods = map[string]bool{
	BitLockerEncryptionMethodAES128:     true,
	BitLockerEncryptionMethodAES256:     true,
	BitLockerEncryptionMethodXTSAES128:  true,
	BitLockerEncryptionMethodXTSAES256:  true,
	BitLockerEncryptionMethodAES128Diff: true,
	BitLockerEncryptionMethodAES256Diff: true,
}

// BitLockerPolicySettings holds BitLocker configuration for a policy template.
type BitLockerPolicySettings struct {
	Managed           bool   `json:"managed"`
	EncryptionMethod  string `json:"encryption_method"`   // XTS_AES_256 (recommended), XTS_AES_128, AES_256, AES_128
	TPMRequired       bool   `json:"tpm_required"`        // Require TPM protector
	WarningDays       int    `json:"warning_days"`        // Days to warn user before enforcement (0 = immediate)
	EnforceRemovable  bool   `json:"enforce_removable"`   // Enforce BitLocker To Go on removable drives
	AutoUnlockFixed   bool   `json:"auto_unlock_fixed"`   // Auto-unlock fixed data drives
	RecoveryKeyEscrow bool   `json:"recovery_key_escrow"` // Escrow recovery keys to server (zero knowledge)
}

// BitLockerEnableParams is the params JSON for the bitlocker.enable signed command action.
type BitLockerEnableParams struct {
	Mount             string `json:"mount"`
	EncryptionMethod  string `json:"encryption_method"`
	TPMRequired       bool   `json:"tpm_required"`
	WarningDays       int    `json:"warning_days"`
	RecoveryKeyEscrow bool   `json:"recovery_key_escrow"`
}

// handleListBitLockerDriveStatus returns BitLocker status for all drives on a device.
func (s *Server) handleListBitLockerDriveStatus(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	deviceID := strings.TrimSpace(r.PathValue("deviceID"))

	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !adm.CanAccessTenant(clientID) {
		writeError(w, http.StatusForbidden, "access denied")
		return
	}

	items, err := s.deps.Store.ListBitLockerDriveStatus(r.Context(), clientID, deviceID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list BitLocker drive status")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"drives": items})
}

// handleListBitLockerRecoveryKeys returns escrowed recovery keys for a device.
func (s *Server) handleListBitLockerRecoveryKeys(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	deviceID := strings.TrimSpace(r.PathValue("deviceID"))

	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !adm.CanAccessTenant(clientID) {
		writeError(w, http.StatusForbidden, "access denied")
		return
	}
	if adm.Role == auth.RoleViewer {
		writeError(w, http.StatusForbidden, "viewer role cannot list recovery keys")
		return
	}

	items, err := s.deps.Store.ListBitLockerRecoveryKeys(r.Context(), clientID, deviceID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list recovery keys")
		return
	}

	// Never return ciphertext/nonce in list view
	type keyListItem struct {
		ID              string     `json:"id"`
		ClientID        string     `json:"client_id"`
		DeviceID        string     `json:"device_id"`
		Mount           string     `json:"mount"`
		KeyID           string     `json:"key_id"`
		EscrowedAt      time.Time  `json:"escrowed_at"`
		RotationDueAt   *time.Time `json:"rotation_due_at,omitempty"`
		ClientPublicKey []byte     `json:"client_public_key"`
	}
	out := make([]keyListItem, len(items))
	for i, k := range items {
		out[i] = keyListItem{
			ID:              k.ID,
			ClientID:        k.ClientID,
			DeviceID:        k.DeviceID,
			Mount:           k.Mount,
			KeyID:           k.KeyID,
			EscrowedAt:      k.EscrowedAt,
			RotationDueAt:   k.RotationDueAt,
			ClientPublicKey: k.ClientPublicKey,
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"keys": out})
}

// handleRevealBitLockerRecoveryKey reveals a recovery key to Owner or MSP Admin with passkey step-up.
func (s *Server) handleRevealBitLockerRecoveryKey(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	keyID := strings.TrimSpace(r.PathValue("keyID"))

	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !adm.CanAccessTenant(clientID) {
		writeError(w, http.StatusForbidden, "access denied")
		return
	}
	if adm.Role != auth.RoleOwner && adm.Role != auth.RoleMSPAdmin {
		writeError(w, http.StatusForbidden, "only Owner or MSP Admin can reveal BitLocker recovery keys")
		return
	}

	var body struct {
		Reason string                  `json:"reason"`
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	reason := strings.TrimSpace(body.Reason)
	if utf8.RuneCountInString(reason) < 10 || utf8.RuneCountInString(reason) > 1000 {
		writeError(w, http.StatusBadRequest, "reason must be between 10 and 1000 characters")
		return
	}

	key, err := s.deps.Store.GetBitLockerRecoveryKey(r.Context(), clientID, keyID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "recovery key not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load recovery key")
		return
	}

	// Verify step-up for sensitive action
	target := stepUpBitLockerKeyRevealV1{
		ClientID: clientID,
		KeyID:    keyID,
		DeviceID: key.DeviceID,
		Mount:    key.Mount,
	}
	if !s.requireActionStepUp(w, r, StepUpActionBitLockerKeyReveal, target, body.StepUp) {
		return
	}

	// Record audit entry for key access
	now := s.serverNow()
	stepupVerified := body.StepUp != nil
	auditRec := BitLockerKeyAccessAudit{
		ClientID:       clientID,
		KeyID:          key.ID,
		DeviceID:       key.DeviceID,
		AdminID:        adm.ID,
		AdminEmail:     adm.Email,
		Reason:         reason,
		StepUpVerified: stepupVerified,
		AccessedAt:     now,
		ClientIP:       s.clientIPForAudit(r),
	}
	_, err = s.deps.Store.CreateBitLockerKeyAccessAudit(r.Context(), auditRec)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to record audit entry")
		return
	}

	// Keys sealed by the server on arrival are opened here, after the passkey
	// step up and the audit entry. The password is never logged.
	if IsServerSealedBitLockerKey(key) {
		password, openErr := s.deps.Store.OpenBitLockerRecoveryKey(r.Context(), key)
		if openErr != nil {
			writeError(w, http.StatusInternalServerError, "failed to open recovery key")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]any{
			"id":                key.ID,
			"recovery_password": password,
			"key_id":            key.KeyID,
			"mount":             key.Mount,
			"device_id":         key.DeviceID,
			"accessed_at":       now.UTC().Format(time.RFC3339),
			"stepup_verified":   stepupVerified,
		})
		return
	}

	// Generate ephemeral X25519 key pair for this reveal
	ephemeralPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate ephemeral key")
		return
	}
	ephemeralPub := ephemeralPriv.PublicKey().Bytes()

	// Return the encrypted key material (ciphertext, nonce, client_public_key, server_ephemeral_public_key)
	// The console will decrypt in the browser using the admin's WebAuthn PRF to unwrap the Client's private key,
	// then perform X25519 ECDH with the server's ephemeral public key.
	writeJSON(w, http.StatusOK, map[string]any{
		"id":                          key.ID,
		"ciphertext":                  key.Ciphertext,
		"nonce":                       key.Nonce,
		"client_public_key":           key.ClientPublicKey,
		"server_ephemeral_public_key": ephemeralPub,
		"key_id":                      key.KeyID,
		"mount":                       key.Mount,
		"device_id":                   key.DeviceID,
		"accessed_at":                 now.UTC().Format(time.RFC3339),
		"stepup_verified":             stepupVerified,
	})
}

// handleListBitLockerKeyAccessAudit returns the audit log for a recovery key.
func (s *Server) handleListBitLockerKeyAccessAudit(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	keyID := strings.TrimSpace(r.PathValue("keyID"))

	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !adm.CanAccessTenant(clientID) {
		writeError(w, http.StatusForbidden, "access denied")
		return
	}
	if adm.Role == auth.RoleViewer {
		writeError(w, http.StatusForbidden, "viewer role cannot view key access audit")
		return
	}

	items, err := s.deps.Store.ListBitLockerKeyAccessAudit(r.Context(), clientID, keyID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "recovery key not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load key access audit")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"audit": items})
}

// handleCreateBitLockerEnableCommand creates a signed command to enable BitLocker on a drive.
func (s *Server) handleCreateBitLockerEnableCommand(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	clientID := r.PathValue("clientID")
	if !s.clientFeatureEnabled(r.Context(), clientID, "bitlocker_control") {
		writeError(w, http.StatusForbidden, "BitLocker control is switched off for this Client")
		return
	}

	var req struct {
		Targets       []string        `json:"targets"`
		TTLSeconds    int             `json:"ttl_seconds,omitempty"`
		PolicyVersion uint64          `json:"policy_version,omitempty"`
		Params        json.RawMessage `json:"params"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Validate params
	var params BitLockerEnableParams
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeError(w, http.StatusBadRequest, "invalid bitlocker.enable params")
			return
		}
	}

	if params.Mount == "" {
		writeError(w, http.StatusBadRequest, "mount is required")
		return
	}
	if params.EncryptionMethod == "" {
		params.EncryptionMethod = BitLockerEncryptionMethodXTSAES256
	}
	if !validBitLockerEncMethods[params.EncryptionMethod] {
		writeError(w, http.StatusBadRequest, "invalid encryption_method")
		return
	}
	if params.WarningDays < 0 || params.WarningDays > 30 {
		writeError(w, http.StatusBadRequest, "warning_days must be between 0 and 30")
		return
	}

	// Build the signed command envelope
	now := time.Now().UTC()
	ttl := 10 * time.Minute
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}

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
		Action:         signedcmd.ActionBitLockerEnable,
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
			"command_action":      "bitlocker.enable",
			"target_count":        strconv.Itoa(len(env.Targets)),
			"required_signatures": strconv.Itoa(reqSigs),
			"mount":               params.Mount,
			"encryption_method":   params.EncryptionMethod,
			"tpm_required":        strconv.FormatBool(params.TPMRequired),
			"warning_days":        strconv.Itoa(params.WarningDays),
		},
		At: now,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"command":           rec,
		"canonical_payload": string(jcs),
		"challenge_b64url":  base64.RawURLEncoding.EncodeToString(challenge[:]),
	})
}

// handleCreateBitLockerDisableCommand creates a signed command to turn BitLocker
// off on one fixed drive. Owner or MSP admin only, gated by clientFeatureEnabled
// ("bitlocker_control") and passkey step-up (bitlocker.disable).
func (s *Server) handleCreateBitLockerDisableCommand(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role != auth.RoleOwner && adm.Role != auth.RoleMSPAdmin {
		writeError(w, http.StatusForbidden, "only Owner or MSP Admin can disable BitLocker")
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	if !s.clientFeatureEnabled(r.Context(), clientID, "bitlocker_control") {
		writeError(w, http.StatusForbidden, "BitLocker control is switched off for this Client")
		return
	}

	var req struct {
		DeviceID      string                  `json:"device_id"`
		Mount         string                  `json:"mount"`
		TTLSeconds    int                     `json:"ttl_seconds,omitempty"`
		PolicyVersion uint64                  `json:"policy_version,omitempty"`
		StepUp        *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	mount := strings.ToUpper(strings.TrimSpace(req.Mount))
	if deviceID == "" {
		writeError(w, http.StatusBadRequest, "device_id is required")
		return
	}
	if len(mount) != 2 || mount[0] < 'A' || mount[0] > 'Z' || mount[1] != ':' {
		writeError(w, http.StatusBadRequest, "mount must be a drive letter followed by a colon such as C:")
		return
	}

	target := stepUpBitLockerDisableV1{
		ClientID: clientID,
		DeviceID: deviceID,
		Mount:    mount,
	}
	if !s.requireActionStepUp(w, r, StepUpActionBitLockerDisable, target, req.StepUp) {
		return
	}
	if _, err := s.deps.Store.GetDevice(r.Context(), target.ClientID, target.DeviceID); err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}

	now := time.Now().UTC()
	ttl := 10 * time.Minute
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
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
	paramsRaw, _ := json.Marshal(map[string]string{"mount": target.Mount})
	env := signedcmd.Envelope{
		V:              signedcmd.EnvelopeVersion,
		CommandID:      cmdID,
		InstallationID: s.InstallationUUID(),
		ClientID:       target.ClientID,
		Targets:        []string{target.DeviceID},
		Action:         signedcmd.ActionBitLockerDisable,
		Params:         paramsRaw,
		IssuedAt:       now.Format(time.RFC3339),
		NotBefore:      now.Format(time.RFC3339),
		ExpiresAt:      now.Add(ttl).Format(time.RFC3339),
		Nonce:          nonce,
		PolicyVersion:  req.PolicyVersion,
	}
	reqSigs, polErr := s.applySignaturePolicy(r.Context(), &env, signedcmd.DeviceContext{ClientID: target.ClientID})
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
		ClientID:           target.ClientID,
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
		ClientID: target.ClientID,
		Actor:    adm.ID,
		Action:   "command.created",
		Target:   cmdID,
		Details: map[string]string{
			"command_action":      "bitlocker.disable",
			"device_id":           target.DeviceID,
			"mount":               target.Mount,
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
