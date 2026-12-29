// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	serverauth "github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/remoterelay"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

const remoteSessionJoinTTL = 10 * time.Minute

func (s *Server) handleListRemoteSessions(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	if _, err := s.deps.Store.GetClient(r.Context(), clientID); err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	deviceID := strings.TrimSpace(r.URL.Query().Get("device_id"))
	if deviceID != "" && !isUUIDLiteral(deviceID) {
		writeError(w, http.StatusBadRequest, "invalid device_id")
		return
	}

	limit := 100
	if rawLim := strings.TrimSpace(r.URL.Query().Get("limit")); rawLim != "" {
		n, err := strconv.Atoi(rawLim)
		if err != nil || n < 1 || n > 500 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 500")
			return
		}
		limit = n
	}

	sessions, err := s.deps.Store.ListRemoteSessions(r.Context(), clientID, deviceID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list remote sessions")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

func (s *Server) handleCreateRemoteSession(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	client, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	if !s.clientFeatureEnabled(r.Context(), clientID, "remote_desktop") {
		writeError(w, http.StatusForbidden, "remote desktop is switched off for this Client")
		return
	}

	sess, adm, ok := serverauth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var body struct {
		DeviceID string                        `json:"device_id"`
		Mode     string                        `json:"mode"`
		StepUp   *serverauth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid remote session payload")
		return
	}

	deviceID := strings.TrimSpace(body.DeviceID)
	if !isUUIDLiteral(deviceID) {
		writeError(w, http.StatusBadRequest, "invalid device_id")
		return
	}

	mode := strings.TrimSpace(body.Mode)
	if mode != "attended" && mode != "unattended" {
		writeError(w, http.StatusBadRequest, "mode must be attended or unattended")
		return
	}

	dev, err := s.deps.Store.GetDevice(r.Context(), clientID, deviceID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load device")
		return
	}
	if dev.Status == "revoked" {
		writeError(w, http.StatusConflict, "device is revoked")
		return
	}

	if mode == "unattended" {
		if client.Edition == "home" {
			writeError(w, http.StatusForbidden, "unattended remote access is not available for Home clients")
			return
		}
		if !adm.IsMSPAdmin() {
			writeError(w, http.StatusForbidden, "unattended remote access requires MSP admin")
			return
		}
		if !client.RemoteUnattendedAllowed {
			writeError(w, http.StatusForbidden, "unattended remote access is not enabled for this client")
			return
		}
	}

	target := stepUpDeviceRemoteSessionV1{
		ClientID: clientID,
		DeviceID: deviceID,
		Mode:     mode,
	}
	if !s.requireActionStepUp(w, r, StepUpActionDeviceRemoteSession, target, body.StepUp) {
		return
	}
	clientID = target.ClientID
	deviceID = target.DeviceID
	mode = target.Mode

	var rawKey [32]byte
	if _, err := rand.Read(rawKey[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate session key")
		return
	}
	sessionKey := base64.RawURLEncoding.EncodeToString(rawKey[:])
	keySum := sha256.Sum256([]byte(sessionKey))

	var viewerIP string
	if ip := s.clientIP(r); ip.IsValid() {
		viewerIP = ip.String()
	}

	startedAt := s.nowUTC()
	expiresAt := startedAt.Add(remoteSessionJoinTTL)

	created, err := s.deps.Store.CreateRemoteSession(r.Context(), RemoteSession{
		TenantID:  clientID,
		DeviceID:  deviceID,
		AdminID:   adm.ID,
		Mode:      mode,
		StartedAt: startedAt,
		ViewerIP:  viewerIP,
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create remote session")
		return
	}
	created.ExpiresAt = &expiresAt
	created.SessionKey = sessionKey

	// Queue a signed remote.session.start command targeting this device so the
	// agent verifies the admin passkey signature before joining the session.
	if cmdID, cidErr := newUUIDv4(); cidErr == nil {
		if nonce, nErr := newRandomNonceHex(); nErr == nil {
			techName := strings.TrimSpace(adm.DisplayName)
			if techName == "" {
				techName = strings.TrimSpace(adm.Email)
			}
			if len(techName) > 128 {
				techName = techName[:128]
			}
			clientName := strings.TrimSpace(client.Name)
			if len(clientName) > 128 {
				clientName = clientName[:128]
			}
			paramsJSON, pErr := json.Marshal(signedcmd.RemoteSessionStartParams{ // #nosec G117 -- session_key is a short lived one time join key that must be delivered to the agent inside the signed command, not a hardcoded secret.
				SessionID:      created.ID,
				SessionKey:     sessionKey,
				Mode:           created.Mode,
				TechnicianName: techName,
				ClientName:     clientName,
			})
			if pErr == nil {
				env := signedcmd.Envelope{
					V:              signedcmd.EnvelopeVersion,
					CommandID:      cmdID,
					InstallationID: s.InstallationUUID(),
					ClientID:       clientID,
					Targets:        []string{deviceID},
					Action:         signedcmd.ActionRemoteSessionStart,
					Params:         paramsJSON,
					IssuedAt:       startedAt.Format(time.RFC3339),
					NotBefore:      startedAt.Format(time.RFC3339),
					ExpiresAt:      expiresAt.Format(time.RFC3339),
					Nonce:          nonce,
				}
				reqSigs, polErr := s.applySignaturePolicy(r.Context(), &env, signedcmd.DeviceContext{ClientID: clientID})
				if polErr == nil && signedcmd.ValidateEnvelope(env) == nil {
					if challenge, chErr := env.SigningChallenge(); chErr == nil {
						if rec, recErr := s.deps.Store.CreateSignedCommand(r.Context(), SignedCommandRecord{
							CommandID:          cmdID,
							ClientID:           clientID,
							Action:             env.Action,
							Targets:            env.Targets,
							Envelope:           env,
							RequiredSignatures: reqSigs,
							CreatedBy:          adm.ID,
							CreatedAt:          startedAt,
							ExpiresAt:          expiresAt,
						}); recErr == nil {
							created.CommandID = rec.CommandID
							created.ChallengeB64URL = base64.RawURLEncoding.EncodeToString(challenge[:])
							envCopy := rec.Envelope
							created.CommandEnvelope = &envCopy
						}
					}
				}
			}
		}
	}

	if s.remoteRelay != nil {
		auditClientID := clientID
		auditSessionID := created.ID
		auditDeviceID := created.DeviceID
		auditMode := created.Mode
		auditAdmin := *adm
		var auditSess *serverauth.Session
		if sess != nil {
			cp := *sess
			auditSess = &cp
		}
		_ = s.remoteRelay.Register(remoterelay.SessionMeta{
			ID:        created.ID,
			TenantID:  clientID,
			DeviceID:  created.DeviceID,
			AdminID:   adm.ID,
			Mode:      created.Mode,
			KeySHA256: keySum,
			StartedAt: startedAt,
			ExpiresAt: expiresAt,
			OnEnd: func(reason string) {
				bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				bgCtx = serverauth.WithPrincipal(bgCtx, auditSess, &auditAdmin)
				ended, endErr := s.deps.Store.EndRemoteSession(bgCtx, auditClientID, auditSessionID, reason, s.nowUTC())
				if endErr != nil {
					return
				}
				_ = s.deps.Store.AppendAudit(bgCtx, AuditEntry{
					ClientID: auditClientID,
					Actor:    auditAdmin.ID,
					Action:   "remote.session.end",
					Target:   auditDeviceID,
					Details: map[string]string{
						"session_id": ended.ID,
						"device_id":  ended.DeviceID,
						"mode":       auditMode,
						"end_reason": ended.EndReason,
					},
				})
			},
		})
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.ID,
		Action:   "remote.session.start",
		Target:   created.DeviceID,
		Details: map[string]string{
			"session_id": created.ID,
			"device_id":  created.DeviceID,
			"mode":       created.Mode,
			"source_ip":  s.clientIPForAudit(r),
		},
	})

	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleEndRemoteSession(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	if _, err := s.deps.Store.GetClient(r.Context(), clientID); err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	sessionID := strings.TrimSpace(r.PathValue("sessionID"))
	if !isUUIDLiteral(sessionID) {
		writeError(w, http.StatusBadRequest, "invalid sessionID")
		return
	}

	_, adm, ok := serverauth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var body struct {
		EndReason string `json:"end_reason,omitempty"`
	}
	if r.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&body); err != nil {
				writeError(w, http.StatusBadRequest, "invalid end session payload")
				return
			}
		}
	}

	endReason := "ended_by_admin"
	if strings.TrimSpace(body.EndReason) != "" {
		var err error
		endReason, err = validateStrictSingleLine("end_reason", body.EndReason, 1, 256)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	ended, err := s.deps.Store.EndRemoteSession(r.Context(), clientID, sessionID, endReason, s.nowUTC())
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "remote session not found")
			return
		}
		if errors.Is(err, ErrConflict) {
			writeError(w, http.StatusConflict, "remote session already ended")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to end remote session")
		return
	}

	// Immediately terminate any active WebSocket relay for this session without
	// triggering a duplicate OnEnd audit write.
	if s.remoteRelay != nil {
		s.remoteRelay.Revoke(sessionID, endReason, false)
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.ID,
		Action:   "remote.session.end",
		Target:   ended.DeviceID,
		Details: map[string]string{
			"session_id": ended.ID,
			"device_id":  ended.DeviceID,
			"mode":       ended.Mode,
			"end_reason": ended.EndReason,
			"source_ip":  s.clientIPForAudit(r),
		},
	})

	writeJSON(w, http.StatusOK, ended)
}

func (s *Server) handleRemoteSessionConsoleWS(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}

	// Cross-site WebSocket hijacking protection: require an allowed Origin when present.
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		allowed := false
		for _, o := range s.effectiveAllowedOrigins() {
			if strings.EqualFold(strings.TrimSpace(o), origin) {
				allowed = true
				break
			}
		}
		if !allowed {
			writeError(w, http.StatusForbidden, "origin not allowed")
			return
		}
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	if _, err := s.deps.Store.GetClient(r.Context(), clientID); err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	if !s.clientFeatureEnabled(r.Context(), clientID, "remote_desktop") {
		writeError(w, http.StatusForbidden, "remote desktop is switched off for this Client")
		return
	}

	sessionID := strings.TrimSpace(r.PathValue("sessionID"))
	if !isUUIDLiteral(sessionID) {
		writeError(w, http.StatusBadRequest, "invalid sessionID")
		return
	}
	if s.remoteRelay == nil {
		writeError(w, http.StatusServiceUnavailable, "remote relay not available")
		return
	}
	_, adm, ok := serverauth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	s.remoteRelay.ServeConsoleAs(w, r, clientID, adm.ID, sessionID)
}
