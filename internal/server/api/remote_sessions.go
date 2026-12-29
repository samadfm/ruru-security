// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	serverauth "github.com/ruru-security/ruru/internal/server/auth"
)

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

	_, adm, ok := serverauth.PrincipalFromContext(r.Context())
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

	relayCfg, err := s.deps.Store.GetRemoteRelaySettings(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusConflict, "No remote desktop relay is configured for this Client. An Owner or MSP admin must configure the relay host and public key before starting a session.")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load remote relay settings")
		return
	}
	if strings.TrimSpace(relayCfg.RelayHost) == "" || strings.TrimSpace(relayCfg.RelayPublicKey) == "" {
		writeError(w, http.StatusConflict, "No remote desktop relay is configured for this Client. An Owner or MSP admin must configure the relay host and public key before starting a session.")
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

	var viewerIP string
	if ip := s.clientIP(r); ip.IsValid() {
		viewerIP = ip.String()
	}

	created, err := s.deps.Store.CreateRemoteSession(r.Context(), RemoteSession{
		TenantID:  clientID,
		DeviceID:  deviceID,
		AdminID:   adm.ID,
		Mode:      mode,
		StartedAt: s.nowUTC(),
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
	created.RemoteDesktopID = dev.RemoteDesktopID
	created.RelayHost = relayCfg.RelayHost

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.ID,
		Action:   "remote.session.start",
		Target:   created.DeviceID,
		Details: map[string]string{
			"session_id": created.ID,
			"device_id":  created.DeviceID,
			"mode":       created.Mode,
			"relay_host": relayCfg.RelayHost,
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
