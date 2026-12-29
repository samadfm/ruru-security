// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	serverauth "github.com/ruru-security/ruru/internal/server/auth"
)

// --- Email Connector HTTP handlers ---

func (s *Server) handleListEmailConnectors(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	_, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	connectors, err := s.deps.Store.ListEmailConnectors(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list email connectors")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"connectors": connectors})
}

func (s *Server) handleGetEmailConnector(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	connectorID := strings.TrimSpace(r.PathValue("connectorID"))
	_, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	conn, err := s.deps.Store.GetEmailConnector(r.Context(), clientID, connectorID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "email connector not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to read email connector")
		return
	}

	writeJSON(w, http.StatusOK, conn)
}

func (s *Server) handleCreateEmailConnector(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	_, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	_, adm, ok := serverauth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var body struct {
		ConnectorType string                        `json:"connector_type"`
		Name          string                        `json:"name"`
		AppID         string                        `json:"app_id,omitempty"`
		Secret        string                        `json:"secret,omitempty"`
		Config        map[string]any                `json:"config,omitempty"`
		Enabled       bool                          `json:"enabled"`
		StepUp        *serverauth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid email connector payload")
		return
	}

	connectorType := strings.TrimSpace(body.ConnectorType)
	validTypes := map[string]bool{
		"microsoft365": true,
		"cpanel":       true,
	}
	if !validTypes[connectorType] {
		writeError(w, http.StatusBadRequest, "invalid connector type")
		return
	}

	name, err := validateStrictSingleLine("connector name", body.Name, 1, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	appID := strings.TrimSpace(body.AppID)
	if appID != "" && len(appID) > 128 {
		writeError(w, http.StatusBadRequest, "app ID must be at most 128 characters")
		return
	}

	configJSON, err := json.Marshal(body.Config)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid connector config")
		return
	}
	if len(configJSON) > 4096 {
		writeError(w, http.StatusBadRequest, "connector config must be at most 4 KiB")
		return
	}

	target := stepUpEmailConnectorCreateV1{
		TenantID:      clientID,
		ConnectorType: connectorType,
		Name:          name,
	}
	if !s.requireActionStepUp(w, r, StepUpActionEmailConnectorCreate, target, body.StepUp) {
		return
	}

	created, err := s.deps.Store.CreateEmailConnector(r.Context(), EmailConnector{
		TenantID:      clientID,
		ConnectorType: EmailConnectorType(connectorType),
		Name:          name,
		AppID:         appID,
		Secret:        body.Secret,
		Config:        body.Config,
		Enabled:       body.Enabled,
		CreatedBy:     adm.Email,
	})
	if err != nil {
		if errors.Is(err, ErrConflict) {
			writeError(w, http.StatusConflict, "an email connector with that name already exists for this Client")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create email connector")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "email_connector.create",
		Target:   name,
		Details: map[string]string{
			"connector_type": connectorType,
			"has_secret":     fmt.Sprintf("%v", body.Secret != ""),
			"enabled":        fmt.Sprintf("%v", body.Enabled),
		},
	})

	created.SecretEncrypted = nil
	created.SecretHMAC = nil
	created.SecretLast4 = secretLast4(body.Secret)

	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateEmailConnector(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	connectorID := strings.TrimSpace(r.PathValue("connectorID"))
	_, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	existing, err := s.deps.Store.GetEmailConnector(r.Context(), clientID, connectorID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "email connector not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to read email connector")
		return
	}

	_, adm, ok := serverauth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var body struct {
		Name    string                        `json:"name,omitempty"`
		AppID   string                        `json:"app_id,omitempty"`
		Secret  string                        `json:"secret,omitempty"`
		Config  map[string]any                `json:"config,omitempty"`
		Enabled *bool                         `json:"enabled,omitempty"`
		StepUp  *serverauth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid email connector payload")
		return
	}

	needsStepUp := body.Secret != "" || body.Enabled != nil
	if needsStepUp {
		target := stepUpEmailConnectorUpdateV1{
			TenantID:      clientID,
			ConnectorID:   connectorID,
			ConnectorType: string(existing.ConnectorType),
			HasSecret:     existing.HasSecret,
		}
		if !s.requireActionStepUp(w, r, StepUpActionEmailConnectorUpdate, target, body.StepUp) {
			return
		}
	}

	name := strings.TrimSpace(body.Name)
	if name != "" {
		if _, err := validateStrictSingleLine("connector name", name, 1, 64); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		name = existing.Name
	}

	appID := strings.TrimSpace(body.AppID)
	if appID == "" {
		appID = existing.AppID
	}
	if appID != "" && len(appID) > 128 {
		writeError(w, http.StatusBadRequest, "app ID must be at most 128 characters")
		return
	}

	if body.Config == nil {
		body.Config = existing.Config
	} else {
		var configJSON []byte
		configJSON, err = json.Marshal(body.Config)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid connector config")
			return
		}
		if len(configJSON) > 4096 {
			writeError(w, http.StatusBadRequest, "connector config must be at most 4 KiB")
			return
		}
	}

	enabled := existing.Enabled
	if body.Enabled != nil {
		enabled = *body.Enabled
	}

	updated := EmailConnector{
		ID:              existing.ID,
		TenantID:        clientID,
		ConnectorType:   existing.ConnectorType,
		Name:            name,
		AppID:           appID,
		Secret:          body.Secret,
		Config:          body.Config,
		Enabled:         enabled,
		SecretEncrypted: existing.SecretEncrypted,
		SecretHMAC:      existing.SecretHMAC,
		LastTestedAt:    existing.LastTestedAt,
		LastTestResult:  existing.LastTestResult,
	}

	saved, err := s.deps.Store.UpdateEmailConnector(r.Context(), updated)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "email connector not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update email connector")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "email_connector.update",
		Target:   name,
		Details: map[string]string{
			"connector_type": string(existing.ConnectorType),
			"has_secret":     fmt.Sprintf("%v", body.Secret != ""),
			"enabled":        fmt.Sprintf("%v", enabled),
		},
	})

	saved.SecretEncrypted = nil
	saved.SecretHMAC = nil

	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteEmailConnector(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	connectorID := strings.TrimSpace(r.PathValue("connectorID"))
	_, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	existing, err := s.deps.Store.GetEmailConnector(r.Context(), clientID, connectorID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "email connector not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to read email connector")
		return
	}

	_, adm, ok := serverauth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var body struct {
		StepUp *serverauth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid delete email connector payload")
		return
	}

	target := stepUpEmailConnectorDeleteV1{
		TenantID:    clientID,
		ConnectorID: connectorID,
	}
	if !s.requireActionStepUp(w, r, StepUpActionEmailConnectorDelete, target, body.StepUp) {
		return
	}

	err = s.deps.Store.DeleteEmailConnector(r.Context(), clientID, connectorID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "email connector not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete email connector")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "email_connector.delete",
		Target:   existing.Name,
		Details: map[string]string{
			"connector_type": string(existing.ConnectorType),
		},
	})

	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": connectorID})
}

func (s *Server) handleTestEmailConnector(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	connectorID := strings.TrimSpace(r.PathValue("connectorID"))
	_, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	conn, err := s.deps.Store.GetEmailConnector(r.Context(), clientID, connectorID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "email connector not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to read email connector")
		return
	}

	if !conn.HasSecret {
		writeError(w, http.StatusBadRequest, "no secret configured for this connector")
		return
	}

	_, adm, ok := serverauth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var body struct {
		StepUp *serverauth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid test email connector payload")
		return
	}

	target := stepUpEmailConnectorTestV1{
		TenantID:    clientID,
		ConnectorID: connectorID,
	}
	if !s.requireActionStepUp(w, r, StepUpActionEmailConnectorTest, target, body.StepUp) {
		return
	}

	result := testEmailConnectorReadOnly(r.Context(), conn.ConnectorType, conn.AppID, "", conn.Config)
	now := time.Now().UTC()
	_, err = s.deps.Store.UpdateEmailConnector(r.Context(), EmailConnector{
		ID:              conn.ID,
		TenantID:        clientID,
		ConnectorType:   conn.ConnectorType,
		Name:            conn.Name,
		AppID:           conn.AppID,
		Config:          conn.Config,
		Enabled:         conn.Enabled,
		SecretEncrypted: conn.SecretEncrypted,
		SecretHMAC:      conn.SecretHMAC,
		LastTestedAt:    &now,
		LastTestResult:  result,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to record test result")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "email_connector.test",
		Target:   conn.Name,
		Details: map[string]string{
			"connector_type": string(conn.ConnectorType),
			"result":         result,
		},
	})

	writeJSON(w, http.StatusOK, map[string]any{"ok": result == "ok", "result": result})
}

// testEmailConnectorReadOnly performs a read-only connectivity check against the
// mail platform. It never sends mail, never changes settings, and never returns
// the secret.
func testEmailConnectorReadOnly(ctx context.Context, connectorType EmailConnectorType, appID, secret string, config map[string]any) string {
	switch connectorType {
	case EmailConnectorM365:
		return testM365ReadOnly(ctx, appID, secret, config)
	case EmailConnectorCPanel:
		return testCPanelReadOnly(ctx, appID, secret, config)
	default:
		return "unsupported connector type"
	}
}

func testM365ReadOnly(ctx context.Context, appID, clientSecret string, config map[string]any) string {
	_ = ctx
	_ = appID
	_ = clientSecret
	_ = config
	// Placeholder: real M365 Graph read-only check calls GET /organization with an
	// app-only access token (client credentials flow). Returns "ok" on success,
	// an error string otherwise. Implementation deferred until a test tenant is
	// available for verification (ADR-046 VERIFY item).
	return "not implemented"
}

func testCPanelReadOnly(ctx context.Context, appID, apiToken string, config map[string]any) string {
	_ = ctx
	_ = appID
	_ = apiToken
	_ = config
	// Placeholder: real cPanel read-only check calls UAPI Email::authentication
	// with the API token. Returns "ok" on success, an error string otherwise.
	// Implementation deferred until a test cPanel account is available.
	return "not implemented"
}

// secretLast4 returns the last four characters of a secret (or the whole
// secret when it is shorter) so the create response can confirm which secret
// was stored without revealing it. The secret itself is never returned by any
// API. Callers pass the plaintext secret before it is sealed.
func secretLast4(secret string) string {
	secret = strings.TrimSpace(secret)
	if len(secret) == 0 {
		return ""
	}
	if len(secret) <= 4 {
		return secret
	}
	return secret[len(secret)-4:]
}
