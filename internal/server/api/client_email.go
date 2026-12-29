// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ClientEmailSettings holds per-Client sender display name and Reply-To overrides
// sent over the MSP mail server (docs/design/B-056-client-workspace.md section 4).
type ClientEmailSettings struct {
	ClientID             string     `json:"client_id"`
	Mode                 string     `json:"mode"`
	DisplayName          string     `json:"display_name"`
	ReplyTo              string     `json:"reply_to"`
	EffectiveFromName    string     `json:"effective_from_name"`
	EffectiveFromAddress string     `json:"effective_from_address"`
	MSPSMTPConfigured    bool       `json:"msp_smtp_configured"`
	UpdatedAt            *time.Time `json:"updated_at,omitempty"`
}

// MemStore implementation -----------------------------------------------------

func (m *MemStore) GetClientEmailSettings(_ context.Context, clientID string) (ClientEmailSettings, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return ClientEmailSettings{}, ErrNotFound
	}
	if rec, ok := m.clientEmailSettings[clientID]; ok {
		if rec.UpdatedAt != nil {
			ts := *rec.UpdatedAt
			rec.UpdatedAt = &ts
		}
		rec.Mode = "msp"
		return rec, nil
	}
	return ClientEmailSettings{
		ClientID: clientID,
		Mode:     "msp",
	}, nil
}

func (m *MemStore) SaveClientEmailSettings(_ context.Context, clientID, displayName, replyTo string, at time.Time) (ClientEmailSettings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[clientID]; !ok {
		return ClientEmailSettings{}, ErrNotFound
	}
	if m.clientEmailSettings == nil {
		m.clientEmailSettings = make(map[string]ClientEmailSettings)
	}
	ts := at.UTC()
	rec := ClientEmailSettings{
		ClientID:    clientID,
		Mode:        "msp",
		DisplayName: strings.TrimSpace(displayName),
		ReplyTo:     strings.TrimSpace(replyTo),
		UpdatedAt:   &ts,
	}
	m.clientEmailSettings[clientID] = rec
	tsCopy := ts
	rec.UpdatedAt = &tsCopy
	return rec, nil
}

// PgStore implementation ------------------------------------------------------

func (s *PgStore) GetClientEmailSettings(ctx context.Context, clientID string) (ClientEmailSettings, error) {
	if !isUUIDLiteral(clientID) {
		return ClientEmailSettings{}, ErrNotFound
	}
	out := ClientEmailSettings{
		ClientID: clientID,
		Mode:     "msp",
	}
	foundTenant := false
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var tid string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id = $1::uuid`, clientID).Scan(&tid); err != nil {
			return err
		}
		foundTenant = true
		var ts time.Time
		err := tx.QueryRow(ctx, `
			SELECT display_name, reply_to, updated_at
			  FROM client_email_settings
			 WHERE tenant_id = $1::uuid`, clientID,
		).Scan(&out.DisplayName, &out.ReplyTo, &ts)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out.UpdatedAt = &ts
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !foundTenant) {
		return ClientEmailSettings{}, ErrNotFound
	}
	return out, err
}

func (s *PgStore) SaveClientEmailSettings(ctx context.Context, clientID, displayName, replyTo string, at time.Time) (ClientEmailSettings, error) {
	if !isUUIDLiteral(clientID) {
		return ClientEmailSettings{}, ErrNotFound
	}
	out := ClientEmailSettings{
		ClientID: clientID,
		Mode:     "msp",
	}
	foundTenant := false
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var tid string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id = $1::uuid`, clientID).Scan(&tid); err != nil {
			return err
		}
		foundTenant = true
		var ts time.Time
		if err := tx.QueryRow(ctx, `
			INSERT INTO client_email_settings (tenant_id, display_name, reply_to, updated_at)
			VALUES ($1::uuid, $2, $3, $4)
			ON CONFLICT (tenant_id) DO UPDATE
			   SET display_name = EXCLUDED.display_name,
			       reply_to = EXCLUDED.reply_to,
			       updated_at = EXCLUDED.updated_at
			RETURNING display_name, reply_to, updated_at`,
			clientID, clip(strings.TrimSpace(displayName), 128), clip(strings.TrimSpace(replyTo), 254), at.UTC(),
		).Scan(&out.DisplayName, &out.ReplyTo, &ts); err != nil {
			return err
		}
		out.UpdatedAt = &ts
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !foundTenant) {
		return ClientEmailSettings{}, ErrNotFound
	}
	return out, err
}

// Effective sender identity & HTTP handlers -----------------------------------

func (s *Server) enrichClientEmailWithMSPSMTP(ctx context.Context, rec ClientEmailSettings) ClientEmailSettings {
	rec.Mode = "msp"
	mspCfg, _, err := s.deps.Store.GetSMTPSettings(ctx)
	if err == nil && strings.TrimSpace(mspCfg.Host) != "" && strings.TrimSpace(mspCfg.FromAddress) != "" {
		rec.MSPSMTPConfigured = true
		rec.EffectiveFromAddress = strings.TrimSpace(mspCfg.FromAddress)
	}
	switch {
	case strings.TrimSpace(rec.DisplayName) != "":
		rec.EffectiveFromName = strings.TrimSpace(rec.DisplayName)
	case err == nil && strings.TrimSpace(mspCfg.FromName) != "":
		rec.EffectiveFromName = strings.TrimSpace(mspCfg.FromName)
	default:
		rec.EffectiveFromName = "Ruru"
	}
	return rec
}

func (s *Server) handleGetClientEmailSettings(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	rec, err := s.deps.Store.GetClientEmailSettings(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load Client email settings")
		return
	}
	writeJSON(w, http.StatusOK, s.enrichClientEmailWithMSPSMTP(r.Context(), rec))
}

func (s *Server) handleSaveClientEmailSettings(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		DisplayName string `json:"display_name"`
		ReplyTo     string `json:"reply_to"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid Client email payload")
		return
	}
	displayName, err := validateStrictSingleLine("display_name", body.DisplayName, 0, 128)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	replyTo, err := validateStrictEmail("reply_to", body.ReplyTo)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	saved, err := s.deps.Store.SaveClientEmailSettings(r.Context(), clientID, displayName, replyTo, s.serverNow())
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to save Client email settings")
		return
	}
	writeJSON(w, http.StatusOK, s.enrichClientEmailWithMSPSMTP(r.Context(), saved))
}
