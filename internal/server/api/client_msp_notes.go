// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ruru-security/ruru/internal/server/auth"
)

const clientMSPNotesMaxChars = 10000

// ClientMSPNotes holds internal MSP-only notes for 1 Client (B-056 section 2).
// Stored in client_msp_notes (separate from tenants), never embedded in Client, and
// inaccessible to all Client-scoped roles.
type ClientMSPNotes struct {
	ClientID  string     `json:"client_id"`
	Notes     string     `json:"notes"`
	UpdatedBy string     `json:"updated_by,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

func requireMSPPrincipalInContext(ctx context.Context) error {
	if _, adm, ok := auth.PrincipalFromContext(ctx); ok && adm != nil {
		if adm.Role != auth.RoleOwner && adm.Role != auth.RoleMSPAdmin {
			return ErrNoScope
		}
	}
	return nil
}

// MemStore implementation -----------------------------------------------------

func (m *MemStore) GetClientMSPNotes(ctx context.Context, clientID string) (ClientMSPNotes, error) {
	if err := requireMSPPrincipalInContext(ctx); err != nil {
		return ClientMSPNotes{}, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return ClientMSPNotes{}, ErrNotFound
	}
	if rec, ok := m.clientMSPNotes[clientID]; ok {
		if rec.UpdatedAt != nil {
			ts := *rec.UpdatedAt
			rec.UpdatedAt = &ts
		}
		return rec, nil
	}
	return ClientMSPNotes{ClientID: clientID, Notes: ""}, nil
}

func (m *MemStore) SaveClientMSPNotes(ctx context.Context, clientID, notes, updatedBy string, at time.Time) (ClientMSPNotes, error) {
	if err := requireMSPPrincipalInContext(ctx); err != nil {
		return ClientMSPNotes{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[clientID]; !ok {
		return ClientMSPNotes{}, ErrNotFound
	}
	if m.clientMSPNotes == nil {
		m.clientMSPNotes = make(map[string]ClientMSPNotes)
	}
	ts := at.UTC()
	rec := ClientMSPNotes{
		ClientID:  clientID,
		Notes:     notes,
		UpdatedBy: updatedBy,
		UpdatedAt: &ts,
	}
	m.clientMSPNotes[clientID] = rec
	tsCopy := ts
	rec.UpdatedAt = &tsCopy
	return rec, nil
}

// PgStore implementation ------------------------------------------------------

func (s *PgStore) requireMSPStoreScope(ctx context.Context) error {
	if err := requireMSPPrincipalInContext(ctx); err != nil {
		return err
	}
	if s.Resolve == nil {
		return ErrNoScope
	}
	_, all, err := s.Resolve(ctx)
	if err != nil || !all {
		return ErrNoScope
	}
	return nil
}

func (s *PgStore) GetClientMSPNotes(ctx context.Context, clientID string) (ClientMSPNotes, error) {
	if err := s.requireMSPStoreScope(ctx); err != nil {
		return ClientMSPNotes{}, err
	}
	if !isUUIDLiteral(clientID) {
		return ClientMSPNotes{}, ErrNotFound
	}
	out := ClientMSPNotes{ClientID: clientID, Notes: ""}
	foundTenant := false
	err := s.DB.InTenants(ctx, []string{clientID}, true, func(tx pgx.Tx) error {
		var tid string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id = $1::uuid`, clientID).Scan(&tid); err != nil {
			return err
		}
		foundTenant = true
		var ts time.Time
		err := tx.QueryRow(ctx, `
			SELECT notes, updated_by, updated_at
			  FROM client_msp_notes
			 WHERE tenant_id = $1::uuid`, clientID,
		).Scan(&out.Notes, &out.UpdatedBy, &ts)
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
		return ClientMSPNotes{}, ErrNotFound
	}
	return out, err
}

func (s *PgStore) SaveClientMSPNotes(ctx context.Context, clientID, notes, updatedBy string, at time.Time) (ClientMSPNotes, error) {
	if err := s.requireMSPStoreScope(ctx); err != nil {
		return ClientMSPNotes{}, err
	}
	if !isUUIDLiteral(clientID) {
		return ClientMSPNotes{}, ErrNotFound
	}
	var out ClientMSPNotes
	foundTenant := false
	err := s.DB.InTenants(ctx, []string{clientID}, true, func(tx pgx.Tx) error {
		var tid string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id = $1::uuid`, clientID).Scan(&tid); err != nil {
			return err
		}
		foundTenant = true
		var ts time.Time
		if err := tx.QueryRow(ctx, `
			INSERT INTO client_msp_notes (tenant_id, notes, updated_by, updated_at)
			VALUES ($1::uuid, $2, $3, $4)
			ON CONFLICT (tenant_id) DO UPDATE
			   SET notes = EXCLUDED.notes,
			       updated_by = EXCLUDED.updated_by,
			       updated_at = EXCLUDED.updated_at
			RETURNING tenant_id::text, notes, updated_by, updated_at`,
			clientID, clip(notes, clientMSPNotesMaxChars), clip(updatedBy, 254), at.UTC(),
		).Scan(&out.ClientID, &out.Notes, &out.UpdatedBy, &ts); err != nil {
			return err
		}
		out.UpdatedAt = &ts
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !foundTenant) {
		return ClientMSPNotes{}, ErrNotFound
	}
	return out, err
}

// HTTP handlers ---------------------------------------------------------------

func requireStrictMSPAdmin(w http.ResponseWriter, r *http.Request) (*auth.Admin, bool) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || (adm.Role != auth.RoleOwner && adm.Role != auth.RoleMSPAdmin) {
		writeError(w, http.StatusForbidden, "MSP scope required")
		return nil, false
	}
	return adm, true
}

func (s *Server) handleGetClientMSPNotes(w http.ResponseWriter, r *http.Request) {
	if _, ok := requireStrictMSPAdmin(w, r); !ok {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	rec, err := s.deps.Store.GetClientMSPNotes(r.Context(), clientID)
	if err != nil {
		switch {
		case errors.Is(err, ErrNoScope):
			writeError(w, http.StatusForbidden, "MSP scope required")
		case errors.Is(err, ErrNotFound):
			writeError(w, http.StatusNotFound, "client not found")
		default:
			writeError(w, http.StatusInternalServerError, "failed to load MSP notes")
		}
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleSaveClientMSPNotes(w http.ResponseWriter, r *http.Request) {
	adm, ok := requireStrictMSPAdmin(w, r)
	if !ok {
		return
	}
	var body struct {
		Notes string `json:"notes"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid MSP notes payload")
		return
	}
	cleaned, err := validateStrictMultiLine("notes", body.Notes, clientMSPNotesMaxChars)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	rec, err := s.deps.Store.SaveClientMSPNotes(r.Context(), clientID, cleaned, adm.Email, s.serverNow())
	if err != nil {
		switch {
		case errors.Is(err, ErrNoScope):
			writeError(w, http.StatusForbidden, "MSP scope required")
		case errors.Is(err, ErrNotFound):
			writeError(w, http.StatusNotFound, "client not found")
		default:
			writeError(w, http.StatusInternalServerError, "failed to save MSP notes")
		}
		return
	}
	writeJSON(w, http.StatusOK, rec)
}
