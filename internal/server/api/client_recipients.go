// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ClientRecipient represents 1 alert and/or scheduled report recipient under a
// Client (docs/design/B-056-client-workspace.md section 3).
type ClientRecipient struct {
	ID              string    `json:"id"`
	ClientID        string    `json:"client_id"`
	Name            string    `json:"name"`
	Email           string    `json:"email"`
	AlertCategories []string  `json:"alert_categories"`
	ReportTypes     []string  `json:"report_types"`
	MinSeverity     string    `json:"min_severity"`
	CreatedAt       time.Time `json:"created_at"`
}

var (
	allowedRecipientAlerts = map[string]bool{
		"all":        true,
		"detections": true,
		"enrollment": true,
		"health":     true,
		"patches":    true,
		"offline":    true,
	}
	allowedRecipientReports = map[string]bool{
		"weekly_summary":    true,
		"monthly_executive": true,
		"health_audit":      true,
	}
	allowedRecipientSeverities = map[string]bool{
		"low":      true,
		"medium":   true,
		"high":     true,
		"critical": true,
	}
)

func cloneClientRecipient(r ClientRecipient) ClientRecipient {
	if r.AlertCategories != nil {
		r.AlertCategories = append([]string{}, r.AlertCategories...)
	} else {
		r.AlertCategories = []string{}
	}
	if r.ReportTypes != nil {
		r.ReportTypes = append([]string{}, r.ReportTypes...)
	} else {
		r.ReportTypes = []string{}
	}
	return r
}

func validateAllowedSelectionList(label string, raw []string, allowed map[string]bool) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	if len(raw) > 16 {
		return nil, fmt.Errorf("%s may contain at most 16 items", label)
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		v := strings.ToLower(strings.TrimSpace(item))
		if !allowed[v] {
			return nil, fmt.Errorf("unsupported %s value %q", label, item)
		}
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out, nil
}

func validateAndNormalizeRecipient(rec *ClientRecipient) error {
	var err error
	if rec.Name, err = validateStrictSingleLine("recipient name", rec.Name, 0, 128); err != nil {
		return err
	}
	if rec.Email, err = validateStrictEmail("recipient email", rec.Email); err != nil {
		return err
	}
	if rec.Email == "" {
		return errors.New("recipient email is required")
	}
	if rec.AlertCategories, err = validateAllowedSelectionList("alert_categories", rec.AlertCategories, allowedRecipientAlerts); err != nil {
		return err
	}
	if rec.ReportTypes, err = validateAllowedSelectionList("report_types", rec.ReportTypes, allowedRecipientReports); err != nil {
		return err
	}
	if len(rec.AlertCategories) == 0 && len(rec.ReportTypes) == 0 {
		return errors.New("select at least one alert category or report type")
	}
	sev := strings.ToLower(strings.TrimSpace(rec.MinSeverity))
	if sev == "" {
		sev = "high"
	}
	if !allowedRecipientSeverities[sev] {
		return errors.New("min_severity must be low, medium, high, or critical")
	}
	rec.MinSeverity = sev
	return nil
}

// MemStore implementation -----------------------------------------------------

func (m *MemStore) seedInitialAlertRecipientLocked(c Client) {
	addr := strings.TrimSpace(c.AlertEmail)
	if addr == "" {
		return
	}
	if m.clientRecipients == nil {
		m.clientRecipients = make(map[string]map[string]ClientRecipient)
	}
	if len(m.clientRecipients[c.ID]) > 0 {
		return
	}
	id, err := newUUIDv4()
	if err != nil {
		return
	}
	name := strings.TrimSpace(c.ContactPerson)
	if name == "" {
		name = c.Name
	}
	m.clientRecipients[c.ID] = map[string]ClientRecipient{
		id: {
			ID:              id,
			ClientID:        c.ID,
			Name:            name,
			Email:           addr,
			AlertCategories: []string{"all"},
			ReportTypes:     []string{},
			MinSeverity:     "high",
			CreatedAt:       c.CreatedAt,
		},
	}
}

func (m *MemStore) ListClientRecipients(_ context.Context, clientID string) ([]ClientRecipient, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return nil, ErrNotFound
	}
	rmap := m.clientRecipients[clientID]
	out := make([]ClientRecipient, 0, len(rmap))
	for _, rec := range rmap {
		out = append(out, cloneClientRecipient(rec))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *MemStore) CreateClientRecipient(_ context.Context, rec ClientRecipient) (ClientRecipient, error) {
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return ClientRecipient{}, err
		}
		rec.ID = id
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	lowerEmail := strings.ToLower(strings.TrimSpace(rec.Email))

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[rec.ClientID]; !ok {
		return ClientRecipient{}, ErrNotFound
	}
	if m.clientRecipients == nil {
		m.clientRecipients = make(map[string]map[string]ClientRecipient)
	}
	if m.clientRecipients[rec.ClientID] == nil {
		m.clientRecipients[rec.ClientID] = make(map[string]ClientRecipient)
	}
	for _, cur := range m.clientRecipients[rec.ClientID] {
		if strings.ToLower(cur.Email) == lowerEmail {
			return ClientRecipient{}, ErrConflict
		}
	}
	stored := cloneClientRecipient(rec)
	m.clientRecipients[rec.ClientID][rec.ID] = stored
	return cloneClientRecipient(stored), nil
}

func (m *MemStore) UpdateClientRecipient(_ context.Context, rec ClientRecipient) (ClientRecipient, error) {
	lowerEmail := strings.ToLower(strings.TrimSpace(rec.Email))

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[rec.ClientID]; !ok {
		return ClientRecipient{}, ErrNotFound
	}
	cur, ok := m.clientRecipients[rec.ClientID][rec.ID]
	if !ok {
		return ClientRecipient{}, ErrNotFound
	}
	for id, other := range m.clientRecipients[rec.ClientID] {
		if id != rec.ID && strings.ToLower(other.Email) == lowerEmail {
			return ClientRecipient{}, ErrConflict
		}
	}
	rec.CreatedAt = cur.CreatedAt
	stored := cloneClientRecipient(rec)
	m.clientRecipients[rec.ClientID][rec.ID] = stored
	return cloneClientRecipient(stored), nil
}

func (m *MemStore) DeleteClientRecipient(_ context.Context, clientID, recipientID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[clientID]; !ok {
		return ErrNotFound
	}
	if _, ok := m.clientRecipients[clientID][recipientID]; !ok {
		return ErrNotFound
	}
	delete(m.clientRecipients[clientID], recipientID)
	return nil
}

// PgStore implementation ------------------------------------------------------

const clientRecipientCols = `id::text, tenant_id::text, name, email, alert_categories, report_types, min_severity, created_at`

func scanClientRecipient(row pgx.Row) (ClientRecipient, error) {
	var rec ClientRecipient
	err := row.Scan(
		&rec.ID,
		&rec.ClientID,
		&rec.Name,
		&rec.Email,
		&rec.AlertCategories,
		&rec.ReportTypes,
		&rec.MinSeverity,
		&rec.CreatedAt,
	)
	if err != nil {
		return rec, err
	}
	return cloneClientRecipient(rec), nil
}

func (s *PgStore) ListClientRecipients(ctx context.Context, clientID string) ([]ClientRecipient, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	out := []ClientRecipient{}
	foundTenant := false
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var tid string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id = $1::uuid`, clientID).Scan(&tid); err != nil {
			return err
		}
		foundTenant = true
		rows, err := tx.Query(ctx, `
			SELECT `+clientRecipientCols+`
			  FROM client_recipients
			 WHERE tenant_id = $1::uuid
			 ORDER BY created_at ASC, id ASC`, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			rec, scanErr := scanClientRecipient(rows)
			if scanErr != nil {
				return scanErr
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !foundTenant) {
		return nil, ErrNotFound
	}
	return out, err
}

func (s *PgStore) CreateClientRecipient(ctx context.Context, rec ClientRecipient) (ClientRecipient, error) {
	if !isUUIDLiteral(rec.ClientID) {
		return ClientRecipient{}, ErrNotFound
	}
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return ClientRecipient{}, err
		}
		rec.ID = id
	}
	alerts := rec.AlertCategories
	if alerts == nil {
		alerts = []string{}
	}
	reports := rec.ReportTypes
	if reports == nil {
		reports = []string{}
	}
	var out ClientRecipient
	foundTenant := false
	err := s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		var tid string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id = $1::uuid`, rec.ClientID).Scan(&tid); err != nil {
			return err
		}
		foundTenant = true
		var scanErr error
		out, scanErr = scanClientRecipient(tx.QueryRow(ctx, `
			INSERT INTO client_recipients (id, tenant_id, name, email, alert_categories, report_types, min_severity)
			VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7)
			RETURNING `+clientRecipientCols,
			rec.ID, rec.ClientID, clip(rec.Name, 128), clip(rec.Email, 254), alerts, reports, rec.MinSeverity,
		))
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !foundTenant) {
		return ClientRecipient{}, ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ClientRecipient{}, ErrConflict
	}
	return out, err
}

func (s *PgStore) UpdateClientRecipient(ctx context.Context, rec ClientRecipient) (ClientRecipient, error) {
	if !isUUIDLiteral(rec.ClientID) || !isUUIDLiteral(rec.ID) {
		return ClientRecipient{}, ErrNotFound
	}
	alerts := rec.AlertCategories
	if alerts == nil {
		alerts = []string{}
	}
	reports := rec.ReportTypes
	if reports == nil {
		reports = []string{}
	}
	var out ClientRecipient
	err := s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		var scanErr error
		out, scanErr = scanClientRecipient(tx.QueryRow(ctx, `
			UPDATE client_recipients
			   SET name = $3,
			       email = $4,
			       alert_categories = $5,
			       report_types = $6,
			       min_severity = $7
			 WHERE tenant_id = $1::uuid AND id = $2::uuid
			 RETURNING `+clientRecipientCols,
			rec.ClientID, rec.ID, clip(rec.Name, 128), clip(rec.Email, 254), alerts, reports, rec.MinSeverity,
		))
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && out.ID == "") {
		return ClientRecipient{}, ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ClientRecipient{}, ErrConflict
	}
	return out, err
}

func (s *PgStore) DeleteClientRecipient(ctx context.Context, clientID, recipientID string) error {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(recipientID) {
		return ErrNotFound
	}
	deleted := false
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM client_recipients WHERE tenant_id = $1::uuid AND id = $2::uuid`, clientID, recipientID)
		if err != nil {
			return err
		}
		deleted = tag.RowsAffected() == 1
		return nil
	})
	if err == nil && !deleted {
		return ErrNotFound
	}
	return err
}

// HTTP handlers ---------------------------------------------------------------

func (s *Server) handleListClientRecipients(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	items, err := s.deps.Store.ListClientRecipients(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load recipients")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"recipients": items})
}

func (s *Server) handleCreateClientRecipient(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		Name            string   `json:"name"`
		Email           string   `json:"email"`
		AlertCategories []string `json:"alert_categories"`
		ReportTypes     []string `json:"report_types"`
		MinSeverity     string   `json:"min_severity"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid recipient payload")
		return
	}
	rec := ClientRecipient{
		ClientID:        strings.TrimSpace(r.PathValue("clientID")),
		Name:            body.Name,
		Email:           body.Email,
		AlertCategories: body.AlertCategories,
		ReportTypes:     body.ReportTypes,
		MinSeverity:     body.MinSeverity,
	}
	if err := validateAndNormalizeRecipient(&rec); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	created, err := s.deps.Store.CreateClientRecipient(r.Context(), rec)
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			writeError(w, http.StatusNotFound, "client not found")
		case errors.Is(err, ErrConflict):
			writeError(w, http.StatusConflict, "A recipient with that email address already exists for this Client.")
		default:
			writeError(w, http.StatusInternalServerError, "failed to create recipient")
		}
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateClientRecipient(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		Name            *string   `json:"name,omitempty"`
		Email           *string   `json:"email,omitempty"`
		AlertCategories *[]string `json:"alert_categories,omitempty"`
		ReportTypes     *[]string `json:"report_types,omitempty"`
		MinSeverity     *string   `json:"min_severity,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid recipient update")
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	recipientID := strings.TrimSpace(r.PathValue("recipientID"))
	existingList, err := s.deps.Store.ListClientRecipients(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load recipient")
		return
	}
	var target *ClientRecipient
	for i := range existingList {
		if existingList[i].ID == recipientID {
			target = &existingList[i]
			break
		}
	}
	if target == nil {
		writeError(w, http.StatusNotFound, "recipient not found")
		return
	}
	if body.Name != nil {
		target.Name = *body.Name
	}
	if body.Email != nil {
		target.Email = *body.Email
	}
	if body.AlertCategories != nil {
		target.AlertCategories = *body.AlertCategories
	}
	if body.ReportTypes != nil {
		target.ReportTypes = *body.ReportTypes
	}
	if body.MinSeverity != nil {
		target.MinSeverity = *body.MinSeverity
	}
	if err := validateAndNormalizeRecipient(target); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := s.deps.Store.UpdateClientRecipient(r.Context(), *target)
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			writeError(w, http.StatusNotFound, "recipient not found")
		case errors.Is(err, ErrConflict):
			writeError(w, http.StatusConflict, "A recipient with that email address already exists for this Client.")
		default:
			writeError(w, http.StatusInternalServerError, "failed to update recipient")
		}
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteClientRecipient(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	recipientID := strings.TrimSpace(r.PathValue("recipientID"))
	if err := s.deps.Store.DeleteClientRecipient(r.Context(), clientID, recipientID); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "recipient not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete recipient")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": recipientID})
}
