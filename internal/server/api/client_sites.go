// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// DefaultSiteName is the automatic Site created during single_company setup
// and used as the default target when an enrollment token does not name a Site.
const DefaultSiteName = "Default Site"

// ClientSite represents 1 physical or logical location under a Client (B-056 section 2).
type ClientSite struct {
	ID          string    `json:"id"`
	ClientID    string    `json:"client_id"`
	Name        string    `json:"name"`
	DeviceCount int       `json:"device_count"`
	CreatedAt   time.Time `json:"created_at"`
}

func (m *MemStore) enrichDeviceSiteLocked(d Device) Device {
	out := cloneDevice(d)
	if out.SiteID != "" && m.clientSites != nil {
		if site, ok := m.clientSites[out.TenantID][out.SiteID]; ok {
			out.SiteName = site.Name
		}
	} else {
		out.SiteName = ""
	}
	return out
}

// ensureDefaultOrTargetSiteLocked returns the target siteID if it exists in
// tenantID, otherwise finds or creates DefaultSiteName ("Default Site") for
// tenantID so every newly enrolled device has a non-null site_id (ADR-048).
func (m *MemStore) ensureDefaultOrTargetSiteLocked(tenantID, targetSiteID string, now time.Time) (string, string, error) {
	if m.clientSites == nil {
		m.clientSites = make(map[string]map[string]ClientSite)
	}
	if m.clientSites[tenantID] == nil {
		m.clientSites[tenantID] = make(map[string]ClientSite)
	}
	if trimmed := strings.TrimSpace(targetSiteID); trimmed != "" {
		if st, ok := m.clientSites[tenantID][trimmed]; ok {
			return st.ID, st.Name, nil
		}
	}
	for _, st := range m.clientSites[tenantID] {
		if strings.EqualFold(strings.TrimSpace(st.Name), DefaultSiteName) {
			return st.ID, st.Name, nil
		}
	}
	id, err := newUUIDv4()
	if err != nil {
		return "", "", err
	}
	rec := ClientSite{
		ID:        id,
		ClientID:  tenantID,
		Name:      DefaultSiteName,
		CreatedAt: now,
	}
	m.clientSites[tenantID][id] = rec
	return rec.ID, rec.Name, nil
}

func (m *MemStore) countSiteDevicesLocked(clientID, siteID string) int {
	n := 0
	for _, d := range m.devices[clientID] {
		if d.Status != "revoked" && d.SiteID == siteID {
			n++
		}
	}
	return n
}

// MemStore implementation -----------------------------------------------------

func (m *MemStore) ListClientSites(_ context.Context, clientID string) ([]ClientSite, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return nil, ErrNotFound
	}
	sitesMap := m.clientSites[clientID]
	out := make([]ClientSite, 0, len(sitesMap))
	for _, st := range sitesMap {
		st.DeviceCount = m.countSiteDevicesLocked(clientID, st.ID)
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool {
		li, lj := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if li != lj {
			return li < lj
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *MemStore) CreateClientSite(_ context.Context, clientID, name string) (ClientSite, error) {
	id, err := newUUIDv4()
	if err != nil {
		return ClientSite{}, err
	}
	trimmed := strings.TrimSpace(name)
	lower := strings.ToLower(trimmed)

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[clientID]; !ok {
		return ClientSite{}, ErrNotFound
	}
	if m.clientSites == nil {
		m.clientSites = make(map[string]map[string]ClientSite)
	}
	if m.clientSites[clientID] == nil {
		m.clientSites[clientID] = make(map[string]ClientSite)
	}
	for _, existing := range m.clientSites[clientID] {
		if strings.ToLower(existing.Name) == lower {
			return ClientSite{}, ErrConflict
		}
	}
	rec := ClientSite{
		ID:        id,
		ClientID:  clientID,
		Name:      trimmed,
		CreatedAt: time.Now().UTC(),
	}
	m.clientSites[clientID][id] = rec
	return rec, nil
}

func (m *MemStore) RenameClientSite(_ context.Context, clientID, siteID, name string) (ClientSite, error) {
	trimmed := strings.TrimSpace(name)
	lower := strings.ToLower(trimmed)

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[clientID]; !ok {
		return ClientSite{}, ErrNotFound
	}
	cur, ok := m.clientSites[clientID][siteID]
	if !ok {
		return ClientSite{}, ErrNotFound
	}
	for id, existing := range m.clientSites[clientID] {
		if id != siteID && strings.ToLower(existing.Name) == lower {
			return ClientSite{}, ErrConflict
		}
	}
	cur.Name = trimmed
	m.clientSites[clientID][siteID] = cur
	// Refresh cached SiteName on assigned devices.
	for devID, dev := range m.devices[clientID] {
		if dev.SiteID == siteID {
			dev.SiteName = trimmed
			m.devices[clientID][devID] = dev
		}
	}
	cur.DeviceCount = m.countSiteDevicesLocked(clientID, siteID)
	return cur, nil
}

func (m *MemStore) DeleteClientSite(_ context.Context, clientID, siteID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[clientID]; !ok {
		return ErrNotFound
	}
	if _, ok := m.clientSites[clientID][siteID]; !ok {
		return ErrNotFound
	}
	if m.countSiteDevicesLocked(clientID, siteID) > 0 {
		return ErrSiteNotEmpty
	}
	for devID, dev := range m.devices[clientID] {
		if dev.SiteID == siteID {
			dev.SiteID = ""
			dev.SiteName = ""
			m.devices[clientID][devID] = dev
		}
	}
	delete(m.clientSites[clientID], siteID)
	return nil
}

func (m *MemStore) AssignDeviceSite(_ context.Context, clientID, deviceID, siteID string) (Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[clientID]; !ok {
		return Device{}, ErrNotFound
	}
	dev, ok := m.devices[clientID][deviceID]
	if !ok || dev.Status == "revoked" {
		return Device{}, ErrNotFound
	}
	if siteID != "" {
		st, ok := m.clientSites[clientID][siteID]
		if !ok {
			return Device{}, ErrNotFound
		}
		dev.SiteID = st.ID
		dev.SiteName = st.Name
	} else {
		dev.SiteID = ""
		dev.SiteName = ""
	}
	m.devices[clientID][deviceID] = dev
	return m.enrichDeviceSiteLocked(dev), nil
}

// PgStore implementation ------------------------------------------------------

func (s *PgStore) ListClientSites(ctx context.Context, clientID string) ([]ClientSite, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	out := []ClientSite{}
	foundTenant := false
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var tid string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id = $1::uuid`, clientID).Scan(&tid); err != nil {
			return err
		}
		foundTenant = true
		rows, err := tx.Query(ctx, `
			SELECT cs.id::text, cs.tenant_id::text, cs.name, cs.created_at,
			       (SELECT count(*)::int FROM devices d WHERE d.tenant_id = cs.tenant_id AND d.site_id = cs.id AND d.status <> 'revoked')
			  FROM client_sites cs
			 WHERE cs.tenant_id = $1::uuid
			 ORDER BY lower(cs.name) ASC, cs.id ASC`, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var st ClientSite
			if err := rows.Scan(&st.ID, &st.ClientID, &st.Name, &st.CreatedAt, &st.DeviceCount); err != nil {
				return err
			}
			out = append(out, st)
		}
		return rows.Err()
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !foundTenant) {
		return nil, ErrNotFound
	}
	return out, err
}

func (s *PgStore) CreateClientSite(ctx context.Context, clientID, name string) (ClientSite, error) {
	if !isUUIDLiteral(clientID) {
		return ClientSite{}, ErrNotFound
	}
	id, err := newUUIDv4()
	if err != nil {
		return ClientSite{}, err
	}
	trimmed := clip(strings.TrimSpace(name), 128)
	var out ClientSite
	foundTenant := false
	err = s.in(ctx, clientID, func(tx pgx.Tx) error {
		var tid string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id = $1::uuid`, clientID).Scan(&tid); err != nil {
			return err
		}
		foundTenant = true
		return tx.QueryRow(ctx, `
			INSERT INTO client_sites (id, tenant_id, name)
			VALUES ($1::uuid, $2::uuid, $3)
			RETURNING id::text, tenant_id::text, name, created_at`,
			id, clientID, trimmed,
		).Scan(&out.ID, &out.ClientID, &out.Name, &out.CreatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !foundTenant) {
		return ClientSite{}, ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ClientSite{}, ErrConflict
	}
	return out, err
}

func (s *PgStore) RenameClientSite(ctx context.Context, clientID, siteID, name string) (ClientSite, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(siteID) {
		return ClientSite{}, ErrNotFound
	}
	trimmed := clip(strings.TrimSpace(name), 128)
	var out ClientSite
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			UPDATE client_sites cs
			   SET name = $3
			 WHERE cs.tenant_id = $1::uuid AND cs.id = $2::uuid
			 RETURNING cs.id::text, cs.tenant_id::text, cs.name, cs.created_at,
			           (SELECT count(*)::int FROM devices d WHERE d.tenant_id = cs.tenant_id AND d.site_id = cs.id AND d.status <> 'revoked')`,
			clientID, siteID, trimmed,
		).Scan(&out.ID, &out.ClientID, &out.Name, &out.CreatedAt, &out.DeviceCount)
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && out.ID == "") {
		return ClientSite{}, ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ClientSite{}, ErrConflict
	}
	return out, err
}

func (s *PgStore) DeleteClientSite(ctx context.Context, clientID, siteID string) error {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(siteID) {
		return ErrNotFound
	}
	deleted := false
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var found string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM client_sites WHERE tenant_id = $1::uuid AND id = $2::uuid`, clientID, siteID).Scan(&found); err != nil {
			return err
		}
		var activeCount int
		if err := tx.QueryRow(ctx, `SELECT count(*)::int FROM devices WHERE tenant_id = $1::uuid AND site_id = $2::uuid AND status <> 'revoked'`, clientID, siteID).Scan(&activeCount); err != nil {
			return err
		}
		if activeCount > 0 {
			return ErrSiteNotEmpty
		}
		// Detach any historical revoked device rows before deleting the empty site.
		if _, err := tx.Exec(ctx, `UPDATE devices SET site_id = NULL WHERE tenant_id = $1::uuid AND site_id = $2::uuid AND status = 'revoked'`, clientID, siteID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM client_sites WHERE tenant_id = $1::uuid AND id = $2::uuid`, clientID, siteID)
		if err != nil {
			return err
		}
		deleted = tag.RowsAffected() == 1
		return nil
	})
	if errors.Is(err, ErrSiteNotEmpty) {
		return ErrSiteNotEmpty
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23503" {
		return ErrSiteNotEmpty
	}
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !deleted) {
		return ErrNotFound
	}
	return err
}

func (s *PgStore) AssignDeviceSite(ctx context.Context, clientID, deviceID, siteID string) (Device, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(deviceID) {
		return Device{}, ErrNotFound
	}
	if siteID != "" && !isUUIDLiteral(siteID) {
		return Device{}, ErrNotFound
	}
	var siteArg any
	if siteID != "" {
		siteArg = siteID
	}
	updated := false
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		if siteID != "" {
			var foundSite string
			if err := tx.QueryRow(ctx, `SELECT id::text FROM client_sites WHERE tenant_id = $1::uuid AND id = $2::uuid`, clientID, siteID).Scan(&foundSite); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `
			UPDATE devices
			   SET site_id = $3::uuid
			 WHERE tenant_id = $1::uuid AND id = $2::uuid AND status <> 'revoked'`,
			clientID, deviceID, siteArg,
		)
		if err != nil {
			return err
		}
		updated = tag.RowsAffected() == 1
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !updated) {
		return Device{}, ErrNotFound
	}
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return Device{}, ErrNotFound
		}
		return Device{}, err
	}
	return s.GetDevice(ctx, clientID, deviceID)
}

// HTTP handlers ---------------------------------------------------------------

func (s *Server) handleListClientSites(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	sites, err := s.deps.Store.ListClientSites(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list sites")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sites": sites})
}

func (s *Server) handleCreateClientSite(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid site payload")
		return
	}
	name, err := validateStrictSingleLine("site name", body.Name, 1, 128)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	created, err := s.deps.Store.CreateClientSite(r.Context(), clientID, name)
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			writeError(w, http.StatusNotFound, "client not found")
		case errors.Is(err, ErrConflict):
			writeError(w, http.StatusConflict, "A site with that name already exists for this Client.")
		default:
			writeError(w, http.StatusInternalServerError, "failed to create site")
		}
		return
	}
	if _, admin, ok := auth.PrincipalFromContext(r.Context()); ok && admin != nil {
		if err := s.deps.Store.AppendAudit(r.Context(), AuditEntry{
			ClientID: clientID,
			Actor:    admin.ID,
			Action:   "site.created",
			Target:   created.ID,
			Details:  map[string]string{"name": created.Name},
		}); err != nil {
			slog.Warn("failed to record site.created audit", "client_id", clientID, "error", err)
		}
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleRenameClientSite(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid site payload")
		return
	}
	name, err := validateStrictSingleLine("site name", body.Name, 1, 128)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	siteID := strings.TrimSpace(r.PathValue("siteID"))
	renamed, err := s.deps.Store.RenameClientSite(r.Context(), clientID, siteID, name)
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			writeError(w, http.StatusNotFound, "site not found")
		case errors.Is(err, ErrConflict):
			writeError(w, http.StatusConflict, "A site with that name already exists for this Client.")
		default:
			writeError(w, http.StatusInternalServerError, "failed to rename site")
		}
		return
	}
	if _, admin, ok := auth.PrincipalFromContext(r.Context()); ok && admin != nil {
		if err := s.deps.Store.AppendAudit(r.Context(), AuditEntry{
			ClientID: clientID,
			Actor:    admin.ID,
			Action:   "site.updated",
			Target:   siteID,
			Details:  map[string]string{"name": renamed.Name},
		}); err != nil {
			slog.Warn("failed to record site.updated audit", "client_id", clientID, "error", err)
		}
	}
	writeJSON(w, http.StatusOK, renamed)
}

func (s *Server) handleDeleteClientSite(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	siteID := strings.TrimSpace(r.PathValue("siteID"))
	var body struct {
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSONStrict(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid delete site payload")
			return
		}
	}
	target := stepUpSiteDeleteV1{
		ClientID: clientID,
		SiteID:   siteID,
	}
	if !s.requireActionStepUp(w, r, StepUpActionSiteDelete, target, body.StepUp) {
		return
	}
	if err := s.deps.Store.DeleteClientSite(r.Context(), clientID, siteID); err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			writeError(w, http.StatusNotFound, "site not found")
		case errors.Is(err, ErrSiteNotEmpty):
			writeError(w, http.StatusConflict, "Cannot delete a site while devices are assigned to it.")
		default:
			writeError(w, http.StatusInternalServerError, "failed to delete site")
		}
		return
	}
	if _, admin, ok := auth.PrincipalFromContext(r.Context()); ok && admin != nil {
		if err := s.deps.Store.AppendAudit(r.Context(), AuditEntry{
			ClientID: clientID,
			Actor:    admin.ID,
			Action:   "site.deleted",
			Target:   siteID,
		}); err != nil {
			slog.Warn("failed to record site.deleted audit", "client_id", clientID, "error", err)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": siteID})
}

func (s *Server) handleAssignDeviceSite(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		SiteID *string `json:"site_id"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid device site payload")
		return
	}
	siteID := ""
	if body.SiteID != nil {
		v, err := validateStrictSingleLine("site_id", *body.SiteID, 0, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		siteID = v
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	deviceID := strings.TrimSpace(r.PathValue("deviceID"))
	dev, err := s.deps.Store.AssignDeviceSite(r.Context(), clientID, deviceID, siteID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "device or site not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to assign device site")
		return
	}
	writeJSON(w, http.StatusOK, dev)
}
