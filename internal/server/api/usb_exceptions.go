// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgconn"
	"github.com/jackc/pgx/v5"

	"github.com/ruru-security/ruru/internal/server/auth"
)

const (
	usbExceptionMinReasonChars = 20
	usbExceptionMaxReasonChars = 1000
	usbExceptionMaxDays        = 90
)

// USBException records a time-bounded, owner-approved exception for USB/removable
// storage access for either a whole Client (DeviceID == "") or 1 specific device.
// The exception temporarily changes the USB mode from the policy setting.
type USBException struct {
	ID                  string     `json:"id"`
	ClientID            string     `json:"client_id"`
	ClientName          string     `json:"client_name,omitempty"`
	DeviceID            string     `json:"device_id,omitempty"`
	DeviceHostname      string     `json:"device_hostname,omitempty"`
	Mode                string     `json:"mode"` // "allow" or "read_only"
	Reason              string     `json:"reason"`
	CompensatingControl string     `json:"compensating_control,omitempty"`
	CreatedBy           string     `json:"created_by"`
	CreatedByID         string     `json:"created_by_id,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	ExpiresAt           time.Time  `json:"expires_at"`
	RevokedAt           *time.Time `json:"revoked_at,omitempty"`
	RevokedBy           string     `json:"revoked_by,omitempty"`
}

func (e USBException) isActiveAt(now time.Time) bool {
	return e.RevokedAt == nil && e.ExpiresAt.After(now)
}

// MemStore implementation -----------------------------------------------------

func (m *MemStore) CreateUSBException(_ context.Context, rec USBException) (USBException, error) {
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return USBException{}, err
		}
		rec.ID = id
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[rec.ClientID]; !ok {
		return USBException{}, ErrNotFound
	}
	if rec.DeviceID != "" {
		devs := m.devices[rec.ClientID]
		if devs == nil {
			return USBException{}, ErrNotFound
		}
		if _, ok := devs[rec.DeviceID]; !ok {
			return USBException{}, ErrNotFound
		}
	}
	if m.usbExceptions == nil {
		m.usbExceptions = make(map[string]USBException)
	}
	// Supersede any existing unrevoked exception for the same (ClientID, DeviceID).
	revokedAt := rec.CreatedAt
	for id, cur := range m.usbExceptions {
		if cur.ClientID == rec.ClientID && cur.DeviceID == rec.DeviceID && cur.RevokedAt == nil {
			cur.RevokedAt = &revokedAt
			cur.RevokedBy = rec.CreatedBy
			m.usbExceptions[id] = cur
		}
	}
	m.usbExceptions[rec.ID] = rec
	return rec, nil
}

func (m *MemStore) ListUSBExceptions(_ context.Context, clientID string, now time.Time) ([]USBException, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]USBException, 0)
	for _, cur := range m.usbExceptions {
		if clientID != "" && cur.ClientID != clientID {
			continue
		}
		if !cur.isActiveAt(now) {
			continue
		}
		out = append(out, cur)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].ExpiresAt.Equal(out[j].ExpiresAt) {
			return out[i].ExpiresAt.Before(out[j].ExpiresAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *MemStore) RevokeUSBException(_ context.Context, clientID, exceptionID, revokedBy string, at time.Time) (USBException, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.usbExceptions == nil {
		return USBException{}, ErrNotFound
	}
	cur, ok := m.usbExceptions[exceptionID]
	if !ok || cur.ClientID != clientID {
		return USBException{}, ErrNotFound
	}
	if cur.RevokedAt == nil {
		ts := at.UTC()
		cur.RevokedAt = &ts
		cur.RevokedBy = revokedBy
		m.usbExceptions[exceptionID] = cur
	}
	return cur, nil
}

// PgStore implementation ------------------------------------------------------

const usbExceptionCols = `id::text, tenant_id::text, COALESCE(device_id::text, ''), mode,
	reason, compensating_control, created_by, COALESCE(created_by_id::text, ''),
	created_at, expires_at, revoked_at, revoked_by`

func scanUSBException(row pgx.Row) (USBException, error) {
	var rec USBException
	err := row.Scan(
		&rec.ID,
		&rec.ClientID,
		&rec.DeviceID,
		&rec.Mode,
		&rec.Reason,
		&rec.CompensatingControl,
		&rec.CreatedBy,
		&rec.CreatedByID,
		&rec.CreatedAt,
		&rec.ExpiresAt,
		&rec.RevokedAt,
		&rec.RevokedBy,
	)
	return rec, err
}

func (s *PgStore) CreateUSBException(ctx context.Context, rec USBException) (USBException, error) {
	if !isUUIDLiteral(rec.ClientID) {
		return USBException{}, ErrNotFound
	}
	if rec.DeviceID != "" && !isUUIDLiteral(rec.DeviceID) {
		return USBException{}, ErrNotFound
	}
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return USBException{}, err
		}
		rec.ID = id
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = s.now().UTC()
	}
	var devArg any
	if rec.DeviceID != "" {
		devArg = rec.DeviceID
	}
	var createdByIDArg any
	if isUUIDLiteral(rec.CreatedByID) {
		createdByIDArg = rec.CreatedByID
	}
	var out USBException
	err := s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		// Verify target Client (and optional device inside this Client) exists under RLS.
		var foundTenant string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id = $1::uuid`, rec.ClientID).Scan(&foundTenant); err != nil {
			return err
		}
		if rec.DeviceID != "" {
			var foundDev string
			if err := tx.QueryRow(ctx, `SELECT id::text FROM devices WHERE tenant_id = $1::uuid AND id = $2::uuid AND status <> 'revoked'`, rec.ClientID, rec.DeviceID).Scan(&foundDev); err != nil {
				return err
			}
		}
		// Supersede any existing unrevoked row for the same (tenant_id, device_id).
		if _, err := tx.Exec(ctx, `
			UPDATE usb_exceptions
			   SET revoked_at = $4, revoked_by = $5
			 WHERE tenant_id = $1::uuid
			   AND COALESCE(device_id, '00000000-0000-0000-0000-000000000000'::uuid) = COALESCE($2::uuid, '00000000-0000-0000-0000-000000000000'::uuid)
			   AND revoked_at IS NULL`,
			rec.ClientID, devArg, rec.Mode, rec.CreatedAt, clip(rec.CreatedBy, 254),
		); err != nil {
			return err
		}
		row := tx.QueryRow(ctx, `
			INSERT INTO usb_exceptions (
				id, tenant_id, device_id, mode, reason, compensating_control,
				created_by, created_by_id, created_at, expires_at
			) VALUES (
				$1::uuid, $2::uuid, $3::uuid, $4, $5, $6,
				$7, $8::uuid, $9, $10
			) RETURNING `+usbExceptionCols,
			rec.ID, rec.ClientID, devArg, rec.Mode,
			clip(strings.TrimSpace(rec.Reason), usbExceptionMaxReasonChars),
			clip(strings.TrimSpace(rec.CompensatingControl), usbExceptionMaxReasonChars),
			clip(rec.CreatedBy, 254), createdByIDArg, rec.CreatedAt, rec.ExpiresAt,
		)
		var scanErr error
		out, scanErr = scanUSBException(row)
		if scanErr != nil {
			var pgErr *pgconn.PgError
			if errors.As(scanErr, &pgErr) && pgErr.Code == "23505" {
				// Unique violation on usb_exceptions_one_active_per_device.
				// Re-read the active exception and return it.
				row2 := tx.QueryRow(ctx, `
					SELECT `+usbExceptionCols+`
					  FROM usb_exceptions
					 WHERE tenant_id = $1::uuid
					   AND COALESCE(device_id, '00000000-0000-0000-0000-000000000000'::uuid) = COALESCE($2::uuid, '00000000-0000-0000-0000-000000000000'::uuid)
					   AND revoked_at IS NULL
					 ORDER BY created_at DESC
					 LIMIT 1`,
					rec.ClientID, devArg,
				)
				out, scanErr = scanUSBException(row2)
			}
		}
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return USBException{}, ErrNotFound
	}
	return out, err
}

func (s *PgStore) ListUSBExceptions(ctx context.Context, clientID string, now time.Time) ([]USBException, error) {
	if clientID != "" && !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	out := []USBException{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var (
			rows pgx.Rows
			err  error
		)
		if clientID != "" {
			rows, err = tx.Query(ctx, `
				SELECT `+usbExceptionCols+`
				  FROM usb_exceptions
				 WHERE tenant_id = $1::uuid AND revoked_at IS NULL AND expires_at > $2
				 ORDER BY expires_at ASC, id ASC`, clientID, now.UTC())
		} else {
			rows, err = tx.Query(ctx, `
				SELECT `+usbExceptionCols+`
				  FROM usb_exceptions
				 WHERE revoked_at IS NULL AND expires_at > $1
				 ORDER BY expires_at ASC, id ASC`, now.UTC())
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			rec, scanErr := scanUSBException(rows)
			if scanErr != nil {
				return scanErr
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) RevokeUSBException(ctx context.Context, clientID, exceptionID, revokedBy string, at time.Time) (USBException, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(exceptionID) {
		return USBException{}, ErrNotFound
	}
	var out USBException
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			UPDATE usb_exceptions
			   SET revoked_at = COALESCE(revoked_at, $3),
			       revoked_by = CASE WHEN revoked_at IS NULL THEN $4 ELSE revoked_by END
			 WHERE tenant_id = $1::uuid AND id = $2::uuid
			 RETURNING `+usbExceptionCols,
			clientID, exceptionID, at.UTC(), clip(revokedBy, 254),
		)
		var scanErr error
		out, scanErr = scanUSBException(row)
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && out.ID == "") {
		return USBException{}, ErrNotFound
	}
	return out, err
}

// HTTP handlers ---------------------------------------------------------------

func (s *Server) enrichUSBExceptions(items []USBException, clientsByID map[string]string, devicesByID map[string]string) []USBException {
	out := make([]USBException, 0, len(items))
	for _, item := range items {
		if cname := clientsByID[item.ClientID]; cname != "" {
			item.ClientName = cname
		}
		if item.DeviceID != "" {
			if dname := devicesByID[item.DeviceID]; dname != "" {
				item.DeviceHostname = dname
			}
		}
		out = append(out, item)
	}
	return out
}

func (s *Server) handleListFleetUSBExceptions(w http.ResponseWriter, r *http.Request) {
	_, admin, ok := auth.PrincipalFromContext(r.Context())
	if !ok || admin == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	now := s.serverNow()
	clients, err := s.deps.Store.ListClients(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load clients")
		return
	}
	clientsByID := make(map[string]string, len(clients))
	devicesByID := make(map[string]string)
	exceptions := make([]USBException, 0)
	for _, c := range clients {
		if !admin.CanAccessTenant(c.ID) {
			continue
		}
		clientsByID[c.ID] = c.Name
		devs, err := s.deps.Store.ListDevices(r.Context(), c.ID)
		if err == nil {
			for _, d := range devs {
				devicesByID[d.ID] = d.Hostname
			}
		}
		ce, err := s.deps.Store.ListUSBExceptions(r.Context(), c.ID, now)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load USB exceptions")
			return
		}
		exceptions = append(exceptions, ce...)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"exceptions": s.enrichUSBExceptions(exceptions, clientsByID, devicesByID),
	})
}

func (s *Server) handleListClientUSBExceptions(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	c, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	now := s.serverNow()
	devs, _ := s.deps.Store.ListDevices(r.Context(), clientID)
	devicesByID := make(map[string]string, len(devs))
	for _, d := range devs {
		devicesByID[d.ID] = d.Hostname
	}
	items, err := s.deps.Store.ListUSBExceptions(r.Context(), clientID, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load USB exceptions")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"exceptions": s.enrichUSBExceptions(items, map[string]string{c.ID: c.Name}, devicesByID),
	})
}

func (s *Server) handleCreateUSBException(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || (adm.Role != auth.RoleOwner && adm.Role != auth.RoleClientAdmin && adm.Role != auth.RoleMSPAdmin && adm.Role != auth.RoleTechnician) {
		writeError(w, http.StatusForbidden, "Insufficient permissions to manage USB exceptions.")
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	if adm.Role != auth.RoleOwner && !adm.CanAccessTenant(clientID) {
		writeError(w, http.StatusForbidden, "Cannot access this client.")
		return
	}
	var body struct {
		DeviceID            string                  `json:"device_id,omitempty"`
		Mode                string                  `json:"mode"`
		Reason              string                  `json:"reason"`
		CompensatingControl string                  `json:"compensating_control,omitempty"`
		ExpiresDays         int                     `json:"expires_days"`
		StepUp              *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid exception request")
		return
	}
	mode := strings.TrimSpace(body.Mode)
	if mode != "allow" && mode != "read_only" {
		writeError(w, http.StatusBadRequest, "mode must be 'allow' or 'read_only'")
		return
	}
	deviceID := strings.TrimSpace(body.DeviceID)
	reason := strings.TrimSpace(body.Reason)
	compControl := strings.TrimSpace(body.CompensatingControl)

	if body.ExpiresDays < 1 || body.ExpiresDays > usbExceptionMaxDays {
		writeError(w, http.StatusBadRequest, "Exceptions must expire within 1 to 90 days. Permanent exceptions are not allowed.")
		return
	}
	reasonLen := utf8.RuneCountInString(reason)
	if reasonLen < usbExceptionMinReasonChars || reasonLen > usbExceptionMaxReasonChars {
		writeError(w, http.StatusBadRequest, "Exception reason must be between 20 and 1000 characters.")
		return
	}
	if utf8.RuneCountInString(compControl) > usbExceptionMaxReasonChars {
		writeError(w, http.StatusBadRequest, "Compensating control must be at most 1000 characters.")
		return
	}

	clientRec, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "Client not found.")
		return
	}
	var devHostname string
	if deviceID != "" {
		dev, err := s.deps.Store.GetDevice(r.Context(), clientID, deviceID)
		if err != nil {
			writeError(w, http.StatusNotFound, "Device not found in this Client.")
			return
		}
		devHostname = dev.Hostname
	}

	target := stepUpUSBExceptionCreateV1{
		ClientID:    clientID,
		DeviceID:    deviceID,
		Mode:        mode,
		ExpiresDays: body.ExpiresDays,
	}
	if !s.requireActionStepUp(w, r, StepUpActionUSBExceptionCreate, target, body.StepUp) {
		return
	}

	now := s.serverNow()
	expiresAt := now.Add(time.Duration(target.ExpiresDays) * 24 * time.Hour)
	created, err := s.deps.Store.CreateUSBException(r.Context(), USBException{
		ClientID:            target.ClientID,
		DeviceID:            target.DeviceID,
		Mode:                target.Mode,
		Reason:              reason,
		CompensatingControl: compControl,
		CreatedBy:           adm.Email,
		CreatedByID:         adm.ID,
		CreatedAt:           now,
		ExpiresAt:           expiresAt,
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "Client or device not found.")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to save USB exception.")
		return
	}

	scopeKind := "client"
	if target.DeviceID != "" {
		scopeKind = "device"
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	if err := s.deps.Store.AppendAudit(auditCtx, AuditEntry{
		ClientID: target.ClientID,
		Actor:    adm.Email,
		Action:   "usb.exception_created",
		Target:   created.ID,
		Details: map[string]string{
			"mode":         target.Mode,
			"scope":        scopeKind,
			"device_id":    target.DeviceID,
			"expires_days": strconv.Itoa(target.ExpiresDays),
			"expires_at":   expiresAt.UTC().Format(time.RFC3339),
			"source_ip":    s.clientIPForAudit(r),
		},
		At: now,
	}); err != nil {
		_, _ = s.deps.Store.RevokeUSBException(r.Context(), target.ClientID, created.ID, "audit_rollback", now)
		writeError(w, http.StatusInternalServerError, "Could not record audit entry.")
		return
	}

	enriched := s.enrichUSBExceptions(
		[]USBException{created},
		map[string]string{clientRec.ID: clientRec.Name},
		map[string]string{deviceID: devHostname},
	)
	writeJSON(w, http.StatusCreated, enriched[0])
}

func (s *Server) handleRevokeUSBException(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || (adm.Role != auth.RoleOwner && adm.Role != auth.RoleClientAdmin && adm.Role != auth.RoleMSPAdmin && adm.Role != auth.RoleTechnician) {
		writeError(w, http.StatusForbidden, "Insufficient permissions to manage USB exceptions.")
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	if adm.Role != auth.RoleOwner && !adm.CanAccessTenant(clientID) {
		writeError(w, http.StatusForbidden, "Cannot access this client.")
		return
	}
	exceptionID := strings.TrimSpace(r.PathValue("exceptionID"))
	now := s.serverNow()
	revoked, err := s.deps.Store.RevokeUSBException(r.Context(), clientID, exceptionID, adm.Email, now)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "Exception not found.")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to end USB exception.")
		return
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	if err := s.deps.Store.AppendAudit(auditCtx, AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "usb.exception_revoked",
		Target:   revoked.ID,
		Details: map[string]string{
			"mode":      revoked.Mode,
			"device_id": revoked.DeviceID,
			"source_ip": s.clientIPForAudit(r),
		},
		At: now,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "Could not record audit entry.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": revoked.ID})
}
