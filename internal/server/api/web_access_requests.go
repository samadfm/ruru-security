// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ruru-security/ruru/internal/server/auth"
)

const (
	webAccessRequestMaxReasonChars = 200
)

// WebAccessRequest represents a request from a device user to access a blocked site.
type WebAccessRequest struct {
	ID             string     `json:"id"`
	ClientID       string     `json:"client_id"`
	ClientName     string     `json:"client_name,omitempty"`
	DeviceID       string     `json:"device_id"`
	DeviceHostname string     `json:"device_hostname,omitempty"`
	Requester      string     `json:"requester"`
	Domain         string     `json:"domain"`
	Reason         string     `json:"reason"`
	Source         string     `json:"source"` // "feed", "list", "category"
	Status         string     `json:"status"` // "pending", "approved", "declined", "expired"
	DecidedBy      string     `json:"decided_by,omitempty"`
	Scope          string     `json:"scope,omitempty"` // "device", "client"
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

// MemStore implementation -----------------------------------------------------

func (m *MemStore) ListWebAccessRequests(_ context.Context, clientID string, statusFilter string, now time.Time, limit int, offset int) ([]WebAccessRequest, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if clientID != "" {
		if _, ok := m.clients[clientID]; !ok {
			return nil, ErrNotFound
		}
	}
	out := make([]WebAccessRequest, 0)
	for _, req := range m.webAccessRequests {
		if clientID != "" && req.ClientID != clientID {
			continue
		}
		if statusFilter != "" && req.Status != statusFilter {
			continue
		}
		if req.Status == "pending" && req.ExpiresAt != nil && req.ExpiresAt.Before(now) {
			continue // Skip expired pending requests
		}
		out = append(out, req)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if offset > 0 && offset < len(out) {
		out = out[offset:]
	}
	if limit > 0 && limit < len(out) {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemStore) CreateWebAccessRequest(_ context.Context, rec WebAccessRequest) (WebAccessRequest, error) {
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return WebAccessRequest{}, err
		}
		rec.ID = id
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[rec.ClientID]; !ok {
		return WebAccessRequest{}, ErrNotFound
	}
	if rec.DeviceID != "" {
		devs := m.devices[rec.ClientID]
		if devs == nil {
			return WebAccessRequest{}, ErrNotFound
		}
		if _, ok := devs[rec.DeviceID]; !ok {
			return WebAccessRequest{}, ErrNotFound
		}
	}
	if m.webAccessRequests == nil {
		m.webAccessRequests = make(map[string]WebAccessRequest)
	}
	// Check for existing pending request for same device and domain (dedupe)
	for _, existing := range m.webAccessRequests {
		if existing.ClientID == rec.ClientID && existing.DeviceID == rec.DeviceID &&
			strings.EqualFold(existing.Domain, rec.Domain) && existing.Status == "pending" {
			return existing, nil // Return existing pending request
		}
	}
	m.webAccessRequests[rec.ID] = rec
	return rec, nil
}

func (m *MemStore) UpdateWebAccessRequest(_ context.Context, clientID, requestID, status, decidedBy, scope string, expiresAt *time.Time) (WebAccessRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.webAccessRequests == nil {
		return WebAccessRequest{}, ErrNotFound
	}
	req, ok := m.webAccessRequests[requestID]
	if !ok || req.ClientID != clientID {
		return WebAccessRequest{}, ErrNotFound
	}
	if req.Status != "pending" {
		return WebAccessRequest{}, errors.New("request is not pending")
	}
	req.Status = status
	req.DecidedBy = decidedBy
	req.Scope = scope
	req.ExpiresAt = expiresAt
	m.webAccessRequests[requestID] = req
	return req, nil
}

// PgStore implementation ------------------------------------------------------

const webAccessRequestCols = `id::text, tenant_id::text, client_id::text, device_id::text,
	requester, domain, reason, source, status, decided_by, scope, expires_at, created_at`

func scanWebAccessRequest(row pgx.Row) (WebAccessRequest, error) {
	var rec WebAccessRequest
	var decidedBy, scope *string
	var expiresAt *time.Time
	err := row.Scan(
		&rec.ID,
		&rec.ClientID,
		&rec.DeviceID,
		&rec.Requester,
		&rec.Domain,
		&rec.Reason,
		&rec.Source,
		&rec.Status,
		&decidedBy,
		&scope,
		&expiresAt,
		&rec.CreatedAt,
	)
	if err != nil {
		return WebAccessRequest{}, err
	}
	if decidedBy != nil {
		rec.DecidedBy = *decidedBy
	}
	if scope != nil {
		rec.Scope = *scope
	}
	if expiresAt != nil {
		rec.ExpiresAt = expiresAt
	}
	return rec, nil
}

func (s *PgStore) ListWebAccessRequests(ctx context.Context, clientID string, statusFilter string, now time.Time, limit int, offset int) ([]WebAccessRequest, error) {
	if clientID != "" && !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	out := []WebAccessRequest{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		query := `
			SELECT ` + webAccessRequestCols + `
			  FROM web_access_requests
			 WHERE tenant_id = $1::uuid`
		args := []any{clientID}
		argIdx := 2
		if statusFilter != "" {
			query += ` AND status = $` + strconv.Itoa(argIdx)
			args = append(args, statusFilter)
			argIdx++
		}
		query += ` AND (status <> 'pending' OR expires_at IS NULL OR expires_at > $` + strconv.Itoa(argIdx) + `)`
		args = append(args, now.UTC())
		argIdx++
		query += ` ORDER BY created_at DESC`
		if limit > 0 {
			query += ` LIMIT $` + strconv.Itoa(argIdx)
			args = append(args, limit)
			argIdx++
		}
		if offset > 0 {
			query += ` OFFSET $` + strconv.Itoa(argIdx)
			args = append(args, offset)
		}
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			rec, scanErr := scanWebAccessRequest(rows)
			if scanErr != nil {
				return scanErr
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) CreateWebAccessRequest(ctx context.Context, rec WebAccessRequest) (WebAccessRequest, error) {
	if !isUUIDLiteral(rec.ClientID) {
		return WebAccessRequest{}, ErrNotFound
	}
	if !isUUIDLiteral(rec.DeviceID) {
		return WebAccessRequest{}, ErrNotFound
	}
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return WebAccessRequest{}, err
		}
		rec.ID = id
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = s.now().UTC()
	}
	var out WebAccessRequest
	err := s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		// Verify target Client and device inside this Client exist under RLS.
		var foundTenant string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id = $1::uuid`, rec.ClientID).Scan(&foundTenant); err != nil {
			return err
		}
		var foundDev string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM devices WHERE tenant_id = $1::uuid AND id = $2::uuid AND status <> 'revoked'`, rec.ClientID, rec.DeviceID).Scan(&foundDev); err != nil {
			return err
		}
		// Check for existing pending request for same device and domain (dedupe)
		var existingID string
		err := tx.QueryRow(ctx, `
			SELECT id::text FROM web_access_requests
			 WHERE tenant_id = $1::uuid AND device_id = $2::uuid AND lower(domain) = lower($3) AND status = 'pending'`,
			rec.ClientID, rec.DeviceID, rec.Domain,
		).Scan(&existingID)
		if err == nil {
			// Return existing pending request
			row := tx.QueryRow(ctx, `SELECT `+webAccessRequestCols+` FROM web_access_requests WHERE id = $1::uuid`, existingID)
			out, err = scanWebAccessRequest(row)
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		row := tx.QueryRow(ctx, `
			INSERT INTO web_access_requests (
				id, tenant_id, client_id, device_id, requester, domain, reason, source, status, created_at
			) VALUES (
				$1::uuid, $2::uuid, $3::uuid, $4::uuid, $5, $6, $7, $8, $9, $10
			) RETURNING `+webAccessRequestCols,
			rec.ID, rec.ClientID, rec.ClientID, rec.DeviceID,
			clip(rec.Requester, 256), clip(strings.ToLower(strings.TrimSpace(rec.Domain)), 253),
			clip(strings.TrimSpace(rec.Reason), webAccessRequestMaxReasonChars),
			rec.Source, rec.Status, rec.CreatedAt,
		)
		var scanErr error
		out, scanErr = scanWebAccessRequest(row)
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return WebAccessRequest{}, ErrNotFound
	}
	return out, err
}

func (s *PgStore) UpdateWebAccessRequest(ctx context.Context, clientID, requestID, status, decidedBy, scope string, expiresAt *time.Time) (WebAccessRequest, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(requestID) {
		return WebAccessRequest{}, ErrNotFound
	}
	if status != "approved" && status != "declined" && status != "expired" {
		return WebAccessRequest{}, errors.New("invalid status transition")
	}
	if status == "approved" && scope != "device" && scope != "client" {
		return WebAccessRequest{}, errors.New("approved request must have scope 'device' or 'client'")
	}
	var out WebAccessRequest
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		// Verify request exists and is pending
		var currentStatus string
		err := tx.QueryRow(ctx, `
			SELECT status FROM web_access_requests
			 WHERE tenant_id = $1::uuid AND id = $2::uuid`,
			clientID, requestID,
		).Scan(&currentStatus)
		if err != nil {
			return err
		}
		if currentStatus != "pending" {
			return errors.New("request is not pending")
		}
		var expiresAtArg any
		if expiresAt != nil {
			expiresAtArg = expiresAt
		}
		row := tx.QueryRow(ctx, `
			UPDATE web_access_requests
			   SET status = $3, decided_by = $4, scope = $5, expires_at = $6
			 WHERE tenant_id = $1::uuid AND id = $2::uuid
			RETURNING `+webAccessRequestCols,
			clientID, requestID, status, clip(decidedBy, 254), scope, expiresAtArg,
		)
		var scanErr error
		out, scanErr = scanWebAccessRequest(row)
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && out.ID == "") {
		return WebAccessRequest{}, ErrNotFound
	}
	return out, err
}

// HTTP handlers ---------------------------------------------------------------

func (s *Server) enrichWebAccessRequests(items []WebAccessRequest, clientsByID map[string]string, devicesByID map[string]string) []WebAccessRequest {
	out := make([]WebAccessRequest, 0, len(items))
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

func (s *Server) handleListWebAccessRequests(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	limitStr := strings.TrimSpace(r.URL.Query().Get("limit"))
	offsetStr := strings.TrimSpace(r.URL.Query().Get("offset"))
	limit := 100
	offset := 0
	if limitStr != "" {
		if v, err := strconv.Atoi(limitStr); err == nil && v > 0 && v <= 1000 {
			limit = v
		}
	}
	if offsetStr != "" {
		if v, err := strconv.Atoi(offsetStr); err == nil && v >= 0 {
			offset = v
		}
	}
	now := s.serverNow()
	reqs, err := s.deps.Store.ListWebAccessRequests(r.Context(), clientID, statusFilter, now, limit, offset)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list web access requests")
		return
	}
	c, _ := s.deps.Store.GetClient(r.Context(), clientID)
	devs, _ := s.deps.Store.ListDevices(r.Context(), clientID)
	devicesByID := make(map[string]string, len(devs))
	for _, d := range devs {
		devicesByID[d.ID] = d.Hostname
	}
	enriched := s.enrichWebAccessRequests(reqs, map[string]string{c.ID: c.Name}, devicesByID)
	writeJSON(w, http.StatusOK, map[string]any{"requests": enriched})
}

func (s *Server) handleListFleetWebAccessRequests(w http.ResponseWriter, r *http.Request) {
	_, admin, ok := auth.PrincipalFromContext(r.Context())
	if !ok || admin == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	limitStr := strings.TrimSpace(r.URL.Query().Get("limit"))
	offsetStr := strings.TrimSpace(r.URL.Query().Get("offset"))
	limit := 100
	offset := 0
	if limitStr != "" {
		if v, err := strconv.Atoi(limitStr); err == nil && v > 0 && v <= 1000 {
			limit = v
		}
	}
	if offsetStr != "" {
		if v, err := strconv.Atoi(offsetStr); err == nil && v >= 0 {
			offset = v
		}
	}
	now := s.serverNow()
	clients, err := s.deps.Store.ListClients(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load clients")
		return
	}
	clientsByID := make(map[string]string, len(clients))
	devicesByID := make(map[string]string)
	allReqs := make([]WebAccessRequest, 0)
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
		reqs, err := s.deps.Store.ListWebAccessRequests(r.Context(), c.ID, statusFilter, now, limit, offset)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load web access requests")
			return
		}
		allReqs = append(allReqs, reqs...)
	}
	enriched := s.enrichWebAccessRequests(allReqs, clientsByID, devicesByID)
	writeJSON(w, http.StatusOK, map[string]any{"requests": enriched})
}

func (s *Server) handleApproveWebAccessRequest(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	requestID := strings.TrimSpace(r.PathValue("requestID"))
	var body struct {
		Scope       string                  `json:"scope"`        // "device" or "client"
		ExpiresDays int                     `json:"expires_days"` // 0 = no expiry
		StepUp      *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid approval payload")
		return
	}
	scope := strings.TrimSpace(body.Scope)
	if scope != "device" && scope != "client" {
		writeError(w, http.StatusBadRequest, "scope must be 'device' or 'client'")
		return
	}
	if body.ExpiresDays < 0 || body.ExpiresDays > 365 {
		writeError(w, http.StatusBadRequest, "expires_days must be between 0 and 365")
		return
	}

	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	target := stepUpWebAccessRequestApproveV1{
		ClientID:    clientID,
		RequestID:   requestID,
		Scope:       scope,
		ExpiresDays: body.ExpiresDays,
	}
	if !s.requireActionStepUp(w, r, StepUpActionWebAccessRequestApprove, target, body.StepUp) {
		return
	}

	var expiresAt *time.Time
	if body.ExpiresDays > 0 {
		t := s.serverNow().Add(time.Duration(body.ExpiresDays) * 24 * time.Hour)
		expiresAt = &t
	}
	now := s.serverNow()
	updated, err := s.deps.Store.UpdateWebAccessRequest(r.Context(), clientID, requestID, "approved", adm.Email, scope, expiresAt)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "request not found")
			return
		}
		if strings.Contains(err.Error(), "not pending") {
			writeError(w, http.StatusConflict, "request is no longer pending")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to approve request")
		return
	}

	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	if err := s.deps.Store.AppendAudit(auditCtx, AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "web.request.approved",
		Target:   updated.ID,
		Details: map[string]string{
			"domain":       updated.Domain,
			"device_id":    updated.DeviceID,
			"scope":        scope,
			"expires_days": strconv.Itoa(body.ExpiresDays),
			"source_ip":    s.clientIPForAudit(r),
		},
		At: now,
	}); err != nil {
		log.Printf("audit: failed to record web.request.approved: %v", err)
	}

	c, _ := s.deps.Store.GetClient(r.Context(), clientID)
	d, _ := s.deps.Store.GetDevice(r.Context(), clientID, updated.DeviceID)
	enriched := s.enrichWebAccessRequests(
		[]WebAccessRequest{updated},
		map[string]string{c.ID: c.Name},
		map[string]string{updated.DeviceID: d.Hostname},
	)
	writeJSON(w, http.StatusOK, enriched[0])
}

func (s *Server) handleDeclineWebAccessRequest(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	requestID := strings.TrimSpace(r.PathValue("requestID"))
	var body struct {
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid decline payload")
		return
	}

	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	target := stepUpWebAccessRequestDeclineV1{
		ClientID:  clientID,
		RequestID: requestID,
	}
	if !s.requireActionStepUp(w, r, StepUpActionWebAccessRequestDecline, target, body.StepUp) {
		return
	}

	now := s.serverNow()
	updated, err := s.deps.Store.UpdateWebAccessRequest(r.Context(), clientID, requestID, "declined", adm.Email, "", nil)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "request not found")
			return
		}
		if strings.Contains(err.Error(), "not pending") {
			writeError(w, http.StatusConflict, "request is no longer pending")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to decline request")
		return
	}

	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	if err := s.deps.Store.AppendAudit(auditCtx, AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "web.request.declined",
		Target:   updated.ID,
		Details: map[string]string{
			"domain":    updated.Domain,
			"device_id": updated.DeviceID,
			"source_ip": s.clientIPForAudit(r),
		},
		At: now,
	}); err != nil {
		log.Printf("audit: failed to record web.request.declined: %v", err)
	}

	c, _ := s.deps.Store.GetClient(r.Context(), clientID)
	d, _ := s.deps.Store.GetDevice(r.Context(), clientID, updated.DeviceID)
	enriched := s.enrichWebAccessRequests(
		[]WebAccessRequest{updated},
		map[string]string{c.ID: c.Name},
		map[string]string{updated.DeviceID: d.Hostname},
	)
	writeJSON(w, http.StatusOK, enriched[0])
}
