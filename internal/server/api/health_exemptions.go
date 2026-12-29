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
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/ruru-security/ruru/internal/server/auth"
)

const (
	healthExemptionMinReasonChars = 20
	healthExemptionMaxReasonChars = 1000
	healthExemptionMaxDays        = 90
)

// HealthExemption records a time-bounded, owner-approved risk acceptance for 1
// health rule across either a whole Client (DeviceID == "") or 1 specific device.
// Permanent ignore is prohibited; the health score continues to count the gap.
type HealthExemption struct {
	ID                  string     `json:"id"`
	ClientID            string     `json:"client_id"`
	ClientName          string     `json:"client_name,omitempty"`
	DeviceID            string     `json:"device_id,omitempty"`
	DeviceHostname      string     `json:"device_hostname,omitempty"`
	RuleID              string     `json:"rule_id"`
	RuleTitle           string     `json:"rule_title,omitempty"`
	Reason              string     `json:"reason"`
	CompensatingControl string     `json:"compensating_control,omitempty"`
	CreatedBy           string     `json:"created_by"`
	CreatedByID         string     `json:"created_by_id,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	ExpiresAt           time.Time  `json:"expires_at"`
	RevokedAt           *time.Time `json:"revoked_at,omitempty"`
	RevokedBy           string     `json:"revoked_by,omitempty"`
}

func (e HealthExemption) isActiveAt(now time.Time) bool {
	return e.RevokedAt == nil && e.ExpiresAt.After(now)
}

// MemStore implementation -----------------------------------------------------

func (m *MemStore) CreateHealthExemption(_ context.Context, rec HealthExemption) (HealthExemption, error) {
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return HealthExemption{}, err
		}
		rec.ID = id
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[rec.ClientID]; !ok {
		return HealthExemption{}, ErrNotFound
	}
	if rec.DeviceID != "" {
		devs := m.devices[rec.ClientID]
		if devs == nil {
			return HealthExemption{}, ErrNotFound
		}
		if _, ok := devs[rec.DeviceID]; !ok {
			return HealthExemption{}, ErrNotFound
		}
	}
	if m.healthExemptions == nil {
		m.healthExemptions = make(map[string]HealthExemption)
	}
	// Supersede any existing unrevoked exemption for the same (ClientID, DeviceID, RuleID).
	revokedAt := rec.CreatedAt
	for id, cur := range m.healthExemptions {
		if cur.ClientID == rec.ClientID && cur.DeviceID == rec.DeviceID && cur.RuleID == rec.RuleID && cur.RevokedAt == nil {
			cur.RevokedAt = &revokedAt
			cur.RevokedBy = rec.CreatedBy
			m.healthExemptions[id] = cur
		}
	}
	m.healthExemptions[rec.ID] = rec
	return rec, nil
}

func (m *MemStore) ListHealthExemptions(_ context.Context, clientID string, now time.Time) ([]HealthExemption, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]HealthExemption, 0)
	for _, cur := range m.healthExemptions {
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

func (m *MemStore) RevokeHealthExemption(_ context.Context, clientID, exemptionID, revokedBy string, at time.Time) (HealthExemption, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.healthExemptions == nil {
		return HealthExemption{}, ErrNotFound
	}
	cur, ok := m.healthExemptions[exemptionID]
	if !ok || cur.ClientID != clientID {
		return HealthExemption{}, ErrNotFound
	}
	if cur.RevokedAt == nil {
		ts := at.UTC()
		cur.RevokedAt = &ts
		cur.RevokedBy = revokedBy
		m.healthExemptions[exemptionID] = cur
	}
	return cur, nil
}

// PgStore implementation ------------------------------------------------------

const healthExemptionCols = `id::text, tenant_id::text, COALESCE(device_id::text, ''), rule_id,
	reason, compensating_control, created_by, COALESCE(created_by_id::text, ''),
	created_at, expires_at, revoked_at, revoked_by`

func scanHealthExemption(row pgx.Row) (HealthExemption, error) {
	var rec HealthExemption
	err := row.Scan(
		&rec.ID,
		&rec.ClientID,
		&rec.DeviceID,
		&rec.RuleID,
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

func (s *PgStore) CreateHealthExemption(ctx context.Context, rec HealthExemption) (HealthExemption, error) {
	if !isUUIDLiteral(rec.ClientID) {
		return HealthExemption{}, ErrNotFound
	}
	if rec.DeviceID != "" && !isUUIDLiteral(rec.DeviceID) {
		return HealthExemption{}, ErrNotFound
	}
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return HealthExemption{}, err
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
	var out HealthExemption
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
		// Supersede any existing unrevoked row for the same (tenant_id, device_id, rule_id).
		if _, err := tx.Exec(ctx, `
			UPDATE health_exemptions
			   SET revoked_at = $4, revoked_by = $5
			 WHERE tenant_id = $1::uuid
			   AND COALESCE(device_id, '00000000-0000-0000-0000-000000000000'::uuid) = COALESCE($2::uuid, '00000000-0000-0000-0000-000000000000'::uuid)
			   AND rule_id = $3
			   AND revoked_at IS NULL`,
			rec.ClientID, devArg, rec.RuleID, rec.CreatedAt, clip(rec.CreatedBy, 254),
		); err != nil {
			return err
		}
		row := tx.QueryRow(ctx, `
			INSERT INTO health_exemptions (
				id, tenant_id, device_id, rule_id, reason, compensating_control,
				created_by, created_by_id, created_at, expires_at
			) VALUES (
				$1::uuid, $2::uuid, $3::uuid, $4, $5, $6,
				$7, $8::uuid, $9, $10
			) RETURNING `+healthExemptionCols,
			rec.ID, rec.ClientID, devArg, clip(rec.RuleID, 64),
			clip(strings.TrimSpace(rec.Reason), healthExemptionMaxReasonChars),
			clip(strings.TrimSpace(rec.CompensatingControl), healthExemptionMaxReasonChars),
			clip(rec.CreatedBy, 254), createdByIDArg, rec.CreatedAt, rec.ExpiresAt,
		)
		var scanErr error
		out, scanErr = scanHealthExemption(row)
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return HealthExemption{}, ErrNotFound
	}
	return out, err
}

func (s *PgStore) ListHealthExemptions(ctx context.Context, clientID string, now time.Time) ([]HealthExemption, error) {
	if clientID != "" && !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	out := []HealthExemption{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var (
			rows pgx.Rows
			err  error
		)
		if clientID != "" {
			rows, err = tx.Query(ctx, `
				SELECT `+healthExemptionCols+`
				  FROM health_exemptions
				 WHERE tenant_id = $1::uuid AND revoked_at IS NULL AND expires_at > $2
				 ORDER BY expires_at ASC, id ASC`, clientID, now.UTC())
		} else {
			rows, err = tx.Query(ctx, `
				SELECT `+healthExemptionCols+`
				  FROM health_exemptions
				 WHERE revoked_at IS NULL AND expires_at > $1
				 ORDER BY expires_at ASC, id ASC`, now.UTC())
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			rec, scanErr := scanHealthExemption(rows)
			if scanErr != nil {
				return scanErr
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) RevokeHealthExemption(ctx context.Context, clientID, exemptionID, revokedBy string, at time.Time) (HealthExemption, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(exemptionID) {
		return HealthExemption{}, ErrNotFound
	}
	var out HealthExemption
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			UPDATE health_exemptions
			   SET revoked_at = COALESCE(revoked_at, $3),
			       revoked_by = CASE WHEN revoked_at IS NULL THEN $4 ELSE revoked_by END
			 WHERE tenant_id = $1::uuid AND id = $2::uuid
			 RETURNING `+healthExemptionCols,
			clientID, exemptionID, at.UTC(), clip(revokedBy, 254),
		)
		var scanErr error
		out, scanErr = scanHealthExemption(row)
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && out.ID == "") {
		return HealthExemption{}, ErrNotFound
	}
	return out, err
}

// HTTP handlers ---------------------------------------------------------------

func (s *Server) serverNow() time.Time {
	if s.deps.Now != nil {
		return s.deps.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Server) enrichHealthExemptions(items []HealthExemption, clientsByID map[string]string, devicesByID map[string]string) []HealthExemption {
	ruleTitles := make(map[string]string, len(s.healthRules))
	for _, r := range s.healthRules {
		ruleTitles[r.ID] = r.PlainTitle
	}
	out := make([]HealthExemption, 0, len(items))
	for _, item := range items {
		item.RuleTitle = ruleTitles[item.RuleID]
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

func (s *Server) handleListFleetHealthExemptions(w http.ResponseWriter, r *http.Request) {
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
	exemptions := make([]HealthExemption, 0)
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
		ce, err := s.deps.Store.ListHealthExemptions(r.Context(), c.ID, now)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load health exemptions")
			return
		}
		exemptions = append(exemptions, ce...)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"exemptions": s.enrichHealthExemptions(exemptions, clientsByID, devicesByID),
	})
}

func (s *Server) handleListClientHealthExemptions(w http.ResponseWriter, r *http.Request) {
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
	items, err := s.deps.Store.ListHealthExemptions(r.Context(), clientID, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load health exemptions")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"exemptions": s.enrichHealthExemptions(items, map[string]string{c.ID: c.Name}, devicesByID),
	})
}

func (s *Server) handleCreateHealthExemption(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "Only the Ruru owner can approve a health risk exemption.")
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var body struct {
		DeviceID            string                  `json:"device_id,omitempty"`
		RuleID              string                  `json:"rule_id"`
		Reason              string                  `json:"reason"`
		CompensatingControl string                  `json:"compensating_control,omitempty"`
		ExpiresDays         int                     `json:"expires_days"`
		StepUp              *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid exemption request")
		return
	}
	ruleID := strings.TrimSpace(body.RuleID)
	deviceID := strings.TrimSpace(body.DeviceID)
	reason := strings.TrimSpace(body.Reason)
	compControl := strings.TrimSpace(body.CompensatingControl)

	if body.ExpiresDays < 1 || body.ExpiresDays > healthExemptionMaxDays {
		writeError(w, http.StatusBadRequest, "Exemptions must expire within 1 to 90 days. Permanent ignore is not allowed.")
		return
	}
	reasonLen := utf8.RuneCountInString(reason)
	if reasonLen < healthExemptionMinReasonChars || reasonLen > healthExemptionMaxReasonChars {
		writeError(w, http.StatusBadRequest, "Exemption reason must be between 20 and 1000 characters.")
		return
	}
	if utf8.RuneCountInString(compControl) > healthExemptionMaxReasonChars {
		writeError(w, http.StatusBadRequest, "Compensating control must be at most 1000 characters.")
		return
	}

	knownRule := false
	for _, rule := range s.healthRules {
		if rule.ID == ruleID && rule.Status != "planned" {
			knownRule = true
			break
		}
	}
	if !knownRule {
		writeError(w, http.StatusBadRequest, "Unknown or planned health rule.")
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

	target := stepUpHealthExemptionCreateV1{
		ClientID:    clientID,
		DeviceID:    deviceID,
		RuleID:      ruleID,
		ExpiresDays: body.ExpiresDays,
	}
	if !s.requireActionStepUp(w, r, StepUpActionHealthExemptionCreate, target, body.StepUp) {
		return
	}

	now := s.serverNow()
	expiresAt := now.Add(time.Duration(target.ExpiresDays) * 24 * time.Hour)
	created, err := s.deps.Store.CreateHealthExemption(r.Context(), HealthExemption{
		ClientID:            target.ClientID,
		DeviceID:            target.DeviceID,
		RuleID:              target.RuleID,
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
		writeError(w, http.StatusInternalServerError, "Failed to save health exemption.")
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
		Action:   "health.exemption_created",
		Target:   created.ID,
		Details: map[string]string{
			"rule_id":      target.RuleID,
			"scope":        scopeKind,
			"device_id":    target.DeviceID,
			"expires_days": strconv.Itoa(target.ExpiresDays),
			"expires_at":   expiresAt.UTC().Format(time.RFC3339),
			"source_ip":    s.clientIPForAudit(r),
		},
		At: now,
	}); err != nil {
		_, _ = s.deps.Store.RevokeHealthExemption(r.Context(), target.ClientID, created.ID, "audit_rollback", now)
		log.Printf("audit: failed to record health.exemption_created: %v", err)
		writeError(w, http.StatusInternalServerError, "Could not record audit entry.")
		return
	}

	enriched := s.enrichHealthExemptions(
		[]HealthExemption{created},
		map[string]string{clientRec.ID: clientRec.Name},
		map[string]string{deviceID: devHostname},
	)
	writeJSON(w, http.StatusCreated, enriched[0])
}

func (s *Server) handleRevokeHealthExemption(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "Only the Ruru owner can end a health risk exemption.")
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	exemptionID := strings.TrimSpace(r.PathValue("exemptionID"))
	now := s.serverNow()
	revoked, err := s.deps.Store.RevokeHealthExemption(r.Context(), clientID, exemptionID, adm.Email, now)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "Exemption not found.")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to end health exemption.")
		return
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	if err := s.deps.Store.AppendAudit(auditCtx, AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "health.exemption_revoked",
		Target:   revoked.ID,
		Details: map[string]string{
			"rule_id":   revoked.RuleID,
			"device_id": revoked.DeviceID,
			"source_ip": s.clientIPForAudit(r),
		},
		At: now,
	}); err != nil {
		log.Printf("audit: failed to record health.exemption_revoked: %v", err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": revoked.ID})
}
