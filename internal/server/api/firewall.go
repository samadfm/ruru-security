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

	"github.com/jackc/pgx/v5"

	"github.com/ruru-security/ruru/internal/server/auth"
)

const (
	firewallRuleNameMaxLen        = 256
	firewallRuleDescriptionMaxLen = 1000
	firewallRuleAddressMaxLen     = 256
	firewallRulePortMaxLen        = 64
	firewallRuleInterfaceMaxLen   = 64
)

// FirewallRuleRecord represents a Ruru-managed firewall rule for a device.
type FirewallRuleRecord struct {
	ID             string    `json:"id"`
	ClientID       string    `json:"client_id"`
	DeviceID       string    `json:"device_id"`
	Profile        string    `json:"profile"`   // "domain", "private", "public"
	Direction      string    `json:"direction"` // "inbound", "outbound"
	Action         string    `json:"action"`    // "allow", "block"
	Name           string    `json:"name"`
	Description    string    `json:"description"`
	LocalAddress   string    `json:"local_address"`
	RemoteAddress  string    `json:"remote_address"`
	Protocol       string    `json:"protocol"` // "tcp", "udp", "any", "icmpv4", "icmpv6"
	LocalPort      string    `json:"local_port"`
	RemotePort     string    `json:"remote_port"`
	InterfaceTypes string    `json:"interface_types"` // "lan", "wireless", "ras", "any"
	Enabled        bool      `json:"enabled"`
	RuruOwned      bool      `json:"ruru_owned"`
	CreatedBy      string    `json:"created_by"`
	CreatedByID    string    `json:"created_by_id,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// FirewallProfileRecord represents the state of a firewall profile on a device.
type FirewallProfileRecord struct {
	ProfileID       string    `json:"profile_id"`
	ClientID        string    `json:"client_id"`
	DeviceID        string    `json:"device_id"`
	Profile         string    `json:"profile"` // "domain", "private", "public"
	Enabled         bool      `json:"enabled"`
	DefaultInbound  string    `json:"default_inbound"`  // "allow", "block"
	DefaultOutbound string    `json:"default_outbound"` // "allow", "block"
	RuruManaged     bool      `json:"ruru_managed"`
	CreatedBy       string    `json:"created_by"`
	CreatedByID     string    `json:"created_by_id,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

const firewallRuleCols = `rule_id::text, tenant_id::text, device_id::text, profile, direction, action, name, description, local_address, remote_address, protocol, local_port, remote_port, interface_types, enabled, ruru_owned, created_by, COALESCE(created_by_id::text, ''), created_at, updated_at`

func scanFirewallRule(row pgx.Row) (FirewallRuleRecord, error) {
	var rec FirewallRuleRecord
	err := row.Scan(
		&rec.ID,
		&rec.ClientID,
		&rec.DeviceID,
		&rec.Profile,
		&rec.Direction,
		&rec.Action,
		&rec.Name,
		&rec.Description,
		&rec.LocalAddress,
		&rec.RemoteAddress,
		&rec.Protocol,
		&rec.LocalPort,
		&rec.RemotePort,
		&rec.InterfaceTypes,
		&rec.Enabled,
		&rec.RuruOwned,
		&rec.CreatedBy,
		&rec.CreatedByID,
		&rec.CreatedAt,
		&rec.UpdatedAt,
	)
	return rec, err
}

const firewallProfileCols = `profile_id::text, tenant_id::text, device_id::text, profile, enabled, default_inbound, default_outbound, ruru_managed, created_by, COALESCE(created_by_id::text, ''), created_at, updated_at`

func scanFirewallProfile(row pgx.Row) (FirewallProfileRecord, error) {
	var rec FirewallProfileRecord
	err := row.Scan(
		&rec.ProfileID,
		&rec.ClientID,
		&rec.DeviceID,
		&rec.Profile,
		&rec.Enabled,
		&rec.DefaultInbound,
		&rec.DefaultOutbound,
		&rec.RuruManaged,
		&rec.CreatedBy,
		&rec.CreatedByID,
		&rec.CreatedAt,
		&rec.UpdatedAt,
	)
	return rec, err
}

// MemStore implementation -----------------------------------------------------

func (m *MemStore) ListFirewallRules(_ context.Context, clientID, deviceID string, limit, offset int) ([]FirewallRuleRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]FirewallRuleRecord, 0)
	for _, rec := range m.firewallRules {
		if rec.ClientID == clientID && rec.DeviceID == deviceID {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	// Apply pagination
	start := offset
	if start > len(out) {
		return []FirewallRuleRecord{}, nil
	}
	end := start + limit
	if end > len(out) {
		end = len(out)
	}
	return out[start:end], nil
}

func (m *MemStore) CreateFirewallRule(_ context.Context, rec FirewallRuleRecord) (FirewallRuleRecord, error) {
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return FirewallRuleRecord{}, err
		}
		rec.ID = id
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	rec.UpdatedAt = rec.CreatedAt

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.firewallRules == nil {
		m.firewallRules = make(map[string]FirewallRuleRecord)
	}
	key := rec.ClientID + ":" + rec.DeviceID + ":" + rec.ID
	m.firewallRules[key] = rec
	return rec, nil
}

func (m *MemStore) UpdateFirewallRule(_ context.Context, rec FirewallRuleRecord) (FirewallRuleRecord, error) {
	rec.UpdatedAt = time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	key := rec.ClientID + ":" + rec.DeviceID + ":" + rec.ID
	if _, ok := m.firewallRules[key]; !ok {
		return FirewallRuleRecord{}, ErrNotFound
	}
	m.firewallRules[key] = rec
	return rec, nil
}

func (m *MemStore) DeleteFirewallRule(_ context.Context, clientID, deviceID, ruleID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := clientID + ":" + deviceID + ":" + ruleID
	if _, ok := m.firewallRules[key]; !ok {
		return ErrNotFound
	}
	delete(m.firewallRules, key)
	return nil
}

func (m *MemStore) ListFirewallProfiles(_ context.Context, clientID, deviceID string, limit, offset int) ([]FirewallProfileRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]FirewallProfileRecord, 0)
	for _, rec := range m.firewallProfiles {
		if rec.ClientID == clientID && rec.DeviceID == deviceID {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Profile < out[j].Profile // alphabetical: domain, private, public
	})
	// Apply pagination
	start := offset
	if start > len(out) {
		return []FirewallProfileRecord{}, nil
	}
	end := start + limit
	if end > len(out) {
		end = len(out)
	}
	return out[start:end], nil
}

func (m *MemStore) FirewallProfileExists(_ context.Context, clientID, deviceID, profile string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, rec := range m.firewallProfiles {
		if rec.ClientID == clientID && rec.DeviceID == deviceID && rec.Profile == profile {
			return true, nil
		}
	}
	return false, nil
}

func (m *MemStore) UpsertFirewallProfile(_ context.Context, rec FirewallProfileRecord) (FirewallProfileRecord, error) {
	rec.UpdatedAt = time.Now().UTC()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = rec.UpdatedAt
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.firewallProfiles == nil {
		m.firewallProfiles = make(map[string]FirewallProfileRecord)
	}
	key := rec.ClientID + ":" + rec.DeviceID + ":" + rec.Profile
	m.firewallProfiles[key] = rec
	return rec, nil
}

// PgStore implementation ------------------------------------------------------

func (s *PgStore) ListFirewallRules(ctx context.Context, clientID, deviceID string, limit, offset int) ([]FirewallRuleRecord, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(deviceID) {
		return nil, ErrNotFound
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}
	out := []FirewallRuleRecord{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT `+firewallRuleCols+`
			  FROM firewall_rules
			 WHERE tenant_id = $1::uuid AND device_id = $2::uuid
			 ORDER BY created_at ASC
			 LIMIT $3 OFFSET $4`, clientID, deviceID, limit, offset)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			rec, scanErr := scanFirewallRule(rows)
			if scanErr != nil {
				return scanErr
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) CreateFirewallRule(ctx context.Context, rec FirewallRuleRecord) (FirewallRuleRecord, error) {
	if !isUUIDLiteral(rec.ClientID) || !isUUIDLiteral(rec.DeviceID) {
		return FirewallRuleRecord{}, ErrNotFound
	}
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return FirewallRuleRecord{}, err
		}
		rec.ID = id
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = s.now().UTC()
	}
	rec.UpdatedAt = rec.CreatedAt

	var createdByIDArg any
	if isUUIDLiteral(rec.CreatedByID) {
		createdByIDArg = rec.CreatedByID
	}

	var out FirewallRuleRecord
	err := s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		// Verify target Client and device exists under RLS.
		var foundDev string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM devices WHERE tenant_id = $1::uuid AND id = $2::uuid AND status <> 'revoked'`, rec.ClientID, rec.DeviceID).Scan(&foundDev); err != nil {
			return err
		}
		row := tx.QueryRow(ctx, `
			INSERT INTO firewall_rules (
				rule_id, tenant_id, device_id, profile, direction, action,
				name, description, local_address, remote_address, protocol,
				local_port, remote_port, interface_types, enabled, ruru_owned,
				created_by, created_by_id, created_at, updated_at
			) VALUES (
				$1::uuid, $2::uuid, $3::uuid, $4, $5, $6,
				$7, $8, $9, $10, $11,
				$12, $13, $14, $15, $16,
				$17, $18::uuid, $19, $20
			) RETURNING `+firewallRuleCols,
			rec.ID, rec.ClientID, rec.DeviceID, rec.Profile, rec.Direction, rec.Action,
			clip(strings.TrimSpace(rec.Name), firewallRuleNameMaxLen),
			clip(strings.TrimSpace(rec.Description), firewallRuleDescriptionMaxLen),
			clip(strings.TrimSpace(rec.LocalAddress), firewallRuleAddressMaxLen),
			clip(strings.TrimSpace(rec.RemoteAddress), firewallRuleAddressMaxLen),
			rec.Protocol,
			clip(strings.TrimSpace(rec.LocalPort), firewallRulePortMaxLen),
			clip(strings.TrimSpace(rec.RemotePort), firewallRulePortMaxLen),
			clip(strings.TrimSpace(rec.InterfaceTypes), firewallRuleInterfaceMaxLen),
			rec.Enabled, rec.RuruOwned,
			clip(rec.CreatedBy, 254), createdByIDArg, rec.CreatedAt, rec.UpdatedAt,
		)
		var scanErr error
		out, scanErr = scanFirewallRule(row)
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return FirewallRuleRecord{}, ErrNotFound
	}
	return out, err
}

func (s *PgStore) UpdateFirewallRule(ctx context.Context, rec FirewallRuleRecord) (FirewallRuleRecord, error) {
	if !isUUIDLiteral(rec.ClientID) || !isUUIDLiteral(rec.DeviceID) || !isUUIDLiteral(rec.ID) {
		return FirewallRuleRecord{}, ErrNotFound
	}
	rec.UpdatedAt = s.now().UTC()

	var out FirewallRuleRecord
	err := s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			UPDATE firewall_rules SET
				name = $4, description = $5, local_address = $6, remote_address = $7,
				protocol = $8, local_port = $9, remote_port = $10, interface_types = $11,
				enabled = $12, ruru_owned = $13, updated_at = $14
			WHERE tenant_id = $1::uuid AND device_id = $2::uuid AND rule_id = $3::uuid
			RETURNING `+firewallRuleCols,
			rec.ClientID, rec.DeviceID, rec.ID,
			clip(strings.TrimSpace(rec.Name), firewallRuleNameMaxLen),
			clip(strings.TrimSpace(rec.Description), firewallRuleDescriptionMaxLen),
			clip(strings.TrimSpace(rec.LocalAddress), firewallRuleAddressMaxLen),
			clip(strings.TrimSpace(rec.RemoteAddress), firewallRuleAddressMaxLen),
			rec.Protocol,
			clip(strings.TrimSpace(rec.LocalPort), firewallRulePortMaxLen),
			clip(strings.TrimSpace(rec.RemotePort), firewallRulePortMaxLen),
			clip(strings.TrimSpace(rec.InterfaceTypes), firewallRuleInterfaceMaxLen),
			rec.Enabled, rec.RuruOwned, rec.UpdatedAt,
		)
		var scanErr error
		out, scanErr = scanFirewallRule(row)
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return FirewallRuleRecord{}, ErrNotFound
	}
	return out, err
}

func (s *PgStore) DeleteFirewallRule(ctx context.Context, clientID, deviceID, ruleID string) error {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(deviceID) || !isUUIDLiteral(ruleID) {
		return ErrNotFound
	}
	return s.in(ctx, clientID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			DELETE FROM firewall_rules
			WHERE tenant_id = $1::uuid AND device_id = $2::uuid AND rule_id = $3::uuid`,
			clientID, deviceID, ruleID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (s *PgStore) ListFirewallProfiles(ctx context.Context, clientID, deviceID string, limit, offset int) ([]FirewallProfileRecord, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(deviceID) {
		return nil, ErrNotFound
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}
	out := []FirewallProfileRecord{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT `+firewallProfileCols+`
			  FROM firewall_profiles
			 WHERE tenant_id = $1::uuid AND device_id = $2::uuid
			 ORDER BY profile ASC
			 LIMIT $3 OFFSET $4`, clientID, deviceID, limit, offset)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			rec, scanErr := scanFirewallProfile(rows)
			if scanErr != nil {
				return scanErr
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) FirewallProfileExists(ctx context.Context, clientID, deviceID, profile string) (bool, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(deviceID) {
		return false, ErrNotFound
	}
	if profile != "domain" && profile != "private" && profile != "public" {
		return false, nil
	}
	var exists bool
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT EXISTS(SELECT 1 FROM firewall_profiles WHERE tenant_id = $1::uuid AND device_id = $2::uuid AND profile = $3)
		`, clientID, deviceID, profile).Scan(&exists)
	})
	return exists, err
}

func (s *PgStore) UpsertFirewallProfile(ctx context.Context, rec FirewallProfileRecord) (FirewallProfileRecord, error) {
	if !isUUIDLiteral(rec.ClientID) || !isUUIDLiteral(rec.DeviceID) {
		return FirewallProfileRecord{}, ErrNotFound
	}
	rec.UpdatedAt = s.now().UTC()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = rec.UpdatedAt
	}

	var createdByIDArg any
	if isUUIDLiteral(rec.CreatedByID) {
		createdByIDArg = rec.CreatedByID
	}

	var out FirewallProfileRecord
	err := s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		// Verify target Client and device exists under RLS.
		var foundDev string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM devices WHERE tenant_id = $1::uuid AND id = $2::uuid AND status <> 'revoked'`, rec.ClientID, rec.DeviceID).Scan(&foundDev); err != nil {
			return err
		}
		row := tx.QueryRow(ctx, `
			INSERT INTO firewall_profiles (
				profile_id, tenant_id, device_id, profile, enabled,
				default_inbound, default_outbound, ruru_managed,
				created_by, created_by_id, created_at, updated_at
			) VALUES (
				$1::uuid, $2::uuid, $3::uuid, $4, $5,
				$6, $7, $8, $9, $10::uuid, $11, $12
			)
			ON CONFLICT (tenant_id, device_id, profile) DO UPDATE SET
				enabled = EXCLUDED.enabled,
				default_inbound = EXCLUDED.default_inbound,
				default_outbound = EXCLUDED.default_outbound,
				ruru_managed = EXCLUDED.ruru_managed,
				updated_at = EXCLUDED.updated_at
			RETURNING `+firewallProfileCols,
			rec.ProfileID, rec.ClientID, rec.DeviceID, rec.Profile, rec.Enabled,
			rec.DefaultInbound, rec.DefaultOutbound, rec.RuruManaged,
			clip(rec.CreatedBy, 254), createdByIDArg, rec.CreatedAt, rec.UpdatedAt,
		)
		var scanErr error
		out, scanErr = scanFirewallProfile(row)
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return FirewallProfileRecord{}, ErrNotFound
	}
	return out, err
}

// HTTP handlers ---------------------------------------------------------------

func (s *Server) handleListDeviceFirewallRules(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	deviceID := r.PathValue("deviceID")
	// Check scope
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !adm.IsMSPScope() {
		if !adm.CanAccessTenant(clientID) {
			writeError(w, http.StatusForbidden, "client not in scope")
			return
		}
	}

	// Pagination parameters
	limit := parseLimit(r.URL.Query().Get("limit"), 100, 500)
	offset := parseOffset(r.URL.Query().Get("offset"))

	rules, err := s.deps.Store.ListFirewallRules(r.Context(), clientID, deviceID, limit, offset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list firewall rules")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules, "limit": limit, "offset": offset})
}

func (s *Server) handleCreateDeviceFirewallRule(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	deviceID := r.PathValue("deviceID")
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || adm.Role == auth.RoleViewer {
		writeError(w, http.StatusForbidden, "viewer role cannot create firewall rules")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	if !adm.IsMSPScope() {
		if !adm.CanAccessTenant(clientID) {
			writeError(w, http.StatusForbidden, "client not in scope")
			return
		}
	}

	var body struct {
		Profile        string                  `json:"profile"`
		Direction      string                  `json:"direction"`
		Action         string                  `json:"action"`
		Name           string                  `json:"name"`
		Description    string                  `json:"description,omitempty"`
		LocalAddress   string                  `json:"local_address,omitempty"`
		RemoteAddress  string                  `json:"remote_address,omitempty"`
		Protocol       string                  `json:"protocol"`
		LocalPort      string                  `json:"local_port,omitempty"`
		RemotePort     string                  `json:"remote_port,omitempty"`
		InterfaceTypes string                  `json:"interface_types,omitempty"`
		Enabled        bool                    `json:"enabled"`
		StepUp         *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid rule request")
		return
	}

	profile := strings.TrimSpace(body.Profile)
	direction := strings.TrimSpace(body.Direction)
	action := strings.TrimSpace(body.Action)
	name := strings.TrimSpace(body.Name)
	protocol := strings.TrimSpace(body.Protocol)

	if profile != "domain" && profile != "private" && profile != "public" {
		writeError(w, http.StatusBadRequest, "profile must be 'domain', 'private', or 'public'")
		return
	}
	if direction != "inbound" && direction != "outbound" {
		writeError(w, http.StatusBadRequest, "direction must be 'inbound' or 'outbound'")
		return
	}
	if action != "allow" && action != "block" {
		writeError(w, http.StatusBadRequest, "action must be 'allow' or 'block'")
		return
	}
	if name == "" || len(name) > firewallRuleNameMaxLen {
		writeError(w, http.StatusBadRequest, "name is required (max 256 characters)")
		return
	}
	if protocol != "tcp" && protocol != "udp" && protocol != "any" && protocol != "icmpv4" && protocol != "icmpv6" {
		writeError(w, http.StatusBadRequest, "protocol must be 'tcp', 'udp', 'any', 'icmpv4', or 'icmpv6'")
		return
	}

	target := stepUpFirewallRuleCreateV1{
		ClientID:  clientID,
		DeviceID:  deviceID,
		Profile:   profile,
		Direction: direction,
		Action:    action,
		Name:      name,
	}
	if !s.requireActionStepUp(w, r, StepUpActionFirewallRuleCreate, target, body.StepUp) {
		return
	}

	now := s.serverNow()
	created, err := s.deps.Store.CreateFirewallRule(r.Context(), FirewallRuleRecord{
		ClientID:       clientID,
		DeviceID:       deviceID,
		Profile:        profile,
		Direction:      direction,
		Action:         action,
		Name:           name,
		Description:    strings.TrimSpace(body.Description),
		LocalAddress:   strings.TrimSpace(body.LocalAddress),
		RemoteAddress:  strings.TrimSpace(body.RemoteAddress),
		Protocol:       protocol,
		LocalPort:      strings.TrimSpace(body.LocalPort),
		RemotePort:     strings.TrimSpace(body.RemotePort),
		InterfaceTypes: strings.TrimSpace(body.InterfaceTypes),
		Enabled:        body.Enabled,
		RuruOwned:      true,
		CreatedBy:      adm.Email,
		CreatedByID:    adm.ID,
		CreatedAt:      now,
		UpdatedAt:      now,
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client or device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not create firewall rule")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "firewall.rule_created",
		Target:   created.ID,
		Details: map[string]string{
			"device_id": deviceID,
			"profile":   profile,
			"direction": direction,
			"action":    action,
			"name":      name,
			"source_ip": s.clientIPForAudit(r),
		},
		At: now,
	})

	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateDeviceFirewallRule(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	deviceID := r.PathValue("deviceID")
	ruleID := r.PathValue("ruleID")
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || adm.Role == auth.RoleViewer {
		writeError(w, http.StatusForbidden, "viewer role cannot update firewall rules")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	if !adm.IsMSPScope() {
		if !adm.CanAccessTenant(clientID) {
			writeError(w, http.StatusForbidden, "client not in scope")
			return
		}
	}

	var body struct {
		Profile        string                  `json:"profile,omitempty"`
		Direction      string                  `json:"direction,omitempty"`
		Action         string                  `json:"action,omitempty"`
		Name           string                  `json:"name,omitempty"`
		Description    string                  `json:"description,omitempty"`
		LocalAddress   string                  `json:"local_address,omitempty"`
		RemoteAddress  string                  `json:"remote_address,omitempty"`
		Protocol       string                  `json:"protocol,omitempty"`
		LocalPort      string                  `json:"local_port,omitempty"`
		RemotePort     string                  `json:"remote_port,omitempty"`
		InterfaceTypes string                  `json:"interface_types,omitempty"`
		Enabled        *bool                   `json:"enabled,omitempty"`
		StepUp         *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid rule request")
		return
	}

	existing, err := s.deps.Store.ListFirewallRules(r.Context(), clientID, deviceID, 500, 0)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load existing rule")
		return
	}
	var rule *FirewallRuleRecord
	for i := range existing {
		if existing[i].ID == ruleID {
			rule = &existing[i]
			break
		}
	}
	if rule == nil {
		writeError(w, http.StatusNotFound, "firewall rule not found")
		return
	}

	if body.Profile != "" {
		profile := strings.TrimSpace(body.Profile)
		if profile != "domain" && profile != "private" && profile != "public" {
			writeError(w, http.StatusBadRequest, "profile must be 'domain', 'private', or 'public'")
			return
		}
		rule.Profile = profile
	}
	if body.Direction != "" {
		direction := strings.TrimSpace(body.Direction)
		if direction != "inbound" && direction != "outbound" {
			writeError(w, http.StatusBadRequest, "direction must be 'inbound' or 'outbound'")
			return
		}
		rule.Direction = direction
	}
	if body.Action != "" {
		action := strings.TrimSpace(body.Action)
		if action != "allow" && action != "block" {
			writeError(w, http.StatusBadRequest, "action must be 'allow' or 'block'")
			return
		}
		rule.Action = action
	}
	if body.Name != "" {
		name := strings.TrimSpace(body.Name)
		if len(name) > firewallRuleNameMaxLen {
			writeError(w, http.StatusBadRequest, "name too long (max 256 characters)")
			return
		}
		rule.Name = name
	}
	if body.Description != "" {
		rule.Description = strings.TrimSpace(body.Description)
	}
	if body.LocalAddress != "" {
		rule.LocalAddress = strings.TrimSpace(body.LocalAddress)
	}
	if body.RemoteAddress != "" {
		rule.RemoteAddress = strings.TrimSpace(body.RemoteAddress)
	}
	if body.Protocol != "" {
		protocol := strings.TrimSpace(body.Protocol)
		if protocol != "tcp" && protocol != "udp" && protocol != "any" && protocol != "icmpv4" && protocol != "icmpv6" {
			writeError(w, http.StatusBadRequest, "protocol must be 'tcp', 'udp', 'any', 'icmpv4', or 'icmpv6'")
			return
		}
		rule.Protocol = protocol
	}
	if body.LocalPort != "" {
		rule.LocalPort = strings.TrimSpace(body.LocalPort)
	}
	if body.RemotePort != "" {
		rule.RemotePort = strings.TrimSpace(body.RemotePort)
	}
	if body.InterfaceTypes != "" {
		rule.InterfaceTypes = strings.TrimSpace(body.InterfaceTypes)
	}
	if body.Enabled != nil {
		rule.Enabled = *body.Enabled
	}
	// RuruOwned is always true for Ruru-managed rules; cannot be changed via API.
	rule.RuruOwned = true

	target := stepUpFirewallRuleUpdateV1{
		ClientID:  clientID,
		DeviceID:  deviceID,
		RuleID:    ruleID,
		Profile:   rule.Profile,
		Direction: rule.Direction,
		Action:    rule.Action,
		Name:      rule.Name,
	}
	if !s.requireActionStepUp(w, r, StepUpActionFirewallRuleUpdate, target, body.StepUp) {
		return
	}

	updated, err := s.deps.Store.UpdateFirewallRule(r.Context(), *rule)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not update firewall rule")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "firewall.rule_updated",
		Target:   ruleID,
		Details: map[string]string{
			"device_id": deviceID,
			"source_ip": s.clientIPForAudit(r),
		},
		At: s.serverNow(),
	})

	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteDeviceFirewallRule(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	deviceID := r.PathValue("deviceID")
	ruleID := r.PathValue("ruleID")
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || adm.Role == auth.RoleViewer {
		writeError(w, http.StatusForbidden, "viewer role cannot delete firewall rules")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	if !adm.IsMSPScope() {
		if !adm.CanAccessTenant(clientID) {
			writeError(w, http.StatusForbidden, "client not in scope")
			return
		}
	}

	var body struct {
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}

	target := stepUpFirewallRuleDeleteV1{
		ClientID: clientID,
		DeviceID: deviceID,
		RuleID:   ruleID,
	}
	if !s.requireActionStepUp(w, r, StepUpActionFirewallRuleDelete, target, body.StepUp) {
		return
	}

	err := s.deps.Store.DeleteFirewallRule(r.Context(), clientID, deviceID, ruleID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "firewall rule not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not delete firewall rule")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "firewall.rule_deleted",
		Target:   ruleID,
		Details: map[string]string{
			"device_id": deviceID,
			"source_ip": s.clientIPForAudit(r),
		},
		At: s.serverNow(),
	})

	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": ruleID})
}

func (s *Server) handleListDeviceFirewallProfiles(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	deviceID := r.PathValue("deviceID")
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !adm.IsMSPScope() {
		if !adm.CanAccessTenant(clientID) {
			writeError(w, http.StatusForbidden, "client not in scope")
			return
		}
	}

	limit := parseLimit(r.URL.Query().Get("limit"), 100, 500)
	offset := parseOffset(r.URL.Query().Get("offset"))

	profiles, err := s.deps.Store.ListFirewallProfiles(r.Context(), clientID, deviceID, limit, offset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list firewall profiles")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": profiles, "limit": limit, "offset": offset})
}

func (s *Server) handleUpsertDeviceFirewallProfile(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	deviceID := r.PathValue("deviceID")
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || adm.Role == auth.RoleViewer {
		writeError(w, http.StatusForbidden, "viewer role cannot update firewall profiles")
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	if !adm.IsMSPScope() {
		if !adm.CanAccessTenant(clientID) {
			writeError(w, http.StatusForbidden, "client not in scope")
			return
		}
	}

	var body struct {
		Profile         string                  `json:"profile"`
		Enabled         bool                    `json:"enabled"`
		DefaultInbound  string                  `json:"default_inbound"`
		DefaultOutbound string                  `json:"default_outbound"`
		RuruManaged     bool                    `json:"ruru_managed"`
		StepUp          *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid profile request")
		return
	}

	profile := strings.TrimSpace(body.Profile)
	if profile != "domain" && profile != "private" && profile != "public" {
		writeError(w, http.StatusBadRequest, "profile must be 'domain', 'private', or 'public'")
		return
	}
	if body.DefaultInbound != "allow" && body.DefaultInbound != "block" {
		writeError(w, http.StatusBadRequest, "default_inbound must be 'allow' or 'block'")
		return
	}
	if body.DefaultOutbound != "allow" && body.DefaultOutbound != "block" {
		writeError(w, http.StatusBadRequest, "default_outbound must be 'allow' or 'block'")
		return
	}

	target := stepUpFirewallProfileUpdateV1{
		ClientID:        clientID,
		DeviceID:        deviceID,
		Profile:         profile,
		Enabled:         body.Enabled,
		DefaultInbound:  body.DefaultInbound,
		DefaultOutbound: body.DefaultOutbound,
	}
	if !s.requireActionStepUp(w, r, StepUpActionFirewallProfileUpdate, target, body.StepUp) {
		return
	}

	// Check if profile already exists to distinguish create vs update in audit log.
	existed, err := s.deps.Store.FirewallProfileExists(r.Context(), clientID, deviceID, profile)
	if err != nil {
		// If query fails, assume update (safer default)
		existed = true
	}

	profileID, err := newUUIDv4()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not generate profile ID")
		return
	}

	now := s.serverNow()
	created, err := s.deps.Store.UpsertFirewallProfile(r.Context(), FirewallProfileRecord{
		ProfileID:       profileID,
		ClientID:        clientID,
		DeviceID:        deviceID,
		Profile:         profile,
		Enabled:         body.Enabled,
		DefaultInbound:  body.DefaultInbound,
		DefaultOutbound: body.DefaultOutbound,
		RuruManaged:     body.RuruManaged,
		CreatedBy:       adm.Email,
		CreatedByID:     adm.ID,
		CreatedAt:       now,
		UpdatedAt:       now,
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client or device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not upsert firewall profile")
		return
	}

	action := "firewall.profile_updated"
	if !existed {
		action = "firewall.profile_created"
	}
	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   action,
		Target:   created.ProfileID,
		Details: map[string]string{
			"device_id":        deviceID,
			"profile":          profile,
			"enabled":          strconv.FormatBool(body.Enabled),
			"default_inbound":  body.DefaultInbound,
			"default_outbound": body.DefaultOutbound,
			"source_ip":        s.clientIPForAudit(r),
		},
		At: now,
	})

	writeJSON(w, http.StatusOK, created)
}

// parseLimit parses the limit query parameter with default and max values.
func parseLimit(s string, defaultLimit, maxLimit int) int {
	if s == "" {
		return defaultLimit
	}
	v, err := strconv.Atoi(s)
	if err != nil || v <= 0 {
		return defaultLimit
	}
	if v > maxLimit {
		return maxLimit
	}
	return v
}

// parseOffset parses the offset query parameter.
func parseOffset(s string) int {
	if s == "" {
		return 0
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 {
		return 0
	}
	return v
}
