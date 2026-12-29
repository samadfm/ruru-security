// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ruru-security/ruru/internal/signedcmd"
)

// Signed command lifecycle statuses.
const (
	CommandStatusPendingSignatures = "pending_signatures"
	CommandStatusReady             = "ready"
	CommandStatusCompleted         = "completed"
	CommandStatusCancelled         = "cancelled"
	CommandStatusExpired           = "expired"
)

// SignedCommandRecord is the stored representation of a B-017 signed command.
type SignedCommandRecord struct {
	CommandID          string                `json:"command_id"`
	ClientID           string                `json:"client_id"`
	Action             string                `json:"action"`
	Targets            []string              `json:"targets"`
	Envelope           signedcmd.Envelope    `json:"envelope"`
	RequiredSignatures int                   `json:"required_signatures"`
	Status             string                `json:"status"`
	CreatedBy          string                `json:"created_by,omitempty"`
	CreatedAt          time.Time             `json:"created_at"`
	ExpiresAt          time.Time             `json:"expires_at"`
	Results            []CommandResultRecord `json:"results,omitempty"`
}

// CommandResultRecord is 1 endpoint's execution or refusal report.
type CommandResultRecord struct {
	CommandID  string    `json:"command_id"`
	ClientID   string    `json:"client_id"`
	DeviceID   string    `json:"device_id"`
	Status     string    `json:"status"` // "executed", "refused", "failed"
	Detail     string    `json:"detail,omitempty"`
	ReportedAt time.Time `json:"reported_at"`
	// Action is the signed command action (for example process.list) that
	// produced this result. Set only by the RMM results listing.
	Action string `json:"action,omitempty"`
}

// CommandRevocationRecord holds 1 published root-signed CRL snapshot.
type CommandRevocationRecord struct {
	CRLVersion  uint64                   `json:"crl_version"`
	CRL         signedcmd.RevocationList `json:"crl"`
	PublishedAt time.Time                `json:"published_at"`
}

// --- MemStore implementations ---

func (m *MemStore) RegisterRootAuthenticator(_ context.Context, root signedcmd.RootAuthenticator) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rootAuths == nil {
		m.rootAuths = make(map[string]signedcmd.RootAuthenticator)
	}
	if old, exists := m.rootAuths[root.KeyID]; exists && (old.PublicKeySPKI != root.PublicKeySPKI || old.AdminID != root.AdminID) {
		return ErrInvalidTransition
	}
	m.rootAuths[root.KeyID] = root
	return nil
}

func (m *MemStore) ListRootAuthenticators(_ context.Context) ([]signedcmd.RootAuthenticator, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]signedcmd.RootAuthenticator, 0, len(m.rootAuths))
	for _, r := range m.rootAuths {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].KeyID < out[j].KeyID })
	return out, nil
}

func (m *MemStore) SaveCommandDelegation(_ context.Context, rec signedcmd.DelegationRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cmdDelegations == nil {
		m.cmdDelegations = make(map[string]signedcmd.DelegationRecord)
	}
	m.cmdDelegations[strings.ToLower(rec.DelegationID)] = rec
	return nil
}

func (m *MemStore) ListCommandDelegations(_ context.Context) ([]signedcmd.DelegationRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]signedcmd.DelegationRecord, 0, len(m.cmdDelegations))
	for _, d := range m.cmdDelegations {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DelegationID < out[j].DelegationID })
	return out, nil
}

// alignCommandExpiry makes the stored expiry follow the signed envelope, so a command with a
// protected delay is still served after its not_before moment.
func alignCommandExpiry(rec *SignedCommandRecord) {
	if t, err := time.Parse(time.RFC3339, rec.Envelope.ExpiresAt); err == nil {
		rec.ExpiresAt = t.UTC()
	}
}

func (m *MemStore) CreateSignedCommand(_ context.Context, rec SignedCommandRecord) (SignedCommandRecord, error) {
	alignCommandExpiry(&rec)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.signedCommands == nil {
		m.signedCommands = make(map[string]SignedCommandRecord)
	}
	cid := strings.ToLower(rec.CommandID)
	if _, exists := m.signedCommands[cid]; exists {
		return SignedCommandRecord{}, ErrInvalidTransition
	}
	if rec.RequiredSignatures < 1 {
		rec.RequiredSignatures = 1
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	if len(rec.Envelope.Signatures) >= rec.RequiredSignatures {
		rec.Status = CommandStatusReady
	} else {
		rec.Status = CommandStatusPendingSignatures
	}
	m.signedCommands[cid] = rec
	return rec, nil
}

func (m *MemStore) GetSignedCommand(_ context.Context, clientID, commandID string) (SignedCommandRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.signedCommands[strings.ToLower(commandID)]
	if !ok || !strings.EqualFold(rec.ClientID, clientID) {
		return SignedCommandRecord{}, ErrNotFound
	}
	rec.Results = m.commandResultsLocked(commandID)
	return rec, nil
}

func (m *MemStore) AddCommandSignature(_ context.Context, clientID, commandID string, sig signedcmd.Signature) (SignedCommandRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cid := strings.ToLower(commandID)
	rec, ok := m.signedCommands[cid]
	if !ok || !strings.EqualFold(rec.ClientID, clientID) {
		return SignedCommandRecord{}, ErrNotFound
	}
	if err := checkSignatureAllowed(rec, sig); err != nil {
		return SignedCommandRecord{}, err
	}
	rec.Envelope.Signatures = append(rec.Envelope.Signatures, sig)
	if distinctSigners(rec.Envelope.Signatures) >= rec.RequiredSignatures {
		rec.Status = CommandStatusReady
	}
	m.signedCommands[cid] = rec
	return rec, nil
}

func (m *MemStore) CancelSignedCommand(_ context.Context, clientID, commandID string) (SignedCommandRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cid := strings.ToLower(commandID)
	rec, ok := m.signedCommands[cid]
	if !ok || !strings.EqualFold(rec.ClientID, clientID) {
		return SignedCommandRecord{}, ErrNotFound
	}
	if rec.Status != CommandStatusPendingSignatures && rec.Status != CommandStatusReady {
		return SignedCommandRecord{}, ErrInvalidTransition
	}
	rec.Status = CommandStatusCancelled
	m.signedCommands[cid] = rec
	return rec, nil
}

func (m *MemStore) ListSignedCommands(_ context.Context, clientID string, limit int) ([]SignedCommandRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 {
		limit = 50
	}
	var out []SignedCommandRecord
	for _, rec := range m.signedCommands {
		if strings.EqualFold(rec.ClientID, clientID) {
			cp := rec
			cp.Results = m.commandResultsLocked(rec.CommandID)
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

var rmmToolActions = map[string]bool{
	signedcmd.ActionProcessList:    true,
	signedcmd.ActionProcessKill:    true,
	signedcmd.ActionServiceList:    true,
	signedcmd.ActionServiceRestart: true,
	signedcmd.ActionEventLogRead:   true,
	signedcmd.ActionFileBrowse:     true,
}

func (m *MemStore) ListRMMCommandResults(_ context.Context, clientID, deviceID string, limit int) ([]CommandResultRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 {
		limit = 50
	}
	var out []CommandResultRecord
	for _, rec := range m.signedCommands {
		if !strings.EqualFold(rec.ClientID, clientID) {
			continue
		}
		if !rmmToolActions[rec.Action] {
			continue
		}
		targeted := false
		for _, t := range rec.Targets {
			if strings.EqualFold(t, deviceID) {
				targeted = true
				break
			}
		}
		if !targeted {
			continue
		}
		for _, res := range m.commandResultsLocked(rec.CommandID) {
			if strings.EqualFold(res.DeviceID, deviceID) {
				res.Action = rec.Action
				out = append(out, res)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ReportedAt.After(out[j].ReportedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemStore) ListPendingDeviceCommands(_ context.Context, clientID, deviceID string, now time.Time) ([]signedcmd.Envelope, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []signedcmd.Envelope
	for _, rec := range m.signedCommands {
		if !strings.EqualFold(rec.ClientID, clientID) || rec.Status != CommandStatusReady {
			continue
		}
		if now.UTC().After(rec.ExpiresAt.UTC()) {
			continue
		}
		if nb, err := time.Parse(time.RFC3339, rec.Envelope.NotBefore); err == nil && now.UTC().Before(nb.UTC()) {
			continue
		}
		targeted := false
		for _, t := range rec.Targets {
			if strings.EqualFold(t, deviceID) {
				targeted = true
				break
			}
		}
		if !targeted {
			continue
		}
		if m.hasCommandResultLocked(rec.CommandID, deviceID) {
			continue
		}
		out = append(out, rec.Envelope)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IssuedAt < out[j].IssuedAt })
	return out, nil
}

func (m *MemStore) RecordCommandResult(_ context.Context, res CommandResultRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cid := strings.ToLower(res.CommandID)
	rec, ok := m.signedCommands[cid]
	if !ok || !strings.EqualFold(rec.ClientID, res.ClientID) {
		return ErrNotFound
	}
	if m.cmdResults == nil {
		m.cmdResults = make(map[string]map[string]CommandResultRecord)
	}
	if m.cmdResults[cid] == nil {
		m.cmdResults[cid] = make(map[string]CommandResultRecord)
	}
	if res.ReportedAt.IsZero() {
		res.ReportedAt = time.Now().UTC()
	}
	m.cmdResults[cid][strings.ToLower(res.DeviceID)] = res
	if len(m.cmdResults[cid]) >= len(rec.Targets) {
		rec.Status = CommandStatusCompleted
		m.signedCommands[cid] = rec
	}
	return nil
}

func (m *MemStore) PublishCommandCRL(_ context.Context, crl signedcmd.RevocationList, now time.Time) (CommandRevocationRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if crl.CRLVersion == 0 {
		return CommandRevocationRecord{}, errors.New("crl_version must be >= 1")
	}
	if m.latestCRL != nil && crl.CRLVersion <= m.latestCRL.CRLVersion {
		return CommandRevocationRecord{}, ErrInvalidTransition
	}
	rec := CommandRevocationRecord{
		CRLVersion:  crl.CRLVersion,
		CRL:         crl,
		PublishedAt: now.UTC(),
	}
	m.latestCRL = &rec
	return rec, nil
}

func (m *MemStore) GetLatestCommandCRL(_ context.Context) (*CommandRevocationRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.latestCRL == nil {
		return nil, nil
	}
	cp := *m.latestCRL
	return &cp, nil
}

func (m *MemStore) commandResultsLocked(commandID string) []CommandResultRecord {
	byDev := m.cmdResults[strings.ToLower(commandID)]
	if len(byDev) == 0 {
		return nil
	}
	out := make([]CommandResultRecord, 0, len(byDev))
	for _, r := range byDev {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeviceID < out[j].DeviceID })
	return out
}

func (m *MemStore) hasCommandResultLocked(commandID, deviceID string) bool {
	byDev := m.cmdResults[strings.ToLower(commandID)]
	if byDev == nil {
		return false
	}
	_, ok := byDev[strings.ToLower(deviceID)]
	return ok
}

// --- PgStore implementations ---

func (s *PgStore) RegisterRootAuthenticator(ctx context.Context, root signedcmd.RootAuthenticator) error {
	var admPtr *string
	if isUUIDLiteral(strings.TrimSpace(root.AdminID)) {
		v := strings.TrimSpace(root.AdminID)
		admPtr = &v
	}
	return s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO root_authenticators (key_id, admin_id, algorithm, public_key_spki)
			VALUES ($1, $2, $3, $4)
			ON CONFLICT (key_id) DO UPDATE SET algorithm = EXCLUDED.algorithm
			WHERE root_authenticators.public_key_spki = EXCLUDED.public_key_spki AND root_authenticators.admin_id IS NOT DISTINCT FROM EXCLUDED.admin_id`,
			root.KeyID, admPtr, root.Algorithm, root.PublicKeySPKI)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrInvalidTransition
		}
		return nil
	})
}

func (s *PgStore) ListRootAuthenticators(ctx context.Context) ([]signedcmd.RootAuthenticator, error) {
	var out []signedcmd.RootAuthenticator
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT key_id, COALESCE(admin_id::text,''), algorithm, public_key_spki FROM root_authenticators ORDER BY key_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r signedcmd.RootAuthenticator
			if err := rows.Scan(&r.KeyID, &r.AdminID, &r.Algorithm, &r.PublicKeySPKI); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) SaveCommandDelegation(ctx context.Context, rec signedcmd.DelegationRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	exp, err := time.Parse(time.RFC3339, rec.ExpiresAt)
	if err != nil {
		return err
	}
	var admPtr *string
	if isUUIDLiteral(strings.TrimSpace(rec.AdminID)) {
		v := strings.TrimSpace(rec.AdminID)
		admPtr = &v
	}
	return s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO command_delegations (delegation_id, admin_id, key_id, record_json, expires_at)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (delegation_id) DO UPDATE SET record_json = EXCLUDED.record_json, expires_at = EXCLUDED.expires_at`,
			rec.DelegationID, admPtr, rec.KeyID, raw, exp.UTC())
		return err
	})
}

func (s *PgStore) ListCommandDelegations(ctx context.Context) ([]signedcmd.DelegationRecord, error) {
	var out []signedcmd.DelegationRecord
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT record_json FROM command_delegations WHERE NOT revoked ORDER BY created_at DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			var rec signedcmd.DelegationRecord
			if err := json.Unmarshal(raw, &rec); err != nil {
				return err
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) CreateSignedCommand(ctx context.Context, rec SignedCommandRecord) (SignedCommandRecord, error) {
	alignCommandExpiry(&rec)
	if rec.RequiredSignatures < 1 {
		rec.RequiredSignatures = 1
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = s.now().UTC()
	}
	if len(rec.Envelope.Signatures) >= rec.RequiredSignatures {
		rec.Status = CommandStatusReady
	} else {
		rec.Status = CommandStatusPendingSignatures
	}
	envRaw, err := json.Marshal(rec.Envelope)
	if err != nil {
		return SignedCommandRecord{}, err
	}
	sigs := rec.Envelope.Signatures
	if sigs == nil {
		sigs = []signedcmd.Signature{}
	}
	sigRaw, err := json.Marshal(sigs)
	if err != nil {
		return SignedCommandRecord{}, err
	}
	var cbPtr *string
	if isUUIDLiteral(strings.TrimSpace(rec.CreatedBy)) {
		v := strings.TrimSpace(rec.CreatedBy)
		cbPtr = &v
	}
	err = s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO signed_commands
			(command_id, tenant_id, action, targets, envelope_json, signatures_json, required_signatures, status, created_by, created_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			rec.CommandID, rec.ClientID, rec.Action, rec.Targets, envRaw, sigRaw, rec.RequiredSignatures, rec.Status, cbPtr, rec.CreatedAt.UTC(), rec.ExpiresAt.UTC())
		return mapFK(err)
	})
	if err != nil {
		return SignedCommandRecord{}, err
	}
	return rec, nil
}

func (s *PgStore) GetSignedCommand(ctx context.Context, clientID, commandID string) (SignedCommandRecord, error) {
	var rec SignedCommandRecord
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var envRaw, sigRaw []byte
		err := tx.QueryRow(ctx, `SELECT command_id::text, tenant_id::text, action, targets, envelope_json, signatures_json, required_signatures, status, COALESCE(created_by::text,''), created_at, expires_at
			FROM signed_commands WHERE tenant_id = $1 AND command_id = $2`, clientID, commandID).
			Scan(&rec.CommandID, &rec.ClientID, &rec.Action, &rec.Targets, &envRaw, &sigRaw, &rec.RequiredSignatures, &rec.Status, &rec.CreatedBy, &rec.CreatedAt, &rec.ExpiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := json.Unmarshal(envRaw, &rec.Envelope); err != nil {
			return err
		}
		var sigs []signedcmd.Signature
		if err := json.Unmarshal(sigRaw, &sigs); err != nil {
			return err
		}
		rec.Envelope.Signatures = sigs
		rows, err := tx.Query(ctx, `SELECT command_id::text, tenant_id::text, device_id::text, status, detail, reported_at
			FROM command_results WHERE tenant_id = $1 AND command_id = $2 ORDER BY device_id`, clientID, commandID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r CommandResultRecord
			if err := rows.Scan(&r.CommandID, &r.ClientID, &r.DeviceID, &r.Status, &r.Detail, &r.ReportedAt); err != nil {
				return err
			}
			rec.Results = append(rec.Results, r)
		}
		return rows.Err()
	})
	return rec, err
}

func (s *PgStore) AddCommandSignature(ctx context.Context, clientID, commandID string, sig signedcmd.Signature) (SignedCommandRecord, error) {
	var rec SignedCommandRecord
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var envRaw, sigRaw []byte
		err := tx.QueryRow(ctx, `SELECT command_id::text, tenant_id::text, action, targets, envelope_json, signatures_json, required_signatures, status, COALESCE(created_by::text,''), created_at, expires_at
			FROM signed_commands WHERE tenant_id = $1 AND command_id = $2 FOR UPDATE`, clientID, commandID).
			Scan(&rec.CommandID, &rec.ClientID, &rec.Action, &rec.Targets, &envRaw, &sigRaw, &rec.RequiredSignatures, &rec.Status, &rec.CreatedBy, &rec.CreatedAt, &rec.ExpiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := json.Unmarshal(envRaw, &rec.Envelope); err != nil {
			return err
		}
		var sigs []signedcmd.Signature
		if err := json.Unmarshal(sigRaw, &sigs); err != nil {
			return err
		}
		rec.Envelope.Signatures = sigs
		if err := checkSignatureAllowed(rec, sig); err != nil {
			return err
		}
		sigs = append(sigs, sig)
		rec.Envelope.Signatures = sigs
		if distinctSigners(sigs) >= rec.RequiredSignatures {
			rec.Status = CommandStatusReady
		}
		newSigRaw, err := json.Marshal(sigs)
		if err != nil {
			return err
		}
		newEnvRaw, err := json.Marshal(rec.Envelope)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE signed_commands SET signatures_json = $1, envelope_json = $2, status = $3 WHERE tenant_id = $4 AND command_id = $5`,
			newSigRaw, newEnvRaw, rec.Status, clientID, commandID)
		return err
	})
	return rec, err
}

func (s *PgStore) CancelSignedCommand(ctx context.Context, clientID, commandID string) (SignedCommandRecord, error) {
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE signed_commands SET status = $1 WHERE tenant_id = $2 AND command_id = $3 AND status IN ('pending_signatures', 'ready')`,
			CommandStatusCancelled, clientID, commandID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM signed_commands WHERE tenant_id = $1 AND command_id = $2)`, clientID, commandID).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return ErrInvalidTransition
			}
			return ErrNotFound
		}
		return nil
	})
	if err != nil {
		return SignedCommandRecord{}, err
	}
	return s.GetSignedCommand(ctx, clientID, commandID)
}

func (s *PgStore) ListSignedCommands(ctx context.Context, clientID string, limit int) ([]SignedCommandRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	var out []SignedCommandRecord
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT command_id::text, tenant_id::text, action, targets, envelope_json, signatures_json, required_signatures, status, COALESCE(created_by::text,''), created_at, expires_at
			FROM signed_commands WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2`, clientID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var rec SignedCommandRecord
			var envRaw, sigRaw []byte
			if err := rows.Scan(&rec.CommandID, &rec.ClientID, &rec.Action, &rec.Targets, &envRaw, &sigRaw, &rec.RequiredSignatures, &rec.Status, &rec.CreatedBy, &rec.CreatedAt, &rec.ExpiresAt); err != nil {
				return err
			}
			_ = json.Unmarshal(envRaw, &rec.Envelope)
			var sigs []signedcmd.Signature
			_ = json.Unmarshal(sigRaw, &sigs)
			rec.Envelope.Signatures = sigs
			out = append(out, rec)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) ListRMMCommandResults(ctx context.Context, clientID, deviceID string, limit int) ([]CommandResultRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	var out []CommandResultRecord
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT cr.command_id::text, cr.device_id::text, cr.status, cr.detail, cr.reported_at, sc.action
			FROM command_results cr
			JOIN signed_commands sc ON sc.command_id = cr.command_id AND sc.tenant_id = cr.tenant_id
			WHERE cr.tenant_id = $1 AND cr.device_id = $2
			  AND sc.action = ANY($3)
			ORDER BY cr.reported_at DESC LIMIT $4`,
			clientID, deviceID,
			[]string{
				signedcmd.ActionProcessList,
				signedcmd.ActionProcessKill,
				signedcmd.ActionServiceList,
				signedcmd.ActionServiceRestart,
				signedcmd.ActionEventLogRead,
				signedcmd.ActionFileBrowse,
			}, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var res CommandResultRecord
			if err := rows.Scan(&res.CommandID, &res.DeviceID, &res.Status, &res.Detail, &res.ReportedAt, &res.Action); err != nil {
				return err
			}
			res.ClientID = clientID
			out = append(out, res)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) ListPendingDeviceCommands(ctx context.Context, clientID, deviceID string, now time.Time) ([]signedcmd.Envelope, error) {
	var out []signedcmd.Envelope
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT sc.envelope_json, sc.signatures_json
			FROM signed_commands sc
			WHERE sc.tenant_id = $1
			  AND sc.status = 'ready'
			  AND sc.expires_at > $2
			  AND COALESCE(NULLIF(sc.envelope_json->>'not_before', '')::timestamptz, '-infinity'::timestamptz) <= $2
			  AND $3 = ANY(sc.targets)
			  AND NOT EXISTS (
			    SELECT 1 FROM command_results cr
			    WHERE cr.command_id = sc.command_id AND cr.device_id = $3::uuid
			  )
			ORDER BY sc.created_at ASC`, clientID, now.UTC(), deviceID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var envRaw, sigRaw []byte
			if err := rows.Scan(&envRaw, &sigRaw); err != nil {
				return err
			}
			var env signedcmd.Envelope
			if err := json.Unmarshal(envRaw, &env); err != nil {
				return err
			}
			var sigs []signedcmd.Signature
			if err := json.Unmarshal(sigRaw, &sigs); err != nil {
				return err
			}
			env.Signatures = sigs
			out = append(out, env)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) RecordCommandResult(ctx context.Context, res CommandResultRecord) error {
	if res.ReportedAt.IsZero() {
		res.ReportedAt = s.now().UTC()
	}
	return s.in(ctx, res.ClientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO command_results (command_id, tenant_id, device_id, status, detail, reported_at)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (command_id, device_id) DO UPDATE SET status = EXCLUDED.status, detail = EXCLUDED.detail, reported_at = EXCLUDED.reported_at`,
			res.CommandID, res.ClientID, res.DeviceID, res.Status, clip(res.Detail, 200000), res.ReportedAt.UTC())
		if err != nil {
			return mapFK(err)
		}
		_, err = tx.Exec(ctx, `UPDATE signed_commands sc
			SET status = 'completed'
			WHERE sc.tenant_id = $1 AND sc.command_id = $2
			  AND (SELECT count(*) FROM command_results cr WHERE cr.command_id = sc.command_id) >= cardinality(sc.targets)`,
			res.ClientID, res.CommandID)
		return err
	})
}

func (s *PgStore) PublishCommandCRL(ctx context.Context, crl signedcmd.RevocationList, now time.Time) (CommandRevocationRecord, error) {
	if crl.CRLVersion == 0 || crl.CRLVersion > math.MaxInt64 {
		return CommandRevocationRecord{}, errors.New("crl_version out of bounds")
	}
	raw, err := json.Marshal(crl)
	if err != nil {
		return CommandRevocationRecord{}, err
	}
	// #nosec G115 -- crl.CRLVersion is explicitly bounded <= math.MaxInt64 above.
	verInt := int64(crl.CRLVersion)
	err = s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO command_revocations (crl_version, crl_json, published_at) VALUES ($1, $2, $3)`,
			verInt, raw, now.UTC())
		return mapFK(err)
	})
	if err != nil {
		return CommandRevocationRecord{}, err
	}
	return CommandRevocationRecord{CRLVersion: crl.CRLVersion, CRL: crl, PublishedAt: now.UTC()}, nil
}

func (s *PgStore) GetLatestCommandCRL(ctx context.Context) (*CommandRevocationRecord, error) {
	var rec *CommandRevocationRecord
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		var ver int64
		var raw []byte
		var pub time.Time
		err := tx.QueryRow(ctx, `SELECT crl_version, crl_json, published_at FROM command_revocations ORDER BY crl_version DESC LIMIT 1`).
			Scan(&ver, &raw, &pub)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if ver < 0 {
			return errors.New("negative crl_version")
		}
		var crl signedcmd.RevocationList
		if err := json.Unmarshal(raw, &crl); err != nil {
			return err
		}
		rec = &CommandRevocationRecord{
			// #nosec G115 -- ver is verified non-negative above.
			CRLVersion:  uint64(ver),
			CRL:         crl,
			PublishedAt: pub,
		}
		return nil
	})
	return rec, err
}

// checkSignatureAllowed refuses a signature on a command that is no longer waiting for signatures,
// or that was already signed with the same key or by the same admin.
func checkSignatureAllowed(rec SignedCommandRecord, sig signedcmd.Signature) error {
	if rec.Status != CommandStatusPendingSignatures {
		return ErrInvalidTransition
	}
	for _, existing := range rec.Envelope.Signatures {
		if existing.KeyID == sig.KeyID {
			return ErrInvalidTransition
		}
		if existing.AdminID != "" && existing.AdminID == sig.AdminID {
			return ErrInvalidTransition
		}
	}
	return nil
}

// distinctSigners counts different admins. A signature without an admin id counts by its key.
func distinctSigners(sigs []signedcmd.Signature) int {
	seen := make(map[string]struct{}, len(sigs))
	for _, s := range sigs {
		id := s.AdminID
		if id == "" {
			id = "key:" + s.KeyID
		}
		seen[id] = struct{}{}
	}
	return len(seen)
}
