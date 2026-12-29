// SPDX-License-Identifier: AGPL-3.0-only
package exposure

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ruru-security/ruru/internal/serverdb"
)

// PgStore implements the Store interface using PostgreSQL.
type PgStore struct {
	DB *serverdb.DB
}

// NewPgStore creates a new PgStore.
func NewPgStore(db *serverdb.DB) *PgStore {
	return &PgStore{DB: db}
}

func (s *PgStore) in(ctx context.Context, tenantID string, fn func(pgx.Tx) error) error {
	return s.DB.InTenants(ctx, []string{tenantID}, false, fn)
}

const clientDomainCols = `id::text, tenant_id::text, domain, display_name, verification_status, verification_token, verified_at, verified_by::text, last_check_at, next_check_at, check_interval, created_by::text, created_at, updated_at`

func scanClientDomain(row pgx.Row) (ClientDomain, error) {
	var d ClientDomain
	var verifiedAt, lastCheckAt, nextCheckAt pgtype.Timestamptz
	var verifiedBy, createdBy pgtype.Text
	var checkInterval string
	err := row.Scan(&d.ID, &d.TenantID, &d.Domain, &d.DisplayName, &d.VerificationStatus, &d.VerificationToken,
		&verifiedAt, &verifiedBy, &lastCheckAt, &nextCheckAt, &checkInterval, &createdBy, &d.CreatedAt, &d.UpdatedAt)
	if err != nil {
		return d, err
	}
	d.VerifiedAt = scanTime(verifiedAt)
	d.VerifiedBy = scanString(verifiedBy)
	d.LastCheckAt = scanTime(lastCheckAt)
	d.NextCheckAt = scanTime(nextCheckAt)
	d.CheckInterval = checkInterval
	d.CreatedBy = scanString(createdBy)
	return d, nil
}

func (s *PgStore) CreateDomain(ctx context.Context, d ClientDomain) (ClientDomain, error) {
	if !isUUIDLiteral(d.TenantID) {
		return ClientDomain{}, ErrNotFound
	}
	if d.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return ClientDomain{}, err
		}
		d.ID = id
	}
	if d.VerificationToken == "" {
		token, err := GenerateVerificationToken()
		if err != nil {
			return ClientDomain{}, err
		}
		d.VerificationToken = token
	}
	if d.CheckInterval == "" {
		d.CheckInterval = "daily"
	}
	d.CreatedAt = time.Now().UTC()
	d.UpdatedAt = d.CreatedAt

	var createdBy any
	if isUUIDLiteral(d.CreatedBy) {
		createdBy = d.CreatedBy
	}

	err := s.in(ctx, d.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO client_domains (id, tenant_id, domain, display_name, verification_status, verification_token, check_interval, created_by, created_at, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
			RETURNING `+clientDomainCols,
			d.ID, d.TenantID, d.Domain, d.DisplayName, d.VerificationStatus, d.VerificationToken, d.CheckInterval, createdBy, d.CreatedAt, d.UpdatedAt,
		).Scan(&d.ID, &d.TenantID, &d.Domain, &d.DisplayName, &d.VerificationStatus, &d.VerificationToken,
			&d.VerifiedAt, &d.VerifiedBy, &d.LastCheckAt, &d.NextCheckAt, &d.CheckInterval, &d.CreatedBy, &d.CreatedAt, &d.UpdatedAt)
	})
	return d, err
}

func (s *PgStore) GetDomain(ctx context.Context, tenantID, domainID string) (ClientDomain, error) {
	if !isUUIDLiteral(tenantID) || !isUUIDLiteral(domainID) {
		return ClientDomain{}, ErrNotFound
	}
	var d ClientDomain
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+clientDomainCols+` FROM client_domains WHERE tenant_id = $1::uuid AND id = $2::uuid`, tenantID, domainID)
		var err error
		d, err = scanClientDomain(row)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ClientDomain{}, ErrNotFound
	}
	return d, err
}

func (s *PgStore) ListDomains(ctx context.Context, tenantID string) ([]ClientDomain, error) {
	if !isUUIDLiteral(tenantID) {
		return nil, ErrNotFound
	}
	var domains []ClientDomain
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+clientDomainCols+` FROM client_domains WHERE tenant_id = $1::uuid ORDER BY created_at DESC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			d, err := scanClientDomain(rows)
			if err != nil {
				return err
			}
			domains = append(domains, d)
		}
		return rows.Err()
	})
	return domains, err
}

func (s *PgStore) UpdateDomain(ctx context.Context, d ClientDomain) (ClientDomain, error) {
	if !isUUIDLiteral(d.TenantID) || !isUUIDLiteral(d.ID) {
		return ClientDomain{}, ErrNotFound
	}
	d.UpdatedAt = time.Now().UTC()
	err := s.in(ctx, d.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			UPDATE client_domains
			SET display_name = $3, verification_status = $4, check_interval = $5, updated_at = $6
			WHERE tenant_id = $1::uuid AND id = $2::uuid
			RETURNING `+clientDomainCols,
			d.TenantID, d.ID, d.DisplayName, d.VerificationStatus, d.CheckInterval, d.UpdatedAt,
		).Scan(&d.ID, &d.TenantID, &d.Domain, &d.DisplayName, &d.VerificationStatus, &d.VerificationToken,
			&d.VerifiedAt, &d.VerifiedBy, &d.LastCheckAt, &d.NextCheckAt, &d.CheckInterval, &d.CreatedBy, &d.CreatedAt, &d.UpdatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ClientDomain{}, ErrNotFound
	}
	return d, err
}

func (s *PgStore) DeleteDomain(ctx context.Context, tenantID, domainID string) error {
	if !isUUIDLiteral(tenantID) || !isUUIDLiteral(domainID) {
		return ErrNotFound
	}
	deleted := false
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM client_domains WHERE tenant_id = $1::uuid AND id = $2::uuid`, tenantID, domainID)
		if err != nil {
			return err
		}
		deleted = tag.RowsAffected() == 1
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !deleted) {
		return ErrNotFound
	}
	return err
}

func (s *PgStore) UpdateDomainVerification(ctx context.Context, tenantID, domainID, status, verifiedBy string) (ClientDomain, error) {
	if !isUUIDLiteral(tenantID) || !isUUIDLiteral(domainID) {
		return ClientDomain{}, ErrNotFound
	}
	now := time.Now().UTC()
	var verifiedByArg any
	if isUUIDLiteral(verifiedBy) {
		verifiedByArg = verifiedBy
	}

	var d ClientDomain
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			UPDATE client_domains
			SET verification_status = $3, verified_at = $4, verified_by = $5, updated_at = $6
			WHERE tenant_id = $1::uuid AND id = $2::uuid
			RETURNING `+clientDomainCols,
			tenantID, domainID, status, now, verifiedByArg, now,
		).Scan(&d.ID, &d.TenantID, &d.Domain, &d.DisplayName, &d.VerificationStatus, &d.VerificationToken,
			&d.VerifiedAt, &d.VerifiedBy, &d.LastCheckAt, &d.CreatedBy, &d.CreatedAt, &d.UpdatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ClientDomain{}, ErrNotFound
	}
	return d, err
}

func (s *PgStore) UpdateDomainLastCheck(ctx context.Context, tenantID, domainID string) error {
	if !isUUIDLiteral(tenantID) || !isUUIDLiteral(domainID) {
		return ErrNotFound
	}
	now := time.Now().UTC()
	// Get the check_interval to calculate next_check_at
	var checkInterval string
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT check_interval FROM client_domains WHERE tenant_id = $1::uuid AND id = $2::uuid`, tenantID, domainID).Scan(&checkInterval)
	})
	if err != nil {
		return err
	}
	var nextCheck time.Time
	if checkInterval == "weekly" {
		nextCheck = now.AddDate(0, 0, 7)
	} else {
		nextCheck = now.AddDate(0, 0, 1)
	}
	return s.in(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE client_domains SET last_check_at = $1, next_check_at = $2, updated_at = $1 WHERE tenant_id = $3::uuid AND id = $4::uuid`, now, nextCheck, tenantID, domainID)
		return err
	})
}

const domainCheckResultCols = `id::text, tenant_id::text, domain_id::text, check_type, status, summary, detail, error_message, started_at, completed_at, cache_until, created_at`

func scanDomainCheckResult(row pgx.Row) (DomainCheckResult, error) {
	var r DomainCheckResult
	var completedAt, cacheUntil pgtype.Timestamptz
	var detail, summary []byte
	var errorMsg pgtype.Text
	err := row.Scan(&r.ID, &r.TenantID, &r.DomainID, &r.CheckType, &r.Status,
		&summary, &detail, &errorMsg, &r.StartedAt, &completedAt, &cacheUntil, &r.CreatedAt)
	if err != nil {
		return r, err
	}
	r.Summary = scanJSONB(summary)
	r.Detail = scanJSONB(detail)
	r.ErrorMessage = scanString(errorMsg)
	r.CompletedAt = scanTime(completedAt)
	r.CacheUntil = scanTime(cacheUntil)
	return r, nil
}

func (s *PgStore) CreateCheckResult(ctx context.Context, r DomainCheckResult) (DomainCheckResult, error) {
	if !isUUIDLiteral(r.TenantID) || !isUUIDLiteral(r.DomainID) {
		return DomainCheckResult{}, ErrNotFound
	}
	if r.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return DomainCheckResult{}, err
		}
		r.ID = id
	}
	r.CreatedAt = time.Now().UTC()

	summaryJSON, _ := json.Marshal(r.Summary)
	detailJSON, _ := json.Marshal(r.Detail)

	err := s.in(ctx, r.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO domain_check_results (id, tenant_id, domain_id, check_type, status, summary, detail, error_message, started_at, completed_at, cache_until, created_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
			RETURNING `+domainCheckResultCols,
			r.ID, r.TenantID, r.DomainID, r.CheckType, r.Status, summaryJSON, detailJSON, r.ErrorMessage,
			r.StartedAt, r.CompletedAt, r.CacheUntil, r.CreatedAt,
		).Scan(&r.ID, &r.TenantID, &r.DomainID, &r.CheckType, &r.Status,
			&r.Summary, &r.Detail, &r.ErrorMessage, &r.StartedAt, &r.CompletedAt, &r.CacheUntil, &r.CreatedAt)
	})
	return r, err
}

func (s *PgStore) GetLatestCheckResult(ctx context.Context, tenantID, domainID string, checkType DomainCheckType) (DomainCheckResult, error) {
	if !isUUIDLiteral(tenantID) || !isUUIDLiteral(domainID) {
		return DomainCheckResult{}, ErrNotFound
	}
	var r DomainCheckResult
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+domainCheckResultCols+` FROM domain_check_results WHERE tenant_id = $1::uuid AND domain_id = $2::uuid AND check_type = $3 ORDER BY started_at DESC LIMIT 1`, tenantID, domainID, checkType)
		var err error
		r, err = scanDomainCheckResult(row)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return DomainCheckResult{}, ErrNotFound
	}
	return r, err
}

func (s *PgStore) ListCheckResults(ctx context.Context, tenantID, domainID string) ([]DomainCheckResult, error) {
	if !isUUIDLiteral(tenantID) || !isUUIDLiteral(domainID) {
		return nil, ErrNotFound
	}
	var results []DomainCheckResult
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+domainCheckResultCols+` FROM domain_check_results WHERE tenant_id = $1::uuid AND domain_id = $2::uuid ORDER BY check_type, started_at DESC`, tenantID, domainID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanDomainCheckResult(rows)
			if err != nil {
				return err
			}
			results = append(results, r)
		}
		return rows.Err()
	})
	return results, err
}

func (s *PgStore) UpdateCheckResult(ctx context.Context, r DomainCheckResult) (DomainCheckResult, error) {
	if !isUUIDLiteral(r.TenantID) || !isUUIDLiteral(r.DomainID) || !isUUIDLiteral(r.ID) {
		return DomainCheckResult{}, ErrNotFound
	}
	summaryJSON, _ := json.Marshal(r.Summary)
	detailJSON, _ := json.Marshal(r.Detail)

	err := s.in(ctx, r.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			UPDATE domain_check_results
			SET status = $4, summary = $5, detail = $6, error_message = $7, completed_at = $8, cache_until = $9
			WHERE tenant_id = $1::uuid AND domain_id = $2::uuid AND id = $3::uuid
			RETURNING `+domainCheckResultCols,
			r.TenantID, r.DomainID, r.ID, r.Status, summaryJSON, detailJSON, r.ErrorMessage,
			r.CompletedAt, r.CacheUntil,
		).Scan(&r.ID, &r.TenantID, &r.DomainID, &r.CheckType, &r.Status,
			&r.Summary, &r.Detail, &r.ErrorMessage, &r.StartedAt, &r.CompletedAt, &r.CacheUntil, &r.CreatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return DomainCheckResult{}, ErrNotFound
	}
	return r, err
}

const connectorCols = `id::text, tenant_id::text, connector_type, name, api_key_encrypted, api_key_hmac, config_json, enabled, last_used_at, last_error, created_by::text, created_at, updated_at`

func scanConnector(row pgx.Row) (ExternalBreachConnector, error) {
	var c ExternalBreachConnector
	var lastUsedAt pgtype.Timestamptz
	var lastError, createdBy pgtype.Text
	var config []byte
	err := row.Scan(&c.ID, &c.TenantID, &c.ConnectorType, &c.Name, &c.APIKeyEncrypted, &c.APIKeyHMAC,
		&config, &c.Enabled, &lastUsedAt, &lastError, &createdBy, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return c, err
	}
	c.Config = scanJSONB(config)
	c.LastUsedAt = scanTime(lastUsedAt)
	c.LastError = scanString(lastError)
	c.CreatedBy = scanString(createdBy)
	return c, nil
}

func (s *PgStore) CreateConnector(ctx context.Context, c ExternalBreachConnector) (ExternalBreachConnector, error) {
	if !isUUIDLiteral(c.TenantID) {
		return ExternalBreachConnector{}, ErrNotFound
	}
	if c.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return ExternalBreachConnector{}, err
		}
		c.ID = id
	}
	c.CreatedAt = time.Now().UTC()
	c.UpdatedAt = c.CreatedAt

	var createdBy any
	if isUUIDLiteral(c.CreatedBy) {
		createdBy = c.CreatedBy
	}
	configJSON, _ := json.Marshal(c.Config)

	err := s.in(ctx, c.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO external_breach_connectors (id, tenant_id, connector_type, name, api_key_encrypted, api_key_hmac, config_json, enabled, created_by, created_at, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
			RETURNING `+connectorCols,
			c.ID, c.TenantID, c.ConnectorType, c.Name, c.APIKeyEncrypted, c.APIKeyHMAC, configJSON, c.Enabled, createdBy, c.CreatedAt, c.UpdatedAt,
		).Scan(&c.ID, &c.TenantID, &c.ConnectorType, &c.Name, &c.APIKeyEncrypted, &c.APIKeyHMAC,
			&c.Config, &c.Enabled, &c.LastUsedAt, &c.LastError, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt)
	})
	return c, err
}

func (s *PgStore) GetConnector(ctx context.Context, tenantID, connectorID string) (ExternalBreachConnector, error) {
	if !isUUIDLiteral(tenantID) || !isUUIDLiteral(connectorID) {
		return ExternalBreachConnector{}, ErrNotFound
	}
	var c ExternalBreachConnector
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+connectorCols+` FROM external_breach_connectors WHERE tenant_id = $1::uuid AND id = $2::uuid`, tenantID, connectorID)
		var err error
		c, err = scanConnector(row)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ExternalBreachConnector{}, ErrNotFound
	}
	return c, err
}

func (s *PgStore) ListConnectors(ctx context.Context, tenantID string) ([]ExternalBreachConnector, error) {
	if !isUUIDLiteral(tenantID) {
		return nil, ErrNotFound
	}
	var connectors []ExternalBreachConnector
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+connectorCols+` FROM external_breach_connectors WHERE tenant_id = $1::uuid ORDER BY created_at DESC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanConnector(rows)
			if err != nil {
				return err
			}
			connectors = append(connectors, c)
		}
		return rows.Err()
	})
	return connectors, err
}

func (s *PgStore) UpdateConnector(ctx context.Context, c ExternalBreachConnector) (ExternalBreachConnector, error) {
	if !isUUIDLiteral(c.TenantID) || !isUUIDLiteral(c.ID) {
		return ExternalBreachConnector{}, ErrNotFound
	}
	c.UpdatedAt = time.Now().UTC()
	configJSON, _ := json.Marshal(c.Config)

	err := s.in(ctx, c.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			UPDATE external_breach_connectors
			SET name = $3, api_key_encrypted = $4, api_key_hmac = $5, config_json = $6, enabled = $7, updated_at = $8
			WHERE tenant_id = $1::uuid AND id = $2::uuid
			RETURNING `+connectorCols,
			c.TenantID, c.ID, c.Name, c.APIKeyEncrypted, c.APIKeyHMAC, configJSON, c.Enabled, c.UpdatedAt,
		).Scan(&c.ID, &c.TenantID, &c.ConnectorType, &c.Name, &c.APIKeyEncrypted, &c.APIKeyHMAC,
			&c.Config, &c.Enabled, &c.LastUsedAt, &c.LastError, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ExternalBreachConnector{}, ErrNotFound
	}
	return c, err
}

func (s *PgStore) DeleteConnector(ctx context.Context, tenantID, connectorID string) error {
	if !isUUIDLiteral(tenantID) || !isUUIDLiteral(connectorID) {
		return ErrNotFound
	}
	deleted := false
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM external_breach_connectors WHERE tenant_id = $1::uuid AND id = $2::uuid`, tenantID, connectorID)
		if err != nil {
			return err
		}
		deleted = tag.RowsAffected() == 1
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !deleted) {
		return ErrNotFound
	}
	return err
}

const alertCols = `id::text, tenant_id::text, domain_id::text, alert_type, severity, title, detail, acknowledged, acknowledged_by::text, acknowledged_at, created_at`

func scanAlert(row pgx.Row) (ExposureAlert, error) {
	var a ExposureAlert
	var acknowledgedBy pgtype.Text
	var acknowledgedAt pgtype.Timestamptz
	var detail []byte
	err := row.Scan(&a.ID, &a.TenantID, &a.DomainID, &a.AlertType, &a.Severity, &a.Title, &detail, &a.Acknowledged, &acknowledgedBy, &acknowledgedAt, &a.CreatedAt)
	if err != nil {
		return a, err
	}
	a.Detail = scanJSONB(detail)
	a.AcknowledgedBy = scanString(acknowledgedBy)
	a.AcknowledgedAt = scanTime(acknowledgedAt)
	return a, nil
}

func (s *PgStore) CreateAlert(ctx context.Context, a ExposureAlert) (ExposureAlert, error) {
	if !isUUIDLiteral(a.TenantID) || !isUUIDLiteral(a.DomainID) {
		return ExposureAlert{}, ErrNotFound
	}
	if a.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return ExposureAlert{}, err
		}
		a.ID = id
	}
	a.CreatedAt = time.Now().UTC()

	detailJSON, _ := json.Marshal(a.Detail)

	err := s.in(ctx, a.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO exposure_alerts (id, tenant_id, domain_id, alert_type, severity, title, detail, acknowledged, acknowledged_by, acknowledged_at, created_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
			RETURNING `+alertCols,
			a.ID, a.TenantID, a.DomainID, a.AlertType, a.Severity, a.Title, detailJSON, a.Acknowledged, nil, nil, a.CreatedAt,
		).Scan(&a.ID, &a.TenantID, &a.DomainID, &a.AlertType, &a.Severity, &a.Title, &a.Detail, &a.Acknowledged, &a.AcknowledgedBy, &a.AcknowledgedAt, &a.CreatedAt)
	})
	return a, err
}

func (s *PgStore) ListAlerts(ctx context.Context, tenantID string, includeAcknowledged bool, limit int) ([]ExposureAlert, error) {
	if !isUUIDLiteral(tenantID) {
		return nil, ErrNotFound
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	var alerts []ExposureAlert
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		query := `SELECT ` + alertCols + ` FROM exposure_alerts WHERE tenant_id = $1::uuid`
		args := []any{tenantID}
		if !includeAcknowledged {
			query += ` AND acknowledged = false`
		}
		query += ` ORDER BY created_at DESC LIMIT $2`
		args = append(args, limit)

		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			a, err := scanAlert(rows)
			if err != nil {
				return err
			}
			alerts = append(alerts, a)
		}
		return rows.Err()
	})
	return alerts, err
}

func (s *PgStore) AcknowledgeAlert(ctx context.Context, tenantID, alertID, adminID string) error {
	if !isUUIDLiteral(tenantID) || !isUUIDLiteral(alertID) || !isUUIDLiteral(adminID) {
		return ErrNotFound
	}
	now := time.Now().UTC()
	updated := false
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE exposure_alerts
			SET acknowledged = true, acknowledged_by = $3, acknowledged_at = $4
			WHERE tenant_id = $1::uuid AND id = $2::uuid AND acknowledged = false`,
			tenantID, alertID, adminID, now)
		if err != nil {
			return err
		}
		updated = tag.RowsAffected() == 1
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !updated) {
		return ErrNotFound
	}
	return err
}

// Helper functions (these would be in a shared package)
func isUUIDLiteral(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func newUUIDv4() (string, error) {
	// This would use uuid.New() in real implementation
	return "00000000-0000-4000-8000-000000000000", nil
}

func scanTime(v pgtype.Timestamptz) *time.Time {
	if v.Valid {
		t := v.Time
		return &t
	}
	return nil
}

func scanString(v pgtype.Text) string {
	if v.Valid {
		return v.String
	}
	return ""
}

func scanJSONB(v []byte) map[string]any {
	if len(v) > 0 {
		var m map[string]any
		_ = json.Unmarshal(v, &m)
		return m
	}
	return map[string]any{}
}

var ErrNotFound = errors.New("not found")
