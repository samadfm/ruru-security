// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// ErrCertRevoked means the agent's certificate is unknown, superseded or revoked.
var ErrCertRevoked = errors.New("api: agent certificate revoked or unknown")

// AgentCertStatus checks, inside the certificate's own tenant, that the
// certificate serial is the device's current one and not revoked, and
// returns the device status (pending, active, isolated). A revoked device or
// an old certificate is refused even though TLS accepted it.
func (s *PgStore) AgentCertStatus(ctx context.Context, tenantID, deviceID, serial string) (string, error) {
	status := ""
	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT d.status FROM devices d
			JOIN device_certs c ON c.device_id = d.id AND c.tenant_id = d.tenant_id
			WHERE d.tenant_id = $1 AND d.id = $2 AND c.serial = $3 AND d.cert_serial = $3
			  AND c.revoked_at IS NULL AND c.not_after > now() AND d.status <> 'revoked'`,
			tenantID, deviceID, serial).Scan(&status)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrCertRevoked
		}
		return err
	})
	return status, err
}

// SaveDiagBundle stores a diagnostic bundle uploaded by an agent.
// After inserting, it prunes older bundles to retain at most maxDiagBundlesPerDevice per device.
func (s *PgStore) SaveDiagBundle(ctx context.Context, tenantID, deviceID string, data []byte) error {
	return s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO diag_bundles (tenant_id, device_id, bundle_data, original_size, stored_size)
			VALUES ($1, $2, $3, $4, $5)`,
			tenantID, deviceID, data, len(data), len(data))
		if err != nil {
			return err
		}
		// Retention: keep at most 5 most recent bundles per device.
		_, err = tx.Exec(ctx, `
			DELETE FROM diag_bundles
			WHERE tenant_id = $1 AND device_id = $2
			  AND id NOT IN (
				SELECT id FROM diag_bundles
				WHERE tenant_id = $1 AND device_id = $2
				ORDER BY uploaded_at DESC
				LIMIT 5
			  )`, tenantID, deviceID)
		return err
	})
}

// GetMigrationVersion returns the latest applied migration version.
func (s *PgStore) GetMigrationVersion(ctx context.Context) (string, error) {
	var version string
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT filename FROM applied_migrations ORDER BY filename DESC LIMIT 1`).Scan(&version)
	})
	if err != nil {
		return "unknown", err
	}
	return version, nil
}
