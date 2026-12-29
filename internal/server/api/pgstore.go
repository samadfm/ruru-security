// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/masterkey"

	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
	"github.com/ruru-security/ruru/internal/serverdb"
)

// PgStore is the PostgreSQL implementation of Store (task T-085 persistence).
// Every tenant query runs through serverdb.InTenants, so row level security
// limits what each caller can read or write, in addition to the checks in
// the HTTP handlers.
type PgStore struct {
	DB *serverdb.DB
	// Resolve returns the tenants the caller may use. all=true means MSP
	// scope (every tenant of the installation). Wire it to the auth
	// principal; agent gateway calls use WithAgentTenant instead.
	Resolve func(ctx context.Context) (tenants []string, all bool, err error)
	// Seal and Open protect the SMTP password with the Server master key.
	Seal func(plain []byte) ([]byte, error)
	Open func(sealed []byte) ([]byte, error)
	// SealOIDC and OpenOIDC protect OIDC client secrets with a separate AAD.
	SealOIDC func(plain []byte) ([]byte, error)
	OpenOIDC func(sealed []byte) ([]byte, error)
	// SealNotificationChannel and OpenNotificationChannel protect webhook URLs,
	// PSA configs, and HMAC secrets with a separate AAD.
	SealNotificationChannel func(plain []byte) ([]byte, error)
	OpenNotificationChannel func(sealed []byte) ([]byte, error)
	// SealExposure and OpenExposure protect exposure connector API keys
	// with an AAD bound to tenant ID, client ID (empty for MSP's own tenant), and provider name.
	SealExposure func(tenantID, clientID, provider string, plain []byte) ([]byte, error)
	OpenExposure func(tenantID, clientID, provider string, sealed []byte) ([]byte, error)
	// SealEmailConnector and OpenEmailConnector protect email connector secrets
	// (M365 client secret, cPanel API token) with a separate AAD.
	SealEmailConnector func(plain []byte) ([]byte, error)
	OpenEmailConnector func(sealed []byte) ([]byte, error)
	// SealBitLocker and OpenBitLocker protect BitLocker recovery passwords sent by agents.
	// The AAD binds each value to its tenant, device, mount and key id.
	SealBitLocker func(tenantID, deviceID, mount, keyID string, plain []byte) ([]byte, error)
	OpenBitLocker func(tenantID, deviceID, mount, keyID string, sealed []byte) ([]byte, error)
	// OnlineWindow: a device is online if seen within this period.
	OnlineWindow time.Duration
	Now          func() time.Time
}

// ErrNoScope is returned when no tenant scope is available for a call.
var ErrNoScope = errors.New("api: no tenant scope for this request")

// AAD keys for master key encryption (match cmd/ruru-server/server.go).
// These are functions to allow override via build tags or configuration for key rotation.
func SmtpKeyAAD() []byte                { return []byte("ruru-smtp-v1") }
func OidcKeyAAD() []byte                { return []byte("ruru-oidc-v1") }
func NotificationChannelKeyAAD() []byte { return []byte("ruru-notification-channel-v1") }
func EmailConnectorKeyAAD() []byte      { return []byte("ruru-email-connector-v1") }

// ExposureKeyAAD returns the AAD for encrypting exposure connector API keys.
// The AAD binds the ciphertext to the tenant ID, client ID (empty for MSP's own tenant),
// and provider name so that a ciphertext copied to another tenant, client, or provider fails to open.
// The separator "|" cannot appear in UUIDs (which only contain hex digits and hyphens).
func ExposureKeyAAD(tenantID, clientID, provider string) []byte {
	var b strings.Builder
	b.WriteString("ruru-exposure-v1|")
	b.WriteString(tenantID)
	b.WriteByte('|')
	b.WriteString(clientID)
	b.WriteByte('|')
	b.WriteString(provider)
	return []byte(b.String())
}

// SealExposureV1 seals an exposure API key using the provided subkey with version prefix.
// The output format is: v1||<masterkey.Seal output> where masterkey.Seal output is
// [0x01][12-byte nonce][ciphertext+tag]. The "v1||" prefix allows future version upgrades.
func SealExposureV1(subkey *masterkey.Key, tenantID, clientID, provider string, plain []byte) ([]byte, error) {
	sealed, err := subkey.Seal(ExposureKeyAAD(tenantID, clientID, provider), plain)
	if err != nil {
		return nil, err
	}
	// Prefix with version marker "v1||" (4 bytes) for future rotation.
	return append([]byte("v1||"), sealed...), nil
}

// OpenExposureV1 opens an exposure API key sealed with SealExposureV1.
// It validates the version prefix and rejects unknown versions.
func OpenExposureV1(subkey *masterkey.Key, tenantID, clientID, provider string, sealed []byte) ([]byte, error) {
	const versionPrefix = "v1||"
	if len(sealed) < len(versionPrefix) {
		return nil, masterkey.ErrDecryptFailed
	}
	if string(sealed[:len(versionPrefix)]) != versionPrefix {
		return nil, masterkey.ErrDecryptFailed
	}
	return subkey.Open(ExposureKeyAAD(tenantID, clientID, provider), sealed[len(versionPrefix):])
}

// shortNameRegex validates the DNS-label format for Client short_name.
// Must be 3-63 chars, lowercase alphanumeric + hyphen, not starting/ending with hyphen.
var shortNameRegex = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{1,61}[a-z0-9])?$`)

type agentTenantKey struct{}

// WithAgentTenant scopes a context to the 1 tenant taken from a verified
// agent certificate. It takes priority over the admin principal.
func WithAgentTenant(ctx context.Context, tenantID string) context.Context {
	return context.WithValue(ctx, agentTenantKey{}, tenantID)
}

func (s *PgStore) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func nullableUUID(s string) any {
	if s == "" || !isUUIDLiteral(s) {
		return nil
	}
	return s
}

type sqlNullString struct {
	String string
	Valid  bool
}

func (n *sqlNullString) Scan(src interface{}) error {
	if src == nil {
		n.Valid = false
		return nil
	}
	s, ok := src.(string)
	if !ok {
		return fmt.Errorf("sqlNullString: cannot scan type %T into string", src)
	}
	n.String = s
	n.Valid = true
	return nil
}
func nullableString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func nullableStringPtr(s *string) *string {
	if s == nil || *s == "" {
		return nil
	}
	return s
}

type sqlNullTime struct {
	Time  time.Time
	Valid bool
}

func (n *sqlNullTime) Scan(src interface{}) error {
	if src == nil {
		n.Valid = false
		return nil
	}
	t, ok := src.(time.Time)
	if !ok {
		return fmt.Errorf("sqlNullTime: cannot scan type %T into time.Time", src)
	}
	n.Time = t
	n.Valid = true
	return nil
}
func nullableTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return *t
}

type sqlNullBytes struct {
	Bytes []byte
	Valid bool
}

func (n *sqlNullBytes) Scan(src interface{}) error {
	if src == nil {
		n.Valid = false
		return nil
	}
	b, ok := src.([]byte)
	if !ok {
		return fmt.Errorf("sqlNullBytes: cannot scan type %T into []byte", src)
	}
	n.Bytes = b
	n.Valid = true
	return nil
}

// isValidSeverity checks if a severity value is in the allowed list.
// This prevents SQL injection via fmt.Sprintf in query building.
func isValidSeverity(sev string) bool {
	switch sev {
	case "Critical", "High", "Medium", "Low", "None":
		return true
	default:
		return false
	}
}

func (s *PgStore) window() time.Duration {
	if s.OnlineWindow > 0 {
		return s.OnlineWindow
	}
	return 3 * time.Minute
}

// scope returns the tenant list for this call, optionally narrowed to 1 tenant,
// and whether the caller has MSP scope (all tenants, installation-wide role).
func (s *PgStore) scope(ctx context.Context, only string) ([]string, bool, error) {
	if t, ok := ctx.Value(agentTenantKey{}).(string); ok && t != "" {
		if only != "" && only != t {
			return nil, false, ErrNotFound
		}
		return []string{t}, false, nil
	}
	if s.Resolve == nil {
		return nil, false, ErrNoScope
	}
	tenants, all, err := s.Resolve(ctx)
	if err != nil {
		return nil, false, err
	}
	if all {
		if only != "" {
			return []string{only}, true, nil // RLS still applies; the row must exist
		}
		if err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, "SELECT t::text FROM ruru_all_tenant_ids() AS t")
			if err != nil {
				return err
			}
			tenants, err = pgx.CollectRows(rows, pgx.RowTo[string])
			return err
		}); err != nil {
			return nil, false, err
		}
		return tenants, true, nil
	}
	if only != "" {
		for _, t := range tenants {
			if t == only {
				return []string{only}, false, nil
			}
		}
		return nil, false, ErrNotFound
	}
	return tenants, false, nil
}

// in runs fn inside the caller's tenant scope. With an empty scope it returns
// ErrNoScope. mspScope is passed to the DB layer to enable MSP-only tables
// access.
func (s *PgStore) in(ctx context.Context, only string, fn func(pgx.Tx) error) error {
	tenants, mspScope, err := s.scope(ctx, only)
	if err != nil {
		return err
	}
	if len(tenants) == 0 {
		return ErrNoScope
	}
	return s.DB.InTenants(ctx, tenants, mspScope, fn)
}

// Installation ----------------------------------------------------------------

func (s *PgStore) IsSetupDone(ctx context.Context) (bool, error) {
	done := false
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, "SELECT setup_done FROM installation").Scan(&done)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return done, err
}

func (s *PgStore) MarkSetupDone(ctx context.Context) error {
	return s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE installation SET setup_done = true WHERE id")
		if err == nil && tag.RowsAffected() != 1 {
			return errors.New("api: installation row missing; run migrations")
		}
		return err
	})
}

func (s *PgStore) GetInstallationMeta(ctx context.Context) (string, []string, string, string, error) {
	name, addrs := "Ruru Server", []string{}
	chromeExtID, edgeExtID := "", ""
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, "SELECT name, server_addrs, chrome_extension_id, edge_extension_id FROM installation").Scan(&name, &addrs, &chromeExtID, &edgeExtID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return name, addrs, chromeExtID, edgeExtID, err
}

func (s *PgStore) SetInstallationMeta(ctx context.Context, name string, addrs []string, chromeExtID, edgeExtID string) error {
	return s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE installation SET name = $1, server_addrs = $2, chrome_extension_id = $3, edge_extension_id = $4 WHERE id", clip(name, 128), addrs, chromeExtID, edgeExtID)
		if err == nil && tag.RowsAffected() != 1 {
			return errors.New("api: installation row missing; run migrations")
		}
		return err
	})
}

func (s *PgStore) GetPwnedPasswordSettings(ctx context.Context) (PwnedPasswordSettings, error) {
	var settings PwnedPasswordSettings
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT COALESCE(pwned_password_mode, 'online'), COALESCE(pwned_password_filter_path, ''), COALESCE(to_char(pwned_password_updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), ''), COALESCE(pwned_password_updated_by::text, '') FROM installation`).Scan(&settings.Mode, &settings.FilterPath, &settings.UpdatedAt, &settings.UpdatedBy)
		if errors.Is(err, pgx.ErrNoRows) {
			// Return defaults if row doesn't have the columns yet (should not happen after migration)
			settings.Mode = "online"
			settings.FilterPath = ""
			return nil
		}
		return err
	})
	if settings.Mode == "" {
		settings.Mode = "online"
	}
	return settings, err
}

func (s *PgStore) SetPwnedPasswordSettings(ctx context.Context, settings PwnedPasswordSettings, updatedBy string) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE installation SET pwned_password_mode = $1, pwned_password_filter_path = $2, pwned_password_updated_at = now(), pwned_password_updated_by = $3 WHERE id`, settings.Mode, settings.FilterPath, updatedBy)
		if err == nil && tag.RowsAffected() != 1 {
			return errors.New("api: installation row missing; run migrations")
		}
		return err
	})
}

// ListTenantIDs returns all tenant IDs in the installation.
// Used by background tasks that need to iterate over all tenants.
func (s *PgStore) ListTenantIDs(ctx context.Context) ([]string, error) {
	var ids []string
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT t::text FROM ruru_all_tenant_ids() AS t")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	return ids, err
}

// Feature Flags (Installation level) ------------------------------------------

func (s *PgStore) GetFeatureFlags(ctx context.Context) (FeatureFlags, error) {
	var f FeatureFlags
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
		SELECT vault_enabled, ransomware_restore_enabled, software_install_enabled,
		       application_control_enabled, mac_agent_enrollment_enabled, home_signup_enabled,
		       updated_at, COALESCE(updated_by::text, '')
		FROM feature_flags WHERE id`).Scan(
			&f.Vault, &f.RansomwareRestore, &f.SoftwareInstall,
			&f.ApplicationControl, &f.MacAgentEnrollment, &f.HomeSignup,
			&f.UpdatedAt, &f.UpdatedBy)
		if errors.Is(err, pgx.ErrNoRows) {
			// Return defaults if row doesn't exist (should not happen after migration)
			f.Vault = false
			f.RansomwareRestore = false
			f.SoftwareInstall = false
			f.ApplicationControl = false
			f.MacAgentEnrollment = false
			f.UpdatedAt = time.Time{}
			f.UpdatedBy = ""
			return nil
		}
		return err
	})
	return f, err
}

func (s *PgStore) SetFeatureFlag(ctx context.Context, flag string, enabled bool, updatedBy string) (FeatureFlags, error) {
	var f FeatureFlags
	// Validate flag name
	validFlags := map[string]string{
		"vault":                "vault_enabled",
		"ransomware_restore":   "ransomware_restore_enabled",
		"software_install":     "software_install_enabled",
		"application_control":  "application_control_enabled",
		"mac_agent_enrollment": "mac_agent_enrollment_enabled",
		"home_signup":          "home_signup_enabled",
	}
	col, ok := validFlags[flag]
	if !ok {
		return f, errors.New("invalid feature flag")
	}
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		query := fmt.Sprintf("UPDATE feature_flags SET %s = $1, updated_at = now(), updated_by = $2 WHERE id", col)
		tag, err := tx.Exec(ctx, query, enabled, nullableUUID(updatedBy))
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errors.New("api: feature_flags row missing; run migrations")
		}
		// Return updated flags
		return tx.QueryRow(ctx, `
			SELECT vault_enabled, ransomware_restore_enabled, software_install_enabled,
			       application_control_enabled, mac_agent_enrollment_enabled, home_signup_enabled,
			       updated_at, COALESCE(updated_by::text, '')
			FROM feature_flags WHERE id`).Scan(
			&f.Vault, &f.RansomwareRestore, &f.SoftwareInstall,
			&f.ApplicationControl, &f.MacAgentEnrollment, &f.HomeSignup,
			&f.UpdatedAt, &f.UpdatedBy)
	})
	return f, err
}

// Clients ---------------------------------------------------------------------

const clientCols = `t.id::text, t.name, t.legal_name, COALESCE(t.country,''), t.nzbn, t.industry, t.website, t.address, t.phone, t.timezone,
	t.contact_person, t.contact_role, t.contact_email, t.contact_phone,
	t.technical_contact_name, t.technical_contact_role, t.technical_contact_email, t.technical_contact_phone,
	t.billing_contact_name, t.billing_contact_role, t.billing_contact_email, t.billing_contact_phone,
	t.support_email, t.alert_email, t.is_self, t.plan, t.device_limit, t.edition,
	COALESCE(to_char(t.service_start_date, 'YYYY-MM-DD'), ''), t.tags, t.default_modules, t.created_at,
	COALESCE(t.short_name, ''),
	t.msp_name, t.msp_colour, t.remote_unattended_allowed,
	(SELECT count(*) FROM devices d WHERE d.tenant_id = t.id AND d.status <> 'revoked'),
	(SELECT count(*) FROM devices d WHERE d.tenant_id = t.id AND d.status <> 'revoked' AND d.last_seen_at > $1),
	(SELECT count(*)::int FROM devices d WHERE d.tenant_id = t.id AND d.status <> 'revoked' AND (COALESCE(d.os_name,'') NOT ILIKE '%linux%' OR jsonb_array_length(CASE WHEN jsonb_typeof(d.snapshot->'posture_checks') = 'array' THEN d.snapshot->'posture_checks' ELSE '[]'::jsonb END) > 0)),
	COALESCE((SELECT avg(d.posture_score)::int FROM devices d WHERE d.tenant_id = t.id AND d.status <> 'revoked' AND (COALESCE(d.os_name,'') NOT ILIKE '%linux%' OR jsonb_array_length(CASE WHEN jsonb_typeof(d.snapshot->'posture_checks') = 'array' THEN d.snapshot->'posture_checks' ELSE '[]'::jsonb END) > 0)), 0)`

func normalizeTenantCountry(raw string) any {
	up := strings.ToUpper(strings.TrimSpace(raw))
	switch up {
	case "NEW ZEALAND":
		return "NZ"
	case "AUSTRALIA":
		return "AU"
	case "UNITED STATES", "USA", "UNITED STATES OF AMERICA":
		return "US"
	case "UNITED KINGDOM", "UK", "GREAT BRITAIN":
		return "GB"
	case "CANADA":
		return "CA"
	case "SINGAPORE":
		return "SG"
	}
	if len(up) == 2 && up[0] >= 'A' && up[0] <= 'Z' && up[1] >= 'A' && up[1] <= 'Z' {
		return up
	}
	return nil
}

func scanClient(row pgx.Row) (Client, error) {
	var c Client
	var mods []byte
	var dc, oc int64
	err := row.Scan(
		&c.ID, &c.Name, &c.LegalName, &c.Country, &c.NZBN, &c.Industry, &c.Website, &c.Address, &c.Phone, &c.Timezone,
		&c.ContactPerson, &c.Contacts.Primary.Role, &c.ContactEmail, &c.Contacts.Primary.Phone,
		&c.Contacts.Technical.Name, &c.Contacts.Technical.Role, &c.Contacts.Technical.Email, &c.Contacts.Technical.Phone,
		&c.Contacts.Billing.Name, &c.Contacts.Billing.Role, &c.Contacts.Billing.Email, &c.Contacts.Billing.Phone,
		&c.SupportEmail, &c.AlertEmail, &c.IsSelf, &c.Plan, &c.DeviceLimit, &c.Edition,
		&c.StartDate, &c.Tags, &mods, &c.CreatedAt, &c.ShortName,
		&c.MSPName, &c.MSPColour, &c.RemoteUnattendedAllowed,
		&dc, &oc, &c.MeasuredDeviceCount, &c.PostureScore,
	)
	if err != nil {
		return c, err
	}
	c.Contacts.Primary.Name = c.ContactPerson
	c.Contacts.Primary.Email = c.ContactEmail
	syncClientPrimaryContact(&c)
	c.DeviceCount, c.OnlineCount = int(dc), int(oc)
	_ = json.Unmarshal(mods, &c.DefaultModules)
	return c, nil
}

func (s *PgStore) ListClients(ctx context.Context) ([]Client, error) {
	out := []Client{}
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+clientCols+" FROM tenants t ORDER BY t.name", s.now().Add(-s.window()))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanClient(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) GetClient(ctx context.Context, id string) (Client, error) {
	var c Client
	err := s.in(ctx, id, func(tx pgx.Tx) error {
		var err error
		c, err = scanClient(tx.QueryRow(ctx, "SELECT "+clientCols+" FROM tenants t WHERE t.id = $2", s.now().Add(-s.window()), id))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && c.ID == "") {
		return Client{}, ErrNotFound
	}
	return c, err
}

func (s *PgStore) GetClientByShortName(ctx context.Context, shortName string) (Client, error) {
	shortName = strings.TrimSpace(strings.ToLower(shortName))
	if shortName == "" || len(shortName) > 63 || !shortNameRegex.MatchString(shortName) {
		return Client{}, ErrNotFound
	}
	var tenantID string
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		var err error
		tenantID, err = s.lookupTenantIDByShortName(ctx, tx, shortName, false)
		return err
	})
	if err != nil {
		if strings.Contains(err.Error(), "not_found") {
			return Client{}, ErrNotFound
		}
		return Client{}, err
	}
	var c Client
	err = s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		var err error
		c, err = scanClient(tx.QueryRow(ctx, "SELECT "+clientCols+" FROM tenants t WHERE t.id = $2", s.now().Add(-s.window()), tenantID))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && c.ID == "") {
		return Client{}, ErrNotFound
	}
	return c, err
}

func (s *PgStore) lookupTenantIDByShortName(ctx context.Context, tx pgx.Tx, shortName string, homeOnly bool) (string, error) {
	var tenantID string
	err := tx.QueryRow(ctx, `SELECT ruru_lookup_tenant_id_by_short_name($1, $2)`, shortName, homeOnly).Scan(&tenantID)
	if err != nil {
		return "", err
	}
	return tenantID, nil
}

// GetHomeCustomerByShortName looks up a Home edition tenant by short_name without requiring MSP scope.
// Used for the public Home customer portal at /h/{shortName}.
func (s *PgStore) GetHomeCustomerByShortName(ctx context.Context, shortName string) (Client, error) {
	shortName = strings.TrimSpace(strings.ToLower(shortName))
	if shortName == "" || len(shortName) > 63 || !shortNameRegex.MatchString(shortName) {
		return Client{}, ErrNotFound
	}
	var tenantID string
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		var err error
		tenantID, err = s.lookupTenantIDByShortName(ctx, tx, shortName, true)
		return err
	})
	if err != nil {
		if strings.Contains(err.Error(), "not_found") {
			return Client{}, ErrNotFound
		}
		return Client{}, err
	}
	var c Client
	err = s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		var err error
		c, err = scanClient(tx.QueryRow(ctx, "SELECT "+clientCols+" FROM tenants t WHERE t.id = $2 AND t.edition = 'home'", s.now().Add(-s.window()), tenantID))
		return err
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Client{}, ErrNotFound
		}
		return Client{}, err
	}
	if c.ID == "" || c.Edition != "home" {
		return Client{}, ErrNotFound
	}
	return c, nil
}

func (s *PgStore) CheckHomeSignupRateLimit(ctx context.Context, ip netip.Addr, email string) (bool, error) {
	var allowed bool
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT ruru_check_home_signup_rate_limit($1, $2)`, ip, email).Scan(&allowed)
	})
	return allowed, err
}

func (s *PgStore) RecordHomeSignupAttempt(ctx context.Context, ip netip.Addr, email, tenantID string) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT ruru_record_home_signup_attempt($1, $2, $3)`,
			ip, email, tenantID)
		return err
	})
}

func (s *PgStore) CreatePendingHomeCustomer(ctx context.Context, ip netip.Addr, email, familyName, country, verificationToken string, expiresAt time.Time) (string, error) {
	id, err := newUUIDv4()
	if err != nil {
		return "", err
	}
	defaultModules := DefaultRecommendedModules()
	modsJSON, _ := json.Marshal(defaultModules)
	countryArg := normalizeTenantCountry(country)

	err = s.DB.InTenants(ctx, []string{id}, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO tenants (
			id, name, country, contact_email, edition, plan, default_modules,
			email_verified, email_verification_token, email_verification_expires_at,
			email_verification_sent_at, licence_status
		) VALUES ($1, $2, $3, $4, 'home', 'home', $5, false, $6, $7, $8, 'trial')`,
			id, familyName, countryArg, email, modsJSON, verificationToken, expiresAt, s.now())
		if err != nil {
			return err
		}
		// Record the sign-up attempt for rate limiting
		_, err = tx.Exec(ctx, `SELECT ruru_record_home_signup_attempt($1, $2, $3)`,
			ip, email, id)
		return err
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

func (s *PgStore) VerifyHomeCustomerEmail(ctx context.Context, token string) (string, error) {
	var tenantID string
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		var err error
		tenantID, err = s.lookupPendingHomeByToken(ctx, tx, token, s.now())
		return err
	})
	if err != nil {
		if strings.Contains(err.Error(), "not_found") {
			return "", ErrNotFound
		}
		return "", err
	}
	// Mark email as verified and clear token, generate short_name
	var name string
	err = s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		var err error
		err = tx.QueryRow(ctx, `SELECT name FROM tenants WHERE id = $1`, tenantID).Scan(&name)
		if err != nil {
			name = "family"
		}
		shortName, err := s.GenerateUniqueShortName(ctx, name)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE tenants
			SET email_verified = true,
			    email_verification_token = NULL,
			    email_verification_expires_at = NULL,
			    short_name = $1
			WHERE id = $2`,
			shortName, tenantID)
		return err
	})
	if err != nil {
		return "", err
	}
	return tenantID, nil
}

func (s *PgStore) lookupPendingHomeByToken(ctx context.Context, tx pgx.Tx, token string, now time.Time) (string, error) {
	var tenantID string
	err := tx.QueryRow(ctx, `SELECT ruru_lookup_pending_home_by_token($1, $2)`, token, now).Scan(&tenantID)
	if err != nil {
		return "", err
	}
	return tenantID, nil
}

// HomeCustomerCols defines the columns for querying Home customers (Home edition tenants).
const homeCustomerCols = `t.id::text, t.name, COALESCE(t.country, ''), t.contact_email,
	(SELECT count(*) FROM devices d WHERE d.tenant_id = t.id AND d.status <> 'revoked'),
	(SELECT count(*) FROM devices d WHERE d.tenant_id = t.id AND d.status <> 'revoked' AND d.last_seen_at > $1),
	COALESCE((SELECT avg(d.posture_score)::int FROM devices d WHERE d.tenant_id = t.id AND d.status <> 'revoked' AND (COALESCE(d.os_name,'') NOT ILIKE '%linux%' OR jsonb_array_length(CASE WHEN jsonb_typeof(d.snapshot->'posture_checks') = 'array' THEN d.snapshot->'posture_checks' ELSE '[]'::jsonb END) > 0)), 0),
	(SELECT count(*)::int FROM devices d WHERE d.tenant_id = t.id AND d.status <> 'revoked' AND (COALESCE(d.os_name,'') NOT ILIKE '%linux%' OR jsonb_array_length(CASE WHEN jsonb_typeof(d.snapshot->'posture_checks') = 'array' THEN d.snapshot->'posture_checks' ELSE '[]'::jsonb END) > 0)),
	(SELECT max(d.last_seen_at) FROM devices d WHERE d.tenant_id = t.id AND d.status <> 'revoked'),
	t.licence_status, t.licence_expires_at, COALESCE(t.subscription_provider, ''), COALESCE(t.support_notes, ''), t.created_at`

func scanHomeCustomer(row pgx.Row, window time.Time) (HomeCustomer, error) {
	var hc HomeCustomer
	var lastSeen sqlNullTime
	err := row.Scan(
		&hc.ID, &hc.Name, &hc.Country, &hc.ContactEmail,
		&hc.DeviceCount, &hc.OnlineCount, &hc.PostureScore, &hc.MeasuredDeviceCount,
		&lastSeen,
		&hc.LicenceStatus, &hc.LicenceExpiresAt, &hc.SubscriptionProvider, &hc.SupportNotes, &hc.CreatedAt,
	)
	if err != nil {
		return hc, err
	}
	if lastSeen.Valid {
		hc.LastSeen = lastSeen.Time
	} else {
		hc.LastSeen = time.Time{}
	}
	return hc, nil
}

func (s *PgStore) ListHomeCustomers(ctx context.Context) ([]HomeCustomer, error) {
	out := []HomeCustomer{}
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+homeCustomerCols+" FROM tenants t WHERE t.edition = 'home' ORDER BY t.name", s.now().Add(-s.window()))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			hc, err := scanHomeCustomer(rows, s.now().Add(-s.window()))
			if err != nil {
				return err
			}
			// Fetch open alerts for this Home customer
			hc.Alerts, _ = s.listHomeCustomerAlerts(ctx, tx, hc.ID)
			out = append(out, hc)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) listHomeCustomerAlerts(ctx context.Context, tx pgx.Tx, tenantID string) ([]Alert, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, tenant_id::text, COALESCE(device_id::text,''), severity, category, title, COALESCE(detail->>'text',''), status <> 'new', created_at
		FROM alerts WHERE tenant_id = $1 AND status = 'new' ORDER BY created_at DESC LIMIT 10`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var alerts []Alert
	for rows.Next() {
		var a Alert
		if err := rows.Scan(&a.ID, &a.TenantID, &a.DeviceID, &a.Severity, &a.Category, &a.Title, &a.Detail, &a.Acknowledged, &a.CreatedAt); err != nil {
			return nil, err
		}
		alerts = append(alerts, a)
	}
	return alerts, rows.Err()
}

func (s *PgStore) GetHomeCustomer(ctx context.Context, customerID string) (HomeCustomer, error) {
	var hc HomeCustomer
	err := s.in(ctx, customerID, func(tx pgx.Tx) error {
		var lastSeen sqlNullTime
		err := tx.QueryRow(ctx, "SELECT "+homeCustomerCols+" FROM tenants t WHERE t.id = $2 AND t.edition = 'home'", s.now().Add(-s.window()), customerID).Scan(
			&hc.ID, &hc.Name, &hc.Country, &hc.ContactEmail,
			&hc.DeviceCount, &hc.OnlineCount, &hc.PostureScore, &hc.MeasuredDeviceCount,
			&lastSeen,
			&hc.LicenceStatus, &hc.LicenceExpiresAt, &hc.SubscriptionProvider, &hc.SupportNotes, &hc.CreatedAt,
		)
		if err != nil {
			return err
		}
		if lastSeen.Valid {
			hc.LastSeen = lastSeen.Time
		}
		// Fetch all open alerts
		hc.Alerts, _ = s.listHomeCustomerAlerts(ctx, tx, hc.ID)
		return nil
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return HomeCustomer{}, ErrNotFound
		}
		return HomeCustomer{}, err
	}
	if hc.ID == "" {
		return HomeCustomer{}, ErrNotFound
	}
	return hc, nil
}

func (s *PgStore) UpdateHomeCustomer(ctx context.Context, hc HomeCustomer) (HomeCustomer, error) {
	err := s.in(ctx, hc.ID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE tenants
			SET support_notes = $2,
			    licence_status = $3,
			    licence_expires_at = $4,
			    subscription_provider = $5
			WHERE id = $1 AND edition = 'home'`,
			hc.ID, hc.SupportNotes, hc.LicenceStatus, hc.LicenceExpiresAt, hc.SubscriptionProvider)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
	if err != nil {
		return HomeCustomer{}, err
	}
	return s.GetHomeCustomer(ctx, hc.ID)
}

// CreateHomeCustomer creates a Home edition tenant (family) for an MSP admin.
func (s *PgStore) CreateHomeCustomer(ctx context.Context, c HomeCustomer) (HomeCustomer, error) {
	// Only MSP scope may create tenants, the same rule as CreateClient.
	if s.Resolve == nil {
		return HomeCustomer{}, ErrNoScope
	}
	if _, all, err := s.Resolve(ctx); err != nil || !all {
		return HomeCustomer{}, ErrNoScope
	}
	id, err := newUUIDv4()
	if err != nil {
		return HomeCustomer{}, err
	}
	defaultModules := DefaultRecommendedModules()
	modsJSON, _ := json.Marshal(defaultModules)
	countryArg := normalizeTenantCountry(c.Country)
	licenceStatus := strings.TrimSpace(c.LicenceStatus)
	if licenceStatus == "" {
		licenceStatus = "trial"
	}
	err = s.DB.InTenants(ctx, []string{id}, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO tenants (
			id, name, country, contact_email, edition, plan, default_modules,
			email_verified, licence_status
		) VALUES ($1, $2, $3, $4, 'home', 'home', $5, true, $6)`,
			id, strings.TrimSpace(c.Name), countryArg, strings.TrimSpace(c.ContactEmail), modsJSON, licenceStatus)
		return err
	})
	if err != nil {
		return HomeCustomer{}, err
	}
	return s.GetHomeCustomer(ctx, id)
}

// GetHomeSignupOIDCProviders returns OIDC providers available for Home sign-up.
func (s *PgStore) GetHomeSignupOIDCProviders(ctx context.Context) ([]OIDCProviderSettings, error) {
	var providers []OIDCProviderSettings
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::text, name, issuer_url, client_id, client_secret_enc IS NOT NULL, scopes, enabled, updated_at
			FROM oidc_providers
			WHERE tenant_id IS NULL AND enabled = true
			ORDER BY name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p OIDCProviderSettings
			var scopesCol string
			if err := rows.Scan(&p.ID, &p.Name, &p.Issuer, &p.ClientAppID, &p.HasClientSecret, &scopesCol, &p.Enabled, &p.UpdatedAt); err != nil {
				return err
			}
			p.Scope = "installation"
			p.Configured = true
			decodeOIDCScopesColumn(scopesCol, &p)
			p.ClientSecret = "" // never return
			providers = append(providers, p)
		}
		return rows.Err()
	})
	return providers, err
}

// CreateHomeCustomerWithPassword creates a Home edition tenant with email+password and passkey/TOTP.
func (s *PgStore) CreateHomeCustomerWithPassword(ctx context.Context, ip netip.Addr, email, familyName, country, passwordHash, verificationToken string, expiresAt time.Time, passkey approval.Key, totpSecret []byte, totpLastStep int) (string, error) {
	id, err := newUUIDv4()
	if err != nil {
		return "", err
	}
	defaultModules := DefaultRecommendedModules()
	modsJSON, _ := json.Marshal(defaultModules)
	countryArg := normalizeTenantCountry(country)

	passkeyCredID := base64.RawStdEncoding.EncodeToString(passkey.CredentialID)
	passkeyAlg := int(passkey.Alg)
	passkeyPubKey := base64.RawStdEncoding.EncodeToString(passkey.PublicKey)
	passkeysJSON, _ := json.Marshal([]map[string]any{{"credential_id": passkeyCredID, "alg": passkeyAlg, "public_key": passkeyPubKey}})

	err = s.DB.InTenants(ctx, []string{id}, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO tenants (
			id, name, country, contact_email, edition, plan, default_modules,
			email_verified, email_verification_token, email_verification_expires_at,
			email_verification_sent_at, licence_status
		) VALUES ($1, $2, $3, $4, 'home', 'home', $5, false, $6, $7, $8, 'trial')`,
			id, familyName, countryArg, email, modsJSON, verificationToken, expiresAt, s.now())
		if err != nil {
			return err
		}
		// Store credentials in home_customer_auth
		_, err = tx.Exec(ctx, `INSERT INTO home_customer_auth (tenant_id, email, password_hash, passkeys, totp_secret_enc, totp_last_step, session_version)
			VALUES ($1, $2, $3, $4, $5, $6, 1)`,
			id, email, passwordHash, passkeysJSON, totpSecret, totpLastStep)
		if err != nil {
			return err
		}
		// Record sign-up attempt
		_, err = tx.Exec(ctx, `SELECT ruru_record_home_signup_attempt($1, $2, $3)`,
			ip, email, id)
		return err
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// VerifyHomeCustomerEmailAndActivate verifies email and activates the tenant.
func (s *PgStore) VerifyHomeCustomerEmailAndActivate(ctx context.Context, token string) (string, error) {
	var tenantID string
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		var err error
		tenantID, err = s.lookupPendingHomeByToken(ctx, tx, token, s.now())
		return err
	})
	if err != nil {
		if strings.Contains(err.Error(), "not_found") {
			return "", ErrNotFound
		}
		return "", err
	}
	var name string
	err = s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		var err error
		err = tx.QueryRow(ctx, `SELECT name FROM tenants WHERE id = $1`, tenantID).Scan(&name)
		if err != nil {
			name = "family"
		}
		shortName, err := s.GenerateUniqueShortName(ctx, name)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE tenants
			SET email_verified = true,
			    email_verification_token = NULL,
			    email_verification_expires_at = NULL,
			    short_name = $1
			WHERE id = $2`,
			shortName, tenantID)
		return err
	})
	if err != nil {
		return "", err
	}
	// Seed builtin templates
	if seedErr := s.SeedBuiltinTemplatesForTenant(ctx, tenantID); seedErr != nil {
		return "", seedErr
	}
	return tenantID, nil
}

// GetAdminByOIDCSubjectKey retrieves an admin by their OIDC subject key.
func (s *PgStore) GetAdminByOIDCSubjectKey(ctx context.Context, subjectKey string) (*auth.Admin, error) {
	var out *auth.Admin
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		var id string
		err := tx.QueryRow(ctx, `SELECT id::text FROM admins WHERE oidc_subject_key = $1 AND disabled_at IS NULL`, subjectKey).Scan(&id)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return auth.ErrAdminNotFound
			}
			return err
		}
		// Use auth.PgStore's loadAdminLocked to load the full admin
		authPgStore := auth.NewPgStore(s.DB)
		a, err := authPgStore.GetAdminByID(ctx, id)
		if err != nil {
			return err
		}
		out = a
		return nil
	})
	return out, err
}

// GetInviteByTokenHash retrieves an invite by its token hash.
func (s *PgStore) GetInviteByTokenHash(ctx context.Context, tokenHash []byte) (*auth.Invite, error) {
	var out *auth.Invite
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		var (
			inv     auth.Invite
			roleStr string
		)
		err := tx.QueryRow(ctx, `
			SELECT id::text, email, role, tenant_ids, token_hash, invited_by::text, created_at, expires_at, used_at
			  FROM admin_invites
			 WHERE token_hash = $1`, tokenHash).Scan(
			&inv.ID, &inv.Email, &roleStr, &inv.TenantIDs, &inv.TokenHash,
			&inv.InvitedBy, &inv.CreatedAt, &inv.ExpiresAt, &inv.UsedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return auth.ErrInvalidInvite
			}
			return err
		}
		inv.Role = auth.Role(roleStr)
		inv.Scope, inv.ClientID = inv.EffectiveScope()
		out = &inv
		return nil
	})
	return out, err
}

// GetHomeCustomerAuth retrieves authentication credentials for a Home customer tenant.
func (s *PgStore) GetHomeCustomerAuth(ctx context.Context, tenantID string) (HomeCustomerAuth, error) {
	var auth HomeCustomerAuth
	var passkeysJSON []byte
	var totpSecretEnc []byte
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT tenant_id::text, email, password_hash, passkeys, totp_secret_enc, totp_last_step, session_version, created_at, updated_at
			FROM home_customer_auth WHERE tenant_id = $1`, tenantID).Scan(
			&auth.TenantID, &auth.Email, &auth.PasswordHash, &passkeysJSON, &totpSecretEnc,
			&auth.TOTPLastStep, &auth.SessionVersion, &auth.CreatedAt, &auth.UpdatedAt)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if len(passkeysJSON) > 0 {
			if err := json.Unmarshal(passkeysJSON, &auth.Passkeys); err != nil {
				return err
			}
		}
		auth.TOTPSecretEnc = totpSecretEnc
		return nil
	})
	return auth, err
}

// GetHomeCustomerAuthByEmail retrieves authentication credentials for a Home customer tenant by email.
func (s *PgStore) GetHomeCustomerAuthByEmail(ctx context.Context, email string) (HomeCustomerAuth, error) {
	var auth HomeCustomerAuth
	var passkeysJSON []byte
	var totpSecretEnc []byte
	lowerEmail := strings.ToLower(strings.TrimSpace(email))
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT tenant_id::text, email, password_hash, passkeys, totp_secret_enc, totp_last_step, session_version, created_at, updated_at
			FROM home_customer_auth WHERE lower(email) = $1`, lowerEmail).Scan(
			&auth.TenantID, &auth.Email, &auth.PasswordHash, &passkeysJSON, &totpSecretEnc,
			&auth.TOTPLastStep, &auth.SessionVersion, &auth.CreatedAt, &auth.UpdatedAt)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if len(passkeysJSON) > 0 {
			if err := json.Unmarshal(passkeysJSON, &auth.Passkeys); err != nil {
				return err
			}
		}
		auth.TOTPSecretEnc = totpSecretEnc
		return nil
	})
	return auth, err
}

// CreateHomeCustomerAuth creates authentication record for a Home customer.
func (s *PgStore) CreateHomeCustomerAuth(ctx context.Context, auth HomeCustomerAuth) error {
	passkeysJSON, _ := json.Marshal(auth.Passkeys)
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO home_customer_auth (tenant_id, email, password_hash, passkeys, totp_secret_enc, totp_last_step, session_version)
			VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			auth.TenantID, auth.Email, auth.PasswordHash, passkeysJSON, auth.TOTPSecretEnc, auth.TOTPLastStep, auth.SessionVersion)
		return err
	})
}

// UpdateHomeCustomerAuth updates authentication credentials for a Home customer.
// Only updates fields that are non-zero/non-empty in the provided auth struct.
func (s *PgStore) UpdateHomeCustomerAuth(ctx context.Context, auth HomeCustomerAuth) error {
	passkeysJSON, _ := json.Marshal(auth.Passkeys)
	return s.DB.InTenants(ctx, []string{auth.TenantID}, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE home_customer_auth SET
				email = COALESCE(NULLIF($2, ''), email),
				password_hash = COALESCE(NULLIF($3, ''), password_hash),
				passkeys = COALESCE(NULLIF($4, '[]'::jsonb), passkeys),
				totp_secret_enc = COALESCE($5, totp_secret_enc),
				totp_last_step = CASE WHEN $6 > 0 THEN $6 ELSE totp_last_step END,
				session_version = CASE WHEN $7 > 0 THEN $7 ELSE session_version END,
				updated_at = now()
			WHERE tenant_id = $1`,
			auth.TenantID, auth.Email, auth.PasswordHash, passkeysJSON, auth.TOTPSecretEnc,
			auth.TOTPLastStep, auth.SessionVersion)
		return err
	})
}

// AdvanceHomeCustomerTOTPStep advances the TOTP step counter for a Home customer.
// Used during login to prevent replay attacks without wiping other auth fields.
func (s *PgStore) AdvanceHomeCustomerTOTPStep(ctx context.Context, tenantID string, step int) error {
	return s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE home_customer_auth SET
				totp_last_step = $2, updated_at = now()
			WHERE tenant_id = $1 AND totp_last_step < $2`,
			tenantID, step)
		return err
	})
}

// CreateHomeCustomerSession creates a new session for a Home customer.
func (s *PgStore) CreateHomeCustomerSession(ctx context.Context, sess HomeCustomerSession) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO home_customer_sessions (id, tenant_id, token_hash, csrf_secret, created_at, last_seen_at, expires_at, fresh_webauthn_at, source_ip, revoked)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			sess.ID, sess.TenantID, sess.TokenHash, sess.CSRFSecret, sess.CreatedAt, sess.LastSeenAt,
			sess.ExpiresAt, sess.FreshWebAuthnAt, sess.SourceIP, sess.Revoked)
		return err
	})
}

// GetHomeCustomerSessionByTokenHash retrieves a session by its token hash.
func (s *PgStore) GetHomeCustomerSessionByTokenHash(ctx context.Context, tokenHash []byte) (HomeCustomerSession, error) {
	var sess HomeCustomerSession
	var sourceIP netip.Addr
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT id::text, tenant_id::text, token_hash, csrf_secret, created_at, last_seen_at, expires_at, fresh_webauthn_at, source_ip, revoked
			FROM home_customer_sessions WHERE token_hash = $1`, tokenHash).Scan(
			&sess.ID, &sess.TenantID, &sess.TokenHash, &sess.CSRFSecret, &sess.CreatedAt, &sess.LastSeenAt,
			&sess.ExpiresAt, &sess.FreshWebAuthnAt, &sourceIP, &sess.Revoked)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		sess.SourceIP = sourceIP
		return nil
	})
	return sess, err
}

// TouchHomeCustomerSession updates the last_seen_at timestamp for a session.
func (s *PgStore) TouchHomeCustomerSession(ctx context.Context, tokenHash []byte, now time.Time) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE home_customer_sessions SET last_seen_at = $1 WHERE token_hash = $2`, now, tokenHash)
		return err
	})
}

// RevokeHomeCustomerSession revokes a session by token hash.
func (s *PgStore) RevokeHomeCustomerSession(ctx context.Context, tokenHash []byte) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE home_customer_sessions SET revoked = true WHERE token_hash = $1`, tokenHash)
		return err
	})
}

// RevokeAllHomeCustomerSessions revokes all sessions for a tenant.
func (s *PgStore) RevokeAllHomeCustomerSessions(ctx context.Context, tenantID string) error {
	return s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE home_customer_sessions SET revoked = true WHERE tenant_id = $1`, tenantID)
		return err
	})
}

// CheckEmailVerificationRateLimit checks if email verification attempt is allowed.
func (s *PgStore) CheckEmailVerificationRateLimit(ctx context.Context, ip netip.Addr, tokenHash []byte) (bool, error) {
	var allowed bool
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT ruru_check_email_verification_rate_limit($1, $2)`, ip, tokenHash).Scan(&allowed)
	})
	return allowed, err
}

// RecordEmailVerificationAttempt records an email verification attempt.
func (s *PgStore) RecordEmailVerificationAttempt(ctx context.Context, ip netip.Addr, tokenHash []byte) error {
	return s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT ruru_record_email_verification_attempt($1, $2)`, ip, tokenHash)
		return err
	})
}

// GenerateUniqueShortName generates a unique short_name for a Home tenant.
func (s *PgStore) GenerateUniqueShortName(ctx context.Context, name string) (string, error) {
	var shortName string
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT ruru_generate_unique_short_name($1)`, name).Scan(&shortName)
	})
	return shortName, err
}

// Consent records
func (s *PgStore) CreateConsentRecord(ctx context.Context, rec ConsentRecord) (ConsentRecord, error) {
	err := s.in(ctx, rec.TenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO consent_records (tenant_id, admin_id, version, kind, ip_address, user_agent)
			VALUES ($1, $2, $3, $4, $5, $6)
			RETURNING id::text, accepted_at`,
			rec.TenantID, nullableUUID(rec.AdminID), rec.Version, rec.Kind, nullableString(rec.IPAddress), nullableString(rec.UserAgent)).
			Scan(&rec.ID, &rec.AcceptedAt)
		return err
	})
	return rec, err
}

func (s *PgStore) ListConsentRecords(ctx context.Context, tenantID string) ([]ConsentRecord, error) {
	var records []ConsentRecord
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::text, tenant_id::text, admin_id::text, version, kind, accepted_at, ip_address, user_agent
			FROM consent_records WHERE tenant_id = $1 ORDER BY accepted_at DESC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r ConsentRecord
			var adminID sql.NullString
			var ip sql.NullString
			var ua sql.NullString
			if err := rows.Scan(&r.ID, &r.TenantID, &adminID, &r.Version, &r.Kind, &r.AcceptedAt, &ip, &ua); err != nil {
				return err
			}
			if adminID.Valid {
				r.AdminID = adminID.String
			}
			if ip.Valid {
				r.IPAddress = ip.String
			}
			if ua.Valid {
				r.UserAgent = ua.String
			}
			records = append(records, r)
		}
		return rows.Err()
	})
	return records, err
}

// Kids profiles
func (s *PgStore) CreateKidsProfile(ctx context.Context, p KidsProfile) (KidsProfile, error) {
	err := s.in(ctx, p.TenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO kids_profiles (tenant_id, device_id, windows_user, display_name, birth_year,
				web_policy_mode, block_categories, allow_list, block_list, safe_search, youtube_restrict, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
			RETURNING id::text, created_at, updated_at`,
			p.TenantID, p.DeviceID, p.WindowsUser, p.DisplayName, p.BirthYear,
			p.WebPolicyMode, p.BlockCategories, p.AllowList, p.BlockList, p.SafeSearch, p.YouTubeRestrict, nullableUUID(p.CreatedBy)).
			Scan(&p.ID, &p.CreatedAt, &p.UpdatedAt)
		return err
	})
	return p, err
}

func (s *PgStore) GetKidsProfile(ctx context.Context, tenantID, profileID string) (KidsProfile, error) {
	var p KidsProfile
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		var birthYear sql.NullInt64
		var createdBy sql.NullString
		err := tx.QueryRow(ctx, `
			SELECT id::text, tenant_id::text, device_id::text, windows_user, display_name, birth_year,
				web_policy_mode, block_categories, allow_list, block_list, safe_search, youtube_restrict,
				created_by::text, created_at, updated_at
			FROM kids_profiles WHERE tenant_id = $1 AND id = $2`,
			tenantID, profileID).Scan(
			&p.ID, &p.TenantID, &p.DeviceID, &p.WindowsUser, &p.DisplayName, &birthYear,
			&p.WebPolicyMode, &p.BlockCategories, &p.AllowList, &p.BlockList, &p.SafeSearch, &p.YouTubeRestrict,
			&createdBy, &p.CreatedAt, &p.UpdatedAt)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if birthYear.Valid {
			val := int(birthYear.Int64)
			p.BirthYear = &val
		}
		if createdBy.Valid {
			p.CreatedBy = createdBy.String
		}
		return nil
	})
	return p, err
}

func (s *PgStore) ListKidsProfiles(ctx context.Context, tenantID, deviceID string) ([]KidsProfile, error) {
	var profiles []KidsProfile
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::text, tenant_id::text, device_id::text, windows_user, display_name, birth_year,
				web_policy_mode, block_categories, allow_list, block_list, safe_search, youtube_restrict,
				created_by::text, created_at, updated_at
			FROM kids_profiles WHERE tenant_id = $1 AND device_id = $2 ORDER BY display_name`,
			tenantID, deviceID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p KidsProfile
			var birthYear sql.NullInt64
			var createdBy sql.NullString
			if err := rows.Scan(&p.ID, &p.TenantID, &p.DeviceID, &p.WindowsUser, &p.DisplayName, &birthYear,
				&p.WebPolicyMode, &p.BlockCategories, &p.AllowList, &p.BlockList, &p.SafeSearch, &p.YouTubeRestrict,
				&createdBy, &p.CreatedAt, &p.UpdatedAt); err != nil {
				return err
			}
			if birthYear.Valid {
				val := int(birthYear.Int64)
				p.BirthYear = &val
			}
			if createdBy.Valid {
				p.CreatedBy = createdBy.String
			}
			profiles = append(profiles, p)
		}
		return rows.Err()
	})
	return profiles, err
}

func (s *PgStore) UpdateKidsProfile(ctx context.Context, p KidsProfile) (KidsProfile, error) {
	err := s.in(ctx, p.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE kids_profiles SET
				display_name = $3, birth_year = $4, web_policy_mode = $5,
				block_categories = $6, allow_list = $7, block_list = $8,
				safe_search = $9, youtube_restrict = $10, updated_at = now()
			WHERE tenant_id = $1 AND id = $2`,
			p.TenantID, p.ID, p.DisplayName, p.BirthYear, p.WebPolicyMode,
			p.BlockCategories, p.AllowList, p.BlockList, p.SafeSearch, p.YouTubeRestrict)
		if err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return KidsProfile{}, err
	}
	return s.GetKidsProfile(ctx, p.TenantID, p.ID)
}

func (s *PgStore) DeleteKidsProfile(ctx context.Context, tenantID, profileID string) error {
	return s.in(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM kids_profiles WHERE tenant_id = $1 AND id = $2`, tenantID, profileID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// Data export requests
func (s *PgStore) CreateDataExportRequest(ctx context.Context, req DataExportRequest) (DataExportRequest, error) {
	err := s.in(ctx, req.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO data_export_requests (id, tenant_id, requested_by, status, download_token_hash, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6)`,
			req.ID, req.TenantID, req.RequestedBy, req.Status, req.DownloadTokenHash, req.ExpiresAt)
		return err
	})
	return req, err
}

func (s *PgStore) GetDataExportRequest(ctx context.Context, tenantID, requestID string) (DataExportRequest, error) {
	var req DataExportRequest
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		var completedAt sql.NullTime
		var fileSize sql.NullInt64
		err := tx.QueryRow(ctx, `
			SELECT id::text, tenant_id::text, requested_by::text, status, download_token_hash, expires_at,
				created_at, completed_at, file_size_bytes
			FROM data_export_requests WHERE tenant_id = $1 AND id = $2`,
			tenantID, requestID).Scan(
			&req.ID, &req.TenantID, &req.RequestedBy, &req.Status, &req.DownloadTokenHash,
			&req.ExpiresAt, &req.CreatedAt, &completedAt, &fileSize)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if completedAt.Valid {
			req.CompletedAt = &completedAt.Time
		}
		if fileSize.Valid {
			req.FileSizeBytes = &fileSize.Int64
		}
		return nil
	})
	return req, err
}

func (s *PgStore) ListDataExportRequests(ctx context.Context, tenantID string) ([]DataExportRequest, error) {
	var requests []DataExportRequest
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::text, tenant_id::text, requested_by::text, status, download_token_hash, expires_at,
				created_at, completed_at, file_size_bytes
			FROM data_export_requests WHERE tenant_id = $1 ORDER BY created_at DESC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var req DataExportRequest
			var completedAt sql.NullTime
			var fileSize sql.NullInt64
			if err := rows.Scan(&req.ID, &req.TenantID, &req.RequestedBy, &req.Status, &req.DownloadTokenHash,
				&req.ExpiresAt, &req.CreatedAt, &completedAt, &fileSize); err != nil {
				return err
			}
			if completedAt.Valid {
				req.CompletedAt = &completedAt.Time
			}
			if fileSize.Valid {
				req.FileSizeBytes = &fileSize.Int64
			}
			requests = append(requests, req)
		}
		return rows.Err()
	})
	return requests, err
}

func (s *PgStore) UpdateDataExportRequest(ctx context.Context, req DataExportRequest) (DataExportRequest, error) {
	err := s.in(ctx, req.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE data_export_requests SET
				status = $3, completed_at = $4, file_size_bytes = $5
			WHERE tenant_id = $1 AND id = $2`,
			req.TenantID, req.ID, req.Status, req.CompletedAt, req.FileSizeBytes)
		return err
	})
	if err != nil {
		return DataExportRequest{}, err
	}
	return s.GetDataExportRequest(ctx, req.TenantID, req.ID)
}

func (s *PgStore) GenerateDataExport(ctx context.Context, tenantID string) ([]byte, error) {
	type exportData struct {
		Tenant          Client                `json:"tenant"`
		Devices         []Device              `json:"devices"`
		KidsProfiles    []KidsProfile         `json:"kids_profiles"`
		WebPolicies     []WebPolicy           `json:"web_policies"`
		ConsentRecords  []ConsentRecord       `json:"consent_records"`
		PrivacySettings TenantPrivacySettings `json:"privacy_settings"`
	}

	var data exportData

	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		// Get tenant
		var t Client
		var defaultModulesRaw []byte
		err := tx.QueryRow(ctx, `SELECT id::text, name, short_name, COALESCE(country,''), contact_email, edition, plan, default_modules, is_self, licence_status, licence_expires_at, created_at, privacy_data_collection, privacy_data_sharing, privacy_retention_override, last_privacy_review_at FROM tenants WHERE id = $1`, tenantID).Scan(
			&t.ID, &t.Name, &t.ShortName, &t.Country, &t.ContactEmail, &t.Edition, &t.Plan, &defaultModulesRaw, &t.IsSelf, &t.LicenceStatus, &t.LicenceExpiresAt, &t.CreatedAt,
			&data.PrivacySettings.DataCollection, &data.PrivacySettings.DataSharing, &data.PrivacySettings.RetentionOverride, &data.PrivacySettings.LastReviewedAt)
		if err != nil {
			return err
		}
		_ = json.Unmarshal(defaultModulesRaw, &t.DefaultModules)
		data.Tenant = t

		// Get devices
		rows, err := tx.Query(ctx, `SELECT id::text, tenant_id::text, hostname, os_name, os_version, agent_version, status, last_seen_at, site_id::text, modules, posture_score FROM devices WHERE tenant_id = $1`, tenantID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var d Device
			var lastSeen time.Time
			if err := rows.Scan(&d.ID, &d.TenantID, &d.Hostname, &d.OSName, &d.OSVersion, &d.AgentVersion, &d.Status, &lastSeen, &d.SiteID, &d.Modules, &d.PostureScore); err != nil {
				rows.Close()
				return err
			}
			d.LastSeen = lastSeen
			data.Devices = append(data.Devices, d)
		}
		rows.Close()

		// Get kids profiles
		rows, err = tx.Query(ctx, `SELECT id::text, tenant_id::text, device_id::text, windows_user, display_name, birth_year, web_policy_mode, block_categories, allow_list, block_list, safe_search, youtube_restrict, COALESCE(created_by::text,''), created_at, updated_at FROM kids_profiles WHERE tenant_id = $1`, tenantID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var k KidsProfile
			var birthYear sql.NullInt32
			var createdBy sql.NullString
			if err := rows.Scan(&k.ID, &k.TenantID, &k.DeviceID, &k.WindowsUser, &k.DisplayName, &birthYear, &k.WebPolicyMode, &k.BlockCategories, &k.AllowList, &k.BlockList, &k.SafeSearch, &k.YouTubeRestrict, &createdBy, &k.CreatedAt, &k.UpdatedAt); err != nil {
				rows.Close()
				return err
			}
			if birthYear.Valid {
				v := int(birthYear.Int32)
				k.BirthYear = &v
			}
			if createdBy.Valid {
				k.CreatedBy = createdBy.String
			}
			data.KidsProfiles = append(data.KidsProfiles, k)
		}
		rows.Close()

		// Get web policies
		rows, err = tx.Query(ctx, `SELECT id::text, tenant_id::text, device_id::text, scope, mode, feeds, block_list, allow_list, categories, allow_local_exceptions, version, updated_by, updated_by_id::text, updated_at FROM web_policies WHERE tenant_id = $1`, tenantID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var w WebPolicy
			var updatedByID sql.NullString
			if err := rows.Scan(&w.ID, &w.ClientID, &w.DeviceID, &w.Scope, &w.Mode, &w.Feeds, &w.BlockList, &w.AllowList, &w.Categories, &w.AllowLocalExceptions, &w.Version, &w.UpdatedBy, &updatedByID, &w.UpdatedAt); err != nil {
				rows.Close()
				return err
			}
			if updatedByID.Valid {
				w.UpdatedByID = updatedByID.String
			}
			data.WebPolicies = append(data.WebPolicies, w)
		}
		rows.Close()

		// Get consent records
		rows, err = tx.Query(ctx, `SELECT id::text, tenant_id::text, kind, version, accepted_at, COALESCE(ip_address::text,''), COALESCE(user_agent,'') FROM consent_records WHERE tenant_id = $1`, tenantID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var c ConsentRecord
			if err := rows.Scan(&c.ID, &c.TenantID, &c.Kind, &c.Version, &c.AcceptedAt, &c.IPAddress, &c.UserAgent); err != nil {
				rows.Close()
				return err
			}
			data.ConsentRecords = append(data.ConsentRecords, c)
		}
		rows.Close()

		return nil
	})
	if err != nil {
		return nil, err
	}

	return json.Marshal(data)
}

// Account deletion requests
func (s *PgStore) CreateAccountDeletionRequest(ctx context.Context, req AccountDeletionRequest) (AccountDeletionRequest, error) {
	err := s.in(ctx, req.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO account_deletion_requests (id, tenant_id, requested_by, status, confirmation_token_hash, scheduled_erasure_at)
			VALUES ($1, $2, $3, $4, $5, $6)`,
			req.ID, req.TenantID, req.RequestedBy, req.Status, req.ConfirmationTokenHash, req.ScheduledErasureAt)
		return err
	})
	return req, err
}

func (s *PgStore) GetAccountDeletionRequest(ctx context.Context, tenantID, requestID string) (AccountDeletionRequest, error) {
	var req AccountDeletionRequest
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		var cancelledAt, completedAt sql.NullTime
		err := tx.QueryRow(ctx, `
			SELECT id::text, tenant_id::text, requested_by::text, status, confirmation_token_hash,
				scheduled_erasure_at, cancelled_at, completed_at, created_at
			FROM account_deletion_requests WHERE tenant_id = $1 AND id = $2`,
			tenantID, requestID).Scan(
			&req.ID, &req.TenantID, &req.RequestedBy, &req.Status, &req.ConfirmationTokenHash,
			&req.ScheduledErasureAt, &cancelledAt, &completedAt, &req.CreatedAt)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if cancelledAt.Valid {
			req.CancelledAt = &cancelledAt.Time
		}
		if completedAt.Valid {
			req.CompletedAt = &completedAt.Time
		}
		return nil
	})
	return req, err
}

func (s *PgStore) GetAccountDeletionRequestByToken(ctx context.Context, tokenHash [32]byte) (AccountDeletionRequest, error) {
	var req AccountDeletionRequest
	var tenantID string
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		var err error
		tenantID, err = s.lookupDeletionTenantByToken(ctx, tx, tokenHash[:])
		return err
	})
	if err != nil {
		if strings.Contains(err.Error(), "not_found") {
			return AccountDeletionRequest{}, ErrNotFound
		}
		return AccountDeletionRequest{}, err
	}
	err = s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		var cancelledAt, completedAt sql.NullTime
		err := tx.QueryRow(ctx, `
			SELECT id::text, tenant_id::text, requested_by::text, status, confirmation_token_hash,
				scheduled_erasure_at, cancelled_at, completed_at, created_at
			FROM account_deletion_requests WHERE confirmation_token_hash = $1`,
			tokenHash[:]).Scan(
			&req.ID, &req.TenantID, &req.RequestedBy, &req.Status, &req.ConfirmationTokenHash,
			&req.ScheduledErasureAt, &cancelledAt, &completedAt, &req.CreatedAt)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if cancelledAt.Valid {
			req.CancelledAt = &cancelledAt.Time
		}
		if completedAt.Valid {
			req.CompletedAt = &completedAt.Time
		}
		return nil
	})
	return req, err
}

func (s *PgStore) ConfirmAccountDeletionRequestByToken(ctx context.Context, tokenHash [32]byte, scheduledErasureAt time.Time) (AccountDeletionRequest, error) {
	var tenantID string
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		var err error
		tenantID, err = s.lookupDeletionTenantByToken(ctx, tx, tokenHash[:])
		return err
	})
	if err != nil {
		if strings.Contains(err.Error(), "not_found") {
			return AccountDeletionRequest{}, ErrNotFound
		}
		return AccountDeletionRequest{}, err
	}
	var req AccountDeletionRequest
	err = s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		var cancelledAt, completedAt sql.NullTime
		err := tx.QueryRow(ctx, `
			UPDATE account_deletion_requests SET status = 'confirmed', scheduled_erasure_at = $2
			WHERE confirmation_token_hash = $1 AND status = 'pending'
			RETURNING id::text, tenant_id::text, requested_by::text, status, confirmation_token_hash,
				scheduled_erasure_at, cancelled_at, completed_at, created_at`,
			tokenHash[:], scheduledErasureAt).Scan(
			&req.ID, &req.TenantID, &req.RequestedBy, &req.Status, &req.ConfirmationTokenHash,
			&req.ScheduledErasureAt, &cancelledAt, &completedAt, &req.CreatedAt)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if cancelledAt.Valid {
			req.CancelledAt = &cancelledAt.Time
		}
		if completedAt.Valid {
			req.CompletedAt = &completedAt.Time
		}
		return nil
	})
	return req, err
}

func (s *PgStore) lookupDeletionTenantByToken(ctx context.Context, tx pgx.Tx, tokenHash []byte) (string, error) {
	var tenantID string
	err := tx.QueryRow(ctx, `SELECT ruru_lookup_deletion_tenant_by_token($1)`, tokenHash).Scan(&tenantID)
	if err != nil {
		return "", err
	}
	return tenantID, nil
}

func (s *PgStore) ListAccountDeletionRequests(ctx context.Context, tenantID string) ([]AccountDeletionRequest, error) {
	var requests []AccountDeletionRequest
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::text, tenant_id::text, requested_by::text, status, confirmation_token_hash,
				scheduled_erasure_at, cancelled_at, completed_at, created_at
			FROM account_deletion_requests WHERE tenant_id = $1 ORDER BY created_at DESC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var req AccountDeletionRequest
			var cancelledAt, completedAt sql.NullTime
			if err := rows.Scan(&req.ID, &req.TenantID, &req.RequestedBy, &req.Status, &req.ConfirmationTokenHash,
				&req.ScheduledErasureAt, &cancelledAt, &completedAt, &req.CreatedAt); err != nil {
				return err
			}
			if cancelledAt.Valid {
				req.CancelledAt = &cancelledAt.Time
			}
			if completedAt.Valid {
				req.CompletedAt = &completedAt.Time
			}
			requests = append(requests, req)
		}
		return rows.Err()
	})
	return requests, err
}

func (s *PgStore) UpdateAccountDeletionRequest(ctx context.Context, req AccountDeletionRequest) (AccountDeletionRequest, error) {
	err := s.in(ctx, req.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE account_deletion_requests SET
				status = $3, cancelled_at = $4, completed_at = $5
			WHERE tenant_id = $1 AND id = $2`,
			req.TenantID, req.ID, req.Status, req.CancelledAt, req.CompletedAt)
		return err
	})
	if err != nil {
		return AccountDeletionRequest{}, err
	}
	return s.GetAccountDeletionRequest(ctx, req.TenantID, req.ID)
}

// Retention jobs
func (s *PgStore) RecordRetentionJobRun(ctx context.Context, run RetentionJobRun) (RetentionJobRun, error) {
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO retention_job_runs (job_name, completed_at, rows_affected, status, error_message)
			VALUES ($1, $2, $3, $4, $5)`,
			run.JobName, run.CompletedAt, run.RowsAffected, run.Status, run.ErrorMessage)
		return err
	})
	return run, err
}

func (s *PgStore) ListRetentionJobRuns(ctx context.Context, jobName string, limit int) ([]RetentionJobRun, error) {
	var runs []RetentionJobRun
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::text, job_name, started_at, completed_at, rows_affected, status, error_message
			FROM retention_job_runs WHERE job_name = $1 ORDER BY started_at DESC LIMIT $2`,
			jobName, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r RetentionJobRun
			var completedAt sql.NullTime
			var errMsg sql.NullString
			if err := rows.Scan(&r.ID, &r.JobName, &r.StartedAt, &completedAt, &r.RowsAffected, &r.Status, &errMsg); err != nil {
				return err
			}
			if completedAt.Valid {
				r.CompletedAt = &completedAt.Time
			}
			if errMsg.Valid {
				r.ErrorMessage = errMsg.String
			}
			runs = append(runs, r)
		}
		return rows.Err()
	})
	return runs, err
}

// Privacy settings
func (s *PgStore) GetTenantPrivacySettings(ctx context.Context, tenantID string) (TenantPrivacySettings, error) {
	var settings TenantPrivacySettings
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		var dataCollection, dataSharing, retentionOverride []byte
		var lastReviewed sql.NullTime
		err := tx.QueryRow(ctx, `
			SELECT privacy_data_collection, privacy_data_sharing, privacy_retention_override, last_privacy_review_at
			FROM tenants WHERE id = $1`, tenantID).Scan(&dataCollection, &dataSharing, &retentionOverride, &lastReviewed)
		if err != nil {
			return err
		}
		settings.DataCollection = json.RawMessage(dataCollection)
		settings.DataSharing = json.RawMessage(dataSharing)
		settings.RetentionOverride = json.RawMessage(retentionOverride)
		if lastReviewed.Valid {
			settings.LastReviewedAt = &lastReviewed.Time
		}
		return nil
	})
	return settings, err
}

func (s *PgStore) UpdateTenantPrivacySettings(ctx context.Context, tenantID string, settings TenantPrivacySettings) (TenantPrivacySettings, error) {
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE tenants SET
				privacy_data_collection = $2,
				privacy_data_sharing = $3,
				privacy_retention_override = $4,
				last_privacy_review_at = now()
			WHERE id = $1`,
			tenantID, settings.DataCollection, settings.DataSharing, settings.RetentionOverride)
		return err
	})
	if err != nil {
		return TenantPrivacySettings{}, err
	}
	return s.GetTenantPrivacySettings(ctx, tenantID)
}

func (s *PgStore) CreateClient(ctx context.Context, c Client) (Client, error) {
	// Only MSP scope may create Clients.
	if s.Resolve == nil {
		return Client{}, ErrNoScope
	}
	if _, all, err := s.Resolve(ctx); err != nil || !all {
		return Client{}, ErrNoScope
	}
	id, err := newUUIDv4()
	if err != nil {
		return Client{}, err
	}
	syncClientPrimaryContact(&c)
	mods, _ := json.Marshal(c.DefaultModules)
	countryArg := normalizeTenantCountry(c.Country)
	plan := strings.TrimSpace(c.Plan)
	if plan == "" {
		plan = "standard"
	}
	edition := strings.TrimSpace(c.Edition)
	if edition == "" {
		edition = "standard"
	}
	if edition != "home" && edition != "standard" && edition != "pro" {
		edition = "standard"
	}
	var startDateArg any
	if strings.TrimSpace(c.StartDate) != "" {
		startDateArg = strings.TrimSpace(c.StartDate)
	}
	tagsArg := c.Tags
	if tagsArg == nil {
		tagsArg = []string{}
	}
	err = s.DB.InTenants(ctx, []string{id}, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO tenants (
			id, name, legal_name, country, nzbn, industry, website, address, phone, timezone,
			contact_person, contact_role, contact_email, contact_phone,
			technical_contact_name, technical_contact_role, technical_contact_email, technical_contact_phone,
			billing_contact_name, billing_contact_role, billing_contact_email, billing_contact_phone,
			support_email, alert_email, is_self, plan, device_limit, edition, service_start_date, tags, default_modules, remote_unattended_allowed
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
			$11, $12, $13, $14,
			$15, $16, $17, $18,
			$19, $20, $21, $22,
			$23, $24, $25, $26, $27, $28, $29::date, $30, $31, $32
		)`,
			id,
			clip(strings.TrimSpace(c.Name), 128),
			clip(strings.TrimSpace(c.LegalName), 160),
			countryArg,
			clip(strings.TrimSpace(c.NZBN), 13),
			clip(strings.TrimSpace(c.Industry), 128),
			clip(strings.TrimSpace(c.Website), 254),
			clip(strings.TrimSpace(c.Address), 300),
			clip(strings.TrimSpace(c.Phone), 40),
			clip(strings.TrimSpace(c.Timezone), 64),
			clip(strings.TrimSpace(c.Contacts.Primary.Name), 128),
			clip(strings.TrimSpace(c.Contacts.Primary.Role), 128),
			clip(strings.TrimSpace(c.Contacts.Primary.Email), 254),
			clip(strings.TrimSpace(c.Contacts.Primary.Phone), 40),
			clip(strings.TrimSpace(c.Contacts.Technical.Name), 128),
			clip(strings.TrimSpace(c.Contacts.Technical.Role), 128),
			clip(strings.TrimSpace(c.Contacts.Technical.Email), 254),
			clip(strings.TrimSpace(c.Contacts.Technical.Phone), 40),
			clip(strings.TrimSpace(c.Contacts.Billing.Name), 128),
			clip(strings.TrimSpace(c.Contacts.Billing.Role), 128),
			clip(strings.TrimSpace(c.Contacts.Billing.Email), 254),
			clip(strings.TrimSpace(c.Contacts.Billing.Phone), 40),
			clip(strings.TrimSpace(c.SupportEmail), 254),
			clip(strings.TrimSpace(c.AlertEmail), 254),
			c.IsSelf,
			clip(plan, 32),
			c.DeviceLimit,
			clip(edition, 32),
			startDateArg,
			tagsArg,
			mods,
			c.RemoteUnattendedAllowed,
		)
		if err != nil {
			return err
		}
		if sn := strings.ToLower(strings.TrimSpace(c.ShortName)); sn != "" {
			if _, err := tx.Exec(ctx, `UPDATE tenants SET short_name = $1 WHERE id = $2`, sn, id); err != nil {
				return err
			}
		}
		if alertAddr := strings.TrimSpace(c.AlertEmail); alertAddr != "" && strings.Contains(alertAddr, "@") {
			recID, idErr := newUUIDv4()
			if idErr != nil {
				return idErr
			}
			recName := strings.TrimSpace(c.Contacts.Primary.Name)
			if recName == "" {
				recName = strings.TrimSpace(c.Name)
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO client_recipients (id, tenant_id, name, email, alert_categories, report_types, min_severity)
				VALUES ($1::uuid, $2::uuid, $3, $4, ARRAY['all']::text[], ARRAY[]::text[], 'high')
				ON CONFLICT DO NOTHING`,
				recID, id, clip(recName, 128), clip(alertAddr, 254),
			); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Client{}, err
	}
	if seedErr := s.SeedBuiltinTemplatesForTenant(ctx, id); seedErr != nil {
		return Client{}, fmt.Errorf("seed builtin templates: %w", seedErr)
	}
	return s.GetClient(WithAgentTenant(ctx, id), id)
}

func (s *PgStore) UpdateClient(ctx context.Context, c Client) (Client, error) {
	syncClientPrimaryContact(&c)
	mods, _ := json.Marshal(c.DefaultModules)
	countryArg := normalizeTenantCountry(c.Country)
	plan := strings.TrimSpace(c.Plan)
	if plan == "" {
		plan = "standard"
	}
	edition := strings.TrimSpace(c.Edition)
	if edition == "" {
		edition = "standard"
	}
	if edition != "home" && edition != "standard" && edition != "pro" {
		edition = "standard"
	}
	var startDateArg any
	if strings.TrimSpace(c.StartDate) != "" {
		startDateArg = strings.TrimSpace(c.StartDate)
	}
	tagsArg := c.Tags
	if tagsArg == nil {
		tagsArg = []string{}
	}
	n := int64(0)
	err := s.in(ctx, c.ID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE tenants
			SET name = $2,
			    legal_name = $3,
			    country = COALESCE($4, country),
			    nzbn = $5,
			    industry = $6,
			    website = $7,
			    address = $8,
			    phone = $9,
			    timezone = $10,
			    contact_person = $11,
			    contact_role = $12,
			    contact_email = $13,
			    contact_phone = $14,
			    technical_contact_name = $15,
			    technical_contact_role = $16,
			    technical_contact_email = $17,
			    technical_contact_phone = $18,
			    billing_contact_name = $19,
			    billing_contact_role = $20,
			    billing_contact_email = $21,
			    billing_contact_phone = $22,
			    support_email = $23,
			    alert_email = $24,
			    plan = $25,
			    device_limit = $26,
			    edition = $27,
			    service_start_date = $28::date,
			    tags = $29,
			    default_modules = $30,
			    remote_unattended_allowed = $31
			WHERE id = $1`,
			c.ID,
			clip(strings.TrimSpace(c.Name), 128),
			clip(strings.TrimSpace(c.LegalName), 160),
			countryArg,
			clip(strings.TrimSpace(c.NZBN), 13),
			clip(strings.TrimSpace(c.Industry), 128),
			clip(strings.TrimSpace(c.Website), 254),
			clip(strings.TrimSpace(c.Address), 300),
			clip(strings.TrimSpace(c.Phone), 40),
			clip(strings.TrimSpace(c.Timezone), 64),
			clip(strings.TrimSpace(c.Contacts.Primary.Name), 128),
			clip(strings.TrimSpace(c.Contacts.Primary.Role), 128),
			clip(strings.TrimSpace(c.Contacts.Primary.Email), 254),
			clip(strings.TrimSpace(c.Contacts.Primary.Phone), 40),
			clip(strings.TrimSpace(c.Contacts.Technical.Name), 128),
			clip(strings.TrimSpace(c.Contacts.Technical.Role), 128),
			clip(strings.TrimSpace(c.Contacts.Technical.Email), 254),
			clip(strings.TrimSpace(c.Contacts.Technical.Phone), 40),
			clip(strings.TrimSpace(c.Contacts.Billing.Name), 128),
			clip(strings.TrimSpace(c.Contacts.Billing.Role), 128),
			clip(strings.TrimSpace(c.Contacts.Billing.Email), 254),
			clip(strings.TrimSpace(c.Contacts.Billing.Phone), 40),
			clip(strings.TrimSpace(c.SupportEmail), 254),
			clip(strings.TrimSpace(c.AlertEmail), 254),
			clip(plan, 32),
			c.DeviceLimit,
			clip(edition, 32),
			startDateArg,
			tagsArg,
			mods,
			c.RemoteUnattendedAllowed,
		)
		n = tag.RowsAffected()
		return err
	})
	if err != nil {
		return Client{}, err
	}
	if n == 0 {
		return Client{}, ErrNotFound
	}
	return s.GetClient(ctx, c.ID)
}

// Tokens and enrollment ---------------------------------------------------------

func (s *PgStore) ListTokens(ctx context.Context, tenantID string) ([]EnrollmentToken, error) {
	out := []EnrollmentToken{}
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, tenant_id::text, label, max_uses, uses, require_approval,
			revoked_at IS NOT NULL, expires_at, created_at FROM enrollment_tokens WHERE tenant_id = $1 ORDER BY created_at DESC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t EnrollmentToken
			if err := rows.Scan(&t.ID, &t.TenantID, &t.Label, &t.MaxUses, &t.Uses, &t.RequireApproval, &t.Revoked, &t.ExpiresAt, &t.CreatedAt); err != nil {
				return err
			}
			t.fillComputed()
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) RevokeToken(ctx context.Context, tenantID, tokenID string) (EnrollmentToken, error) {
	var t EnrollmentToken
	found := false
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `UPDATE enrollment_tokens
			SET revoked_at = COALESCE(revoked_at, $3)
			WHERE tenant_id = $1 AND id = $2
			RETURNING id::text, tenant_id::text, label, max_uses, uses, require_approval,
				revoked_at IS NOT NULL, expires_at, created_at`,
			tenantID, tokenID, s.now().UTC()).
			Scan(&t.ID, &t.TenantID, &t.Label, &t.MaxUses, &t.Uses, &t.RequireApproval, &t.Revoked, &t.ExpiresAt, &t.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		return nil
	})
	if err != nil {
		return EnrollmentToken{}, err
	}
	if !found {
		return EnrollmentToken{}, ErrNotFound
	}
	t.fillComputed()
	return t, nil
}

// IsEnrollmentTokenActive reports whether tokenID refers to an existing,
// non-revoked, non-expired enrollment token across the installation (A1).
// Uses a narrow SECURITY DEFINER function to avoid MaxTenantsPerTx limit.
func (s *PgStore) IsEnrollmentTokenActive(ctx context.Context, tokenID string) (bool, error) {
	id := strings.TrimSpace(tokenID)
	if !isUUIDLiteral(id) {
		return false, nil
	}
	var active bool
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT ruru_is_enrollment_token_active($1, $2)`, id, s.now().UTC()).Scan(&active)
	})
	return active, err
}

func isUUIDLiteral(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func (s *PgStore) CreateToken(ctx context.Context, tenantID, label string, maxUses int, ttl time.Duration, requireApproval bool) (string, EnrollmentToken, error) {
	return s.CreateTokenWithSite(ctx, tenantID, label, "", maxUses, ttl, requireApproval)
}

func (s *PgStore) CreateTokenWithSite(ctx context.Context, tenantID, label, siteID string, maxUses int, ttl time.Duration, requireApproval bool) (string, EnrollmentToken, error) {
	trimmedSite := strings.TrimSpace(siteID)
	if trimmedSite != "" && !isUUIDLiteral(trimmedSite) {
		return "", EnrollmentToken{}, ErrNotFound
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", EnrollmentToken{}, err
	}
	plain := base64.RawURLEncoding.EncodeToString(raw)
	if maxUses <= 0 || maxUses > 100000 {
		maxUses = 25
	}
	if ttl <= 0 || ttl > 90*24*time.Hour {
		ttl = 7 * 24 * time.Hour
	}
	now := s.now().UTC()
	h := serverenroll.HashToken(plain)
	tok := EnrollmentToken{TenantID: tenantID, SiteID: trimmedSite, Label: clip(strings.TrimSpace(label), 128), TokenHash: h, MaxUses: maxUses,
		RequireApproval: requireApproval, ExpiresAt: now.Add(ttl), CreatedAt: now}
	var siteArg any
	if trimmedSite != "" {
		siteArg = trimmedSite
	}
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		if trimmedSite != "" {
			var foundSite string
			if err := tx.QueryRow(ctx, `SELECT id::text FROM client_sites WHERE tenant_id = $1::uuid AND id = $2::uuid`, tenantID, trimmedSite).Scan(&foundSite); err != nil {
				return ErrNotFound
			}
		}
		return tx.QueryRow(ctx, `INSERT INTO enrollment_tokens (tenant_id, site_id, token_hash, expires_at, max_uses, require_approval, label, created_at)
			VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8) RETURNING id::text`, tenantID, siteArg, h[:], tok.ExpiresAt, maxUses, requireApproval, tok.Label, now).Scan(&tok.ID)
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return "", EnrollmentToken{}, ErrNotFound
		}
		return "", EnrollmentToken{}, mapFK(err)
	}
	tok.fillComputed()
	return plain, tok, nil
}

// ConsumeToken implements enroll.Store through the narrow definer function.
func (s *PgStore) ConsumeToken(ctx context.Context, h [32]byte, at time.Time) (serverenroll.TokenGrant, error) {
	var g serverenroll.TokenGrant
	found := false
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		var group *string
		var site *string
		err := tx.QueryRow(ctx, `SELECT tenant_id::text, group_id::text, site_id::text, require_approval FROM ruru_consume_enrollment_token($1, $2)`, h[:], at).
			Scan(&g.TenantID, &group, &site, &g.RequireApproval)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if group != nil {
			g.GroupID = *group
		}
		if site != nil {
			g.SiteID = *site
		}
		found = true
		return nil
	})
	if err != nil {
		return serverenroll.TokenGrant{}, err
	}
	if !found {
		return serverenroll.TokenGrant{}, ErrNotFound
	}
	return g, nil
}

// CreateDevice implements enroll.Store.
func (s *PgStore) CreateDevice(ctx context.Context, d serverenroll.NewDevice) error {
	_, err := s.CreateDeviceWithStatus(ctx, d)
	return err
}

// CreateDeviceWithStatus implements enroll.DeviceStatusStore. It locks the tenant
// row FOR UPDATE so concurrent enrollments cannot race past device_limit; any
// enrollment above device_limit enters pending approval and raises an alert.
func (s *PgStore) CreateDeviceWithStatus(ctx context.Context, d serverenroll.NewDevice) (string, error) {
	status := d.Status
	err := s.DB.InTenants(ctx, []string{d.TenantID}, false, func(tx pgx.Tx) error {
		var (
			clientName  string
			deviceLimit int
			mods        []byte
		)
		if err := tx.QueryRow(ctx, `SELECT name, device_limit, default_modules FROM tenants WHERE id = $1 FOR UPDATE`, d.TenantID).
			Scan(&clientName, &deviceLimit, &mods); err != nil {
			return err
		}
		var nonRevokedCount int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM devices WHERE tenant_id = $1 AND status <> 'revoked'`, d.TenantID).
			Scan(&nonRevokedCount); err != nil {
			return err
		}
		limitExceeded := deviceLimit > 0 && nonRevokedCount >= deviceLimit
		if limitExceeded {
			status = "pending"
		}
		if status == "pending" {
			var pendingCount int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM devices WHERE tenant_id = $1 AND status = 'pending'`, d.TenantID).Scan(&pendingCount); err != nil {
				return err
			}
			if pendingCount >= MaxPendingDevicesPerClient {
				if alertID, idErr := newUUIDv4(); idErr == nil {
					floodDetail, _ := json.Marshal(map[string]string{
						"text": fmt.Sprintf("Client reached %d pending devices; additional pending enrollments are throttled.", MaxPendingDevicesPerClient),
					})
					_, _ = tx.Exec(ctx, `INSERT INTO alerts (id, tenant_id, source, rule_id, severity, category, title, detail, created_at)
						VALUES ($1::uuid, $2::uuid, 'endpoint', 'enrollment_flood', 'high', 'enrollment_flood', 'Pending device enrollment cap reached', $3::jsonb, $4)`,
						alertID,
						d.TenantID,
						string(floodDetail),
						s.now().UTC(),
					)
				}
				return serverenroll.ErrPendingCapReached
			}
		}
		var group any
		if d.GroupID != "" {
			group = d.GroupID
		}
		// Resolve non-null site_id: prefer token's target site if valid in this tenant,
		// otherwise attach to (or create) "Default Site".
		resolvedSiteID := ""
		if trimmedSite := strings.TrimSpace(d.SiteID); trimmedSite != "" && isUUIDLiteral(trimmedSite) {
			var foundSite string
			if err := tx.QueryRow(ctx, `SELECT id::text FROM client_sites WHERE tenant_id = $1::uuid AND id = $2::uuid`, d.TenantID, trimmedSite).Scan(&foundSite); err == nil {
				resolvedSiteID = foundSite
			}
		}
		if resolvedSiteID == "" {
			err := tx.QueryRow(ctx, `SELECT id::text FROM client_sites WHERE tenant_id = $1::uuid AND lower(btrim(name)) = lower($2) LIMIT 1`, d.TenantID, DefaultSiteName).Scan(&resolvedSiteID)
			if errors.Is(err, pgx.ErrNoRows) {
				newSiteID, idErr := newUUIDv4()
				if idErr != nil {
					return idErr
				}
				if err := tx.QueryRow(ctx, `INSERT INTO client_sites (id, tenant_id, name) VALUES ($1::uuid, $2::uuid, $3) RETURNING id::text`, newSiteID, d.TenantID, DefaultSiteName).Scan(&resolvedSiteID); err != nil {
					return err
				}
			} else if err != nil {
				return err
			}
		}
		now := s.now().UTC()
		if _, err := tx.Exec(ctx, `INSERT INTO devices (id, tenant_id, group_id, site_id, status, hostname, modules, cert_serial, cert_not_after, enrolled_at)
			VALUES ($1, $2, $3, $4::uuid, $5, $6, $7, $8, $9, $10)`, d.DeviceID, d.TenantID, group, resolvedSiteID, status, clip(d.Hostname, 255), mods, d.Serial, d.NotAfter, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_certs (serial, tenant_id, device_id, not_before, not_after) VALUES ($1, $2, $3, $4, $5)`,
			d.Serial, d.TenantID, d.DeviceID, d.NotBefore, d.NotAfter); err != nil {
			return err
		}
		if limitExceeded {
			alertID, idErr := newUUIDv4()
			if idErr != nil {
				return idErr
			}
			hostLabel := clip(strings.TrimSpace(d.Hostname), 128)
			if hostLabel == "" {
				hostLabel = d.DeviceID
			}
			alertDetail, _ := json.Marshal(map[string]string{
				"text": fmt.Sprintf("Client %s has reached its device limit of %d (%d enrolled). %s was placed in Pending approval.", clientName, deviceLimit, nonRevokedCount, hostLabel),
			})
			if _, err := tx.Exec(ctx, `
				INSERT INTO alerts (id, tenant_id, device_id, source, rule_id, severity, category, title, detail, created_at)
				VALUES ($1::uuid, $2::uuid, $3::uuid, 'endpoint', 'device_limit', 'high', 'device_limit', 'Device limit reached: new device awaiting approval', $4::jsonb, $5)`,
				alertID, d.TenantID, d.DeviceID, string(alertDetail), now,
			); err != nil {
				return err
			}
		}
		return nil
	})
	return status, err
}

// Devices -----------------------------------------------------------------------

type snapshot struct {
	AgentVersion       string                  `json:"agent_version,omitempty"`
	PrimaryIP          string                  `json:"primary_ip,omitempty"`
	PrimaryEgressIP    string                  `json:"primary_egress_ip,omitempty"`
	PhysicalLANIPs     []string                `json:"physical_lan_ips,omitempty"`
	Network            []NetworkAdapterSummary `json:"network,omitempty"`
	Defender           DefenderSummary         `json:"defender"`
	Disks              []DiskSummary           `json:"disks,omitempty"`
	Hardware           *HardwareSummary        `json:"hardware,omitempty"`
	Health             *AgentHealthSummary     `json:"health,omitempty"`
	PostureChecks      []PostureCheckSummary   `json:"posture_checks,omitempty"`
	PendingUpdateItems []PendingUpdateSummary  `json:"pending_update_items,omitempty"`
	Detections         []DetectionSummary      `json:"detections,omitempty"`
	Software           []SoftwareSummary       `json:"software,omitempty"`
}

func capSoftware(in []SoftwareSummary) []SoftwareSummary {
	if len(in) == 0 {
		return nil
	}
	limit := len(in)
	if limit > 2048 {
		limit = 2048
	}
	out := make([]SoftwareSummary, 0, limit)
	for i := 0; i < limit; i++ {
		sw := in[i]
		out = append(out, SoftwareSummary{
			Name:            clip(sw.Name, 256),
			Version:         clip(sw.Version, 64),
			Publisher:       clip(sw.Publisher, 256),
			Architecture:    clip(sw.Architecture, 32),
			RegistryKey:     clip(sw.RegistryKey, 256),
			MSIProductCode:  clip(sw.MSIProductCode, 64),
			InstallSource:   clip(sw.InstallSource, 16),
			SystemComponent: sw.SystemComponent,
		})
	}
	return out
}

const deviceCols = `d.id::text, d.tenant_id::text, COALESCE(d.site_id::text,''),
	COALESCE((SELECT cs.name FROM client_sites cs WHERE cs.tenant_id = d.tenant_id AND cs.id = d.site_id),''),
	COALESCE(d.hostname,''), d.os_name, COALESCE(d.os_version,''), d.status,
	COALESCE(d.last_seen_at, 'epoch'::timestamptz), COALESCE(d.posture_score, 0), (COALESCE(d.os_name,'') NOT ILIKE '%linux%' OR jsonb_array_length(CASE WHEN jsonb_typeof(d.snapshot->'posture_checks') = 'array' THEN d.snapshot->'posture_checks' ELSE '[]'::jsonb END) > 0), d.snapshot, d.modules, d.pending_updates,
	COALESCE(d.cert_serial,''), COALESCE(d.cert_not_after, 'epoch'::timestamptz), COALESCE(d.fixed_drives, '{}'), COALESCE(d.remote_desktop_id, '')`

func (s *PgStore) scanDevice(row pgx.Row) (Device, error) {
	var d Device
	var snap, mods []byte
	var score int16
	err := row.Scan(&d.ID, &d.TenantID, &d.SiteID, &d.SiteName, &d.Hostname, &d.OSName, &d.OSVersion, &d.Status, &d.LastSeen, &score, &d.PostureMeasured, &snap, &mods,
		&d.PendingUpdates, &d.CertSerial, &d.CertNotAfter, &d.FixedDrives, &d.RemoteDesktopID)
	if err != nil {
		return d, err
	}
	d.PostureScore = int(score)
	var sn snapshot
	_ = json.Unmarshal(snap, &sn)
	d.PrimaryIP, d.PrimaryEgressIP, d.PhysicalLANIPs, d.Network = sn.PrimaryIP, sn.PrimaryEgressIP, sn.PhysicalLANIPs, sn.Network
	d.AgentVersion = sn.AgentVersion
	d.Defender, d.Disks = sn.Defender, sn.Disks
	d.Hardware, d.Health, d.PostureChecks = sn.Hardware, sn.Health, sn.PostureChecks
	d.PendingUpdateItems = sn.PendingUpdateItems
	d.Detections = sn.Detections
	_ = json.Unmarshal(mods, &d.Modules)
	d.Online = d.LastSeen.After(s.now().Add(-s.window()))
	return d, nil
}

func (s *PgStore) ListDevices(ctx context.Context, tenantID string) ([]Device, error) {
	out := []Device{}
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+deviceCols+" FROM devices d WHERE d.tenant_id = $1 AND d.status <> 'revoked' ORDER BY d.hostname", tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			d, err := s.scanDevice(rows)
			if err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) GetDevice(ctx context.Context, tenantID, deviceID string) (Device, error) {
	var d Device
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		d, err = s.scanDevice(tx.QueryRow(ctx, "SELECT "+deviceCols+" FROM devices d WHERE d.tenant_id = $1 AND d.id = $2", tenantID, deviceID))
		if err != nil {
			return err
		}
		var snapSoftRaw []byte
		_ = tx.QueryRow(ctx, `SELECT COALESCE(snapshot->'software', '[]'::jsonb) FROM devices WHERE tenant_id = $1 AND id = $2`, tenantID, deviceID).Scan(&snapSoftRaw)
		var snapSoft []SoftwareSummary
		if len(snapSoftRaw) > 0 {
			_ = json.Unmarshal(snapSoftRaw, &snapSoft)
		}
		type softKey struct{ name, version string }
		metaByKey := make(map[softKey]SoftwareSummary, len(snapSoft))
		for _, m := range snapSoft {
			metaByKey[softKey{name: m.Name, version: m.Version}] = m
		}
		rows, err := tx.Query(ctx, `SELECT name, version, COALESCE(publisher,'') FROM software_inventory WHERE device_id = $1 AND tenant_id = $2 ORDER BY name LIMIT 2048`, deviceID, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var sw SoftwareSummary
			if err := rows.Scan(&sw.Name, &sw.Version, &sw.Publisher); err != nil {
				return err
			}
			if m, ok := metaByKey[softKey{name: sw.Name, version: sw.Version}]; ok {
				sw.Architecture = m.Architecture
				sw.RegistryKey = m.RegistryKey
				sw.MSIProductCode = m.MSIProductCode
				sw.InstallSource = m.InstallSource
				sw.SystemComponent = m.SystemComponent
			}
			d.Software = append(d.Software, sw)
		}
		return rows.Err()
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && d.ID == "") {
		return Device{}, ErrNotFound
	}
	return d, err
}

// UpsertDevice updates a device's reported state. Called by the agent
// gateway with WithAgentTenant; it never creates devices (only enrollment does)
// and never changes status, modules or certificates.
func (s *PgStore) UpsertDevice(ctx context.Context, d Device) error {
	checks := d.PostureChecks
	if len(checks) > 64 {
		checks = checks[:64]
	}
	nics := d.Network
	if len(nics) > 64 {
		nics = nics[:64]
	}
	updates := d.PendingUpdateItems
	if len(updates) > 100 {
		updates = updates[:100]
	}
	detections := d.Detections
	if len(detections) > 50 {
		detections = detections[:50]
	}
	physLAN := d.PhysicalLANIPs
	if len(physLAN) > 16 {
		physLAN = physLAN[:16]
	}
	snapObj := snapshot{
		AgentVersion:       clip(d.AgentVersion, 64),
		PrimaryIP:          clip(d.PrimaryIP, 64),
		PrimaryEgressIP:    clip(d.PrimaryEgressIP, 64),
		PhysicalLANIPs:     physLAN,
		Network:            nics,
		Defender:           d.Defender,
		Disks:              capDisks(d.Disks),
		Hardware:           d.Hardware,
		Health:             d.Health,
		PostureChecks:      checks,
		PendingUpdateItems: updates,
		Detections:         detections,
	}
	if d.Software != nil {
		snapObj.Software = capSoftware(d.Software)
	}
	snap, _ := json.Marshal(snapObj)
	score := d.PostureScore
	if score < 0 || score > 100 {
		score = 0
	}
	n := int64(0)
	err := s.in(ctx, d.TenantID, func(tx pgx.Tx) error {
		fixedDrives := d.FixedDrives
		if len(fixedDrives) > 26 {
			fixedDrives = fixedDrives[:26]
		}
		if fixedDrives == nil {
			fixedDrives = []string{}
		}
		updateSQL := `UPDATE devices SET hostname = $3, os_name = $4, os_version = $5, posture_score = $6,
			snapshot = $7, pending_updates = $8, last_seen_at = $9, fixed_drives = $10,
			remote_desktop_id = CASE WHEN $11 <> '' THEN $11 ELSE remote_desktop_id END
			WHERE tenant_id = $1 AND id = $2`
		if d.Software == nil {
			updateSQL = `UPDATE devices SET hostname = $3, os_name = $4, os_version = $5, posture_score = $6,
				snapshot = CASE WHEN snapshot ? 'software' THEN $7::jsonb || jsonb_build_object('software', snapshot->'software') ELSE $7::jsonb END,
				pending_updates = $8, last_seen_at = $9, fixed_drives = $10,
				remote_desktop_id = CASE WHEN $11 <> '' THEN $11 ELSE remote_desktop_id END
				WHERE tenant_id = $1 AND id = $2`
		}
		tag, err := tx.Exec(ctx, updateSQL,
			d.TenantID, d.ID, clip(d.Hostname, 255), clip(d.OSName, 128), clip(d.OSVersion, 64), score, snap, clampInt(d.PendingUpdates, 0, 100000), s.now(), fixedDrives, clip(d.RemoteDesktopID, 64))
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		if n > 0 {
			// Record throttled posture history point (max 1 per device per 15 min) for B13 / B-010 trend charts.
			// Ensures the current monthly partition exists and writes both tenant_id and client_id.
			// Uses SAVEPOINT so older schemas never fail device reporting.
			_, _ = tx.Exec(ctx, `SAVEPOINT ruru_score_hist`)
			nowUTC := s.now().UTC()
			_, _ = tx.Exec(ctx, `SELECT ruru_ensure_score_history_partition($1::date)`, nowUTC)
			if _, histErr := tx.Exec(ctx, `INSERT INTO device_score_history (tenant_id, client_id, device_id, score, online, recorded_at)
				SELECT $1, $1, $2, $3, true, $4
				WHERE NOT EXISTS (
					SELECT 1 FROM device_score_history
					WHERE client_id = $1 AND device_id = $2 AND recorded_at > $4 - interval '15 minutes'
				)`, d.TenantID, d.ID, score, nowUTC); histErr != nil {
				_, _ = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT ruru_score_hist`)
				// Fallback for schemas before migration 0009 (without client_id column).
				_, _ = tx.Exec(ctx, `SAVEPOINT ruru_score_hist_legacy`)
				if _, legacyErr := tx.Exec(ctx, `INSERT INTO device_score_history (tenant_id, device_id, score, online, recorded_at)
					SELECT $1, $2, $3, true, $4
					WHERE NOT EXISTS (
						SELECT 1 FROM device_score_history
						WHERE tenant_id = $1 AND device_id = $2 AND recorded_at > $4 - interval '15 minutes'
					)`, d.TenantID, d.ID, score, nowUTC); legacyErr != nil {
					_, _ = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT ruru_score_hist_legacy`)
				}
				_, _ = tx.Exec(ctx, `RELEASE SAVEPOINT ruru_score_hist_legacy`)
			}
			_, _ = tx.Exec(ctx, `RELEASE SAVEPOINT ruru_score_hist`)
		}
		if n > 0 {
			s.recordDetections(ctx, tx, d.TenantID, d.ID, detections)
		}
		if n == 0 || d.Software == nil {
			return nil
		}
		if _, err := tx.Exec(ctx, "DELETE FROM software_inventory WHERE device_id = $1", d.ID); err != nil {
			return err
		}
		for i, sw := range d.Software {
			if i >= 2048 {
				break
			}
			if _, err := tx.Exec(ctx, `INSERT INTO software_inventory (tenant_id, device_id, name, version, publisher) VALUES ($1, $2, $3, $4, $5)
				ON CONFLICT DO NOTHING`, d.TenantID, d.ID, clip(sw.Name, 256), clip(sw.Version, 64), clip(sw.Publisher, 256)); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

func (s *PgStore) UpdateDeviceModules(ctx context.Context, tenantID, deviceID string, modules map[string]bool) (Device, error) {
	// PATCH semantics: merge only known module ids into the stored map, so
	// toggling one module never switches the others off.
	known := DefaultRecommendedModules()
	patch := make(map[string]bool, len(modules))
	for k, v := range modules {
		if _, ok := known[k]; ok {
			patch[k] = v
		}
	}
	mods, _ := json.Marshal(patch)
	n := int64(0)
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE devices SET modules = COALESCE(NULLIF(modules, '{}'::jsonb), $4::jsonb) || $3::jsonb
			WHERE tenant_id = $1 AND id = $2`, tenantID, deviceID, mods, defaultModulesJSON())
		n = tag.RowsAffected()
		return err
	})
	if err != nil {
		return Device{}, err
	}
	if n == 0 {
		return Device{}, ErrNotFound
	}
	return s.GetDevice(ctx, tenantID, deviceID)
}

// ApprovePendingDevice transitions ONLY a pending device to active (WHERE status = 'pending').
// Revoked or already-active devices return ErrInvalidTransition (HTTP 409).
func (s *PgStore) ApprovePendingDevice(ctx context.Context, tenantID, deviceID string) (Device, error) {
	n := int64(0)
	exists := false
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE devices SET status = 'active' WHERE tenant_id = $1 AND id = $2 AND status = 'pending'`, tenantID, deviceID)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		if n == 0 {
			return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM devices WHERE tenant_id = $1 AND id = $2)`, tenantID, deviceID).Scan(&exists)
		}
		return nil
	})
	if err != nil {
		return Device{}, err
	}
	if n == 0 {
		if exists {
			return Device{}, ErrInvalidTransition
		}
		return Device{}, ErrNotFound
	}
	return s.GetDevice(ctx, tenantID, deviceID)
}

func (s *PgStore) SetDeviceStatus(ctx context.Context, tenantID, deviceID, status string) (Device, error) {
	if status != "active" && status != "revoked" && status != "isolated" {
		return Device{}, fmt.Errorf("invalid device status %q", status)
	}
	n := int64(0)
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE devices SET status = $3 WHERE tenant_id = $1 AND id = $2`, tenantID, deviceID, status)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		if n > 0 && status == "revoked" {
			_, err = tx.Exec(ctx, `UPDATE device_certs SET revoked_at = COALESCE(revoked_at, $3) WHERE tenant_id = $1 AND device_id = $2`,
				tenantID, deviceID, s.now().UTC())
		}
		return err
	})
	if err != nil {
		return Device{}, err
	}
	if n == 0 {
		return Device{}, ErrNotFound
	}
	return s.GetDevice(ctx, tenantID, deviceID)
}

// Policies ----------------------------------------------------------------------

type policySettings struct {
	Template string          `json:"template"`
	Modules  map[string]bool `json:"modules"`
}

func (s *PgStore) GetPolicy(ctx context.Context, tenantID string) (Policy, error) {
	p := Policy{TenantID: tenantID, Name: "Default", Template: "recommended", Modules: DefaultRecommendedModules()}
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT id::text, name, settings, updated_at FROM policies WHERE tenant_id = $1 AND module = 'all'
			ORDER BY updated_at DESC LIMIT 1`, tenantID).Scan(&p.ID, &p.Name, &raw, &p.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var ps policySettings
		if json.Unmarshal(raw, &ps) == nil {
			p.Template, p.Modules = ps.Template, ps.Modules
		}
		return nil
	})
	return p, err
}

func (s *PgStore) SavePolicy(ctx context.Context, p Policy) (Policy, error) {
	raw, _ := json.Marshal(policySettings{Template: p.Template, Modules: p.Modules})
	err := s.in(ctx, p.TenantID, func(tx pgx.Tx) error {
		var id string
		err := tx.QueryRow(ctx, "SELECT id::text FROM policies WHERE tenant_id = $1 AND module = 'all' LIMIT 1", p.TenantID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			_, err = tx.Exec(ctx, "INSERT INTO policies (tenant_id, module, name, settings) VALUES ($1, 'all', $2, $3)", p.TenantID, clip(p.Name, 128), raw)
			return err
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO policy_history (policy_id, tenant_id, revision, settings)
			SELECT id, tenant_id, revision, settings FROM policies WHERE id = $1`, id)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE policies SET settings = $2, name = $3, revision = revision + 1, updated_at = now() WHERE id = $1", id, raw, clip(p.Name, 128))
		return err
	})
	if err != nil {
		return Policy{}, mapFK(err)
	}
	return s.GetPolicy(ctx, p.TenantID)
}

// Alerts ------------------------------------------------------------------------

func (s *PgStore) ListAlerts(ctx context.Context, tenantID string) ([]Alert, error) {
	out := []Alert{}
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT a.id::text, a.tenant_id::text, COALESCE(a.device_id::text,''), COALESCE(d.hostname,''), a.severity,
			a.category, a.title, COALESCE(a.detail->>'text',''), a.status <> 'new', a.created_at
			FROM alerts a LEFT JOIN devices d ON d.id = a.device_id WHERE a.tenant_id = $1 ORDER BY a.created_at DESC LIMIT 500`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Alert
			if err := rows.Scan(&a.ID, &a.TenantID, &a.DeviceID, &a.DeviceName, &a.Severity, &a.Category, &a.Title, &a.Detail, &a.Acknowledged, &a.CreatedAt); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) AddAlert(ctx context.Context, a Alert) (Alert, error) {
	id, err := newUUIDv4()
	if err != nil {
		return Alert{}, err
	}
	sev := a.Severity
	switch sev {
	case "info", "low", "medium", "high", "critical":
	default:
		sev = "medium"
	}
	detail, _ := json.Marshal(map[string]string{"text": clip(a.Detail, 4000)})
	var dev any
	if a.DeviceID != "" {
		dev = a.DeviceID
	}
	a.ID, a.Severity, a.CreatedAt = id, sev, s.now().UTC()
	err = s.in(ctx, a.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO alerts (id, tenant_id, device_id, source, rule_id, severity, title, category, detail, created_at)
			VALUES ($1, $2, $3, 'endpoint', $4, $5, $6, $7, $8, $9)`,
			id, a.TenantID, dev, clip(a.Category, 32), sev, clip(a.Title, 128), clip(a.Category, 64), detail, a.CreatedAt)
		return err
	})
	if err != nil {
		return Alert{}, mapFK(err)
	}
	return a, nil
}

// AddAgentAlert refreshes a matching device alert seen within the prior 24 hours.
func (s *PgStore) AddAgentAlert(ctx context.Context, a Alert) (Alert, error) {
	now := s.now().UTC()
	sev := a.Severity
	switch sev {
	case "info", "low", "medium", "high", "critical":
	default:
		sev = "medium"
	}
	detail, _ := json.Marshal(map[string]string{"text": clip(a.Detail, 4000)})
	a.Severity, a.CreatedAt = sev, now
	var dev any
	if a.DeviceID != "" {
		dev = a.DeviceID
	}
	err := s.in(ctx, a.TenantID, func(tx pgx.Tx) error {
		key := a.TenantID + "\x00" + a.DeviceID + "\x00" + a.Category + "\x00" + a.Title
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, key); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `UPDATE alerts SET severity=$1, detail=$2, created_at=$3
			WHERE id = (SELECT id FROM alerts WHERE tenant_id=$4 AND device_id=$5 AND category=$6 AND title=$7 AND created_at >= $8 AND status = 'new'
			ORDER BY created_at DESC LIMIT 1 FOR UPDATE)
			RETURNING id`, sev, detail, now, a.TenantID, a.DeviceID, a.Category, a.Title, now.Add(-24*time.Hour)).Scan(&a.ID)
		if err == nil {
			return nil
		}
		if err != pgx.ErrNoRows {
			return err
		}
		id, err := newUUIDv4()
		if err != nil {
			return err
		}
		a.ID = id
		_, err = tx.Exec(ctx, `INSERT INTO alerts (id, tenant_id, device_id, source, rule_id, severity, title, category, detail, created_at)
			VALUES ($1, $2, $3, 'endpoint', $4, $5, $6, $7, $8, $9)`,
			id, a.TenantID, dev, clip(a.Category, 32), sev, clip(a.Title, 128), clip(a.Category, 64), detail, now)
		return err
	})
	if err != nil {
		return Alert{}, mapFK(err)
	}
	return a, nil
}

func (s *PgStore) AckAlert(ctx context.Context, tenantID, alertID string) (Alert, error) {
	n := int64(0)
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE alerts SET status = 'acknowledged' WHERE tenant_id = $1 AND id = $2 AND status = 'new'", tenantID, alertID)
		n = tag.RowsAffected()
		return err
	})
	if err != nil {
		return Alert{}, err
	}
	list, err := s.ListAlerts(ctx, tenantID)
	if err != nil {
		return Alert{}, err
	}
	for _, a := range list {
		if a.ID == alertID {
			return a, nil
		}
	}
	_ = n
	return Alert{}, ErrNotFound
}

// SMTP (installation level) -------------------------------------------------------

type smtpStored struct {
	Preset      string `json:"preset"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	TLSMode     string `json:"tls_mode"`
	Username    string `json:"username"`
	FromName    string `json:"from_name"`
	FromAddress string `json:"from_address"`
	Configured  bool   `json:"configured"`
	HasPassword bool   `json:"has_password"`
}

func (s *PgStore) GetSMTPSettings(ctx context.Context) (SMTPSettings, string, error) {
	var st SMTPSettings
	var raw, ct []byte
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, "SELECT settings, password_ct FROM smtp_settings").Scan(&raw, &ct)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil || raw == nil {
		return st, "", err
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return SMTPSettings{}, "", err
	}
	st.Password = ""
	pw := ""
	if len(ct) > 0 {
		if s.Open == nil {
			return SMTPSettings{}, "", errors.New("api: no key to open SMTP password")
		}
		plain, err := s.Open(ct)
		if err != nil {
			return SMTPSettings{}, "", fmt.Errorf("api: open SMTP password: %w", err)
		}
		pw = string(plain)
		st.HasPassword = true
	}
	return st, pw, nil
}

func (s *PgStore) SaveSMTPSettings(ctx context.Context, in SMTPSettings) (SMTPSettings, error) {
	_, oldPW, err := s.GetSMTPSettings(ctx)
	if err != nil {
		return SMTPSettings{}, err
	}
	pw := in.Password
	if pw == "" {
		pw = oldPW // empty input keeps the stored password
	}
	var ct []byte
	if pw != "" {
		if s.Seal == nil {
			return SMTPSettings{}, errors.New("api: no key to seal SMTP password")
		}
		if ct, err = s.Seal([]byte(pw)); err != nil {
			return SMTPSettings{}, err
		}
	}
	in.Password = ""
	in.HasPassword = pw != ""
	in.Configured = in.Host != "" && in.FromAddress != ""
	// smtpStored has no password field at all, so the plain password can
	// never reach the settings column.
	raw, _ := json.Marshal(smtpStored{Preset: in.Preset, Host: in.Host, Port: in.Port, TLSMode: in.TLSMode, Username: in.Username,
		FromName: in.FromName, FromAddress: in.FromAddress, Configured: in.Configured, HasPassword: in.HasPassword})
	err = s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO smtp_settings (id, settings, password_ct, updated_at) VALUES (true, $1, $2, now())
			ON CONFLICT (id) DO UPDATE SET settings = EXCLUDED.settings, password_ct = EXCLUDED.password_ct, updated_at = now()`, raw, ct)
		return err
	})
	if err != nil {
		return SMTPSettings{}, err
	}
	return in, nil
}

// OIDC SSO providers (installation and per-Client, B-016) ---------------------

type oidcMetaEnvelope struct {
	Scopes              string   `json:"scopes"`
	Preset              string   `json:"preset,omitempty"`
	AllowedEntraTenants []string `json:"allowed_entra_tenants,omitempty"`
	RequiredGoogleHD    string   `json:"required_google_hd,omitempty"`
	AllowLANHost        string   `json:"allow_lan_host,omitempty"`
}

func encodeOIDCScopesColumn(cfg OIDCProviderSettings) string {
	scopes := strings.TrimSpace(cfg.Scopes)
	if scopes == "" {
		scopes = "openid email profile"
	}
	raw, err := json.Marshal(oidcMetaEnvelope{
		Scopes:              scopes,
		Preset:              strings.ToLower(strings.TrimSpace(cfg.Preset)),
		AllowedEntraTenants: cfg.AllowedEntraTenants,
		RequiredGoogleHD:    strings.ToLower(strings.TrimSpace(cfg.RequiredGoogleHD)),
		AllowLANHost:        strings.ToLower(strings.TrimSpace(cfg.AllowLANHost)),
	})
	if err != nil {
		return scopes
	}
	return string(raw)
}

func decodeOIDCScopesColumn(raw string, dst *OIDCProviderSettings) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") {
		var meta oidcMetaEnvelope
		if err := json.Unmarshal([]byte(trimmed), &meta); err == nil {
			dst.Scopes = strings.TrimSpace(meta.Scopes)
			if dst.Scopes == "" {
				dst.Scopes = "openid email profile"
			}
			dst.Preset = strings.ToLower(strings.TrimSpace(meta.Preset))
			dst.AllowedEntraTenants = meta.AllowedEntraTenants
			dst.RequiredGoogleHD = strings.ToLower(strings.TrimSpace(meta.RequiredGoogleHD))
			dst.AllowLANHost = strings.ToLower(strings.TrimSpace(meta.AllowLANHost))
			return
		}
	}
	if trimmed == "" {
		trimmed = "openid email profile"
	}
	dst.Scopes = trimmed
}

func (s *PgStore) sealOIDCSecret(plain []byte) ([]byte, error) {
	if s.SealOIDC != nil {
		return s.SealOIDC(plain)
	}
	if s.Seal != nil {
		return s.Seal(plain)
	}
	return nil, errors.New("api: no key to seal OIDC client secret")
}

func (s *PgStore) ListOIDCProviders(ctx context.Context) ([]OIDCProviderSettings, error) {
	out := []OIDCProviderSettings{}
	tenants, all, err := s.Resolve(ctx)
	if err != nil {
		return nil, err
	}
	queryRows := func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, tenant_id::text, name, issuer_url, client_id,
			client_secret_enc IS NOT NULL, scopes, enabled, updated_at
			FROM oidc_providers ORDER BY (tenant_id IS NOT NULL), updated_at DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				p         OIDCProviderSettings
				tenantID  *string
				scopesCol string
			)
			if err := rows.Scan(&p.ID, &tenantID, &p.Name, &p.Issuer, &p.ClientAppID, &p.HasClientSecret, &scopesCol, &p.Enabled, &p.UpdatedAt); err != nil {
				return err
			}
			if tenantID != nil && *tenantID != "" {
				p.Scope = "client"
				p.ClientID = *tenantID
			} else {
				p.Scope = "installation"
			}
			p.Configured = true
			decodeOIDCScopesColumn(scopesCol, &p)
			out = append(out, p)
		}
		return rows.Err()
	}
	if all {
		var allTenants []string
		if err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, "SELECT t::text FROM ruru_all_tenant_ids() AS t")
			if err != nil {
				return err
			}
			allTenants, err = pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			if len(allTenants) > 0 {
				if _, err := tx.Exec(ctx, "SELECT set_config('ruru.tenant_ids', $1, true)", strings.Join(allTenants, ",")); err != nil {
					return err
				}
			}
			return queryRows(tx)
		}); err != nil {
			return nil, err
		}
		return out, nil
	}
	if len(tenants) == 0 {
		return out, nil
	}
	err = s.DB.InTenants(ctx, tenants, all, queryRows)
	return out, err
}

func (s *PgStore) SaveOIDCProvider(ctx context.Context, cfg OIDCProviderSettings) (OIDCProviderSettings, error) {
	scope := strings.ToLower(strings.TrimSpace(cfg.Scope))
	clientID := strings.TrimSpace(cfg.ClientID)
	if scope == "client" {
		if !isUUIDLiteral(clientID) {
			return OIDCProviderSettings{}, ErrNotFound
		}
		if _, err := s.GetClient(ctx, clientID); err != nil {
			return OIDCProviderSettings{}, err
		}
	} else {
		scope = "installation"
		clientID = ""
	}
	var secretCT []byte
	if cfg.ClientSecret != "" {
		var err error
		secretCT, err = s.sealOIDCSecret([]byte(cfg.ClientSecret))
		if err != nil {
			return OIDCProviderSettings{}, err
		}
	}
	name := clip(strings.TrimSpace(cfg.Name), 128)
	if name == "" {
		name = "OpenID Connect"
	}
	scopesCol := encodeOIDCScopesColumn(cfg)
	now := s.now().UTC()
	var saved OIDCProviderSettings
	runSave := func(tx pgx.Tx) error {
		var existingID string
		var qErr error
		if scope == "installation" {
			qErr = tx.QueryRow(ctx, `SELECT id::text FROM oidc_providers WHERE tenant_id IS NULL ORDER BY updated_at DESC LIMIT 1`).Scan(&existingID)
		} else {
			qErr = tx.QueryRow(ctx, `SELECT id::text FROM oidc_providers WHERE tenant_id = $1 ORDER BY updated_at DESC LIMIT 1`, clientID).Scan(&existingID)
		}
		if qErr != nil && !errors.Is(qErr, pgx.ErrNoRows) {
			return qErr
		}
		var (
			tenantOut *string
			scopesOut string
		)
		if existingID != "" {
			err := tx.QueryRow(ctx, `UPDATE oidc_providers
				SET name = $1, issuer_url = $2, client_id = $3,
				    client_secret_enc = COALESCE($4, client_secret_enc),
				    scopes = $5, enabled = $6, updated_at = $7
				WHERE id = $8
				RETURNING id::text, tenant_id::text, name, issuer_url, client_id, client_secret_enc IS NOT NULL, scopes, enabled, updated_at`,
				name, clip(strings.TrimSpace(cfg.Issuer), 512), clip(strings.TrimSpace(cfg.ClientAppID), 256),
				secretCT, scopesCol, cfg.Enabled, now, existingID).
				Scan(&saved.ID, &tenantOut, &saved.Name, &saved.Issuer, &saved.ClientAppID, &saved.HasClientSecret, &scopesOut, &saved.Enabled, &saved.UpdatedAt)
			if err != nil {
				return err
			}
		} else {
			var tenantArg any
			if scope == "client" {
				tenantArg = clientID
			}
			err := tx.QueryRow(ctx, `INSERT INTO oidc_providers (tenant_id, name, issuer_url, client_id, client_secret_enc, scopes, enabled, created_at, updated_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
				RETURNING id::text, tenant_id::text, name, issuer_url, client_id, client_secret_enc IS NOT NULL, scopes, enabled, updated_at`,
				tenantArg, name, clip(strings.TrimSpace(cfg.Issuer), 512), clip(strings.TrimSpace(cfg.ClientAppID), 256),
				secretCT, scopesCol, cfg.Enabled, now).
				Scan(&saved.ID, &tenantOut, &saved.Name, &saved.Issuer, &saved.ClientAppID, &saved.HasClientSecret, &scopesOut, &saved.Enabled, &saved.UpdatedAt)
			if err != nil {
				return mapFK(err)
			}
		}
		if tenantOut != nil && *tenantOut != "" {
			saved.Scope = "client"
			saved.ClientID = *tenantOut
		} else {
			saved.Scope = "installation"
		}
		saved.Configured = true
		decodeOIDCScopesColumn(scopesOut, &saved)
		return nil
	}
	var err error
	if scope == "installation" {
		err = s.DB.InInstallation(ctx, true, false, runSave)
	} else {
		err = s.in(ctx, clientID, runSave)
	}
	if err != nil {
		return OIDCProviderSettings{}, err
	}
	return saved, nil
}

func (s *PgStore) DeleteOIDCProvider(ctx context.Context, scope, clientID string) error {
	scope = strings.ToLower(strings.TrimSpace(scope))
	clientID = strings.TrimSpace(clientID)
	var rowsAffected int64
	if scope == "client" {
		if !isUUIDLiteral(clientID) {
			return ErrNotFound
		}
		err := s.in(ctx, clientID, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `DELETE FROM oidc_providers WHERE tenant_id = $1`, clientID)
			if err != nil {
				return err
			}
			rowsAffected = tag.RowsAffected()
			return nil
		})
		if err != nil {
			return err
		}
		if rowsAffected == 0 {
			return ErrNotFound
		}
		return nil
	}
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM oidc_providers WHERE tenant_id IS NULL`)
		if err != nil {
			return err
		}
		rowsAffected = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return err
	}
	if rowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// B-055 Policy Templates ------------------------------------------------------------

func (s *PgStore) ListPolicyTemplates(ctx context.Context) ([]PolicyTemplate, error) {
	out := []PolicyTemplate{}
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, tenant_id::text, name, description, is_builtin,
			COALESCE(created_by::text,''), created_at, updated_at,
			(SELECT COALESCE(max(version),0) FROM policy_template_versions v WHERE v.template_id = pt.id) AS latest_version
			FROM policy_templates pt ORDER BY is_builtin DESC, name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t PolicyTemplate
			var latestVer int64
			if err := rows.Scan(&t.ID, &t.TenantID, &t.Name, &t.Description, &t.IsBuiltin, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt, &latestVer); err != nil {
				return err
			}
			t.Version = latestVer
			if latestVer > 0 {
				var settings []byte
				if err := tx.QueryRow(ctx, `SELECT settings_json FROM policy_template_versions WHERE template_id = $1 AND version = $2`, t.ID, latestVer).Scan(&settings); err == nil {
					t.Settings = settings
				}
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	if errors.Is(err, ErrNoScope) {
		return out, nil
	}
	return out, err
}

func (s *PgStore) GetPolicyTemplate(ctx context.Context, templateID string) (PolicyTemplate, error) {
	var t PolicyTemplate
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		var latestVer int64
		err := tx.QueryRow(ctx, `SELECT id::text, tenant_id::text, name, description, is_builtin,
			COALESCE(created_by::text,''), created_at, updated_at,
			(SELECT COALESCE(max(version),0) FROM policy_template_versions v WHERE v.template_id = pt.id) AS latest_version
			FROM policy_templates pt WHERE pt.id = $1`, templateID).
			Scan(&t.ID, &t.TenantID, &t.Name, &t.Description, &t.IsBuiltin, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt, &latestVer)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		t.Version = latestVer
		if latestVer > 0 {
			var settings []byte
			if err := tx.QueryRow(ctx, `SELECT settings_json FROM policy_template_versions WHERE template_id = $1 AND version = $2`, t.ID, latestVer).Scan(&settings); err == nil {
				t.Settings = settings
			}
		}
		return nil
	})
	return t, err
}

func (s *PgStore) CreatePolicyTemplate(ctx context.Context, t PolicyTemplate, settings json.RawMessage, createdBy string) (PolicyTemplate, error) {
	if t.IsBuiltin {
		return PolicyTemplate{}, fmt.Errorf("cannot create builtin template")
	}
	now := s.now().UTC()
	var admPtr *string
	if isUUIDLiteral(strings.TrimSpace(createdBy)) {
		v := strings.TrimSpace(createdBy)
		admPtr = &v
	}
	versionID, err := newUUIDv4()
	if err != nil {
		return PolicyTemplate{}, err
	}
	err = s.in(ctx, t.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO policy_templates (id, tenant_id, name, description, is_builtin, created_by, created_at, updated_at, version)
			VALUES ($1, $2, $3, $4, false, $5, $6, $6, 1)`,
			t.ID, t.TenantID, clip(strings.TrimSpace(t.Name), 128), clip(strings.TrimSpace(t.Description), 2000), admPtr, now)
		if err != nil {
			return mapFK(err)
		}
		_, err = tx.Exec(ctx, `INSERT INTO policy_template_versions (id, template_id, tenant_id, version, settings_json, diff_json, change_summary, created_by, created_at)
			VALUES ($1, $2, $3, 1, $4, '{}'::jsonb, 'Initial version', $5, $6)`,
			versionID, t.ID, t.TenantID, settings, admPtr, now)
		return mapFK(err)
	})
	if err != nil {
		return PolicyTemplate{}, err
	}
	t.CreatedAt = now
	t.UpdatedAt = now
	t.Version = 1
	t.Settings = settings
	t.CreatedBy = createdBy
	return t, nil
}

// SeedBuiltinTemplatesForTenant creates the five built-in policy templates for a tenant
// if they do not already exist. Called when a new tenant is created.
func (s *PgStore) SeedBuiltinTemplatesForTenant(ctx context.Context, tenantID string) error {
	builtins := []struct {
		ID          string
		Name        string
		Description string
		Settings    json.RawMessage
	}{
		{
			ID:          "11111111-1111-4111-8111-111111111111",
			Name:        "Ruru Recommended",
			Description: "Balanced protection for most environments. Real-time protection on, PUA blocking, network protection on, ASR rules in audit mode for credential stealing and driver abuse, ransomware protection in audit mode.",
			Settings:    DefaultPolicyTemplateSettings("11111111-1111-4111-8111-111111111111"),
		},
		{
			ID:          "22222222-2222-4222-8222-222222222222",
			Name:        "Ruru Strict",
			Description: "High security posture. All Recommended settings plus ASR rules blocking after audit period, controlled folder access blocking, PUA blocking, zero tolerance cloud block level.",
			Settings:    DefaultPolicyTemplateSettings("22222222-2222-4222-8222-222222222222"),
		},
		{
			ID:          "33333333-3333-4333-8333-333333333333",
			Name:        "Monitor only",
			Description: "Read-only monitoring. No settings are enforced; agent reports state and drift without making changes. Useful for assessment before enforcement.",
			Settings:    DefaultPolicyTemplateSettings("33333333-3333-4333-8333-333333333333"),
		},
		{
			ID:          "44444444-4444-4444-8444-444444444444",
			Name:        "Low",
			Description: "Lightweight protection. Real-time protection on, cloud protection on, essential ASR rules in audit mode, ransomware protection off, firewall managed, USB read-only.",
			Settings:    DefaultPolicyTemplateSettings("44444444-4444-4444-8444-444444444444"),
		},
		{
			ID:          "55555555-5555-4555-8555-555555555555",
			Name:        "Medium",
			Description: "Standard protection. All Low settings plus PUA blocking, network protection on, SmartScreen on, controlled folder access in audit, more ASR rules in audit, USB block.",
			Settings:    DefaultPolicyTemplateSettings("55555555-5555-4555-8555-555555555555"),
		},
	}

	now := s.now().UTC()
	return s.DB.InTenants(ctx, []string{tenantID}, true, func(tx pgx.Tx) error {
		for _, b := range builtins {
			// Check if already exists globally (built-in templates have fixed IDs, inserted once)
			var exists bool
			err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM policy_templates WHERE id = $1 AND is_builtin)`, b.ID).Scan(&exists)
			if err != nil {
				return err
			}
			if exists {
				continue
			}
			// Insert template
			_, err = tx.Exec(ctx, `INSERT INTO policy_templates (id, tenant_id, name, description, is_builtin, created_by, created_at, updated_at, version)
				VALUES ($1, $2, $3, $4, true, NULL, $5, $5, 1)`,
				b.ID, tenantID, b.Name, b.Description, now)
			if err != nil {
				return mapFK(err)
			}
			// Insert version with real UUID
			versionID, err := newUUIDv4()
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `INSERT INTO policy_template_versions (id, template_id, tenant_id, version, settings_json, diff_json, change_summary, created_by, created_at)
				VALUES ($1, $2, $3, 1, $4, '{}'::jsonb, 'Built-in template', NULL, $5)`,
				versionID, b.ID, tenantID, b.Settings, now)
			if err != nil {
				return mapFK(err)
			}
		}
		return nil
	})
}

// EnsureBuiltinPolicyTemplates seeds the five built-in policy templates for all existing tenants
// that don't have them yet. Built-in templates are global by ID and visible to every tenant
// through is_builtin. Called once at server startup after migrations.
func (s *PgStore) EnsureBuiltinPolicyTemplates(ctx context.Context) error {
	// Get all tenant IDs using the installation-scoped helper function
	var tenantIDs []string
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT t::text FROM ruru_all_tenant_ids() AS t")
		if err != nil {
			return err
		}
		tenantIDs, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return err
	}
	if len(tenantIDs) == 0 {
		// No tenants registered yet
		return nil
	}

	// Seed built-in templates for each tenant that doesn't have them
	for _, tenantID := range tenantIDs {
		if err := s.SeedBuiltinTemplatesForTenant(ctx, tenantID); err != nil {
			return err
		}
	}
	return nil
}

func (s *PgStore) UpdatePolicyTemplate(ctx context.Context, t PolicyTemplate, settings json.RawMessage, changeSummary, updatedBy string) (PolicyTemplate, error) {
	if strings.TrimSpace(changeSummary) == "" {
		return PolicyTemplate{}, fmt.Errorf("change_summary is required")
	}
	now := s.now().UTC()
	var admPtr *string
	if isUUIDLiteral(strings.TrimSpace(updatedBy)) {
		v := strings.TrimSpace(updatedBy)
		admPtr = &v
	}
	var existing PolicyTemplate
	err := s.in(ctx, t.TenantID, func(tx pgx.Tx) error {
		var isBuiltin bool
		err := tx.QueryRow(ctx, `SELECT id::text, tenant_id::text, name, description, is_builtin, updated_at, version
			FROM policy_templates WHERE id = $1`, t.ID).
			Scan(&existing.ID, &existing.TenantID, &existing.Name, &existing.Description, &isBuiltin, &existing.UpdatedAt, &existing.Version)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if isBuiltin {
			return fmt.Errorf("builtin templates are read-only")
		}
		newVersion := existing.Version + 1

		// Get old settings for diff
		var oldSettingsRaw []byte
		_ = tx.QueryRow(ctx, `SELECT settings_json FROM policy_template_versions WHERE template_id = $1 AND version = $2`, t.ID, existing.Version).Scan(&oldSettingsRaw)
		var oldSettings, newSettings map[string]any
		_ = json.Unmarshal(oldSettingsRaw, &oldSettings)
		_ = json.Unmarshal(settings, &newSettings)
		diff := computeJSONDiff(oldSettings, newSettings)
		diffRaw, _ := json.Marshal(diff)

		_, err = tx.Exec(ctx, `UPDATE policy_templates SET name = $2, description = $3, updated_at = $4, version = $5 WHERE id = $1`,
			t.ID, clip(strings.TrimSpace(t.Name), 128), clip(strings.TrimSpace(t.Description), 2000), now, newVersion)
		if err != nil {
			return err
		}
		versionID, err := newUUIDv4()
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO policy_template_versions (id, template_id, tenant_id, version, settings_json, diff_json, change_summary, created_by, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			versionID, t.ID, t.TenantID, newVersion, settings, diffRaw, clip(changeSummary, 500), admPtr, now)
		return mapFK(err)
	})
	if err != nil {
		return PolicyTemplate{}, err
	}
	t.Version = existing.Version + 1
	t.UpdatedAt = now
	t.Settings = settings
	return t, nil
}

func (s *PgStore) DeletePolicyTemplate(ctx context.Context, templateID string) error {
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		var isBuiltin bool
		err := tx.QueryRow(ctx, `SELECT is_builtin FROM policy_templates WHERE id = $1`, templateID).Scan(&isBuiltin)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if isBuiltin {
			return fmt.Errorf("builtin templates cannot be deleted")
		}
		_, err = tx.Exec(ctx, `DELETE FROM policy_templates WHERE id = $1`, templateID)
		return err
	})
	return err
}

func (s *PgStore) ListPolicyTemplateVersions(ctx context.Context, templateID string) ([]PolicyTemplateVersion, error) {
	out := []PolicyTemplateVersion{}
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, template_id::text, tenant_id::text, version, settings_json, diff_json, change_summary, COALESCE(created_by::text,''), created_at
			FROM policy_template_versions WHERE template_id = $1 ORDER BY version DESC`, templateID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v PolicyTemplateVersion
			if err := rows.Scan(&v.ID, &v.TemplateID, &v.TenantID, &v.Version, &v.Settings, &v.Diff, &v.ChangeSummary, &v.CreatedBy, &v.CreatedAt); err != nil {
				return err
			}
			out = append(out, v)
		}
		return rows.Err()
	})
	if errors.Is(err, ErrNoScope) {
		return out, nil
	}
	return out, err
}

func (s *PgStore) GetPolicyTemplateVersion(ctx context.Context, templateID string, version int64) (PolicyTemplateVersion, error) {
	var v PolicyTemplateVersion
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT id::text, template_id::text, tenant_id::text, version, settings_json, diff_json, change_summary, COALESCE(created_by::text,''), created_at
			FROM policy_template_versions WHERE template_id = $1 AND version = $2`, templateID, version).
			Scan(&v.ID, &v.TemplateID, &v.TenantID, &v.Version, &v.Settings, &v.Diff, &v.ChangeSummary, &v.CreatedBy, &v.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return v, err
}

func (s *PgStore) GetClientPolicyAssignment(ctx context.Context, tenantID string) (ClientPolicyAssignment, error) {
	var a ClientPolicyAssignment
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT tenant_id::text, tenant_id::text, template_id::text, template_version, COALESCE(assigned_by::text,''), assigned_at
			FROM tenant_policy_assignment WHERE tenant_id = $1`, tenantID).
			Scan(&a.ClientID, &a.TenantID, &a.TemplateID, &a.TemplateVersion, &a.AssignedBy, &a.AssignedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return a, err
}

func (s *PgStore) SetClientPolicyAssignment(ctx context.Context, tenantID, templateID string, templateVersion int64, assignedBy string) (ClientPolicyAssignment, error) {
	var admPtr *string
	if isUUIDLiteral(strings.TrimSpace(assignedBy)) {
		v := strings.TrimSpace(assignedBy)
		admPtr = &v
	}
	now := s.now().UTC()
	var a ClientPolicyAssignment
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		// Verify template exists and version exists
		var exists bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM policy_templates WHERE id = $1)`, templateID).Scan(&exists)
		if err != nil || !exists {
			return ErrNotFound
		}
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM policy_template_versions WHERE template_id = $1 AND version = $2)`, templateID, templateVersion).Scan(&exists)
		if err != nil || !exists {
			return fmt.Errorf("template version %d not found", templateVersion)
		}
		err = tx.QueryRow(ctx, `INSERT INTO tenant_policy_assignment (tenant_id, template_id, template_version, assigned_by, assigned_at)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (tenant_id) DO UPDATE SET template_id = EXCLUDED.template_id, template_version = EXCLUDED.template_version, assigned_by = EXCLUDED.assigned_by, assigned_at = EXCLUDED.assigned_at
			RETURNING tenant_id::text, tenant_id::text, template_id::text, template_version, COALESCE(assigned_by::text,''), assigned_at`,
			tenantID, templateID, templateVersion, admPtr, now).
			Scan(&a.ClientID, &a.TenantID, &a.TemplateID, &a.TemplateVersion, &a.AssignedBy, &a.AssignedAt)
		return mapFK(err)
	})
	return a, err
}

func (s *PgStore) GetDevicePolicyOverride(ctx context.Context, deviceID string) (DevicePolicyOverride, error) {
	var o DevicePolicyOverride
	// We need to find the tenant for this device first
	var tenantID string
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM devices WHERE id = $1`, deviceID).Scan(&tenantID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	if err != nil {
		return DevicePolicyOverride{}, err
	}
	err = s.in(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT device_id::text, tenant_id::text, template_id::text, template_version, COALESCE(assigned_by::text,''), assigned_at
			FROM device_policy_override WHERE device_id = $1`, deviceID).
			Scan(&o.DeviceID, &o.TenantID, &o.TemplateID, &o.TemplateVersion, &o.AssignedBy, &o.AssignedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return o, err
}

func (s *PgStore) SetDevicePolicyOverride(ctx context.Context, deviceID, templateID string, templateVersion int64, assignedBy string) (DevicePolicyOverride, error) {
	var admPtr *string
	if isUUIDLiteral(strings.TrimSpace(assignedBy)) {
		v := strings.TrimSpace(assignedBy)
		admPtr = &v
	}
	now := s.now().UTC()
	var o DevicePolicyOverride
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		// Get tenant for device
		var tenantID string
		err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM devices WHERE id = $1`, deviceID).Scan(&tenantID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		// Verify template exists and version exists
		var exists bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM policy_templates WHERE id = $1)`, templateID).Scan(&exists)
		if err != nil || !exists {
			return ErrNotFound
		}
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM policy_template_versions WHERE template_id = $1 AND version = $2)`, templateID, templateVersion).Scan(&exists)
		if err != nil || !exists {
			return fmt.Errorf("template version %d not found", templateVersion)
		}
		err = tx.QueryRow(ctx, `INSERT INTO device_policy_override (device_id, tenant_id, template_id, template_version, assigned_by, assigned_at)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (device_id) DO UPDATE SET template_id = EXCLUDED.template_id, template_version = EXCLUDED.template_version, assigned_by = EXCLUDED.assigned_by, assigned_at = EXCLUDED.assigned_at
			RETURNING device_id::text, tenant_id::text, template_id::text, template_version, COALESCE(assigned_by::text,''), assigned_at`,
			deviceID, tenantID, templateID, templateVersion, admPtr, now).
			Scan(&o.DeviceID, &o.TenantID, &o.TemplateID, &o.TemplateVersion, &o.AssignedBy, &o.AssignedAt)
		return mapFK(err)
	})
	return o, err
}

func (s *PgStore) DeleteDevicePolicyOverride(ctx context.Context, deviceID string) error {
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		var tenantID string
		err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM devices WHERE id = $1`, deviceID).Scan(&tenantID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM device_policy_override WHERE device_id = $1`, deviceID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
	return err
}

func (s *PgStore) GetEffectivePolicyForDevice(ctx context.Context, tenantID, deviceID string) (PolicyTemplateVersion, error) {
	var v PolicyTemplateVersion
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		// First check device override
		var templateID string
		var templateVersion int64
		err := tx.QueryRow(ctx, `SELECT template_id::text, template_version FROM device_policy_override WHERE tenant_id = $1 AND device_id = $2`, tenantID, deviceID).
			Scan(&templateID, &templateVersion)
		if err == nil {
			// Found override
			return tx.QueryRow(ctx, `SELECT id::text, template_id::text, tenant_id::text, version, settings_json, diff_json, change_summary, COALESCE(created_by::text,''), created_at
				FROM policy_template_versions WHERE template_id = $1 AND version = $2`, templateID, templateVersion).
				Scan(&v.ID, &v.TemplateID, &v.TenantID, &v.Version, &v.Settings, &v.Diff, &v.ChangeSummary, &v.CreatedBy, &v.CreatedAt)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		// Check tenant assignment
		err = tx.QueryRow(ctx, `SELECT template_id::text, template_version FROM tenant_policy_assignment WHERE tenant_id = $1`, tenantID).
			Scan(&templateID, &templateVersion)
		if err == nil {
			return tx.QueryRow(ctx, `SELECT id::text, template_id::text, tenant_id::text, version, settings_json, diff_json, change_summary, COALESCE(created_by::text,''), created_at
				FROM policy_template_versions WHERE template_id = $1 AND version = $2`, templateID, templateVersion).
				Scan(&v.ID, &v.TemplateID, &v.TenantID, &v.Version, &v.Settings, &v.Diff, &v.ChangeSummary, &v.CreatedBy, &v.CreatedAt)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		// Fall back to built-in Ruru Recommended v1 - query with RLS bypass for built-ins
		return tx.QueryRow(ctx, `SELECT id::text, template_id::text, tenant_id::text, version, settings_json, diff_json, change_summary, COALESCE(created_by::text,''), created_at
			FROM policy_template_versions WHERE template_id = '11111111-1111-4111-8111-111111111111' AND version = 1`).
			Scan(&v.ID, &v.TemplateID, &v.TenantID, &v.Version, &v.Settings, &v.Diff, &v.ChangeSummary, &v.CreatedBy, &v.CreatedAt)
	})
	if err != nil {
		// If RLS blocked the fallback (e.g., built-ins not seeded for this tenant),
		// try a separate MSP-scoped query that can read built-ins across tenants.
		if errors.Is(err, ErrNotFound) || errors.Is(err, pgx.ErrNoRows) {
			var v2 PolicyTemplateVersion
			err2 := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `SELECT id::text, template_id::text, tenant_id::text, version, settings_json, diff_json, change_summary, COALESCE(created_by::text,''), created_at
					FROM policy_template_versions WHERE template_id = '11111111-1111-4111-8111-111111111111' AND version = 1`).
					Scan(&v2.ID, &v2.TemplateID, &v2.TenantID, &v2.Version, &v2.Settings, &v2.Diff, &v2.ChangeSummary, &v2.CreatedBy, &v2.CreatedAt)
			})
			if err2 == nil {
				return v2, nil
			}
		}
		return v, err
	}
	return v, err
}

// helpers -------------------------------------------------------------------------

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8Start(s[len(s)-1]) {
		s = s[:len(s)-1]
	}
	if len(s) > 0 && s[len(s)-1] >= 0xC0 {
		s = s[:len(s)-1]
	}
	return s
}

func utf8Start(b byte) bool { return b < 0x80 || b >= 0xC0 }

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func capDisks(d []DiskSummary) []DiskSummary {
	if len(d) > 64 {
		return d[:64]
	}
	return d
}

// mapFK turns a foreign key or RLS failure into ErrNotFound, so a caller
// probing another tenant's ids learns nothing.
func mapFK(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.Contains(msg, "violates foreign key") || strings.Contains(msg, "row-level security") {
		return ErrNotFound
	}
	return err
}

// ListScoreHistory returns hourly aggregated posture score points over the last
// N days, strictly enforced by PostgreSQL RLS on device_score_history (B13).
func (s *PgStore) ListScoreHistory(ctx context.Context, tenantID string, days int) ([]ScoreHistoryPoint, error) {
	if days <= 0 || days > 90 {
		days = 14
	}
	cutoff := s.now().UTC().Add(-time.Duration(days) * 24 * time.Hour)
	out := []ScoreHistoryPoint{}
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		query := `SELECT date_trunc('hour', recorded_at) AS bucket,
			ROUND(AVG(score))::int AS avg_score,
			COUNT(DISTINCT device_id)::int AS dev_count
			FROM device_score_history
			WHERE recorded_at >= $1`
		args := []any{cutoff}
		if tenantID != "" {
			query += ` AND tenant_id = $2`
			args = append(args, tenantID)
		}
		query += ` GROUP BY bucket ORDER BY bucket ASC LIMIT 240`
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p ScoreHistoryPoint
			if err := rows.Scan(&p.RecordedAt, &p.AverageScore, &p.DeviceCount); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// ListScoreHistoryInRange returns hourly aggregated posture score points within
// a specific time range, strictly enforced by PostgreSQL RLS on device_score_history.
func (s *PgStore) ListScoreHistoryInRange(ctx context.Context, tenantID string, start, end time.Time) ([]ScoreHistoryPoint, error) {
	out := []ScoreHistoryPoint{}
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		query := `SELECT date_trunc('hour', recorded_at) AS bucket,
			ROUND(AVG(score))::int AS avg_score,
			COUNT(DISTINCT device_id)::int AS dev_count
			FROM device_score_history
			WHERE recorded_at >= $1 AND recorded_at <= $2`
		args := []any{start.UTC(), end.UTC()}
		if tenantID != "" {
			query += ` AND tenant_id = $3`
			args = append(args, tenantID)
		}
		query += ` GROUP BY bucket ORDER BY bucket ASC LIMIT 240`
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p ScoreHistoryPoint
			if err := rows.Scan(&p.RecordedAt, &p.AverageScore, &p.DeviceCount); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// Application control with WDAC supplemental policies ------------------------------------------------------------

func (s *PgStore) GetAppControlSettings(ctx context.Context, templateID string) (AppControlSettingsRecord, error) {
	var rec AppControlSettingsRecord
	var tenantID string
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		var err error
		tenantID, err = s.getTemplateTenantID(ctx, tx, templateID)
		return err
	})
	if err != nil {
		return rec, err
	}
	err = s.in(ctx, tenantID, func(tx pgx.Tx) error {
		var allowListRaw []byte
		var auditStartedAt *time.Time
		err := tx.QueryRow(ctx, `SELECT template_id::text, template_version, mode, audit_period_days, audit_started_at, enforce_requested, allow_list, created_at, updated_at
			FROM policy_template_app_control WHERE template_id = $1`, templateID).
			Scan(&rec.TemplateID, &rec.TemplateVersion, &rec.Mode, &rec.AuditPeriodDays, &auditStartedAt, &rec.EnforceRequested, &allowListRaw, &rec.CreatedAt, &rec.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		rec.AuditStartedAt = auditStartedAt
		rec.AllowList = allowListRaw
		return nil
	})
	return rec, err
}

func (s *PgStore) GetTemplateTenantID(ctx context.Context, templateID string) (string, error) {
	var tenantID string
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		var err error
		tenantID, err = s.getTemplateTenantID(ctx, tx, templateID)
		return err
	})
	return tenantID, err
}

func (s *PgStore) getTemplateTenantID(ctx context.Context, tx pgx.Tx, templateID string) (string, error) {
	var tenantID string
	err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM policy_templates WHERE id = $1`, templateID).Scan(&tenantID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return tenantID, err
}

func (s *PgStore) UpdateAppControlSettings(ctx context.Context, templateID string, settings AppControlSettingsRecord, changeSummary, updatedBy string) (AppControlSettingsRecord, error) {
	if strings.TrimSpace(changeSummary) == "" {
		return AppControlSettingsRecord{}, fmt.Errorf("change_summary is required")
	}
	now := s.now().UTC()
	var tenantID string
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		var err error
		tenantID, err = s.getTemplateTenantID(ctx, tx, templateID)
		return err
	})
	if err != nil {
		return AppControlSettingsRecord{}, err
	}
	err = s.in(ctx, tenantID, func(tx pgx.Tx) error {
		// Use UPSERT with optimistic locking on template_version
		// For insert, template_version from settings is used (expected current version)
		// For update, we check that the existing template_version matches the expected version
		_, err = tx.Exec(ctx, `
			INSERT INTO policy_template_app_control (template_id, tenant_id, template_version, mode, audit_period_days, audit_started_at, enforce_requested, allow_list, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
			ON CONFLICT (template_id) DO UPDATE SET
				template_version = EXCLUDED.template_version,
				mode = EXCLUDED.mode,
				audit_period_days = EXCLUDED.audit_period_days,
				audit_started_at = EXCLUDED.audit_started_at,
				enforce_requested = EXCLUDED.enforce_requested,
				allow_list = EXCLUDED.allow_list,
				updated_at = EXCLUDED.updated_at
			WHERE policy_template_app_control.template_version = $3
		`, templateID, tenantID, settings.TemplateVersion, settings.Mode, settings.AuditPeriodDays, settings.AuditStartedAt, settings.EnforceRequested, settings.AllowList, now)
		if err != nil {
			return mapFK(err)
		}
		// Check if the row was actually updated (optimistic lock failed)
		// We need to verify the version was updated or the row exists with the new version
		var updatedVersion int64
		err = tx.QueryRow(ctx, `SELECT template_version FROM policy_template_app_control WHERE template_id = $1`, templateID).Scan(&updatedVersion)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if updatedVersion != settings.TemplateVersion {
			return fmt.Errorf("optimistic lock failed: template version changed")
		}
		return nil
	})
	if err != nil {
		return AppControlSettingsRecord{}, err
	}
	settings.UpdatedAt = now
	return settings, nil
}

func (s *PgStore) ListAppControlAllowList(ctx context.Context, templateID string) ([]AppControlAllowListRecord, error) {
	var tenantID string
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		var err error
		tenantID, err = s.getTemplateTenantID(ctx, tx, templateID)
		return err
	})
	if err != nil {
		return nil, err
	}
	out := []AppControlAllowListRecord{}
	err = s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, template_id::text, template_version, type, value, friendly_name, COALESCE(created_by::text,''), created_at
			FROM app_control_allow_list WHERE template_id = $1 ORDER BY type, created_at`, templateID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r AppControlAllowListRecord
			if err := rows.Scan(&r.ID, &r.TemplateID, &r.TemplateVersion, &r.Type, &r.Value, &r.FriendlyName, &r.CreatedBy, &r.CreatedAt); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) AddAppControlAllowListEntry(ctx context.Context, templateID string, entry AppControlAllowListEntry, createdBy string) (AppControlAllowListRecord, error) {
	var admPtr *string
	if isUUIDLiteral(strings.TrimSpace(createdBy)) {
		v := strings.TrimSpace(createdBy)
		admPtr = &v
	}
	now := s.now().UTC()
	var tenantID string
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		var err error
		tenantID, err = s.getTemplateTenantID(ctx, tx, templateID)
		return err
	})
	if err != nil {
		return AppControlAllowListRecord{}, err
	}
	var r AppControlAllowListRecord
	err = s.in(ctx, tenantID, func(tx pgx.Tx) error {
		// Get template version
		var templateVersion int64
		err := tx.QueryRow(ctx, `SELECT COALESCE(max(version),0) FROM policy_template_versions WHERE template_id = $1 AND tenant_id = $2`, templateID, tenantID).Scan(&templateVersion)
		if err != nil || templateVersion == 0 {
			return ErrNotFound
		}
		err = tx.QueryRow(ctx, `INSERT INTO app_control_allow_list (template_id, tenant_id, template_version, type, value, friendly_name, created_by, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			RETURNING id::text, template_id::text, template_version, type, value, friendly_name, COALESCE(created_by::text,''), created_at`,
			templateID, tenantID, templateVersion, entry.Type, entry.Value, entry.FriendlyName, admPtr, now).
			Scan(&r.ID, &r.TemplateID, &r.TemplateVersion, &r.Type, &r.Value, &r.FriendlyName, &r.CreatedBy, &r.CreatedAt)
		return mapFK(err)
	})
	return r, err
}

func (s *PgStore) DeleteAppControlAllowListEntry(ctx context.Context, templateID, entryID string) error {
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM app_control_allow_list WHERE template_id = $1 AND id = $2`, templateID, entryID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
	return err
}

func (s *PgStore) ListAppControlAuditEvents(ctx context.Context, clientID, templateID, deviceID string, limit int) ([]AppControlAuditEventRecord, error) {
	out := []AppControlAuditEventRecord{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		conditions := []string{"tenant_id = $1"}
		args := []any{clientID}
		argIdx := 2

		if templateID != "" {
			conditions = append(conditions, fmt.Sprintf("template_id = $%d", argIdx))
			args = append(args, templateID)
			argIdx++
		}
		if deviceID != "" {
			conditions = append(conditions, fmt.Sprintf("device_id = $%d", argIdx))
			args = append(args, deviceID)
			argIdx++
		}

		query := `SELECT id::text, tenant_id::text, device_id::text, template_id::text, template_version, file_path, file_hash_sha256, publisher_thumbprint, rule_type, action, reported_at
			FROM app_control_audit_events WHERE ` + strings.Join(conditions, " AND ")
		query += fmt.Sprintf(" ORDER BY reported_at DESC LIMIT $%d", argIdx)
		args = append(args, limit)

		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r AppControlAuditEventRecord
			if err := rows.Scan(&r.ID, &r.TenantID, &r.DeviceID, &r.TemplateID, &r.TemplateVersion, &r.FilePath, &r.FileHashSHA256, &r.PublisherThumbprint, &r.RuleType, &r.Action, &r.ReportedAt); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) ListDeviceAppControlState(ctx context.Context, clientID string) ([]DeviceAppControlStateRecord, error) {
	out := []DeviceAppControlStateRecord{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT d.device_id::text, d.tenant_id::text, d.template_id::text, d.template_version, d.mode, d.wdac_policy_id, d.wdac_status, d.last_reported_at,
			dev.hostname
			FROM device_app_control_state d
			JOIN devices dev ON dev.tenant_id = d.tenant_id AND dev.id = d.device_id
			WHERE d.tenant_id = $1 ORDER BY dev.hostname`, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r DeviceAppControlStateRecord
			var hostname string
			if err := rows.Scan(&r.DeviceID, &r.TenantID, &r.TemplateID, &r.TemplateVersion, &r.Mode, &r.WDACPolicyID, &r.WDACStatus, &r.LastReportedAt, &hostname); err != nil {
				return err
			}
			r.DeviceHostname = hostname
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// --- B-024 Windows Update approval, rings, maintenance windows ---

const updateApprovalCols = `id::text, tenant_id::text, kb, title, severity, decision, COALESCE(decided_by::text,''), decided_at`

func scanUpdateApproval(row pgx.Row) (UpdateApprovalRecord, error) {
	var r UpdateApprovalRecord
	err := row.Scan(&r.ID, &r.ClientID, &r.KB, &r.Title, &r.Severity, &r.Decision, &r.DecidedBy, &r.DecidedAt)
	return r, err
}

func (s *PgStore) ListUpdateApprovals(ctx context.Context, clientID string) ([]UpdateApprovalRecord, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	out := []UpdateApprovalRecord{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+updateApprovalCols+` FROM client_update_approvals WHERE tenant_id = $1 ORDER BY kb`, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanUpdateApproval(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) SetUpdateApproval(ctx context.Context, rec UpdateApprovalRecord) (UpdateApprovalRecord, error) {
	if !isUUIDLiteral(rec.ClientID) {
		return UpdateApprovalRecord{}, ErrNotFound
	}
	if len(rec.KB) < 1 || len(rec.KB) > 32 {
		return UpdateApprovalRecord{}, fmt.Errorf("kb length must be 1..32")
	}
	if rec.Decision != "pending" && rec.Decision != "approved" && rec.Decision != "declined" {
		return UpdateApprovalRecord{}, fmt.Errorf("decision must be pending, approved, or declined")
	}
	now := s.now().UTC()
	var out UpdateApprovalRecord
	err := s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		// Verify client exists
		var found string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id = $1`, rec.ClientID).Scan(&found); err != nil {
			return err
		}
		// Upsert
		if rec.ID == "" {
			id, err := newUUIDv4()
			if err != nil {
				return err
			}
			rec.ID = id
		}
		if rec.DecidedAt.IsZero() {
			rec.DecidedAt = now
		}
		var decidedByArg any
		if isUUIDLiteral(rec.DecidedBy) {
			decidedByArg = rec.DecidedBy
		}
		row := tx.QueryRow(ctx, `
			INSERT INTO client_update_approvals (id, tenant_id, kb, title, severity, decision, decided_by, decided_at)
			VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7::uuid, $8)
			ON CONFLICT (tenant_id, kb) DO UPDATE SET
				title = EXCLUDED.title,
				severity = EXCLUDED.severity,
				decision = EXCLUDED.decision,
				decided_by = EXCLUDED.decided_by,
				decided_at = EXCLUDED.decided_at
			RETURNING `+updateApprovalCols,
			rec.ID, rec.ClientID, rec.KB, clip(rec.Title, 256), rec.Severity, rec.Decision, decidedByArg, rec.DecidedAt)
		var scanErr error
		out, scanErr = scanUpdateApproval(row)
		return scanErr
	})
	return out, err
}

const updateRingCols = `id::text, tenant_id::text, name, description, order_index, COALESCE(site_id::text,''), tags, device_ids, created_at, updated_at`

func scanUpdateRing(row pgx.Row) (UpdateRingRecord, error) {
	var r UpdateRingRecord
	err := row.Scan(&r.ID, &r.ClientID, &r.Name, &r.Description, &r.OrderIndex, &r.SiteID, &r.Tags, &r.DeviceIDs, &r.CreatedAt, &r.UpdatedAt)
	return r, err
}

func (s *PgStore) ListUpdateRings(ctx context.Context, clientID string) ([]UpdateRingRecord, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	out := []UpdateRingRecord{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+updateRingCols+` FROM client_update_rings WHERE tenant_id = $1 ORDER BY order_index, name`, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanUpdateRing(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) CreateUpdateRing(ctx context.Context, rec UpdateRingRecord) (UpdateRingRecord, error) {
	if !isUUIDLiteral(rec.ClientID) {
		return UpdateRingRecord{}, ErrNotFound
	}
	if strings.TrimSpace(rec.Name) == "" {
		return UpdateRingRecord{}, fmt.Errorf("name is required")
	}
	now := s.now().UTC()
	var out UpdateRingRecord
	err := s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		var found string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id = $1`, rec.ClientID).Scan(&found); err != nil {
			return err
		}
		if rec.ID == "" {
			id, err := newUUIDv4()
			if err != nil {
				return err
			}
			rec.ID = id
		}
		rec.CreatedAt = now
		rec.UpdatedAt = now
		var siteArg any
		if isUUIDLiteral(rec.SiteID) {
			siteArg = rec.SiteID
		}
		row := tx.QueryRow(ctx, `
			INSERT INTO client_update_rings (id, tenant_id, name, description, order_index, site_id, tags, device_ids, created_at, updated_at)
			VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6::uuid, $7, $8, $9, $10)
			RETURNING `+updateRingCols,
			rec.ID, rec.ClientID, clip(strings.TrimSpace(rec.Name), 64), clip(strings.TrimSpace(rec.Description), 512),
			rec.OrderIndex, siteArg, rec.Tags, rec.DeviceIDs, rec.CreatedAt, rec.UpdatedAt)
		var scanErr error
		out, scanErr = scanUpdateRing(row)
		return scanErr
	})
	return out, err
}

func (s *PgStore) UpdateUpdateRing(ctx context.Context, rec UpdateRingRecord) (UpdateRingRecord, error) {
	if !isUUIDLiteral(rec.ClientID) || !isUUIDLiteral(rec.ID) {
		return UpdateRingRecord{}, ErrNotFound
	}
	if strings.TrimSpace(rec.Name) == "" {
		return UpdateRingRecord{}, fmt.Errorf("name is required")
	}
	now := s.now().UTC()
	var out UpdateRingRecord
	err := s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		var siteArg any
		if isUUIDLiteral(rec.SiteID) {
			siteArg = rec.SiteID
		}
		row := tx.QueryRow(ctx, `
			UPDATE client_update_rings
			SET name = $3, description = $4, order_index = $5, site_id = $6::uuid, tags = $7, device_ids = $8, updated_at = $9
			WHERE tenant_id = $1::uuid AND id = $2::uuid
			RETURNING `+updateRingCols,
			rec.ClientID, rec.ID, clip(strings.TrimSpace(rec.Name), 64), clip(strings.TrimSpace(rec.Description), 512),
			rec.OrderIndex, siteArg, rec.Tags, rec.DeviceIDs, now)
		var scanErr error
		out, scanErr = scanUpdateRing(row)
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return UpdateRingRecord{}, ErrNotFound
	}
	return out, err
}

func (s *PgStore) DeleteUpdateRing(ctx context.Context, clientID, ringID string) error {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(ringID) {
		return ErrNotFound
	}
	deleted := false
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		// Check if any maintenance windows reference this ring
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM client_maintenance_windows WHERE tenant_id = $1::uuid AND ring_id = $2::uuid`, clientID, ringID).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return fmt.Errorf("ring is referenced by %d maintenance window(s)", count)
		}
		tag, err := tx.Exec(ctx, `DELETE FROM client_update_rings WHERE tenant_id = $1::uuid AND id = $2::uuid`, clientID, ringID)
		if err != nil {
			return err
		}
		deleted = tag.RowsAffected() == 1
		return nil
	})
	if err != nil {
		return err
	}
	if !deleted {
		return ErrNotFound
	}
	return nil
}

const maintenanceWindowCols = `id::text, tenant_id::text, name, description, schedule_type, weekly_days, to_char(window_start_utc, 'HH24:MI'), to_char(window_end_utc, 'HH24:MI'), COALESCE(cron_expression, ''), reboot_policy, reboot_notice_minutes, reboot_force_after_minutes, deadline_days, COALESCE(ring_id::text,''), enabled, created_at, updated_at`

func scanMaintenanceWindow(row pgx.Row) (MaintenanceWindowRecord, error) {
	var r MaintenanceWindowRecord
	err := row.Scan(&r.ID, &r.ClientID, &r.Name, &r.Description, &r.ScheduleType, &r.WeeklyDays, &r.WindowStartUTC, &r.WindowEndUTC, &r.CronExpression, &r.RebootPolicy, &r.RebootNoticeMinutes, &r.RebootForceAfterMinutes, &r.DeadlineDays, &r.RingID, &r.Enabled, &r.CreatedAt, &r.UpdatedAt)
	return r, err
}

func (s *PgStore) ListMaintenanceWindows(ctx context.Context, clientID string) ([]MaintenanceWindowRecord, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	out := []MaintenanceWindowRecord{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+maintenanceWindowCols+` FROM client_maintenance_windows WHERE tenant_id = $1 ORDER BY name`, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanMaintenanceWindow(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) CreateMaintenanceWindow(ctx context.Context, rec MaintenanceWindowRecord) (MaintenanceWindowRecord, error) {
	if !isUUIDLiteral(rec.ClientID) {
		return MaintenanceWindowRecord{}, ErrNotFound
	}
	if strings.TrimSpace(rec.Name) == "" {
		return MaintenanceWindowRecord{}, fmt.Errorf("name is required")
	}
	if rec.ScheduleType != "weekly" && rec.ScheduleType != "cron" {
		return MaintenanceWindowRecord{}, fmt.Errorf("schedule_type must be weekly or cron")
	}
	if rec.RebootPolicy != "never" && rec.RebootPolicy != "if_required" && rec.RebootPolicy != "always" {
		return MaintenanceWindowRecord{}, fmt.Errorf("reboot_policy must be never, if_required, or always")
	}
	if rec.RebootNoticeMinutes < 0 || rec.RebootNoticeMinutes > 1440 {
		return MaintenanceWindowRecord{}, fmt.Errorf("reboot_notice_minutes must be between 0 and 1440")
	}
	if rec.RebootForceAfterMinutes < 0 || rec.RebootForceAfterMinutes > 10080 {
		return MaintenanceWindowRecord{}, fmt.Errorf("reboot_force_after_minutes must be between 0 and 10080")
	}
	if rec.DeadlineDays < 0 || rec.DeadlineDays > 365 {
		return MaintenanceWindowRecord{}, fmt.Errorf("deadline_days must be between 0 and 365")
	}
	now := s.now().UTC()
	var out MaintenanceWindowRecord
	err := s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		var found string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id = $1`, rec.ClientID).Scan(&found); err != nil {
			return err
		}
		if rec.ID == "" {
			id, err := newUUIDv4()
			if err != nil {
				return err
			}
			rec.ID = id
		}
		rec.CreatedAt = now
		rec.UpdatedAt = now
		var ringArg any
		if isUUIDLiteral(rec.RingID) {
			ringArg = rec.RingID
		}
		startTime := rec.WindowStartUTC
		if startTime == "" {
			startTime = "02:00"
		}
		endTime := rec.WindowEndUTC
		if endTime == "" {
			endTime = "06:00"
		}
		row := tx.QueryRow(ctx, `
			INSERT INTO client_maintenance_windows (id, tenant_id, name, description, schedule_type, weekly_days, window_start_utc, window_end_utc, cron_expression, reboot_policy, reboot_notice_minutes, reboot_force_after_minutes, deadline_days, ring_id, enabled, created_at, updated_at)
			VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7::time, $8::time, $9, $10, $11, $12, $13, $14::uuid, $15, $16, $17)
			RETURNING `+maintenanceWindowCols,
			rec.ID, rec.ClientID, clip(strings.TrimSpace(rec.Name), 64), clip(strings.TrimSpace(rec.Description), 512),
			rec.ScheduleType, rec.WeeklyDays, startTime, endTime, rec.CronExpression,
			rec.RebootPolicy, rec.RebootNoticeMinutes, rec.RebootForceAfterMinutes, rec.DeadlineDays,
			ringArg, rec.Enabled, rec.CreatedAt, rec.UpdatedAt)
		var scanErr error
		out, scanErr = scanMaintenanceWindow(row)
		return scanErr
	})
	return out, err
}

func (s *PgStore) UpdateMaintenanceWindow(ctx context.Context, rec MaintenanceWindowRecord) (MaintenanceWindowRecord, error) {
	if !isUUIDLiteral(rec.ClientID) || !isUUIDLiteral(rec.ID) {
		return MaintenanceWindowRecord{}, ErrNotFound
	}
	if strings.TrimSpace(rec.Name) == "" {
		return MaintenanceWindowRecord{}, fmt.Errorf("name is required")
	}
	if rec.ScheduleType != "weekly" && rec.ScheduleType != "cron" {
		return MaintenanceWindowRecord{}, fmt.Errorf("schedule_type must be weekly or cron")
	}
	if rec.RebootPolicy != "never" && rec.RebootPolicy != "if_required" && rec.RebootPolicy != "always" {
		return MaintenanceWindowRecord{}, fmt.Errorf("reboot_policy must be never, if_required, or always")
	}
	if rec.RebootNoticeMinutes < 0 || rec.RebootNoticeMinutes > 1440 {
		return MaintenanceWindowRecord{}, fmt.Errorf("reboot_notice_minutes must be between 0 and 1440")
	}
	if rec.RebootForceAfterMinutes < 0 || rec.RebootForceAfterMinutes > 10080 {
		return MaintenanceWindowRecord{}, fmt.Errorf("reboot_force_after_minutes must be between 0 and 10080")
	}
	if rec.DeadlineDays < 0 || rec.DeadlineDays > 365 {
		return MaintenanceWindowRecord{}, fmt.Errorf("deadline_days must be between 0 and 365")
	}
	now := s.now().UTC()
	var out MaintenanceWindowRecord
	err := s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		var ringArg any
		if isUUIDLiteral(rec.RingID) {
			ringArg = rec.RingID
		}
		startTime := rec.WindowStartUTC
		if startTime == "" {
			startTime = "02:00"
		}
		endTime := rec.WindowEndUTC
		if endTime == "" {
			endTime = "06:00"
		}
		row := tx.QueryRow(ctx, `
			UPDATE client_maintenance_windows
			SET name = $3, description = $4, schedule_type = $5, weekly_days = $6, window_start_utc = $7::time, window_end_utc = $8::time,
			    cron_expression = $9, reboot_policy = $10, reboot_notice_minutes = $11, reboot_force_after_minutes = $12,
			    deadline_days = $13, ring_id = $14::uuid, enabled = $15, updated_at = $16
			WHERE tenant_id = $1::uuid AND id = $2::uuid
			RETURNING `+maintenanceWindowCols,
			rec.ClientID, rec.ID, clip(strings.TrimSpace(rec.Name), 64), clip(strings.TrimSpace(rec.Description), 512),
			rec.ScheduleType, rec.WeeklyDays, startTime, endTime, rec.CronExpression,
			rec.RebootPolicy, rec.RebootNoticeMinutes, rec.RebootForceAfterMinutes, rec.DeadlineDays,
			ringArg, rec.Enabled, now)
		var scanErr error
		out, scanErr = scanMaintenanceWindow(row)
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return MaintenanceWindowRecord{}, ErrNotFound
	}
	return out, err
}

func (s *PgStore) DeleteMaintenanceWindow(ctx context.Context, clientID, windowID string) error {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(windowID) {
		return ErrNotFound
	}
	deleted := false
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM client_maintenance_windows WHERE tenant_id = $1::uuid AND id = $2::uuid`, clientID, windowID)
		if err != nil {
			return err
		}
		deleted = tag.RowsAffected() == 1
		return nil
	})
	if err != nil {
		return err
	}
	if !deleted {
		return ErrNotFound
	}
	return nil
}

const deviceUpdateStatusCols = `id::text, tenant_id::text, device_id::text, kb, title, severity, status, COALESCE(ring_id::text,''), COALESCE(window_id::text,''), scheduled_at, started_at, completed_at, reboot_requested_at, reboot_completed_at, COALESCE(error_detail, ''), COALESCE(result_detail, ''), last_reported_at, created_at, updated_at`

func scanDeviceUpdateStatus(row pgx.Row) (DeviceUpdateStatusRecord, error) {
	var r DeviceUpdateStatusRecord
	var scheduledAt, startedAt, completedAt, rebootRequestedAt, rebootCompletedAt sqlNullTime
	err := row.Scan(&r.ID, &r.ClientID, &r.DeviceID, &r.KB, &r.Title, &r.Severity, &r.Status, &r.RingID, &r.WindowID,
		&scheduledAt, &startedAt, &completedAt, &rebootRequestedAt, &rebootCompletedAt,
		&r.ErrorDetail, &r.ResultDetail, &r.LastReportedAt, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return r, err
	}
	if scheduledAt.Valid {
		t := scheduledAt.Time
		r.ScheduledAt = &t
	}
	if startedAt.Valid {
		t := startedAt.Time
		r.StartedAt = &t
	}
	if completedAt.Valid {
		t := completedAt.Time
		r.CompletedAt = &t
	}
	if rebootRequestedAt.Valid {
		t := rebootRequestedAt.Time
		r.RebootRequestedAt = &t
	}
	if rebootCompletedAt.Valid {
		t := rebootCompletedAt.Time
		r.RebootCompletedAt = &t
	}
	return r, err
}

func (s *PgStore) ListDeviceUpdateStatus(ctx context.Context, clientID string, filter DeviceUpdateStatusFilter) ([]DeviceUpdateStatusRecord, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	out := []DeviceUpdateStatusRecord{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var query strings.Builder
		query.WriteString(`SELECT ` + deviceUpdateStatusCols + ` FROM device_update_status WHERE tenant_id = $1`)
		args := []any{clientID}
		argIdx := 2
		if filter.DeviceID != "" {
			if !isUUIDLiteral(filter.DeviceID) {
				return ErrNotFound
			}
			query.WriteString(" AND device_id = $")
			query.WriteString(strconv.Itoa(argIdx))
			args = append(args, filter.DeviceID)
			argIdx++
		}
		if filter.KB != "" {
			query.WriteString(" AND kb = $")
			query.WriteString(strconv.Itoa(argIdx))
			args = append(args, filter.KB)
			argIdx++
		}
		if filter.Status != "" {
			query.WriteString(" AND status = $")
			query.WriteString(strconv.Itoa(argIdx))
			args = append(args, filter.Status)
			argIdx++
		}
		if filter.RingID != "" {
			if !isUUIDLiteral(filter.RingID) {
				return ErrNotFound
			}
			query.WriteString(" AND ring_id = $")
			query.WriteString(strconv.Itoa(argIdx))
			args = append(args, filter.RingID)
			argIdx++
		}
		query.WriteString(` ORDER BY kb, device_id`)
		if filter.Limit > 0 {
			query.WriteString(" LIMIT $")
			query.WriteString(strconv.Itoa(argIdx))
			args = append(args, filter.Limit)
			argIdx++
		}
		if filter.Offset > 0 {
			query.WriteString(" OFFSET $")
			query.WriteString(strconv.Itoa(argIdx))
			args = append(args, filter.Offset)
		}
		rows, err := tx.Query(ctx, query.String(), args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanDeviceUpdateStatus(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) UpdateDeviceUpdateStatus(ctx context.Context, rec DeviceUpdateStatusRecord) (DeviceUpdateStatusRecord, error) {
	if !isUUIDLiteral(rec.ClientID) || !isUUIDLiteral(rec.DeviceID) {
		return DeviceUpdateStatusRecord{}, ErrNotFound
	}
	if len(rec.KB) < 1 || len(rec.KB) > 32 {
		return DeviceUpdateStatusRecord{}, fmt.Errorf("kb length must be 1..32")
	}
	validStatus := map[string]bool{
		"pending_approval": true, "approved": true, "declined": true, "scheduled": true,
		"downloading": true, "installing": true, "installed": true, "failed": true,
		"reboot_pending": true, "rebooting": true,
	}
	if !validStatus[rec.Status] {
		return DeviceUpdateStatusRecord{}, fmt.Errorf("invalid status")
	}
	now := s.now().UTC()
	var out DeviceUpdateStatusRecord
	err := s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		// Verify device exists
		var found string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM devices WHERE tenant_id = $1 AND id = $2`, rec.ClientID, rec.DeviceID).Scan(&found); err != nil {
			return err
		}
		if rec.ID == "" {
			id, err := newUUIDv4()
			if err != nil {
				return err
			}
			rec.ID = id
			rec.CreatedAt = now
		}
		rec.UpdatedAt = now
		rec.LastReportedAt = now
		var ringArg, windowArg any
		if isUUIDLiteral(rec.RingID) {
			ringArg = rec.RingID
		}
		if isUUIDLiteral(rec.WindowID) {
			windowArg = rec.WindowID
		}
		row := tx.QueryRow(ctx, `
			INSERT INTO device_update_status (id, tenant_id, device_id, kb, title, severity, status, ring_id, window_id, scheduled_at, started_at, completed_at, reboot_requested_at, reboot_completed_at, error_detail, result_detail, last_reported_at, created_at, updated_at)
			VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, $8::uuid, $9::uuid, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
			ON CONFLICT (tenant_id, device_id, kb) DO UPDATE SET
				title = EXCLUDED.title,
				severity = EXCLUDED.severity,
				status = EXCLUDED.status,
				ring_id = EXCLUDED.ring_id,
				window_id = EXCLUDED.window_id,
				scheduled_at = EXCLUDED.scheduled_at,
				started_at = EXCLUDED.started_at,
				completed_at = EXCLUDED.completed_at,
				reboot_requested_at = EXCLUDED.reboot_requested_at,
				reboot_completed_at = EXCLUDED.reboot_completed_at,
				error_detail = EXCLUDED.error_detail,
				result_detail = EXCLUDED.result_detail,
				last_reported_at = EXCLUDED.last_reported_at,
				updated_at = EXCLUDED.updated_at
			RETURNING `+deviceUpdateStatusCols,
			rec.ID, rec.ClientID, rec.DeviceID, rec.KB, clip(rec.Title, 256), rec.Severity, rec.Status,
			ringArg, windowArg, rec.ScheduledAt, rec.StartedAt, rec.CompletedAt,
			rec.RebootRequestedAt, rec.RebootCompletedAt, rec.ErrorDetail, rec.ResultDetail,
			rec.LastReportedAt, rec.CreatedAt, rec.UpdatedAt)
		var scanErr error
		out, scanErr = scanDeviceUpdateStatus(row)
		return scanErr
	})
	return out, err
}

const deviceRingAssignmentCols = `device_id::text, tenant_id::text, COALESCE(ring_id::text,''), assigned_at, COALESCE(assigned_by::text,'')`

func scanDeviceRingAssignment(row pgx.Row) (DeviceRingAssignmentRecord, error) {
	var r DeviceRingAssignmentRecord
	err := row.Scan(&r.DeviceID, &r.ClientID, &r.RingID, &r.AssignedAt, &r.AssignedBy)
	return r, err
}

func (s *PgStore) GetDeviceRingAssignment(ctx context.Context, clientID, deviceID string) (DeviceRingAssignmentRecord, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(deviceID) {
		return DeviceRingAssignmentRecord{}, ErrNotFound
	}
	var out DeviceRingAssignmentRecord
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var err error
		out, err = scanDeviceRingAssignment(tx.QueryRow(ctx, `SELECT `+deviceRingAssignmentCols+` FROM device_ring_assignments WHERE tenant_id = $1 AND device_id = $2`, clientID, deviceID))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return DeviceRingAssignmentRecord{}, ErrNotFound
	}
	return out, err
}

func (s *PgStore) SetDeviceRingAssignment(ctx context.Context, rec DeviceRingAssignmentRecord) (DeviceRingAssignmentRecord, error) {
	if !isUUIDLiteral(rec.ClientID) || !isUUIDLiteral(rec.DeviceID) {
		return DeviceRingAssignmentRecord{}, ErrNotFound
	}
	now := s.now().UTC()
	var out DeviceRingAssignmentRecord
	err := s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		// Verify device exists
		var found string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM devices WHERE tenant_id = $1 AND id = $2 AND status <> 'revoked'`, rec.ClientID, rec.DeviceID).Scan(&found); err != nil {
			return err
		}
		var ringArg, assignedByArg any
		if isUUIDLiteral(rec.RingID) {
			ringArg = rec.RingID
		}
		if isUUIDLiteral(rec.AssignedBy) {
			assignedByArg = rec.AssignedBy
		}
		if rec.AssignedAt.IsZero() {
			rec.AssignedAt = now
		}
		row := tx.QueryRow(ctx, `
			INSERT INTO device_ring_assignments (device_id, tenant_id, ring_id, assigned_at, assigned_by)
			VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5::uuid)
			ON CONFLICT (device_id) DO UPDATE SET ring_id = EXCLUDED.ring_id, assigned_at = EXCLUDED.assigned_at, assigned_by = EXCLUDED.assigned_by
			RETURNING `+deviceRingAssignmentCols,
			rec.DeviceID, rec.ClientID, ringArg, rec.AssignedAt, assignedByArg)
		var scanErr error
		out, scanErr = scanDeviceRingAssignment(row)
		return scanErr
	})
	return out, err
}

func (s *PgStore) ListDeviceRingAssignments(ctx context.Context, clientID string) ([]DeviceRingAssignmentRecord, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	out := []DeviceRingAssignmentRecord{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+deviceRingAssignmentCols+` FROM device_ring_assignments WHERE tenant_id = $1 ORDER BY device_id`, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanDeviceRingAssignment(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) RecalculateDeviceRingAssignments(ctx context.Context, clientID string) (int, error) {
	if !isUUIDLiteral(clientID) {
		return 0, ErrNotFound
	}
	updated := 0
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		// Get all rings for this client ordered by order_index
		rows, err := tx.Query(ctx, `SELECT id::text, order_index, site_id, tags, device_ids FROM client_update_rings WHERE tenant_id = $1 ORDER BY order_index`, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		type ringDef struct {
			ID        string
			OrderIdx  int
			SiteID    *string
			Tags      []string
			DeviceIDs []string
		}
		var rings []ringDef
		for rows.Next() {
			var r ringDef
			var siteID *string
			if err := rows.Scan(&r.ID, &r.OrderIdx, &siteID, &r.Tags, &r.DeviceIDs); err != nil {
				return err
			}
			r.SiteID = siteID
			rings = append(rings, r)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		// Get all active devices for this client
		devRows, err := tx.Query(ctx, `SELECT id::text, site_id, tags FROM devices WHERE tenant_id = $1 AND status <> 'revoked'`, clientID)
		if err != nil {
			return err
		}
		defer devRows.Close()

		now := s.now().UTC()
		for devRows.Next() {
			var deviceID string
			var siteID *string
			var tags []string
			if err := devRows.Scan(&deviceID, &siteID, &tags); err != nil {
				return err
			}

			// Find first matching ring
			var matchedRingID *string
			for _, r := range rings {
				match := true
				if r.SiteID != nil && (siteID == nil || *siteID != *r.SiteID) {
					match = false
				}
				if match && len(r.Tags) > 0 {
					hasTag := false
					for _, rt := range r.Tags {
						for _, dt := range tags {
							if rt == dt {
								hasTag = true
								break
							}
						}
						if hasTag {
							break
						}
					}
					if !hasTag {
						match = false
					}
				}
				if match && len(r.DeviceIDs) > 0 {
					found := false
					for _, did := range r.DeviceIDs {
						if did == deviceID {
							found = true
							break
						}
					}
					if !found {
						match = false
					}
				}
				if match {
					matchedRingID = &r.ID
					break
				}
			}

			// Update assignment
			var ringArg any
			if matchedRingID != nil {
				ringArg = *matchedRingID
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO device_ring_assignments (device_id, tenant_id, ring_id, assigned_at)
				VALUES ($1::uuid, $2::uuid, $3::uuid, $4)
				ON CONFLICT (device_id) DO UPDATE SET ring_id = EXCLUDED.ring_id, assigned_at = EXCLUDED.assigned_at`,
				deviceID, clientID, ringArg, now); err != nil {
				return err
			}
			updated++
		}
		return devRows.Err()
	})
	return updated, err
}

// --- Software catalogue (PgStore) ---

func (s *PgStore) ListSoftwareCatalogue(ctx context.Context, tenantID string) ([]SoftwareCatalogueEntry, error) {
	var out []SoftwareCatalogueEntry
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, tenant_id::text, package_id, source, version, installer_sha256, display_name, publisher, description, is_enabled, COALESCE(created_by::text,''), created_at, updated_at FROM software_catalogue WHERE tenant_id = $1 ORDER BY display_name`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e SoftwareCatalogueEntry
			if err := rows.Scan(&e.ID, &e.TenantID, &e.PackageID, &e.Source, &e.Version, &e.InstallerSHA256, &e.DisplayName, &e.Publisher, &e.Description, &e.IsEnabled, &e.CreatedBy, &e.CreatedAt, &e.UpdatedAt); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) GetSoftwareCatalogueEntry(ctx context.Context, entryID string) (SoftwareCatalogueEntry, error) {
	var e SoftwareCatalogueEntry
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id::text, tenant_id::text, package_id, source, version, installer_sha256, display_name, publisher, description, is_enabled, COALESCE(created_by::text,''), created_at, updated_at FROM software_catalogue WHERE id = $1 AND tenant_id = ANY(ruru_tenants())`, entryID).
			Scan(&e.ID, &e.TenantID, &e.PackageID, &e.Source, &e.Version, &e.InstallerSHA256, &e.DisplayName, &e.Publisher, &e.Description, &e.IsEnabled, &e.CreatedBy, &e.CreatedAt, &e.UpdatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return SoftwareCatalogueEntry{}, ErrNotFound
	}
	return e, err
}

func (s *PgStore) CreateSoftwareCatalogueEntry(ctx context.Context, entry SoftwareCatalogueEntry, createdBy string) (SoftwareCatalogueEntry, error) {
	if entry.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return SoftwareCatalogueEntry{}, err
		}
		entry.ID = id
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = s.now().UTC()
	}
	entry.UpdatedAt = entry.CreatedAt
	var cbPtr *string
	if isUUIDLiteral(strings.TrimSpace(createdBy)) {
		v := strings.TrimSpace(createdBy)
		cbPtr = &v
	}
	err := s.in(ctx, entry.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO software_catalogue (id, tenant_id, package_id, source, version, installer_sha256, display_name, publisher, description, is_enabled, created_by, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
			entry.ID, entry.TenantID, entry.PackageID, entry.Source, entry.Version, entry.InstallerSHA256, entry.DisplayName, entry.Publisher, entry.Description, entry.IsEnabled, cbPtr, entry.CreatedAt.UTC(), entry.UpdatedAt.UTC())
		return mapFK(err)
	})
	return entry, err
}

func (s *PgStore) UpdateSoftwareCatalogueEntry(ctx context.Context, entry SoftwareCatalogueEntry, updatedBy string) (SoftwareCatalogueEntry, error) {
	entry.UpdatedAt = s.now().UTC()
	err := s.in(ctx, entry.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE software_catalogue SET package_id = $3, source = $4, version = $5, installer_sha256 = $6, display_name = $7, publisher = $8, description = $9, is_enabled = $10, updated_at = $11 WHERE tenant_id = $1 AND id = $2`,
			entry.TenantID, entry.ID, entry.PackageID, entry.Source, entry.Version, entry.InstallerSHA256, entry.DisplayName, entry.Publisher, entry.Description, entry.IsEnabled, entry.UpdatedAt.UTC())
		return err
	})
	return entry, err
}

func (s *PgStore) DeleteSoftwareCatalogueEntry(ctx context.Context, entryID string) error {
	return s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM software_catalogue WHERE id = $1`, entryID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (s *PgStore) ListClientSoftwareCatalogue(ctx context.Context, clientID string) ([]ClientSoftwareCatalogueEntry, error) {
	var out []ClientSoftwareCatalogueEntry
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT csc.id::text, csc.tenant_id::text, csc.client_id::text, csc.catalogue_id::text, COALESCE(csc.allowed_by::text,''), csc.allowed_at FROM client_software_catalogue csc WHERE csc.tenant_id = $1 AND csc.client_id = $1 ORDER BY csc.allowed_at DESC`, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e ClientSoftwareCatalogueEntry
			if err := rows.Scan(&e.ID, &e.TenantID, &e.ClientID, &e.CatalogueID, &e.AllowedBy, &e.AllowedAt); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) AddClientSoftwareCatalogueEntry(ctx context.Context, clientID, catalogueID, allowedBy string) (ClientSoftwareCatalogueEntry, error) {
	var out ClientSoftwareCatalogueEntry
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(catalogueID) {
		return ClientSoftwareCatalogueEntry{}, ErrNotFound
	}
	now := s.now().UTC()
	var abPtr *string
	if isUUIDLiteral(strings.TrimSpace(allowedBy)) {
		v := strings.TrimSpace(allowedBy)
		abPtr = &v
	}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		// Verify catalogue entry exists and belongs to this tenant
		var catTenantID string
		if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM software_catalogue WHERE id = $1`, catalogueID).Scan(&catTenantID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if catTenantID != clientID {
			return ErrNotFound
		}
		row := tx.QueryRow(ctx, `INSERT INTO client_software_catalogue (id, tenant_id, client_id, catalogue_id, allowed_by, allowed_at)
			VALUES (gen_random_uuid(), $1, $1, $2, $3, $4)
			ON CONFLICT (client_id, catalogue_id) DO UPDATE SET allowed_by = EXCLUDED.allowed_by, allowed_at = EXCLUDED.allowed_at
			RETURNING id::text, tenant_id::text, client_id::text, catalogue_id::text, COALESCE(allowed_by::text,''), allowed_at`,
			clientID, catalogueID, abPtr, now)
		var e ClientSoftwareCatalogueEntry
		if err := row.Scan(&e.ID, &e.TenantID, &e.ClientID, &e.CatalogueID, &e.AllowedBy, &e.AllowedAt); err != nil {
			return err
		}
		out = e
		return nil
	})
	return out, err
}

func (s *PgStore) RemoveClientSoftwareCatalogueEntry(ctx context.Context, clientID, entryID string) error {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(entryID) {
		return ErrNotFound
	}
	return s.in(ctx, clientID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM client_software_catalogue WHERE tenant_id = $1 AND id = $2`, clientID, entryID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (s *PgStore) RecordSoftwareCommandResult(ctx context.Context, res SoftwareCommandResult) error {
	if res.StartedAt.IsZero() {
		res.StartedAt = s.now().UTC()
	}
	return s.in(ctx, res.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO software_command_results (command_id, tenant_id, device_id, package_id, source, version, operation, exit_code, stdout, stderr, started_at, completed_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
			ON CONFLICT (command_id, device_id) DO UPDATE SET exit_code = EXCLUDED.exit_code, stdout = EXCLUDED.stdout, stderr = EXCLUDED.stderr, completed_at = EXCLUDED.completed_at`,
			res.CommandID, res.TenantID, res.DeviceID, res.PackageID, res.Source, res.Version, res.Operation, res.ExitCode, clip(res.Stdout, 8192), clip(res.Stderr, 8192), res.StartedAt.UTC(), res.CompletedAt.UTC())
		return err
	})
}

func (s *PgStore) ListSoftwareCommandResults(ctx context.Context, clientID, deviceID string, limit int) ([]SoftwareCommandResult, error) {
	if limit <= 0 {
		limit = 50
	}
	var out []SoftwareCommandResult
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT command_id::text, tenant_id::text, device_id::text, package_id, source, version, operation, exit_code, COALESCE(stdout,''), COALESCE(stderr,''), started_at, COALESCE(completed_at, 'infinity'::timestamptz) FROM software_command_results WHERE tenant_id = $1 AND device_id = $2 ORDER BY started_at DESC LIMIT $3`, clientID, deviceID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r SoftwareCommandResult
			var completedAt time.Time
			if err := rows.Scan(&r.CommandID, &r.TenantID, &r.DeviceID, &r.PackageID, &r.Source, &r.Version, &r.Operation, &r.ExitCode, &r.Stdout, &r.Stderr, &r.StartedAt, &completedAt); err != nil {
				return err
			}
			if !completedAt.Equal(time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)) && !completedAt.IsZero() {
				r.CompletedAt = completedAt
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// Reports (PgStore)

const reportTemplateColsPg = `id::text, tenant_id::text, name, type, config, enabled, COALESCE(created_by::text,''), created_at, updated_at`

func scanReportTemplatePg(row pgx.Row) (ReportTemplate, error) {
	var t ReportTemplate
	var config []byte
	err := row.Scan(&t.ID, &t.ClientID, &t.Name, &t.Type, &config, &t.Enabled, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return t, err
	}
	t.Config = config
	return t, nil
}

func (s *PgStore) ListReportTemplates(ctx context.Context, clientID string) ([]ReportTemplate, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	var out []ReportTemplate
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+reportTemplateColsPg+` FROM report_templates WHERE tenant_id = $1 ORDER BY created_at DESC`, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			t, err := scanReportTemplatePg(rows)
			if err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) CreateReportTemplate(ctx context.Context, t ReportTemplate) (ReportTemplate, error) {
	if !isUUIDLiteral(t.ClientID) {
		return ReportTemplate{}, ErrNotFound
	}
	if t.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return ReportTemplate{}, err
		}
		t.ID = id
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = s.now().UTC()
	}
	t.UpdatedAt = t.CreatedAt
	config := t.Config
	if config == nil {
		config = []byte("{}")
	}
	err := s.in(ctx, t.ClientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO report_templates (id, tenant_id, name, type, config, enabled, created_by, created_at, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			t.ID, t.ClientID, clip(t.Name, 128), t.Type, config, t.Enabled, nullableUUID(t.CreatedBy), t.CreatedAt.UTC(), t.UpdatedAt.UTC())
		return err
	})
	return t, err
}

const generatedReportColsPg = `id::text, tenant_id::text, COALESCE(template_id::text,''), report_type, status, format, file_size_bytes, COALESCE(generated_by::text,''), generated_at, completed_at, error_detail, period_start, period_end`

func scanGeneratedReportPg(row pgx.Row) (GeneratedReport, error) {
	var r GeneratedReport
	var templateID, genBy, errDetail sqlNullString
	var completedAt, periodStart, periodEnd sqlNullTime
	err := row.Scan(&r.ID, &r.ClientID, &templateID, &r.ReportType, &r.Status, &r.Format, &r.FileSizeBytes, &genBy, &r.GeneratedAt, &completedAt, &errDetail, &periodStart, &periodEnd)
	if err != nil {
		return r, err
	}
	r.TemplateID = templateID.String
	r.GeneratedBy = genBy.String
	r.ErrorDetail = errDetail.String
	if completedAt.Valid {
		r.CompletedAt = &completedAt.Time
	}
	if periodStart.Valid {
		r.PeriodStart = &periodStart.Time
	}
	if periodEnd.Valid {
		r.PeriodEnd = &periodEnd.Time
	}
	return r, nil
}

func (s *PgStore) CreateGeneratedReport(ctx context.Context, r GeneratedReport) (GeneratedReport, error) {
	if !isUUIDLiteral(r.ClientID) {
		return GeneratedReport{}, ErrNotFound
	}
	if r.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return GeneratedReport{}, err
		}
		r.ID = id
	}
	if r.GeneratedAt.IsZero() {
		r.GeneratedAt = s.now().UTC()
	}
	var tmplID, genBy any
	if isUUIDLiteral(r.TemplateID) {
		tmplID = r.TemplateID
	}
	if isUUIDLiteral(r.GeneratedBy) {
		genBy = r.GeneratedBy
	}
	err := s.in(ctx, r.ClientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO generated_reports (id, tenant_id, template_id, report_type, status, format, file_size_bytes, generated_by, generated_at, completed_at, error_detail, period_start, period_end)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
			r.ID, r.ClientID, tmplID, r.ReportType, r.Status, r.Format, r.FileSizeBytes, genBy, r.GeneratedAt.UTC(),
			nullableTime(r.CompletedAt), nullableString(r.ErrorDetail), nullableTime(r.PeriodStart), nullableTime(r.PeriodEnd))
		return err
	})
	return r, err
}

func (s *PgStore) UpdateGeneratedReport(ctx context.Context, r GeneratedReport) (GeneratedReport, error) {
	if !isUUIDLiteral(r.ClientID) || !isUUIDLiteral(r.ID) {
		return GeneratedReport{}, ErrNotFound
	}
	var tmplID, genBy any
	if isUUIDLiteral(r.TemplateID) {
		tmplID = r.TemplateID
	}
	if isUUIDLiteral(r.GeneratedBy) {
		genBy = r.GeneratedBy
	}
	err := s.in(ctx, r.ClientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE generated_reports SET template_id=$3, report_type=$4, status=$5, format=$6, file_size_bytes=$7, generated_by=$8, completed_at=$9, error_detail=$10, period_start=$11, period_end=$12
			WHERE tenant_id=$1 AND id=$2`,
			r.ClientID, r.ID, tmplID, r.ReportType, r.Status, r.Format, r.FileSizeBytes, genBy,
			nullableTime(r.CompletedAt), nullableString(r.ErrorDetail), nullableTime(r.PeriodStart), nullableTime(r.PeriodEnd))
		return err
	})
	if err != nil {
		return GeneratedReport{}, err
	}
	return r, err
}

func (s *PgStore) ListGeneratedReports(ctx context.Context, clientID string, limit int) ([]GeneratedReport, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	if limit <= 0 {
		limit = 50
	}
	var out []GeneratedReport
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+generatedReportColsPg+` FROM generated_reports WHERE tenant_id = $1 ORDER BY generated_at DESC LIMIT $2`, clientID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanGeneratedReportPg(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

const usageExportColsPg = `id::text, tenant_id::text, period_year, period_month, protected_devices_peak, protected_devices_avg, edition_type, features_in_use, total_devices, computed_at`

func scanUsageExportPg(row pgx.Row) (UsageExport, error) {
	var u UsageExport
	var featuresJSON []byte
	err := row.Scan(&u.ID, &u.ClientID, &u.PeriodYear, &u.PeriodMonth, &u.ProtectedDevicesPeak, &u.ProtectedDevicesAvg, &u.EditionType, &featuresJSON, &u.TotalDevices, &u.ComputedAt)
	if err != nil {
		return u, err
	}
	if featuresJSON != nil {
		_ = json.Unmarshal(featuresJSON, &u.FeaturesInUse)
	}
	return u, nil
}

func (s *PgStore) ListUsageExports(ctx context.Context, clientID string, limit int) ([]UsageExport, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	if limit <= 0 {
		limit = 50
	}
	var out []UsageExport
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+usageExportColsPg+` FROM usage_exports WHERE tenant_id = $1 ORDER BY period_year DESC, period_month DESC LIMIT $2`, clientID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			u, err := scanUsageExportPg(rows)
			if err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) UpsertUsageExport(ctx context.Context, u UsageExport) (UsageExport, error) {
	if !isUUIDLiteral(u.ClientID) {
		return UsageExport{}, ErrNotFound
	}
	if u.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return UsageExport{}, err
		}
		u.ID = id
	}
	if u.ComputedAt.IsZero() {
		u.ComputedAt = s.now().UTC()
	}
	featuresJSON, _ := json.Marshal(u.FeaturesInUse)
	err := s.in(ctx, u.ClientID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO usage_exports (id, tenant_id, period_year, period_month, protected_devices_peak, protected_devices_avg, edition_type, features_in_use, total_devices, computed_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
			ON CONFLICT (tenant_id, period_year, period_month) DO UPDATE SET
				protected_devices_peak = EXCLUDED.protected_devices_peak,
				protected_devices_avg = EXCLUDED.protected_devices_avg,
				edition_type = EXCLUDED.edition_type,
				features_in_use = EXCLUDED.features_in_use,
				total_devices = EXCLUDED.total_devices,
				computed_at = EXCLUDED.computed_at
			RETURNING id::text`,
			u.ID, u.ClientID, u.PeriodYear, u.PeriodMonth, u.ProtectedDevicesPeak, u.ProtectedDevicesAvg, u.EditionType, featuresJSON, u.TotalDevices, u.ComputedAt.UTC(),
		).Scan(&u.ID)
	})
	return u, err
}

func (s *PgStore) GetUsageExportForPSA(ctx context.Context, clientID string, year, month int) (UsageExport, error) {
	if !isUUIDLiteral(clientID) {
		return UsageExport{}, ErrNotFound
	}
	var u UsageExport
	var featuresJSON []byte
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+usageExportColsPg+` FROM usage_exports WHERE tenant_id = $1 AND period_year = $2 AND period_month = $3`, clientID, year, month)
		return row.Scan(&u.ID, &u.ClientID, &u.PeriodYear, &u.PeriodMonth, &u.ProtectedDevicesPeak, &u.ProtectedDevicesAvg, &u.EditionType, &featuresJSON, &u.TotalDevices, &u.ComputedAt)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return UsageExport{}, ErrNotFound
		}
		return UsageExport{}, err
	}
	if featuresJSON != nil {
		_ = json.Unmarshal(featuresJSON, &u.FeaturesInUse)
	}
	return u, nil
}

// GetSMTPPassword retrieves the decrypted SMTP password for the installation.
// SMTP settings are installation-global (configured by the MSP owner), not per-tenant.
// This function uses installation scope intentionally and requires the caller to have
// MSP scope (which the background report delivery goroutine runs with).
func (s *PgStore) GetSMTPPassword(ctx context.Context) (string, error) {
	var encrypted []byte
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT password_ct FROM smtp_settings WHERE id = true`)
		return row.Scan(&encrypted)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if len(encrypted) == 0 {
		return "", nil
	}
	if s.Open == nil {
		return "", errors.New("no decryption key available")
	}
	plain, err := s.Open(encrypted)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func (s *PgStore) ListDetections(ctx context.Context, clientID string, periodStart, periodEnd time.Time) ([]DetectionReportItem, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	var out []DetectionReportItem
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT d.client_id::text, c.name, d.device_id::text, d.hostname, d.detected_at, d.threat_name, d.resource_path, d.action_taken, d.severity
			FROM detections d
			JOIN clients c ON c.id = d.client_id AND c.tenant_id = d.tenant_id
			WHERE d.tenant_id = $1 AND d.detected_at >= $2 AND d.detected_at <= $3
			ORDER BY d.detected_at DESC`, clientID, periodStart.UTC(), periodEnd.UTC())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d DetectionReportItem
			if err := rows.Scan(&d.ClientID, &d.ClientName, &d.DeviceID, &d.Hostname, &d.DetectedAt, &d.ThreatName, &d.ResourcePath, &d.ActionTaken, &d.Severity); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) ListPatches(ctx context.Context, clientID string) ([]PatchReportItem, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	var out []PatchReportItem
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT p.client_id::text, c.name, p.device_id::text, d.hostname, d.os_name, d.os_version, d.online,
			       p.kb, p.title, p.severity, p.published_at, p.age_days
			FROM patches p
			JOIN clients c ON c.id = p.client_id AND c.tenant_id = p.tenant_id
			JOIN devices d ON d.id = p.device_id AND d.tenant_id = p.tenant_id
			WHERE p.tenant_id = $1
			ORDER BY p.age_days DESC, p.severity DESC`, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p PatchReportItem
			if err := rows.Scan(&p.ClientID, &p.ClientName, &p.DeviceID, &p.Hostname, &p.OSName, &p.OSVersion, &p.Online,
				&p.KB, &p.Title, &p.Severity, &p.PublishedAt, &p.AgeDays); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) AuditRecoveryUse(ctx context.Context, tenantID, vaultHeaderID, userID string) error {
	return s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		var exists bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM vault_headers WHERE id = $1 AND user_id = $2 AND tenant_id = $3)`, vaultHeaderID, userID, tenantID).Scan(&exists)
		if err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		return nil
	})
}

func (s *PgStore) ListVaultHeaders(ctx context.Context, tenantID, userID string) ([]VaultHeader, error) {
	var headers []VaultHeader
	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT vh.id, vh.tenant_id, vh.user_id, vh.client_id, vh.device_key_id, vh.argon2_params,
			       vh.master_key_salt, vh.vek_nonce, vh.wrapped_vek, vh.recovery_wrapped_vek,
			       vh.wrapped_cvks, vh.sync_version, vh.created_at, vh.updated_at,
			       COALESCE(vi.item_count, 0) AS item_count
			FROM vault_headers vh
			LEFT JOIN (
				SELECT vault_header_id, COUNT(*) AS item_count
				FROM vault_items
				WHERE deleted_at IS NULL
				GROUP BY vault_header_id
			) vi ON vi.vault_header_id = vh.id
			WHERE vh.user_id = $1 AND vh.tenant_id = $2
			ORDER BY vh.created_at DESC
		`, userID, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h VaultHeader
			var clientID sqlNullString
			var recoveryWrappedVEK sqlNullString
			err := rows.Scan(
				&h.ID, &h.TenantID, &h.UserID, &clientID, &h.DeviceKeyID, &h.Argon2Params,
				&h.MasterKeySalt, &h.VEKNonce, &h.WrappedVEK, &recoveryWrappedVEK,
				&h.WrappedCVKs, &h.SyncVersion, &h.CreatedAt, &h.UpdatedAt, &h.ItemCount,
			)
			if err != nil {
				return err
			}
			if clientID.Valid {
				h.ClientID = clientID.String
			}
			if recoveryWrappedVEK.Valid {
				h.RecoveryWrappedVEK = []byte(recoveryWrappedVEK.String)
			}
			headers = append(headers, h)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return headers, nil
}

func (s *PgStore) ListVaultHeadersAll(ctx context.Context, userID string) ([]VaultHeader, error) {
	var headers []VaultHeader
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT vh.id, vh.tenant_id, vh.user_id, vh.client_id, vh.device_key_id, vh.argon2_params,
			       vh.master_key_salt, vh.vek_nonce, vh.wrapped_vek, vh.recovery_wrapped_vek,
			       vh.wrapped_cvks, vh.sync_version, vh.created_at, vh.updated_at,
			       COALESCE(vi.item_count, 0) AS item_count
			FROM vault_headers vh
			LEFT JOIN (
				SELECT vault_header_id, COUNT(*) AS item_count
				FROM vault_items
				WHERE deleted_at IS NULL
				GROUP BY vault_header_id
			) vi ON vi.vault_header_id = vh.id
			WHERE vh.user_id = $1
			ORDER BY vh.created_at DESC
		`, userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h VaultHeader
			var clientID sqlNullString
			var recoveryWrappedVEK sqlNullString
			err := rows.Scan(
				&h.ID, &h.TenantID, &h.UserID, &clientID, &h.DeviceKeyID, &h.Argon2Params,
				&h.MasterKeySalt, &h.VEKNonce, &h.WrappedVEK, &recoveryWrappedVEK,
				&h.WrappedCVKs, &h.SyncVersion, &h.CreatedAt, &h.UpdatedAt, &h.ItemCount,
			)
			if err != nil {
				return err
			}
			if clientID.Valid {
				h.ClientID = clientID.String
			}
			if recoveryWrappedVEK.Valid {
				h.RecoveryWrappedVEK = []byte(recoveryWrappedVEK.String)
			}
			headers = append(headers, h)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return headers, nil
}

func (s *PgStore) CreateVaultHeader(ctx context.Context, h VaultHeader) (VaultHeader, error) {
	err := s.DB.InTenants(ctx, []string{h.TenantID}, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO vault_headers (id, tenant_id, user_id, client_id, device_key_id, argon2_params,
			                           master_key_salt, vek_nonce, wrapped_vek, recovery_wrapped_vek,
			                           wrapped_cvks, sync_version, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		`, h.ID, h.TenantID, h.UserID, nullableString(h.ClientID), h.DeviceKeyID, h.Argon2Params,
			h.MasterKeySalt, h.VEKNonce, h.WrappedVEK, nullableBytes(h.RecoveryWrappedVEK),
			h.WrappedCVKs, h.SyncVersion, h.CreatedAt, h.UpdatedAt)
		return err
	})
	return h, err
}

func (s *PgStore) GetVaultHeader(ctx context.Context, tenantID, vaultHeaderID, userID string) (VaultHeader, error) {
	var h VaultHeader
	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		var clientID sqlNullString
		var recoveryWrappedVEK sqlNullString
		err := tx.QueryRow(ctx, `
			SELECT id, tenant_id, user_id, client_id, device_key_id, argon2_params,
			       master_key_salt, vek_nonce, wrapped_vek, recovery_wrapped_vek,
			       wrapped_cvks, sync_version, created_at, updated_at
			FROM vault_headers
			WHERE id = $1 AND user_id = $2 AND tenant_id = $3
		`, vaultHeaderID, userID, tenantID).Scan(
			&h.ID, &h.TenantID, &h.UserID, &clientID, &h.DeviceKeyID, &h.Argon2Params,
			&h.MasterKeySalt, &h.VEKNonce, &h.WrappedVEK, &recoveryWrappedVEK,
			&h.WrappedCVKs, &h.SyncVersion, &h.CreatedAt, &h.UpdatedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if clientID.Valid {
			h.ClientID = clientID.String
		}
		if recoveryWrappedVEK.Valid {
			h.RecoveryWrappedVEK = []byte(recoveryWrappedVEK.String)
		}
		return nil
	})
	return h, err
}

func (s *PgStore) GetVaultHeaderByID(ctx context.Context, userID, vaultHeaderID string) (VaultHeader, error) {
	var h VaultHeader
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		var clientID sqlNullString
		var recoveryWrappedVEK sqlNullString
		err := tx.QueryRow(ctx, `
			SELECT id, tenant_id, user_id, client_id, device_key_id, argon2_params,
			       master_key_salt, vek_nonce, wrapped_vek, recovery_wrapped_vek,
			       wrapped_cvks, sync_version, created_at, updated_at
			FROM vault_headers
			WHERE id = $1 AND user_id = $2
		`, vaultHeaderID, userID).Scan(
			&h.ID, &h.TenantID, &h.UserID, &clientID, &h.DeviceKeyID, &h.Argon2Params,
			&h.MasterKeySalt, &h.VEKNonce, &h.WrappedVEK, &recoveryWrappedVEK,
			&h.WrappedCVKs, &h.SyncVersion, &h.CreatedAt, &h.UpdatedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if clientID.Valid {
			h.ClientID = clientID.String
		}
		if recoveryWrappedVEK.Valid {
			h.RecoveryWrappedVEK = []byte(recoveryWrappedVEK.String)
		}
		return nil
	})
	return h, err
}

func (s *PgStore) ListVaultItems(ctx context.Context, tenantID, vaultHeaderID, userID string) ([]VaultItem, error) {
	var items []VaultItem
	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		// Determine if this is a client vault by checking if vault_header_id exists in client_vault_headers
		var isClientVault bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM client_vault_headers WHERE id = $1 AND tenant_id = $2)`, vaultHeaderID, tenantID).Scan(&isClientVault)
		if err != nil {
			return err
		}

		var rows pgx.Rows
		if isClientVault {
			// For client vaults, return all items for the vault (all members can see all items)
			rows, err = tx.Query(ctx, `
				SELECT id, tenant_id, client_id, vault_header_id, user_id, type,
				       ciphertext, nonce, wrapped_key, aad_version, sync_version,
				       deleted_at, created_at, updated_at
				FROM vault_items
				WHERE vault_header_id = $1 AND tenant_id = $2 AND deleted_at IS NULL
				ORDER BY updated_at DESC
			`, vaultHeaderID, tenantID)
		} else {
			// For personal vaults, only return items owned by the user
			rows, err = tx.Query(ctx, `
				SELECT id, tenant_id, client_id, vault_header_id, user_id, type,
				       ciphertext, nonce, wrapped_key, aad_version, sync_version,
				       deleted_at, created_at, updated_at
				FROM vault_items
				WHERE vault_header_id = $1 AND user_id = $2 AND tenant_id = $3 AND deleted_at IS NULL
				ORDER BY updated_at DESC
			`, vaultHeaderID, userID, tenantID)
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item VaultItem
			var deletedAt sqlNullTime
			var clientIDPtr *string
			err := rows.Scan(
				&item.ID, &item.TenantID, &clientIDPtr, &item.VaultHeaderID, &item.UserID, &item.Type,
				&item.Ciphertext, &item.Nonce, &item.WrappedKey, &item.AADVersion, &item.SyncVersion,
				&deletedAt, &item.CreatedAt, &item.UpdatedAt,
			)
			if err != nil {
				return err
			}
			if clientIDPtr != nil {
				item.ClientID = *clientIDPtr
			}
			if deletedAt.Valid {
				item.DeletedAt = &deletedAt.Time
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return items, nil
}

func (s *PgStore) CreateVaultItem(ctx context.Context, tenantID string, item VaultItem) (VaultItem, error) {
	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO vault_items (id, tenant_id, client_id, vault_header_id, user_id, type,
			                         ciphertext, nonce, wrapped_key, aad_version, sync_version,
			                         created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		`, item.ID, tenantID, nullableUUID(item.ClientID), item.VaultHeaderID, item.UserID, item.Type,
			item.Ciphertext, item.Nonce, item.WrappedKey, item.AADVersion, item.SyncVersion,
			item.CreatedAt, item.UpdatedAt)
		return err
	})
	return item, err
}

func (s *PgStore) UpdateVaultItem(ctx context.Context, tenantID string, item VaultItem) (VaultItem, error) {
	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE vault_items
			SET ciphertext = $2, nonce = $3, wrapped_key = $4, aad_version = $5,
			    sync_version = $6, updated_at = $7, deleted_at = $8
			WHERE id = $1 AND user_id = $9 AND vault_header_id = $10 AND tenant_id = $11
		`, item.ID, item.Ciphertext, item.Nonce, item.WrappedKey, item.AADVersion,
			item.SyncVersion, item.UpdatedAt, nullableTime(item.DeletedAt), item.UserID, item.VaultHeaderID, tenantID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
	return item, err
}

func (s *PgStore) DeleteVaultItem(ctx context.Context, tenantID, vaultHeaderID, itemID, userID string) (VaultItem, error) {
	var item VaultItem
	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		now := s.now()
		tag, err := tx.Exec(ctx, `
			UPDATE vault_items
			SET deleted_at = $1, updated_at = $1
			WHERE id = $2 AND vault_header_id = $3 AND user_id = $4 AND tenant_id = $5 AND deleted_at IS NULL
		`, now, itemID, vaultHeaderID, userID, tenantID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		var clientIDPtr *string
		err = tx.QueryRow(ctx, `
			SELECT id, tenant_id, client_id, vault_header_id, user_id, type,
			       ciphertext, nonce, wrapped_key, aad_version, sync_version,
			       deleted_at, created_at, updated_at
			FROM vault_items
			WHERE id = $1 AND tenant_id = $2
		`, itemID, tenantID).Scan(
			&item.ID, &item.TenantID, &clientIDPtr, &item.VaultHeaderID, &item.UserID, &item.Type,
			&item.Ciphertext, &item.Nonce, &item.WrappedKey, &item.AADVersion, &item.SyncVersion,
			&sqlNullTime{}, &item.CreatedAt, &item.UpdatedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if clientIDPtr != nil {
			item.ClientID = *clientIDPtr
		}
		item.DeletedAt = &now
		return nil
	})
	return item, err
}

// B-060 Password Vault - Personal Vaults (PgStore)

func (s *PgStore) ListPersonalVaultHeaders(ctx context.Context, tenantID, userID string) ([]PersonalVaultHeader, error) {
	var headers []PersonalVaultHeader
	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT pvh.id, pvh.tenant_id, pvh.user_id, pvh.device_key_id, pvh.argon2_params,
			       pvh.master_key_salt, pvh.recovery_salt, pvh.vek_nonce, pvh.wrapped_vek,
			       pvh.recovery_wrapped_vek, pvh.wrapped_x25519_privkey, pvh.x25519_wrap_nonce,
			       pvh.sync_version, pvh.created_at, pvh.updated_at,
			       COALESCE(vi.item_count, 0) AS item_count
			FROM personal_vault_headers pvh
			LEFT JOIN (
				SELECT vault_header_id, COUNT(*) AS item_count
				FROM vault_items
				WHERE deleted_at IS NULL
				GROUP BY vault_header_id
			) vi ON vi.vault_header_id = pvh.id
			WHERE pvh.user_id = $1 AND pvh.tenant_id = $2
			ORDER BY pvh.created_at DESC
		`, userID, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h PersonalVaultHeader
			var recoveryWrappedVEK, wrappedX25519PrivKey, x25519WrapNonce sqlNullBytes
			err := rows.Scan(
				&h.ID, &h.TenantID, &h.UserID, &h.DeviceKeyID, &h.Argon2Params,
				&h.MasterKeySalt, &h.RecoverySalt, &h.VEKNonce, &h.WrappedVEK,
				&recoveryWrappedVEK, &wrappedX25519PrivKey, &x25519WrapNonce,
				&h.SyncVersion, &h.CreatedAt, &h.UpdatedAt, &h.ItemCount,
			)
			if err != nil {
				return err
			}
			if recoveryWrappedVEK.Valid {
				h.RecoveryWrappedVEK = recoveryWrappedVEK.Bytes
			}
			if wrappedX25519PrivKey.Valid {
				h.WrappedX25519PrivKey = wrappedX25519PrivKey.Bytes
			}
			if x25519WrapNonce.Valid {
				h.X25519WrapNonce = x25519WrapNonce.Bytes
			}
			headers = append(headers, h)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return headers, nil
}

func (s *PgStore) ListAllPersonalVaultHeaders(ctx context.Context, userID string) ([]PersonalVaultHeader, error) {
	var headers []PersonalVaultHeader
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT pvh.id, pvh.tenant_id, pvh.user_id, pvh.device_key_id, pvh.argon2_params,
			       pvh.master_key_salt, pvh.recovery_salt, pvh.vek_nonce, pvh.wrapped_vek,
			       pvh.recovery_wrapped_vek, pvh.wrapped_x25519_privkey, pvh.x25519_wrap_nonce,
			       pvh.sync_version, pvh.created_at, pvh.updated_at,
			       COALESCE(vi.item_count, 0) AS item_count
			FROM personal_vault_headers pvh
			LEFT JOIN (
				SELECT vault_header_id, COUNT(*) AS item_count
				FROM vault_items
				WHERE deleted_at IS NULL
				GROUP BY vault_header_id
			) vi ON vi.vault_header_id = pvh.id
			WHERE pvh.user_id = $1
			ORDER BY pvh.created_at DESC
		`, userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h PersonalVaultHeader
			var recoveryWrappedVEK, wrappedX25519PrivKey, x25519WrapNonce sqlNullBytes
			err := rows.Scan(
				&h.ID, &h.TenantID, &h.UserID, &h.DeviceKeyID, &h.Argon2Params,
				&h.MasterKeySalt, &h.RecoverySalt, &h.VEKNonce, &h.WrappedVEK,
				&recoveryWrappedVEK, &wrappedX25519PrivKey, &x25519WrapNonce,
				&h.SyncVersion, &h.CreatedAt, &h.UpdatedAt, &h.ItemCount,
			)
			if err != nil {
				return err
			}
			if recoveryWrappedVEK.Valid {
				h.RecoveryWrappedVEK = recoveryWrappedVEK.Bytes
			}
			if wrappedX25519PrivKey.Valid {
				h.WrappedX25519PrivKey = wrappedX25519PrivKey.Bytes
			}
			if x25519WrapNonce.Valid {
				h.X25519WrapNonce = x25519WrapNonce.Bytes
			}
			headers = append(headers, h)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return headers, nil
}

func (s *PgStore) CreatePersonalVaultHeader(ctx context.Context, h PersonalVaultHeader) (PersonalVaultHeader, error) {
	err := s.DB.InTenants(ctx, []string{h.TenantID}, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO personal_vault_headers (id, tenant_id, user_id, device_key_id, argon2_params,
			                                    master_key_salt, recovery_salt, vek_nonce, wrapped_vek,
			                                    recovery_wrapped_vek, wrapped_x25519_privkey, x25519_wrap_nonce,
			                                    sync_version, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
		`, h.ID, h.TenantID, h.UserID, h.DeviceKeyID, h.Argon2Params,
			h.MasterKeySalt, h.RecoverySalt, h.VEKNonce, h.WrappedVEK,
			nullableBytes(h.RecoveryWrappedVEK), nullableBytes(h.WrappedX25519PrivKey), nullableBytes(h.X25519WrapNonce),
			h.SyncVersion, h.CreatedAt, h.UpdatedAt)
		return err
	})
	return h, err
}

func (s *PgStore) GetPersonalVaultHeader(ctx context.Context, tenantID, vaultHeaderID, userID string) (PersonalVaultHeader, error) {
	var h PersonalVaultHeader
	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		var recoveryWrappedVEK, wrappedX25519PrivKey, x25519WrapNonce sqlNullBytes
		err := tx.QueryRow(ctx, `
			SELECT id, tenant_id, user_id, device_key_id, argon2_params,
			       master_key_salt, recovery_salt, vek_nonce, wrapped_vek,
			       recovery_wrapped_vek, wrapped_x25519_privkey, x25519_wrap_nonce,
			       sync_version, created_at, updated_at
			FROM personal_vault_headers
			WHERE id = $1 AND user_id = $2 AND tenant_id = $3
		`, vaultHeaderID, userID, tenantID).Scan(
			&h.ID, &h.TenantID, &h.UserID, &h.DeviceKeyID, &h.Argon2Params,
			&h.MasterKeySalt, &h.RecoverySalt, &h.VEKNonce, &h.WrappedVEK,
			&recoveryWrappedVEK, &wrappedX25519PrivKey, &x25519WrapNonce,
			&h.SyncVersion, &h.CreatedAt, &h.UpdatedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if recoveryWrappedVEK.Valid {
			h.RecoveryWrappedVEK = recoveryWrappedVEK.Bytes
		}
		if wrappedX25519PrivKey.Valid {
			h.WrappedX25519PrivKey = wrappedX25519PrivKey.Bytes
		}
		if x25519WrapNonce.Valid {
			h.X25519WrapNonce = x25519WrapNonce.Bytes
		}
		return nil
	})
	return h, err
}

func (s *PgStore) GetPersonalVaultHeaderByID(ctx context.Context, userID, vaultHeaderID string) (PersonalVaultHeader, error) {
	var h PersonalVaultHeader
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		var recoveryWrappedVEK, wrappedX25519PrivKey, x25519WrapNonce sqlNullBytes
		err := tx.QueryRow(ctx, `
			SELECT id, tenant_id, user_id, device_key_id, argon2_params,
			       master_key_salt, recovery_salt, vek_nonce, wrapped_vek,
			       recovery_wrapped_vek, wrapped_x25519_privkey, x25519_wrap_nonce,
			       sync_version, created_at, updated_at
			FROM personal_vault_headers
			WHERE id = $1 AND user_id = $2
		`, vaultHeaderID, userID).Scan(
			&h.ID, &h.TenantID, &h.UserID, &h.DeviceKeyID, &h.Argon2Params,
			&h.MasterKeySalt, &h.RecoverySalt, &h.VEKNonce, &h.WrappedVEK,
			&recoveryWrappedVEK, &wrappedX25519PrivKey, &x25519WrapNonce,
			&h.SyncVersion, &h.CreatedAt, &h.UpdatedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if recoveryWrappedVEK.Valid {
			h.RecoveryWrappedVEK = recoveryWrappedVEK.Bytes
		}
		if wrappedX25519PrivKey.Valid {
			h.WrappedX25519PrivKey = wrappedX25519PrivKey.Bytes
		}
		if x25519WrapNonce.Valid {
			h.X25519WrapNonce = x25519WrapNonce.Bytes
		}
		return nil
	})
	return h, err
}

// B-060 Password Vault - Client Vaults (PgStore)

func (s *PgStore) ListClientVaultHeaders(ctx context.Context, tenantID string) ([]ClientVaultHeader, error) {
	var headers []ClientVaultHeader
	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, client_id, cvk_nonce, wrapped_cvk, wrapped_cvks, sync_version, created_at, updated_at
			FROM client_vault_headers
			WHERE tenant_id = $1
			ORDER BY created_at DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h ClientVaultHeader
			err := rows.Scan(
				&h.ID, &h.TenantID, &h.ClientID, &h.CVKNonce, &h.WrappedCVK, &h.WrappedCVKs, &h.SyncVersion, &h.CreatedAt, &h.UpdatedAt,
			)
			if err != nil {
				return err
			}
			headers = append(headers, h)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return headers, nil
}

func (s *PgStore) CreateClientVaultHeader(ctx context.Context, h ClientVaultHeader) (ClientVaultHeader, error) {
	err := s.DB.InTenants(ctx, []string{h.TenantID}, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO client_vault_headers (id, tenant_id, client_id, cvk_nonce, wrapped_cvk, wrapped_cvks, sync_version, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		`, h.ID, h.TenantID, h.ClientID, h.CVKNonce, h.WrappedCVK, h.WrappedCVKs, h.SyncVersion, h.CreatedAt, h.UpdatedAt)
		return err
	})
	return h, err
}

func (s *PgStore) GetClientVaultHeader(ctx context.Context, tenantID, vaultHeaderID string) (ClientVaultHeader, error) {
	var h ClientVaultHeader
	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT id, tenant_id, client_id, cvk_nonce, wrapped_cvk, wrapped_cvks, sync_version, created_at, updated_at
			FROM client_vault_headers
			WHERE id = $1 AND tenant_id = $2
		`, vaultHeaderID, tenantID).Scan(
			&h.ID, &h.TenantID, &h.ClientID, &h.CVKNonce, &h.WrappedCVK, &h.WrappedCVKs, &h.SyncVersion, &h.CreatedAt, &h.UpdatedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		return nil
	})
	return h, err
}

func (s *PgStore) GetClientVaultHeaderByID(ctx context.Context, userID, vaultHeaderID string) (ClientVaultHeader, error) {
	var h ClientVaultHeader
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT id, tenant_id, client_id, cvk_nonce, wrapped_cvk, wrapped_cvks, sync_version, created_at, updated_at
			FROM client_vault_headers
			WHERE id = $1
		`, vaultHeaderID).Scan(
			&h.ID, &h.TenantID, &h.ClientID, &h.CVKNonce, &h.WrappedCVK, &h.WrappedCVKs, &h.SyncVersion, &h.CreatedAt, &h.UpdatedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		return nil
	})
	return h, err
}

// B-060 Password Vault - Updated SyncVault for new signature (PgStore)

func (s *PgStore) SyncVault(ctx context.Context, tenantID, vaultHeaderID, userID string, vaultType string, sinceVersion int64, items []VaultItem, personalHeader *PersonalVaultHeader, clientHeader *ClientVaultHeader) ([]VaultItem, *PersonalVaultHeader, *ClientVaultHeader, int64, error) {
	var pulledItems []VaultItem
	var pulledPersonalHeader *PersonalVaultHeader
	var pulledClientHeader *ClientVaultHeader
	var serverVersion int64

	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		// Verify ownership based on vault type
		if vaultType == "personal" {
			var h PersonalVaultHeader
			var recoveryWrappedVEK, wrappedX25519PrivKey, x25519WrapNonce sqlNullBytes
			err := tx.QueryRow(ctx, `
				SELECT id, tenant_id, user_id, device_key_id, argon2_params,
				       master_key_salt, recovery_salt, vek_nonce, wrapped_vek,
				       recovery_wrapped_vek, wrapped_x25519_privkey, x25519_wrap_nonce,
				       sync_version, created_at, updated_at
				FROM personal_vault_headers
				WHERE id = $1 AND user_id = $2 AND tenant_id = $3
			`, vaultHeaderID, userID, tenantID).Scan(
				&h.ID, &h.TenantID, &h.UserID, &h.DeviceKeyID, &h.Argon2Params,
				&h.MasterKeySalt, &h.RecoverySalt, &h.VEKNonce, &h.WrappedVEK,
				&recoveryWrappedVEK, &wrappedX25519PrivKey, &x25519WrapNonce,
				&h.SyncVersion, &h.CreatedAt, &h.UpdatedAt,
			)
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
			if recoveryWrappedVEK.Valid {
				h.RecoveryWrappedVEK = recoveryWrappedVEK.Bytes
			}
			if wrappedX25519PrivKey.Valid {
				h.WrappedX25519PrivKey = wrappedX25519PrivKey.Bytes
			}
			if x25519WrapNonce.Valid {
				h.X25519WrapNonce = x25519WrapNonce.Bytes
			}
			pulledPersonalHeader = &h
			serverVersion = h.SyncVersion
		} else {
			var h ClientVaultHeader
			err := tx.QueryRow(ctx, `
				SELECT id, tenant_id, client_id, cvk_nonce, wrapped_cvk, wrapped_cvks, sync_version, created_at, updated_at
				FROM client_vault_headers
				WHERE id = $1 AND tenant_id = $2
			`, vaultHeaderID, tenantID).Scan(
				&h.ID, &h.TenantID, &h.ClientID, &h.CVKNonce, &h.WrappedCVK, &h.WrappedCVKs, &h.SyncVersion, &h.CreatedAt, &h.UpdatedAt,
			)
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
			pulledClientHeader = &h
			serverVersion = h.SyncVersion
		}

		var itemsQuery string
		var itemsArgs []any
		if vaultType == "client" {
			itemsQuery = `
				SELECT id, tenant_id, client_id, vault_header_id, user_id, type,
				       ciphertext, nonce, wrapped_key, aad_version, sync_version,
				       deleted_at, created_at, updated_at
				FROM vault_items
				WHERE vault_header_id = $1 AND tenant_id = $2 AND sync_version > $3
				ORDER BY sync_version
			`
			itemsArgs = []any{vaultHeaderID, tenantID, sinceVersion}
		} else {
			itemsQuery = `
				SELECT id, tenant_id, client_id, vault_header_id, user_id, type,
				       ciphertext, nonce, wrapped_key, aad_version, sync_version,
				       deleted_at, created_at, updated_at
				FROM vault_items
				WHERE vault_header_id = $1 AND user_id = $2 AND tenant_id = $3 AND sync_version > $4
				ORDER BY sync_version
			`
			itemsArgs = []any{vaultHeaderID, userID, tenantID, sinceVersion}
		}
		rows, err := tx.Query(ctx, itemsQuery, itemsArgs...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item VaultItem
			var deletedAt sqlNullTime
			var clientIDPtr *string
			err := rows.Scan(
				&item.ID, &item.TenantID, &clientIDPtr, &item.VaultHeaderID, &item.UserID, &item.Type,
				&item.Ciphertext, &item.Nonce, &item.WrappedKey, &item.AADVersion, &item.SyncVersion,
				&deletedAt, &item.CreatedAt, &item.UpdatedAt,
			)
			if err != nil {
				return err
			}
			if clientIDPtr != nil {
				item.ClientID = *clientIDPtr
			}
			if deletedAt.Valid {
				item.DeletedAt = &deletedAt.Time
			}
			pulledItems = append(pulledItems, item)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		for _, item := range items {
			if item.DeletedAt != nil {
				var deleteQuery string
				var deleteArgs []any
				if vaultType == "client" {
					deleteQuery = `
						UPDATE vault_items
						SET deleted_at = $1, updated_at = $1, sync_version = $2
						WHERE id = $3 AND vault_header_id = $4 AND tenant_id = $5
					`
					deleteArgs = []any{item.UpdatedAt, item.SyncVersion, item.ID, vaultHeaderID, tenantID}
				} else {
					deleteQuery = `
						UPDATE vault_items
						SET deleted_at = $1, updated_at = $1, sync_version = $2
						WHERE id = $3 AND vault_header_id = $4 AND user_id = $5 AND tenant_id = $6
					`
					deleteArgs = []any{item.UpdatedAt, item.SyncVersion, item.ID, vaultHeaderID, userID, tenantID}
				}
				_, err := tx.Exec(ctx, deleteQuery, deleteArgs...)
				if err != nil {
					return err
				}
			} else {
				var insertQuery string
				var insertArgs []any
				if vaultType == "client" {
					insertQuery = `
						INSERT INTO vault_items (id, tenant_id, client_id, vault_header_id, user_id, type,
						                         ciphertext, nonce, wrapped_key, aad_version, sync_version,
						                         created_at, updated_at)
						VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
						ON CONFLICT (id) DO UPDATE SET
							ciphertext = EXCLUDED.ciphertext,
							nonce = EXCLUDED.nonce,
							wrapped_key = EXCLUDED.wrapped_key,
							aad_version = EXCLUDED.aad_version,
							sync_version = EXCLUDED.sync_version,
							updated_at = EXCLUDED.updated_at,
							deleted_at = EXCLUDED.deleted_at
						WHERE vault_items.tenant_id = EXCLUDED.tenant_id
						  AND vault_items.vault_header_id = EXCLUDED.vault_header_id
					`
					insertArgs = []any{item.ID, tenantID, nullableUUID(item.ClientID), item.VaultHeaderID, item.UserID, item.Type,
						item.Ciphertext, item.Nonce, item.WrappedKey, item.AADVersion, item.SyncVersion,
						item.CreatedAt, item.UpdatedAt}
				} else {
					insertQuery = `
						INSERT INTO vault_items (id, tenant_id, client_id, vault_header_id, user_id, type,
						                         ciphertext, nonce, wrapped_key, aad_version, sync_version,
						                         created_at, updated_at)
						VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
						ON CONFLICT (id) DO UPDATE SET
							ciphertext = EXCLUDED.ciphertext,
							nonce = EXCLUDED.nonce,
							wrapped_key = EXCLUDED.wrapped_key,
							aad_version = EXCLUDED.aad_version,
							sync_version = EXCLUDED.sync_version,
							updated_at = EXCLUDED.updated_at,
							deleted_at = EXCLUDED.deleted_at
						WHERE vault_items.tenant_id = EXCLUDED.tenant_id
						  AND vault_items.vault_header_id = EXCLUDED.vault_header_id
						  AND vault_items.user_id = EXCLUDED.user_id
					`
					insertArgs = []any{item.ID, tenantID, nullableUUID(item.ClientID), item.VaultHeaderID, item.UserID, item.Type,
						item.Ciphertext, item.Nonce, item.WrappedKey, item.AADVersion, item.SyncVersion,
						item.CreatedAt, item.UpdatedAt}
				}
				tag, err := tx.Exec(ctx, insertQuery, insertArgs...)
				if err != nil {
					return err
				}
				if tag.RowsAffected() == 0 {
					return errors.New("vault item conflict: cannot overwrite another user's item")
				}
			}
		}

		if vaultType == "personal" && personalHeader != nil {
			tag, err := tx.Exec(ctx, `
				UPDATE personal_vault_headers
				SET device_key_id = $2, argon2_params = $3, master_key_salt = $4, recovery_salt = $5,
				    vek_nonce = $6, wrapped_vek = $7, recovery_wrapped_vek = $8,
				    wrapped_x25519_privkey = $9, x25519_wrap_nonce = $10,
				    sync_version = $11, updated_at = $12
				WHERE id = $1 AND user_id = $13 AND tenant_id = $14 AND sync_version = $15
			`, vaultHeaderID, personalHeader.DeviceKeyID, personalHeader.Argon2Params, personalHeader.MasterKeySalt, personalHeader.RecoverySalt,
				personalHeader.VEKNonce, personalHeader.WrappedVEK, nullableBytes(personalHeader.RecoveryWrappedVEK),
				nullableBytes(personalHeader.WrappedX25519PrivKey), nullableBytes(personalHeader.X25519WrapNonce),
				personalHeader.SyncVersion, personalHeader.UpdatedAt, userID, tenantID, serverVersion)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return errors.New("vault header modified concurrently, retry sync")
			}
			if personalHeader.SyncVersion > serverVersion {
				serverVersion = personalHeader.SyncVersion
			}
			pulledPersonalHeader = personalHeader
		} else if vaultType == "client" && clientHeader != nil {
			tag, err := tx.Exec(ctx, `
				UPDATE client_vault_headers
				SET cvk_nonce = $2, wrapped_cvk = $3, wrapped_cvks = $4,
				    sync_version = $5, updated_at = $6
				WHERE id = $1 AND tenant_id = $7 AND sync_version = $8
			`, vaultHeaderID, clientHeader.CVKNonce, clientHeader.WrappedCVK, clientHeader.WrappedCVKs,
				clientHeader.SyncVersion, clientHeader.UpdatedAt, tenantID, serverVersion)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return errors.New("vault header modified concurrently, retry sync")
			}
			if clientHeader.SyncVersion > serverVersion {
				serverVersion = clientHeader.SyncVersion
			}
			pulledClientHeader = clientHeader
		}

		return nil
	})
	if err != nil {
		return nil, nil, nil, 0, err
	}
	return pulledItems, pulledPersonalHeader, pulledClientHeader, serverVersion, nil
}

// B-060 Password Vault - Key Rotation (PgStore)

func (s *PgStore) RotatePersonalVaultKeys(ctx context.Context, tenantID, vaultHeaderID, userID string,
	newMasterKeySalt, newRecoverySalt, newVEKNonce, newWrappedVEK []byte,
	newRecoveryWrappedVEK, newWrappedX25519PrivKey, newX25519WrapNonce []byte,
	reencryptedItems []VaultItem) (*PersonalVaultHeader, []VaultItem, int64, error) {
	var updatedHeader *PersonalVaultHeader
	var pulledItems []VaultItem
	var serverVersion int64

	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		// Verify ownership
		var h PersonalVaultHeader
		var recoveryWrappedVEK, wrappedX25519PrivKey, x25519WrapNonce sqlNullBytes
		err := tx.QueryRow(ctx, `
			SELECT id, tenant_id, user_id, device_key_id, argon2_params,
			       master_key_salt, recovery_salt, vek_nonce, wrapped_vek,
			       recovery_wrapped_vek, wrapped_x25519_privkey, x25519_wrap_nonce,
			       sync_version, created_at, updated_at
			FROM personal_vault_headers
			WHERE id = $1 AND user_id = $2 AND tenant_id = $3
		`, vaultHeaderID, userID, tenantID).Scan(
			&h.ID, &h.TenantID, &h.UserID, &h.DeviceKeyID, &h.Argon2Params,
			&h.MasterKeySalt, &h.RecoverySalt, &h.VEKNonce, &h.WrappedVEK,
			&recoveryWrappedVEK, &wrappedX25519PrivKey, &x25519WrapNonce,
			&h.SyncVersion, &h.CreatedAt, &h.UpdatedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if recoveryWrappedVEK.Valid {
			h.RecoveryWrappedVEK = recoveryWrappedVEK.Bytes
		}
		if wrappedX25519PrivKey.Valid {
			h.WrappedX25519PrivKey = wrappedX25519PrivKey.Bytes
		}
		if x25519WrapNonce.Valid {
			h.X25519WrapNonce = x25519WrapNonce.Bytes
		}

		// Update header
		h.MasterKeySalt = newMasterKeySalt
		h.RecoverySalt = newRecoverySalt
		h.VEKNonce = newVEKNonce
		h.WrappedVEK = newWrappedVEK
		if len(newRecoveryWrappedVEK) > 0 {
			h.RecoveryWrappedVEK = newRecoveryWrappedVEK
		}
		if len(newWrappedX25519PrivKey) > 0 {
			h.WrappedX25519PrivKey = newWrappedX25519PrivKey
		}
		if len(newX25519WrapNonce) > 0 {
			h.X25519WrapNonce = newX25519WrapNonce
		}
		h.SyncVersion++
		h.UpdatedAt = s.now()
		serverVersion = h.SyncVersion

		_, err = tx.Exec(ctx, `
			UPDATE personal_vault_headers
			SET master_key_salt = $2, recovery_salt = $3, vek_nonce = $4, wrapped_vek = $5,
			    recovery_wrapped_vek = $6, wrapped_x25519_privkey = $7, x25519_wrap_nonce = $8,
			    sync_version = $9, updated_at = $10
			WHERE id = $1 AND user_id = $11 AND tenant_id = $12
		`, vaultHeaderID, newMasterKeySalt, newRecoverySalt, newVEKNonce, newWrappedVEK,
			nullableBytes(newRecoveryWrappedVEK), nullableBytes(newWrappedX25519PrivKey), nullableBytes(newX25519WrapNonce),
			h.SyncVersion, h.UpdatedAt, userID, tenantID)
		if err != nil {
			return err
		}
		updatedHeader = &h

		// Update items
		for _, item := range reencryptedItems {
			_, err := tx.Exec(ctx, `
				UPDATE vault_items
				SET ciphertext = $2, nonce = $3, wrapped_key = $4, aad_version = $5,
				    sync_version = $6, updated_at = $7
				WHERE id = $1 AND vault_header_id = $8 AND user_id = $9 AND tenant_id = $10
			`, item.ID, item.Ciphertext, item.Nonce, item.WrappedKey, item.AADVersion,
				item.SyncVersion, item.UpdatedAt, vaultHeaderID, userID, tenantID)
			if err != nil {
				return err
			}
		}

		// Pull updated items (personal vault only)
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, client_id, vault_header_id, user_id, type,
			       ciphertext, nonce, wrapped_key, aad_version, sync_version,
			       deleted_at, created_at, updated_at
			FROM vault_items
			WHERE vault_header_id = $1 AND user_id = $2 AND tenant_id = $3 AND deleted_at IS NULL
			ORDER BY updated_at DESC
		`, vaultHeaderID, userID, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item VaultItem
			var deletedAt sqlNullTime
			var clientIDPtr *string
			err := rows.Scan(
				&item.ID, &item.TenantID, &clientIDPtr, &item.VaultHeaderID, &item.UserID, &item.Type,
				&item.Ciphertext, &item.Nonce, &item.WrappedKey, &item.AADVersion, &item.SyncVersion,
				&deletedAt, &item.CreatedAt, &item.UpdatedAt,
			)
			if err != nil {
				return err
			}
			if clientIDPtr != nil {
				item.ClientID = *clientIDPtr
			}
			if deletedAt.Valid {
				item.DeletedAt = &deletedAt.Time
			}
			pulledItems = append(pulledItems, item)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, nil, 0, err
	}
	return updatedHeader, pulledItems, serverVersion, nil
}

func (s *PgStore) RotateClientVaultCVK(ctx context.Context, tenantID, vaultHeaderID, userID string,
	newCVKNonce, newWrappedCVK []byte,
	newWrappedCVKs json.RawMessage,
	reencryptedItems []VaultItem) (*ClientVaultHeader, []VaultItem, int64, error) {
	var updatedHeader *ClientVaultHeader
	var pulledItems []VaultItem
	var serverVersion int64

	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		var h ClientVaultHeader
		err := tx.QueryRow(ctx, `
			SELECT id, tenant_id, client_id, cvk_nonce, wrapped_cvk, wrapped_cvks, sync_version, created_at, updated_at
			FROM client_vault_headers
			WHERE id = $1 AND tenant_id = $2
		`, vaultHeaderID, tenantID).Scan(
			&h.ID, &h.TenantID, &h.ClientID, &h.CVKNonce, &h.WrappedCVK, &h.WrappedCVKs, &h.SyncVersion, &h.CreatedAt, &h.UpdatedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		h.CVKNonce = newCVKNonce
		h.WrappedCVK = newWrappedCVK
		h.WrappedCVKs = newWrappedCVKs
		h.SyncVersion++
		h.UpdatedAt = s.now()
		serverVersion = h.SyncVersion

		_, err = tx.Exec(ctx, `
			UPDATE client_vault_headers
			SET cvk_nonce = $2, wrapped_cvk = $3, wrapped_cvks = $4,
			    sync_version = $5, updated_at = $6
			WHERE id = $1 AND tenant_id = $7
		`, vaultHeaderID, newCVKNonce, newWrappedCVK, newWrappedCVKs, h.SyncVersion, h.UpdatedAt, tenantID)
		if err != nil {
			return err
		}
		updatedHeader = &h

		for _, item := range reencryptedItems {
			_, err := tx.Exec(ctx, `
				UPDATE vault_items
				SET ciphertext = $2, nonce = $3, wrapped_key = $4, aad_version = $5,
				    sync_version = $6, updated_at = $7
				WHERE id = $1 AND vault_header_id = $8 AND tenant_id = $9
			`, item.ID, item.Ciphertext, item.Nonce, item.WrappedKey, item.AADVersion,
				item.SyncVersion, item.UpdatedAt, vaultHeaderID, tenantID)
			if err != nil {
				return err
			}
		}

		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, client_id, vault_header_id, user_id, type,
			       ciphertext, nonce, wrapped_key, aad_version, sync_version,
			       deleted_at, created_at, updated_at
			FROM vault_items
			WHERE vault_header_id = $1 AND tenant_id = $2 AND deleted_at IS NULL
			ORDER BY updated_at DESC
		`, vaultHeaderID, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item VaultItem
			var deletedAt sqlNullTime
			var clientIDPtr *string
			err := rows.Scan(
				&item.ID, &item.TenantID, &clientIDPtr, &item.VaultHeaderID, &item.UserID, &item.Type,
				&item.Ciphertext, &item.Nonce, &item.WrappedKey, &item.AADVersion, &item.SyncVersion,
				&deletedAt, &item.CreatedAt, &item.UpdatedAt,
			)
			if err != nil {
				return err
			}
			if clientIDPtr != nil {
				item.ClientID = *clientIDPtr
			}
			if deletedAt.Valid {
				item.DeletedAt = &deletedAt.Time
			}
			pulledItems = append(pulledItems, item)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, nil, 0, err
	}
	return updatedHeader, pulledItems, serverVersion, nil
}

// User X25519 Public Key (PgStore)

func (s *PgStore) UpdateUserX25519PubKey(ctx context.Context, userID string, pubKey []byte) error {
	return s.in(ctx, "", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE admins SET x25519_pubkey = $1 WHERE id = $2
		`, pubKey, userID)
		return err
	})
}

func (s *PgStore) GetUserX25519PubKey(ctx context.Context, userID string) ([]byte, error) {
	var pubKey []byte
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		var sqlNull sqlNullBytes
		err := tx.QueryRow(ctx, `SELECT x25519_pubkey FROM admins WHERE id = $1`, userID).Scan(&sqlNull)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if sqlNull.Valid {
			pubKey = sqlNull.Bytes
		}
		return nil
	})
	return pubKey, err
}

// B-060 Password Vault - Client Vault Members (PgStore)

func (s *PgStore) ListClientVaultMembers(ctx context.Context, tenantID, clientVaultID string) ([]ClientVaultMember, error) {
	var members []ClientVaultMember
	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, client_vault_id, user_id, x25519_pubkey, wrapped_cvk, cvk_wrap_nonce,
			       added_by, added_at, removed_at, removed_by
			FROM client_vault_members
			WHERE client_vault_id = $1 AND tenant_id = $2 AND removed_at IS NULL
			ORDER BY added_at
		`, clientVaultID, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m ClientVaultMember
			var removedAt sqlNullTime
			var removedBy sqlNullString
			err := rows.Scan(
				&m.ID, &m.TenantID, &m.ClientVaultID, &m.UserID, &m.X25519PubKey, &m.WrappedCVK, &m.CVKWrapNonce,
				&m.AddedBy, &m.AddedAt, &removedAt, &removedBy,
			)
			if err != nil {
				return err
			}
			if removedAt.Valid {
				m.RemovedAt = &removedAt.Time
			}
			if removedBy.Valid {
				m.RemovedBy = removedBy.String
			}
			members = append(members, m)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return members, nil
}

func (s *PgStore) AddClientVaultMember(ctx context.Context, tenantID, clientVaultID, userID, addedBy string, x25519PubKey, wrappedCVK, cvkWrapNonce []byte) (ClientVaultMember, error) {
	var m ClientVaultMember
	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		// Verify the client vault exists
		var exists bool
		err := tx.QueryRow(ctx, `SELECT true FROM client_vault_headers WHERE id = $1 AND tenant_id = $2`, clientVaultID, tenantID).Scan(&exists)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		// Verify the user exists in this tenant
		var userExists bool
		err = tx.QueryRow(ctx, `SELECT true FROM admins WHERE id = $1`, userID).Scan(&userExists)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		// Insert member
		m = ClientVaultMember{
			ID:            uuid.New().String(),
			TenantID:      tenantID,
			ClientVaultID: clientVaultID,
			UserID:        userID,
			X25519PubKey:  x25519PubKey,
			WrappedCVK:    wrappedCVK,
			CVKWrapNonce:  cvkWrapNonce,
			AddedBy:       addedBy,
			AddedAt:       s.now(),
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO client_vault_members (id, tenant_id, client_vault_id, user_id, x25519_pubkey, wrapped_cvk, cvk_wrap_nonce, added_by, added_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			ON CONFLICT (client_vault_id, user_id) DO UPDATE SET
				x25519_pubkey = EXCLUDED.x25519_pubkey,
				wrapped_cvk = EXCLUDED.wrapped_cvk,
				cvk_wrap_nonce = EXCLUDED.cvk_wrap_nonce,
				added_by = EXCLUDED.added_by,
				added_at = EXCLUDED.added_at,
				removed_at = NULL,
				removed_by = NULL
		`, m.ID, m.TenantID, m.ClientVaultID, m.UserID, m.X25519PubKey, m.WrappedCVK, m.CVKWrapNonce, m.AddedBy, m.AddedAt)
		if err != nil {
			return err
		}

		// Update member count on client vault header
		_, err = tx.Exec(ctx, `
			UPDATE client_vault_headers
			SET member_count = (
				SELECT COUNT(*) FROM client_vault_members
				WHERE client_vault_id = $1 AND tenant_id = $2 AND removed_at IS NULL
			),
			updated_at = $3
			WHERE id = $1 AND tenant_id = $2
		`, clientVaultID, tenantID, s.now())
		return err
	})
	return m, err
}

func (s *PgStore) RemoveClientVaultMember(ctx context.Context, tenantID, clientVaultID, userID, removedBy string) (ClientVaultMember, error) {
	var m ClientVaultMember
	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		var removedAt sqlNullTime
		var removedByNull sqlNullString
		err := tx.QueryRow(ctx, `
			UPDATE client_vault_members
			SET removed_at = $1, removed_by = $2
			WHERE client_vault_id = $3 AND tenant_id = $4 AND user_id = $5 AND removed_at IS NULL
			RETURNING id, tenant_id, client_vault_id, user_id, x25519_pubkey, wrapped_cvk, cvk_wrap_nonce,
			          added_by, added_at, removed_at, removed_by
		`, s.now(), removedBy, clientVaultID, tenantID, userID).Scan(
			&m.ID, &m.TenantID, &m.ClientVaultID, &m.UserID, &m.X25519PubKey, &m.WrappedCVK, &m.CVKWrapNonce,
			&m.AddedBy, &m.AddedAt, &removedAt, &removedByNull,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if removedAt.Valid {
			m.RemovedAt = &removedAt.Time
		}
		if removedByNull.Valid {
			m.RemovedBy = removedByNull.String
		}

		// Update member count on client vault header
		_, err = tx.Exec(ctx, `
			UPDATE client_vault_headers
			SET member_count = (
				SELECT COUNT(*) FROM client_vault_members
				WHERE client_vault_id = $1 AND tenant_id = $2 AND removed_at IS NULL
			),
			updated_at = $3
			WHERE id = $1 AND tenant_id = $2
		`, clientVaultID, tenantID, s.now())
		return err
	})
	return m, err
}

func (s *PgStore) GetClientVaultMember(ctx context.Context, tenantID, clientVaultID, userID string) (ClientVaultMember, error) {
	var m ClientVaultMember
	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		var removedAt sqlNullTime
		var removedBy sqlNullString
		err := tx.QueryRow(ctx, `
			SELECT id, tenant_id, client_vault_id, user_id, x25519_pubkey, wrapped_cvk, cvk_wrap_nonce,
			       added_by, added_at, removed_at, removed_by
			FROM client_vault_members
			WHERE client_vault_id = $1 AND tenant_id = $2 AND user_id = $3 AND removed_at IS NULL
		`, clientVaultID, tenantID, userID).Scan(
			&m.ID, &m.TenantID, &m.ClientVaultID, &m.UserID, &m.X25519PubKey, &m.WrappedCVK, &m.CVKWrapNonce,
			&m.AddedBy, &m.AddedAt, &removedAt, &removedBy,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if removedAt.Valid {
			m.RemovedAt = &removedAt.Time
		}
		if removedBy.Valid {
			m.RemovedBy = removedBy.String
		}
		return nil
	})
	return m, err
}

// B-060 Password Vault - CVK Rotation Audit (PgStore)

func (s *PgStore) ListClientVaultCVKRotations(ctx context.Context, tenantID, clientVaultID string) ([]ClientVaultCVKRotation, error) {
	var rotations []ClientVaultCVKRotation
	err := s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, client_vault_id, rotated_by, rotated_at, removed_user_id,
			       previous_sync_version, new_sync_version, reencrypted_item_count, member_count
			FROM client_vault_cvk_rotations
			WHERE client_vault_id = $1 AND tenant_id = $2
			ORDER BY rotated_at DESC
		`, clientVaultID, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r ClientVaultCVKRotation
			var removedUserID sqlNullString
			err := rows.Scan(
				&r.ID, &r.TenantID, &r.ClientVaultID, &r.RotatedBy, &r.RotatedAt, &removedUserID,
				&r.PreviousSyncVersion, &r.NewSyncVersion, &r.ReencryptedItemCount, &r.MemberCount,
			)
			if err != nil {
				return err
			}
			if removedUserID.Valid {
				r.RemovedUserID = removedUserID.String
			}
			rotations = append(rotations, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return rotations, nil
}

func (s *PgStore) CreateClientVaultCVKRotation(ctx context.Context, r ClientVaultCVKRotation) (ClientVaultCVKRotation, error) {
	err := s.DB.InTenants(ctx, []string{r.TenantID}, false, func(tx pgx.Tx) error {
		var removedUserID any
		if r.RemovedUserID != "" {
			removedUserID = r.RemovedUserID
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO client_vault_cvk_rotations (id, tenant_id, client_vault_id, rotated_by, rotated_at, removed_user_id,
			                                        previous_sync_version, new_sync_version, reencrypted_item_count, member_count)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		`, r.ID, r.TenantID, r.ClientVaultID, r.RotatedBy, r.RotatedAt, removedUserID,
			r.PreviousSyncVersion, r.NewSyncVersion, r.ReencryptedItemCount, r.MemberCount)
		return err
	})
	return r, err
}

func (s *PgStore) UpdateClientVaultHeaderRotation(ctx context.Context, tenantID, clientVaultID, userID string, rotatedAt time.Time) error {
	return s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE client_vault_headers
			SET last_rotated_by = $1, last_rotated_at = $2, updated_at = $2
			WHERE id = $3 AND tenant_id = $4
		`, userID, rotatedAt, clientVaultID, tenantID)
		return err
	})
}

// Vulnerability management (PgStore)

func (s *PgStore) GetOSVSnapshot(ctx context.Context, tenantID string) (*CVESnapshotInfo, error) {
	var snap CVESnapshotInfo
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			SELECT snapshot_version, snapshot_sha256, entry_count, downloaded_at, is_active
			FROM osv_database_snapshots
			WHERE tenant_id = $1 AND is_active = true
		`, tenantID)
		return row.Scan(&snap.SnapshotVersion, &snap.SnapshotSHA256, &snap.EntryCount, &snap.DownloadedAt, &snap.IsActive)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &snap, err
}

func (s *PgStore) StoreOSVSnapshot(ctx context.Context, tenantID, snapshotVersion, snapshotSHA256 string, entryCount int) error {
	return s.in(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE osv_database_snapshots SET is_active = false WHERE tenant_id = $1
		`, tenantID)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO osv_database_snapshots (tenant_id, snapshot_version, snapshot_sha256, entry_count, is_active)
			VALUES ($1, $2, $3, $4, true)
			ON CONFLICT (tenant_id, snapshot_version) DO UPDATE SET
				snapshot_sha256 = EXCLUDED.snapshot_sha256,
				entry_count = EXCLUDED.entry_count,
				is_active = EXCLUDED.is_active,
				downloaded_at = now()
		`, tenantID, snapshotVersion, snapshotSHA256, entryCount)
		return err
	})
}

func (s *PgStore) GetDeviceCVEMatches(ctx context.Context, tenantID, deviceID, severityFilter string, exploitedOnly bool) ([]DeviceCVEMatch, error) {
	var out []DeviceCVEMatch
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		query := `
			SELECT id::text, tenant_id::text, device_id::text, package_name, package_version, package_publisher,
			       cve_id, osv_id, severity, cvss_score, cvss_vector, exploited, summary,
			       osv_snapshot_version, detected_at, last_matched_at, version_affected
			FROM device_cve_matches
			WHERE tenant_id = $1 AND device_id = $2
		`
		args := []any{tenantID, deviceID}

		if isValidSeverity(severityFilter) {
			query += fmt.Sprintf(" AND severity = $%d", len(args)+1)
			args = append(args, severityFilter)
		}
		if exploitedOnly {
			query += " AND exploited = true"
		}

		query += " ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, exploited DESC, cve_id"

		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m DeviceCVEMatch
			var cvssScore sql.NullFloat64
			var cvssVector sql.NullString
			if err := rows.Scan(&m.ID, &m.TenantID, &m.DeviceID, &m.PackageName, &m.PackageVersion, &m.PackagePublisher,
				&m.CVEID, &m.OSVID, &m.Severity, &cvssScore, &cvssVector, &m.Exploited, &m.Summary,
				&m.OSVSnapshotVersion, &m.DetectedAt, &m.LastMatchedAt, &m.VersionAffected); err != nil {
				return err
			}
			if cvssScore.Valid {
				m.CVSSScore = cvssScore.Float64
			}
			if cvssVector.Valid {
				m.CVSSVector = cvssVector.String
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) GetClientCVESummary(ctx context.Context, tenantID, clientID, severityFilter string, exploitedOnly bool) ([]ClientCVESummary, error) {
	var out []ClientCVESummary
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		query := `
			SELECT id::text, tenant_id::text, client_id::text, cve_id, osv_id, max_severity, any_exploited,
			       affected_device_count, updatable_device_count, summary, osv_snapshot_version, updated_at
			FROM client_cve_summary
			WHERE tenant_id = $1 AND client_id = $2
		`
		args := []any{tenantID, clientID}

		if isValidSeverity(severityFilter) {
			query += fmt.Sprintf(" AND max_severity = $%d", len(args)+1)
			args = append(args, severityFilter)
		}
		if exploitedOnly {
			query += " AND any_exploited = true"
		}

		query += " ORDER BY CASE max_severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, any_exploited DESC, cve_id"

		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s ClientCVESummary
			if err := rows.Scan(&s.ID, &s.TenantID, &s.ClientID, &s.CVEID, &s.OSVID, &s.MaxSeverity, &s.AnyExploited,
				&s.AffectedDeviceCount, &s.UpdatableDeviceCount, &s.Summary, &s.OSVSnapshotVersion, &s.UpdatedAt); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) GetFleetCVESummary(ctx context.Context, tenantID string, severityFilter string, exploitedOnly bool, clientIDs []string) ([]ClientCVESummary, error) {
	var out []ClientCVESummary
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		query := `
			SELECT id::text, tenant_id::text, client_id::text, cve_id, osv_id, max_severity, any_exploited,
			       affected_device_count, updatable_device_count, summary, osv_snapshot_version, updated_at
			FROM client_cve_summary
			WHERE tenant_id = $1
		`
		args := []any{tenantID}

		if len(clientIDs) > 0 {
			placeholders := make([]string, len(clientIDs))
			for i, id := range clientIDs {
				args = append(args, id)
				placeholders[i] = fmt.Sprintf("$%d", len(args))
			}
			query += " AND client_id IN (" + strings.Join(placeholders, ",") + ")"
		}

		if isValidSeverity(severityFilter) {
			query += fmt.Sprintf(" AND max_severity = $%d", len(args)+1)
			args = append(args, severityFilter)
		}
		if exploitedOnly {
			query += " AND any_exploited = true"
		}

		query += " ORDER BY CASE max_severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, any_exploited DESC, cve_id"

		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s ClientCVESummary
			if err := rows.Scan(&s.ID, &s.TenantID, &s.ClientID, &s.CVEID, &s.OSVID, &s.MaxSeverity, &s.AnyExploited,
				&s.AffectedDeviceCount, &s.UpdatableDeviceCount, &s.Summary, &s.OSVSnapshotVersion, &s.UpdatedAt); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) GetCVEAffectedDevices(ctx context.Context, tenantID, clientID, cveID string) ([]DeviceCVEMatch, error) {
	var out []DeviceCVEMatch
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT dcm.id::text, dcm.tenant_id::text, dcm.device_id::text, dcm.package_name, dcm.package_version, dcm.package_publisher,
			       dcm.cve_id, dcm.osv_id, dcm.severity, dcm.cvss_score, dcm.cvss_vector, dcm.exploited, dcm.summary,
			       dcm.osv_snapshot_version, dcm.detected_at, dcm.last_matched_at, dcm.version_affected
			FROM device_cve_matches dcm
			JOIN devices d ON d.id = dcm.device_id AND d.tenant_id = dcm.tenant_id
			WHERE dcm.tenant_id = $1 AND d.tenant_id = $2 AND dcm.cve_id = $3
			ORDER BY dcm.severity, dcm.exploited DESC, d.hostname
		`, tenantID, clientID, cveID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m DeviceCVEMatch
			var cvssScore sql.NullFloat64
			var cvssVector sql.NullString
			if err := rows.Scan(&m.ID, &m.TenantID, &m.DeviceID, &m.PackageName, &m.PackageVersion, &m.PackagePublisher,
				&m.CVEID, &m.OSVID, &m.Severity, &cvssScore, &cvssVector, &m.Exploited, &m.Summary,
				&m.OSVSnapshotVersion, &m.DetectedAt, &m.LastMatchedAt, &m.VersionAffected); err != nil {
				return err
			}
			if cvssScore.Valid {
				m.CVSSScore = cvssScore.Float64
			}
			if cvssVector.Valid {
				m.CVSSVector = cvssVector.String
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}

func nullableBytes(b []byte) any {
	if b == nil {
		return nil
	}
	return b
}

// --- Device monitoring and alerting (PgStore) ---

const monitorTemplateCols = `id::text, COALESCE(tenant_id::text,''), name, description, is_builtin,
	COALESCE(created_by::text,''), COALESCE(created_by_id::text,''), created_at, updated_at, version`

func scanMonitorTemplate(row pgx.Row) (MonitorTemplate, error) {
	var t MonitorTemplate
	err := row.Scan(&t.ID, &t.TenantID, &t.Name, &t.Description, &t.IsBuiltin,
		&t.CreatedBy, &t.CreatedByID, &t.CreatedAt, &t.UpdatedAt, &t.Version)
	return t, err
}

func (s *PgStore) ListMonitorTemplates(ctx context.Context, tenantIDs []string) ([]MonitorTemplate, error) {
	out := []MonitorTemplate{}
	err := s.DB.InTenants(ctx, tenantIDs, len(tenantIDs) == 0, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+monitorTemplateCols+` FROM monitor_templates ORDER BY is_builtin DESC, lower(name) ASC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			t, err := scanMonitorTemplate(rows)
			if err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) GetMonitorTemplate(ctx context.Context, tenantIDs []string, templateID string) (MonitorTemplate, error) {
	var t MonitorTemplate
	err := s.DB.InTenants(ctx, tenantIDs, len(tenantIDs) == 0, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT `+monitorTemplateCols+` FROM monitor_templates WHERE id = $1::uuid`, templateID).Scan(
			&t.ID, &t.TenantID, &t.Name, &t.Description, &t.IsBuiltin,
			&t.CreatedBy, &t.CreatedByID, &t.CreatedAt, &t.UpdatedAt, &t.Version,
		)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return MonitorTemplate{}, ErrNotFound
	}
	return t, err
}

func (s *PgStore) CreateMonitorTemplate(ctx context.Context, t MonitorTemplate, createdBy string, createdByID string) (MonitorTemplate, error) {
	if t.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return MonitorTemplate{}, err
		}
		t.ID = id
	}
	now := s.now().UTC()
	t.CreatedBy = createdBy
	t.CreatedByID = createdByID
	t.CreatedAt = now
	t.UpdatedAt = now
	t.Version = 1
	err := s.DB.InTenants(ctx, []string{t.TenantID}, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO monitor_templates (id, tenant_id, name, description, is_builtin,
				created_by, created_by_id, created_at, updated_at, version)
			VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7::uuid, $8, $9, $10)
		`, t.ID, t.TenantID, clip(t.Name, 128), clip(t.Description, 1000), t.IsBuiltin,
			clip(t.CreatedBy, 254), nullableString(t.CreatedByID), t.CreatedAt, t.UpdatedAt, t.Version)
		return err
	})
	return t, err
}

func (s *PgStore) UpdateMonitorTemplate(ctx context.Context, t MonitorTemplate, updatedBy string) (MonitorTemplate, error) {
	var out MonitorTemplate
	err := s.DB.InTenants(ctx, []string{t.TenantID}, true, func(tx pgx.Tx) error {
		now := s.now().UTC()
		row := tx.QueryRow(ctx, `
			UPDATE monitor_templates
			   SET name = $3, description = $4, updated_at = $5, version = version + 1
			 WHERE id = $1::uuid AND tenant_id = $2::uuid
			 RETURNING `+monitorTemplateCols,
			t.ID, t.TenantID, clip(t.Name, 128), clip(t.Description, 1000), now,
		)
		var scanErr error
		out, scanErr = scanMonitorTemplate(row)
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return MonitorTemplate{}, ErrNotFound
	}
	return out, err
}

func (s *PgStore) DeleteMonitorTemplate(ctx context.Context, templateID string) error {
	var tenantID string
	err := s.DB.InTenants(ctx, []string{}, false, func(tx pgx.Tx) error {
		var isBuiltin bool
		if err := tx.QueryRow(ctx, `SELECT tenant_id::text, is_builtin FROM monitor_templates WHERE id = $1::uuid`, templateID).Scan(&tenantID, &isBuiltin); err != nil {
			return err
		}
		if isBuiltin {
			return fmt.Errorf("builtin templates cannot be deleted")
		}
		// template_monitors will cascade delete
		tag, err := tx.Exec(ctx, `DELETE FROM monitor_templates WHERE id = $1::uuid`, templateID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
	return err
}

const templateMonitorCols = `id::text, COALESCE(tenant_id::text,''), template_id::text, kind, label,
	offline_minutes, offline_grace_minutes, disk_mount, disk_free_pct,
	cpu_pct, cpu_duration_min, memory_pct, memory_duration_min,
	service_name, failed_signins_count, failed_signins_window_m,
	severity, enabled, created_at, updated_at, version`

func scanTemplateMonitor(row pgx.Row) (TemplateMonitor, error) {
	var m TemplateMonitor
	var offlineMinutes, offlineGraceMinutes, diskFreePct, cpuPct, cpuDurationMin, memoryPct, memoryDurationMin, failedSignInsCount, failedSignInsWindowM sql.NullInt64
	var tenantID sql.NullString
	err := row.Scan(&m.ID, &tenantID, &m.TemplateID, &m.Kind, &m.Label,
		&offlineMinutes, &offlineGraceMinutes, &m.DiskMount, &diskFreePct,
		&cpuPct, &cpuDurationMin, &memoryPct, &memoryDurationMin,
		&m.ServiceName, &failedSignInsCount, &failedSignInsWindowM,
		&m.Severity, &m.Enabled, &m.CreatedAt, &m.UpdatedAt, &m.Version,
	)
	if tenantID.Valid {
		m.TenantID = tenantID.String
	}
	if offlineMinutes.Valid {
		v := int(offlineMinutes.Int64)
		m.OfflineMinutes = &v
	}
	if offlineGraceMinutes.Valid {
		v := int(offlineGraceMinutes.Int64)
		m.OfflineGraceMinutes = &v
	}
	if diskFreePct.Valid {
		v := int(diskFreePct.Int64)
		m.DiskFreePct = &v
	}
	if cpuPct.Valid {
		v := int(cpuPct.Int64)
		m.CPUPct = &v
	}
	if cpuDurationMin.Valid {
		v := int(cpuDurationMin.Int64)
		m.CPUDurationMin = &v
	}
	if memoryPct.Valid {
		v := int(memoryPct.Int64)
		m.MemoryPct = &v
	}
	if memoryDurationMin.Valid {
		v := int(memoryDurationMin.Int64)
		m.MemoryDurationMin = &v
	}
	if failedSignInsCount.Valid {
		v := int(failedSignInsCount.Int64)
		m.FailedSignInsCount = &v
	}
	if failedSignInsWindowM.Valid {
		v := int(failedSignInsWindowM.Int64)
		m.FailedSignInsWindowM = &v
	}
	return m, err
}

func (s *PgStore) ListTemplateMonitors(ctx context.Context, templateID string) ([]TemplateMonitor, error) {
	var out []TemplateMonitor
	// First get the tenant_id from the template
	var tenantID string
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT tenant_id::text FROM monitor_templates WHERE id = $1::uuid`, templateID).Scan(&tenantID)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return []TemplateMonitor{}, nil
		}
		return nil, err
	}
	err = s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+templateMonitorCols+` FROM template_monitors WHERE template_id = $1::uuid ORDER BY label ASC`, templateID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			m, err := scanTemplateMonitor(rows)
			if err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) CreateTemplateMonitor(ctx context.Context, m TemplateMonitor) (TemplateMonitor, error) {
	if m.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return TemplateMonitor{}, err
		}
		m.ID = id
	}
	now := s.now().UTC()
	m.CreatedAt = now
	m.UpdatedAt = now
	m.Version = 1
	// Get tenant_id from template
	var tenantID string
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT tenant_id::text FROM monitor_templates WHERE id = $1::uuid`, m.TemplateID).Scan(&tenantID)
	})
	if err != nil {
		return TemplateMonitor{}, err
	}
	m.TenantID = tenantID
	err = s.in(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO template_monitors (
				id, tenant_id, template_id, kind, label,
				offline_minutes, offline_grace_minutes, disk_mount, disk_free_pct,
				cpu_pct, cpu_duration_min, memory_pct, memory_duration_min,
				service_name, failed_signins_count, failed_signins_window_m,
				severity, enabled, created_at, updated_at, version
			) VALUES (
				$1::uuid, $2::uuid, $3::uuid, $4, $5,
				$6, $7, $8, $9,
				$10, $11, $12, $13,
				$14, $15, $16,
				$17, $18, $19, $20, $21
			)
		`, m.ID, m.TenantID, m.TemplateID, m.Kind, clip(m.Label, 128),
			nullableInt(m.OfflineMinutes), nullableInt(m.OfflineGraceMinutes), clip(m.DiskMount, 256), nullableInt(m.DiskFreePct),
			nullableInt(m.CPUPct), nullableInt(m.CPUDurationMin), nullableInt(m.MemoryPct), nullableInt(m.MemoryDurationMin),
			clip(m.ServiceName, 256), nullableInt(m.FailedSignInsCount), nullableInt(m.FailedSignInsWindowM),
			m.Severity, m.Enabled, m.CreatedAt, m.UpdatedAt, m.Version)
		return err
	})
	return m, err
}

func (s *PgStore) UpdateTemplateMonitor(ctx context.Context, m TemplateMonitor) (TemplateMonitor, error) {
	if m.TenantID == "" {
		// Get tenant_id from template
		err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT tenant_id::text FROM monitor_templates WHERE id = $1::uuid`, m.TemplateID).Scan(&m.TenantID)
		})
		if err != nil {
			return TemplateMonitor{}, err
		}
	}
	now := s.now().UTC()
	err := s.in(ctx, m.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE template_monitors
			   SET label = $3, kind = $4,
			       offline_minutes = $5, offline_grace_minutes = $6, disk_mount = $7, disk_free_pct = $8,
			       cpu_pct = $9, cpu_duration_min = $10, memory_pct = $11, memory_duration_min = $12,
			       service_name = $13, failed_signins_count = $14, failed_signins_window_m = $15,
			       severity = $16, enabled = $17, updated_at = $18, version = version + 1
			 WHERE id = $1::uuid AND tenant_id = $2::uuid AND template_id = $3::uuid AND version = $19
		`, m.ID, m.TenantID, m.TemplateID, clip(m.Label, 128), m.Kind,
			nullableInt(m.OfflineMinutes), nullableInt(m.OfflineGraceMinutes), clip(m.DiskMount, 256), nullableInt(m.DiskFreePct),
			nullableInt(m.CPUPct), nullableInt(m.CPUDurationMin), nullableInt(m.MemoryPct), nullableInt(m.MemoryDurationMin),
			clip(m.ServiceName, 256), nullableInt(m.FailedSignInsCount), nullableInt(m.FailedSignInsWindowM),
			m.Severity, m.Enabled, now, m.Version)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrNotFound) {
		return TemplateMonitor{}, ErrNotFound
	}
	m.Version++
	return m, err
}

func (s *PgStore) DeleteTemplateMonitor(ctx context.Context, templateID, monitorID string) error {
	// Get tenant_id from template
	var tenantID string
	err := s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT tenant_id::text FROM monitor_templates WHERE id = $1::uuid`, templateID).Scan(&tenantID)
	})
	if err != nil {
		return err
	}
	err = s.in(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM template_monitors WHERE id = $1::uuid AND tenant_id = $2::uuid AND template_id = $3::uuid`, monitorID, tenantID, templateID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
	return err
}

func (s *PgStore) SeedBuiltinMonitorTemplates(ctx context.Context, tenantID string) error {
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		// Check if already seeded
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM monitor_templates WHERE tenant_id = $1::uuid AND is_builtin = true)`, tenantID).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return nil
		}
		now := s.now().UTC()
		templateID := "00000000-0000-4000-8000-000000000000"
		// Insert builtin template
		if _, err := tx.Exec(ctx, `
			INSERT INTO monitor_templates (id, tenant_id, name, description, is_builtin, created_by, created_by_id, created_at, updated_at, version)
			VALUES ($1::uuid, $2::uuid, $3, $4, true, 'system', NULL, $5, $5, 1)
		`, templateID, tenantID, "Ruru Default Monitors", "Built-in monitors for offline, disk, CPU, memory, services, failed sign-ins, and Defender status.", now); err != nil {
			return err
		}
		// Insert builtin monitors
		monitors := []struct {
			id                      string
			kind                    string
			label                   string
			offline_minutes         *int
			disk_mount              string
			disk_free_pct           *int
			cpu_pct                 *int
			cpu_duration_min        *int
			memory_pct              *int
			memory_duration_min     *int
			service_name            string
			failed_signins_count    *int
			failed_signins_window_m *int
			severity                string
		}{
			{"00000000-0000-4000-8000-000000000001", "offline", "Device offline", intPtr(15), "", nil, nil, nil, nil, nil, "", nil, nil, "high"},
			{"00000000-0000-4000-8000-000000000002", "disk", "Low disk space", nil, "C:", intPtr(10), nil, nil, nil, nil, "", nil, nil, "medium"},
			{"00000000-0000-4000-8000-000000000003", "cpu", "High CPU usage", nil, "", nil, intPtr(90), intPtr(10), nil, nil, "", nil, nil, "medium"},
			{"00000000-0000-4000-8000-000000000004", "memory", "High memory usage", nil, "", nil, nil, nil, intPtr(90), intPtr(10), "", nil, nil, "medium"},
			{"00000000-0000-4000-8000-000000000005", "service", "Critical service stopped", nil, "", nil, nil, nil, nil, nil, "wuauserv", nil, nil, "high"},
			{"00000000-0000-4000-8000-000000000006", "failed_signins", "Many failed sign-ins", nil, "", nil, nil, nil, nil, nil, "", intPtr(5), intPtr(15), "high"},
			{"00000000-0000-4000-8000-000000000007", "defender", "Microsoft Defender disabled", nil, "", nil, nil, nil, nil, nil, "", nil, nil, "critical"},
		}
		for _, mon := range monitors {
			if _, err := tx.Exec(ctx, `
				INSERT INTO template_monitors (
					id, tenant_id, template_id, kind, label,
					offline_minutes, disk_mount, disk_free_pct,
					cpu_pct, cpu_duration_min, memory_pct, memory_duration_min,
					service_name, failed_signins_count, failed_signins_window_m,
					severity, enabled, created_at, updated_at, version
				) VALUES (
					$1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, true, $16, $16, 1
				)
			`, mon.id, tenantID, templateID, mon.kind, mon.label,
				nullableInt(mon.offline_minutes), mon.disk_mount, nullableInt(mon.disk_free_pct),
				nullableInt(mon.cpu_pct), nullableInt(mon.cpu_duration_min), nullableInt(mon.memory_pct), nullableInt(mon.memory_duration_min),
				mon.service_name, nullableInt(mon.failed_signins_count), nullableInt(mon.failed_signins_window_m),
				mon.severity, now); err != nil {
				return err
			}
		}
		return nil
	})
	return err
}

func nullableInt(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

const notificationChannelCols = `id::text, tenant_id::text, channel_type, name,
	webhook_url_enc, psa_config_enc, hmac_secret_enc,
	enabled, COALESCE(created_by::text,''), COALESCE(created_by_id::text,''), created_at, updated_at, version`

func scanNotificationChannel(row pgx.Row) (NotificationChannel, error) {
	var c NotificationChannel
	err := row.Scan(&c.ID, &c.TenantID, &c.ChannelType, &c.Name,
		&c.WebhookURLEnc, &c.PSAConfigEnc, &c.HMACSecretEnc,
		&c.Enabled, &c.CreatedBy, &c.CreatedByID, &c.CreatedAt, &c.UpdatedAt, &c.Version)
	return c, err
}

func (s *PgStore) ListNotificationChannels(ctx context.Context, clientID string) ([]NotificationChannel, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	out := []NotificationChannel{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels WHERE tenant_id = $1::uuid ORDER BY lower(name) ASC`, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanNotificationChannel(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) GetNotificationChannel(ctx context.Context, clientID, channelID string) (NotificationChannel, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(channelID) {
		return NotificationChannel{}, ErrNotFound
	}
	var c NotificationChannel
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels WHERE tenant_id = $1::uuid AND id = $2::uuid`, clientID, channelID)
		return row.Scan(&c.ID, &c.TenantID, &c.ChannelType, &c.Name,
			&c.WebhookURLEnc, &c.PSAConfigEnc, &c.HMACSecretEnc,
			&c.Enabled, &c.CreatedBy, &c.CreatedByID, &c.CreatedAt, &c.UpdatedAt, &c.Version)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return NotificationChannel{}, ErrNotFound
	}
	if err != nil {
		return NotificationChannel{}, err
	}
	// Decrypt secrets for internal use
	if c.WebhookURLEnc != "" {
		plain, err := s.openNotificationChannel(c.WebhookURLEnc)
		if err != nil {
			return NotificationChannel{}, fmt.Errorf("failed to decrypt webhook URL: %w", err)
		}
		c.WebhookURLEnc = plain
	}
	if c.PSAConfigEnc != "" {
		plain, err := s.openNotificationChannel(c.PSAConfigEnc)
		if err != nil {
			return NotificationChannel{}, fmt.Errorf("failed to decrypt PSA config: %w", err)
		}
		c.PSAConfigEnc = plain
	}
	if c.HMACSecretEnc != "" {
		plain, err := s.openNotificationChannel(c.HMACSecretEnc)
		if err != nil {
			return NotificationChannel{}, fmt.Errorf("failed to decrypt HMAC secret: %w", err)
		}
		c.HMACSecretEnc = plain
	}
	return c, nil
}

func (s *PgStore) CountTestNotifications(ctx context.Context, clientID string, since time.Time) (int, error) {
	if !isUUIDLiteral(clientID) {
		return 0, ErrNotFound
	}
	var count int
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT COUNT(*) FROM audit_log
			WHERE tenant_id = $1::uuid
			  AND action IN ('notification_channel.test_sent', 'notification_channel.test_failed')
			  AND at >= $2
		`, clientID, since).Scan(&count)
	})
	return count, err
}

func (s *PgStore) CreateNotificationChannel(ctx context.Context, c NotificationChannel, createdBy string, createdByID string) (NotificationChannel, error) {
	if !isUUIDLiteral(c.TenantID) {
		return NotificationChannel{}, ErrNotFound
	}
	if c.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return NotificationChannel{}, err
		}
		c.ID = id
	}
	now := s.now().UTC()
	c.CreatedBy = createdBy
	c.CreatedByID = createdByID
	c.CreatedAt = now
	c.UpdatedAt = now
	c.Version = 1

	webhookURLEnc, err := s.sealNotificationChannel(c.WebhookURLEnc)
	if err != nil {
		return NotificationChannel{}, err
	}
	psaConfigEnc, err := s.sealNotificationChannel(c.PSAConfigEnc)
	if err != nil {
		return NotificationChannel{}, err
	}
	hmacSecretEnc, err := s.sealNotificationChannel(c.HMACSecretEnc)
	if err != nil {
		return NotificationChannel{}, err
	}

	err = s.in(ctx, c.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO notification_channels (id, tenant_id, channel_type, name,
				webhook_url_enc, psa_config_enc, hmac_secret_enc,
				enabled, created_by, created_by_id, created_at, updated_at, version)
			VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10::uuid, $11, $12, $13)
		`, c.ID, c.TenantID, c.ChannelType, clip(c.Name, 128),
			nullableString(webhookURLEnc), nullableString(psaConfigEnc), nullableString(hmacSecretEnc),
			c.Enabled, clip(c.CreatedBy, 254), nullableString(c.CreatedByID), c.CreatedAt, c.UpdatedAt, c.Version)
		return err
	})
	return c, err
}

func (s *PgStore) sealNotificationChannel(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	if s.SealNotificationChannel == nil {
		return "", errors.New("api: no key to seal notification channel secret")
	}
	sealed, err := s.SealNotificationChannel([]byte(plain))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func (s *PgStore) openNotificationChannel(sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	if s.OpenNotificationChannel == nil {
		return "", errors.New("api: no key to open notification channel secret")
	}
	decoded, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return "", err
	}
	plain, err := s.OpenNotificationChannel(decoded)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func (s *PgStore) UpdateNotificationChannel(ctx context.Context, c NotificationChannel, updatedBy string) (NotificationChannel, error) {
	webhookURLEnc, err := s.sealNotificationChannel(c.WebhookURLEnc)
	if err != nil {
		return NotificationChannel{}, err
	}
	psaConfigEnc, err := s.sealNotificationChannel(c.PSAConfigEnc)
	if err != nil {
		return NotificationChannel{}, err
	}
	hmacSecretEnc, err := s.sealNotificationChannel(c.HMACSecretEnc)
	if err != nil {
		return NotificationChannel{}, err
	}

	err = s.in(ctx, c.TenantID, func(tx pgx.Tx) error {
		now := s.now().UTC()
		tag, err := tx.Exec(ctx, `
			UPDATE notification_channels
			   SET name = $3, channel_type = $4,
			       webhook_url_enc = $5, psa_config_enc = $6, hmac_secret_enc = $7,
			       enabled = $8, updated_at = $9, version = version + 1
			 WHERE id = $1::uuid AND tenant_id = $2::uuid AND version = $10
		`, c.ID, c.TenantID, clip(c.Name, 128), c.ChannelType,
			nullableString(webhookURLEnc), nullableString(psaConfigEnc), nullableString(hmacSecretEnc),
			c.Enabled, now, c.Version)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrNotFound) {
		return NotificationChannel{}, ErrNotFound
	}
	c.Version++
	return c, err
}

func (s *PgStore) DeleteNotificationChannel(ctx context.Context, clientID, channelID string) error {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(channelID) {
		return ErrNotFound
	}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM notification_channels WHERE tenant_id = $1::uuid AND id = $2::uuid`, clientID, channelID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
	return err
}

func (s *PgStore) TestNotificationChannel(ctx context.Context, clientID, channelID string) (bool, string, error) {
	return false, "", errors.New("TestNotificationChannel is deprecated; use GetNotificationChannel and handleTestNotificationChannel HTTP handler instead")
}

const alertRuleCols = `id::text, tenant_id::text, COALESCE(monitor_template_id::text,''), template_version,
	name, description, monitor_kinds, min_severity, channel_ids, email_recipient_ids,
	quiet_start_utc, quiet_end_utc, auto_resolve_minutes, cooldown_minutes, enabled,
	COALESCE(created_by::text,''), COALESCE(created_by_id::text,''), created_at, updated_at, version`

func scanAlertRule(row pgx.Row) (AlertRule, error) {
	var r AlertRule
	var quietStart, quietEnd sqlNullTime
	err := row.Scan(&r.ID, &r.TenantID, &r.MonitorTemplateID, &r.TemplateVersion,
		&r.Name, &r.Description, &r.MonitorKinds, &r.MinSeverity, &r.ChannelIDs, &r.EmailRecipientIDs,
		&quietStart, &quietEnd, &r.AutoResolveMinutes, &r.CooldownMinutes, &r.Enabled,
		&r.CreatedBy, &r.CreatedByID, &r.CreatedAt, &r.UpdatedAt, &r.Version)
	if quietStart.Valid {
		r.QuietStartUTC = ptrString(quietStart.Time.Format("15:04:05"))
	}
	if quietEnd.Valid {
		r.QuietEndUTC = ptrString(quietEnd.Time.Format("15:04:05"))
	}
	return r, err
}

func ptrString(s string) *string { return &s }

func (s *PgStore) ListAlertRules(ctx context.Context, clientID string) ([]AlertRule, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	out := []AlertRule{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+alertRuleCols+` FROM alert_rules WHERE tenant_id = $1::uuid ORDER BY created_at DESC`, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanAlertRule(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) CreateAlertRule(ctx context.Context, r AlertRule, createdBy string, createdByID string) (AlertRule, error) {
	if !isUUIDLiteral(r.TenantID) {
		return AlertRule{}, ErrNotFound
	}
	if r.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return AlertRule{}, err
		}
		r.ID = id
	}
	now := s.now().UTC()
	r.CreatedBy = createdBy
	r.CreatedByID = createdByID
	r.CreatedAt = now
	r.UpdatedAt = now
	r.Version = 1
	if r.CooldownMinutes == 0 {
		r.CooldownMinutes = 60
	}
	err := s.in(ctx, r.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO alert_rules (
				id, tenant_id, monitor_template_id, template_version,
				name, description, monitor_kinds, min_severity, channel_ids, email_recipient_ids,
				quiet_start_utc, quiet_end_utc, auto_resolve_minutes, cooldown_minutes, enabled,
				created_by, created_by_id, created_at, updated_at, version
			) VALUES (
				$1::uuid, $2::uuid, $3::uuid, $4,
				$5, $6, $7, $8, $9, $10,
				$11::time, $12::time, $13, $14, $15,
				$16, $17::uuid, $18, $19, $20
			)
		`, r.ID, r.TenantID, r.MonitorTemplateID, r.TemplateVersion,
			clip(r.Name, 128), clip(r.Description, 1000), r.MonitorKinds, r.MinSeverity, r.ChannelIDs, r.EmailRecipientIDs,
			nullableStringPtr(r.QuietStartUTC), nullableStringPtr(r.QuietEndUTC), r.AutoResolveMinutes, r.CooldownMinutes, r.Enabled,
			clip(r.CreatedBy, 254), nullableString(r.CreatedByID), r.CreatedAt, r.UpdatedAt, r.Version)
		return err
	})
	return r, err
}

func (s *PgStore) UpdateAlertRule(ctx context.Context, r AlertRule, updatedBy string) (AlertRule, error) {
	err := s.in(ctx, r.TenantID, func(tx pgx.Tx) error {
		now := s.now().UTC()
		tag, err := tx.Exec(ctx, `
			UPDATE alert_rules
			   SET name = $3, description = $4, monitor_template_id = $5::uuid, template_version = $6,
			       monitor_kinds = $7, min_severity = $8, channel_ids = $9, email_recipient_ids = $10,
			       quiet_start_utc = $11::time, quiet_end_utc = $12::time, auto_resolve_minutes = $13, cooldown_minutes = $14, enabled = $15,
			       updated_at = $16, version = version + 1
			 WHERE id = $1::uuid AND tenant_id = $2::uuid AND version = $17
		`, r.ID, r.TenantID, clip(r.Name, 128), clip(r.Description, 1000), r.MonitorTemplateID, r.TemplateVersion,
			r.MonitorKinds, r.MinSeverity, r.ChannelIDs, r.EmailRecipientIDs,
			nullableStringPtr(r.QuietStartUTC), nullableStringPtr(r.QuietEndUTC), r.AutoResolveMinutes, r.CooldownMinutes, r.Enabled,
			now, r.Version)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrNotFound) {
		return AlertRule{}, ErrNotFound
	}
	r.Version++
	return r, err
}

func (s *PgStore) DeleteAlertRule(ctx context.Context, clientID, ruleID string) error {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(ruleID) {
		return ErrNotFound
	}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM alert_rules WHERE tenant_id = $1::uuid AND id = $2::uuid`, clientID, ruleID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
	return err
}

const alertRuleMatchCols = `id::text, tenant_id::text, alert_rule_id::text, device_id::text,
	monitor_kind, fingerprint, status, first_fired_at, last_fired_at, resolved_at, notified_at,
	fire_count, flap_count, flap_window_start, flap_suppressed_until, last_state, created_at`

func scanAlertRuleMatch(row pgx.Row) (AlertRuleMatch, error) {
	var m AlertRuleMatch
	var resolvedAt, notifiedAt, flapWindowStart, flapSuppressedUntil sqlNullTime
	err := row.Scan(&m.ID, &m.TenantID, &m.AlertRuleID, &m.DeviceID,
		&m.MonitorKind, &m.Fingerprint, &m.Status, &m.FirstFiredAt, &m.LastFiredAt,
		&resolvedAt, &notifiedAt, &m.FireCount, &m.FlapCount, &flapWindowStart, &flapSuppressedUntil, &m.LastState, &m.CreatedAt)
	if resolvedAt.Valid {
		m.ResolvedAt = &resolvedAt.Time
	}
	if notifiedAt.Valid {
		m.NotifiedAt = &notifiedAt.Time
	}
	if flapWindowStart.Valid {
		m.FlapWindowStart = &flapWindowStart.Time
	}
	if flapSuppressedUntil.Valid {
		m.FlapSuppressedUntil = &flapSuppressedUntil.Time
	}
	return m, err
}

func (s *PgStore) CreateAlertRuleMatch(ctx context.Context, m AlertRuleMatch) (AlertRuleMatch, error) {
	if m.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return AlertRuleMatch{}, err
		}
		m.ID = id
	}
	now := s.now().UTC()
	m.FirstFiredAt = now
	m.LastFiredAt = now
	m.FireCount = 1
	m.FlapCount = 0
	m.LastState = m.Status
	m.CreatedAt = now
	err := s.DB.InTenants(ctx, []string{m.TenantID}, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO alert_rule_matches (
				id, tenant_id, alert_rule_id, device_id,
				monitor_kind, fingerprint, status, first_fired_at, last_fired_at,
				resolved_at, notified_at, fire_count, flap_count, flap_window_start, flap_suppressed_until, last_state, created_at
			) VALUES (
				$1::uuid, $2::uuid, $3::uuid, $4::uuid,
				$5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17
			)
			ON CONFLICT (tenant_id, alert_rule_id, device_id, fingerprint) DO UPDATE SET
				status = EXCLUDED.status,
				last_fired_at = EXCLUDED.last_fired_at,
				fire_count = alert_rule_matches.fire_count + 1,
				updated_at = EXCLUDED.updated_at
		`, m.ID, m.TenantID, m.AlertRuleID, m.DeviceID,
			m.MonitorKind, m.Fingerprint, m.Status, m.FirstFiredAt, m.LastFiredAt,
			nullableTime(m.ResolvedAt), nullableTime(m.NotifiedAt), m.FireCount, m.FlapCount, nullableTime(m.FlapWindowStart), nullableTime(m.FlapSuppressedUntil), m.LastState, m.CreatedAt)
		return err
	})
	return m, err
}

func (s *PgStore) GetAlertRuleMatch(ctx context.Context, clientID, ruleID, deviceID, fingerprint string) (AlertRuleMatch, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(ruleID) || !isUUIDLiteral(deviceID) {
		return AlertRuleMatch{}, ErrNotFound
	}
	var m AlertRuleMatch
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var resolvedAt, notifiedAt, flapWindowStart, flapSuppressedUntil sqlNullTime
		err := tx.QueryRow(ctx, `SELECT `+alertRuleMatchCols+` FROM alert_rule_matches WHERE tenant_id = $1::uuid AND alert_rule_id = $2::uuid AND device_id = $3::uuid AND fingerprint = $4`, clientID, ruleID, deviceID, fingerprint).Scan(
			&m.ID, &m.TenantID, &m.AlertRuleID, &m.DeviceID,
			&m.MonitorKind, &m.Fingerprint, &m.Status, &m.FirstFiredAt, &m.LastFiredAt,
			&resolvedAt, &notifiedAt, &m.FireCount, &m.FlapCount, &flapWindowStart, &flapSuppressedUntil, &m.LastState, &m.CreatedAt)
		if resolvedAt.Valid {
			m.ResolvedAt = &resolvedAt.Time
		}
		if notifiedAt.Valid {
			m.NotifiedAt = &notifiedAt.Time
		}
		if flapWindowStart.Valid {
			m.FlapWindowStart = &flapWindowStart.Time
		}
		if flapSuppressedUntil.Valid {
			m.FlapSuppressedUntil = &flapSuppressedUntil.Time
		}
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return AlertRuleMatch{}, ErrNotFound
	}
	return m, err
}

func (s *PgStore) UpdateAlertRuleMatch(ctx context.Context, m AlertRuleMatch) (AlertRuleMatch, error) {
	err := s.DB.InTenants(ctx, []string{m.TenantID}, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE alert_rule_matches
			   SET status = $3, last_fired_at = $4, resolved_at = $5, notified_at = $6, fire_count = $7,
			       flap_count = $8, flap_window_start = $9, flap_suppressed_until = $10, last_state = $11
			 WHERE id = $1::uuid AND tenant_id = $2::uuid
		`, m.ID, m.TenantID, m.Status, m.LastFiredAt, nullableTime(m.ResolvedAt), nullableTime(m.NotifiedAt), m.FireCount,
			m.FlapCount, nullableTime(m.FlapWindowStart), nullableTime(m.FlapSuppressedUntil), m.LastState)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return AlertRuleMatch{}, ErrNotFound
	}
	return m, err
}

func (s *PgStore) ListAlertRuleMatches(ctx context.Context, clientID string, status string, limit int) ([]AlertRuleMatch, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	out := []AlertRuleMatch{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		query := `SELECT ` + alertRuleMatchCols + ` FROM alert_rule_matches WHERE tenant_id = $1::uuid`
		args := []any{clientID}
		argIdx := 2
		if status != "" {
			query += fmt.Sprintf(" AND status = $%d", argIdx)
			args = append(args, status)
			argIdx++
		}
		query += " ORDER BY last_fired_at DESC"
		if limit > 0 {
			query += fmt.Sprintf(" LIMIT $%d", argIdx)
			args = append(args, limit)
		}
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			m, err := scanAlertRuleMatch(rows)
			if err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}

const notificationDeliveryCols = `id::text, tenant_id::text, COALESCE(alert_rule_id::text,''), COALESCE(channel_id::text,''), COALESCE(match_id::text,''),
	channel_type, status, COALESCE(error_message,''), COALESCE(response_status,0), COALESCE(response_body,''), sent_at`

func scanNotificationDelivery(row pgx.Row) (NotificationDelivery, error) {
	var d NotificationDelivery
	err := row.Scan(&d.ID, &d.TenantID, &d.AlertRuleID, &d.ChannelID, &d.MatchID,
		&d.ChannelType, &d.Status, &d.ErrorMessage, &d.ResponseStatus, &d.ResponseBody, &d.SentAt)
	return d, err
}

func (s *PgStore) ListNotificationDeliveries(ctx context.Context, clientID string, limit int) ([]NotificationDelivery, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	out := []NotificationDelivery{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		query := `SELECT ` + notificationDeliveryCols + ` FROM notification_deliveries WHERE tenant_id = $1::uuid ORDER BY sent_at DESC`
		args := []any{clientID}
		if limit > 0 {
			query += fmt.Sprintf(" LIMIT $%d", len(args)+1)
			args = append(args, limit)
		}
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			d, err := scanNotificationDelivery(rows)
			if err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) CreateNotificationDelivery(ctx context.Context, d NotificationDelivery) (NotificationDelivery, error) {
	if d.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return NotificationDelivery{}, err
		}
		d.ID = id
	}
	d.SentAt = s.now().UTC()
	err := s.DB.InTenants(ctx, []string{d.TenantID}, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO notification_deliveries (
				id, tenant_id, alert_rule_id, channel_id, match_id,
				channel_type, status, error_message, response_status, response_body, sent_at
			) VALUES (
				$1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid,
				$6, $7, $8, $9, $10, $11
			)
		`, d.ID, d.TenantID, d.AlertRuleID, d.ChannelID, d.MatchID,
			d.ChannelType, d.Status, d.ErrorMessage, d.ResponseStatus, d.ResponseBody, d.SentAt)
		return err
	})
	return d, err
}

// --- B-065 Script library and remote shell (PgStore) ---

const scriptLibraryCols = `id, COALESCE(tenant_id::text,''), name, description, script_type, is_builtin, created_by, COALESCE(created_by_id::text,''), created_at`

func scanScriptLibrary(row pgx.Row) (ScriptLibraryRecord, error) {
	var r ScriptLibraryRecord
	err := row.Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &r.ScriptType, &r.IsBuiltin, &r.CreatedBy, &r.CreatedByID, &r.CreatedAt)
	return r, err
}

const scriptVersionCols = `id, script_id, COALESCE(tenant_id::text,''), version, content, content_sha256, params_schema, created_by, COALESCE(created_by_id::text,''), created_at`

func scanScriptVersion(row pgx.Row) (ScriptVersionRecord, error) {
	var r ScriptVersionRecord
	err := row.Scan(&r.ID, &r.ScriptID, &r.TenantID, &r.Version, &r.Content, &r.ContentSHA256, &r.ParamsSchema, &r.CreatedBy, &r.CreatedByID, &r.CreatedAt)
	return r, err
}

const scriptExecutionCols = `id, tenant_id, script_id, script_version, device_id, command_id, params_json, status, exit_code, COALESCE(stdout,''), COALESCE(stderr,''), started_at, completed_at, created_at`

func scanScriptExecution(row pgx.Row) (ScriptExecutionRecord, error) {
	var r ScriptExecutionRecord
	var exitCode sql.NullInt64
	var startedAt, completedAt sqlNullTime
	err := row.Scan(&r.ID, &r.TenantID, &r.ScriptID, &r.ScriptVersion, &r.DeviceID, &r.CommandID, &r.ParamsJSON, &r.Status, &exitCode, &r.Stdout, &r.Stderr, &startedAt, &completedAt, &r.CreatedAt)
	if err != nil {
		return r, err
	}
	if exitCode.Valid {
		v := int(exitCode.Int64)
		r.ExitCode = &v
	}
	if startedAt.Valid {
		r.StartedAt = &startedAt.Time
	}
	if completedAt.Valid {
		r.CompletedAt = &completedAt.Time
	}
	return r, err
}

// Built-in script catalogue (installation-scoped, read-only)
const builtinScriptCatalogueCols = `id, name, description, script_type, content, content_sha256, params_schema, version, created_by, created_at`

func scanBuiltinScriptCatalogue(row pgx.Row) (BuiltinScriptCatalogueRecord, error) {
	var r BuiltinScriptCatalogueRecord
	err := row.Scan(&r.ID, &r.Name, &r.Description, &r.ScriptType, &r.Content, &r.ContentSHA256, &r.ParamsSchema, &r.Version, &r.CreatedBy, &r.CreatedAt)
	return r, err
}

const builtinScriptVersionCols = `id, catalogue_id, version, content, content_sha256, params_schema, created_by, created_at`

func scanBuiltinScriptVersion(row pgx.Row) (BuiltinScriptVersionRecord, error) {
	var r BuiltinScriptVersionRecord
	err := row.Scan(&r.ID, &r.CatalogueID, &r.Version, &r.Content, &r.ContentSHA256, &r.ParamsSchema, &r.CreatedBy, &r.CreatedAt)
	return r, err
}

func (s *PgStore) ListScriptLibrary(ctx context.Context) ([]ScriptLibraryRecord, error) {
	var out []ScriptLibraryRecord
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+scriptLibraryCols+` FROM script_library ORDER BY created_at DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanScriptLibrary(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if errors.Is(err, ErrNoScope) {
		return nil, nil
	}
	return out, err
}

func (s *PgStore) ListScriptLibraryForTenants(ctx context.Context, tenantIDs []string) ([]ScriptLibraryRecord, error) {
	if len(tenantIDs) == 0 {
		return []ScriptLibraryRecord{}, nil
	}
	var out []ScriptLibraryRecord
	err := s.DB.InTenants(ctx, tenantIDs, false, func(tx pgx.Tx) error {
		placeholders := make([]string, len(tenantIDs))
		args := make([]any, len(tenantIDs))
		for i, id := range tenantIDs {
			placeholders[i] = fmt.Sprintf("$%d", i+1)
			args[i] = id
		}
		query := fmt.Sprintf(`SELECT `+scriptLibraryCols+` FROM script_library WHERE tenant_id IN (%s) ORDER BY created_at DESC`, strings.Join(placeholders, ","))
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanScriptLibrary(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) CreateScriptLibrary(ctx context.Context, rec ScriptLibraryRecord) (ScriptLibraryRecord, error) {
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return ScriptLibraryRecord{}, err
		}
		rec.ID = id
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = s.now().UTC()
	}
	rec.IsBuiltin = false // Custom scripts are never built-in
	err := s.in(ctx, rec.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO script_library (id, tenant_id, name, description, script_type, is_builtin, created_by, created_by_id, created_at)
			VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8, $9)
		`, rec.ID, rec.TenantID, rec.Name, rec.Description, rec.ScriptType, rec.IsBuiltin, rec.CreatedBy, nullableUUID(rec.CreatedByID), rec.CreatedAt.UTC())
		return err
	})
	return rec, err
}

func (s *PgStore) GetScriptLibrary(ctx context.Context, scriptID string) (ScriptLibraryRecord, error) {
	var rec ScriptLibraryRecord
	// First get the tenant_id from the script
	var tenantID string
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT tenant_id::text FROM script_library WHERE id = $1`, scriptID).Scan(&tenantID)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ScriptLibraryRecord{}, ErrNotFound
		}
		return ScriptLibraryRecord{}, err
	}
	err = s.in(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT `+scriptLibraryCols+` FROM script_library WHERE id = $1`, scriptID).Scan(
			&rec.ID, &rec.TenantID, &rec.Name, &rec.Description, &rec.ScriptType, &rec.IsBuiltin, &rec.CreatedBy, &rec.CreatedByID, &rec.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return rec, err
}

func (s *PgStore) UpdateScriptLibrary(ctx context.Context, scriptID, name, description string) (ScriptLibraryRecord, error) {
	var rec ScriptLibraryRecord
	// First get the tenant_id from the script
	var tenantID string
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT tenant_id::text FROM script_library WHERE id = $1`, scriptID).Scan(&tenantID)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ScriptLibraryRecord{}, ErrNotFound
		}
		return ScriptLibraryRecord{}, err
	}
	err = s.in(ctx, tenantID, func(tx pgx.Tx) error {
		query := `UPDATE script_library SET `
		args := []any{scriptID}
		argIdx := 2
		if name != "" {
			query += fmt.Sprintf("name = $%d, ", argIdx)
			args = append(args, name)
			argIdx++
		}
		if description != "" {
			query += fmt.Sprintf("description = $%d, ", argIdx)
			args = append(args, description)
			argIdx++
		}
		query = strings.TrimSuffix(query, ", ") + fmt.Sprintf(` WHERE id = $1 AND tenant_id = $%d::uuid`, argIdx)
		args = append(args, tenantID)
		_, err := tx.Exec(ctx, query, args...)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT `+scriptLibraryCols+` FROM script_library WHERE id = $1 AND tenant_id = $2::uuid`, scriptID, tenantID).Scan(
			&rec.ID, &rec.TenantID, &rec.Name, &rec.Description, &rec.ScriptType, &rec.IsBuiltin, &rec.CreatedBy, &rec.CreatedByID, &rec.CreatedAt)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ScriptLibraryRecord{}, ErrNotFound
		}
		return ScriptLibraryRecord{}, err
	}
	return rec, nil
}

func (s *PgStore) DeleteScriptLibrary(ctx context.Context, scriptID string) error {
	// First get the tenant_id from the script
	var tenantID string
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT tenant_id::text FROM script_library WHERE id = $1`, scriptID).Scan(&tenantID)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	return s.in(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM script_library WHERE id = $1 AND tenant_id = $2::uuid`, scriptID, tenantID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (s *PgStore) ListScriptVersions(ctx context.Context, scriptID string) ([]ScriptVersionRecord, error) {
	var out []ScriptVersionRecord
	// First get the tenant_id from the script
	var tenantID string
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT tenant_id::text FROM script_library WHERE id = $1`, scriptID).Scan(&tenantID)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return []ScriptVersionRecord{}, nil
		}
		return nil, err
	}
	err = s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+scriptVersionCols+` FROM script_versions WHERE script_id = $1 ORDER BY version DESC`, scriptID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanScriptVersion(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) ListScriptVersionsForTenant(ctx context.Context, scriptID string, tenantID string) ([]ScriptVersionRecord, error) {
	var out []ScriptVersionRecord
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+scriptVersionCols+` FROM script_versions WHERE script_id = $1 ORDER BY version DESC`, scriptID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanScriptVersion(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) CreateScriptVersion(ctx context.Context, rec ScriptVersionRecord) (ScriptVersionRecord, error) {
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return ScriptVersionRecord{}, err
		}
		rec.ID = id
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = s.now().UTC()
	}
	// Get tenant_id from the script
	var tenantID string
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT tenant_id::text FROM script_library WHERE id = $1`, rec.ScriptID).Scan(&tenantID)
	})
	if err != nil {
		return ScriptVersionRecord{}, err
	}
	rec.TenantID = tenantID
	err = s.in(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO script_versions (id, script_id, tenant_id, version, content, content_sha256, params_schema, created_by, created_by_id, created_at)
			VALUES ($1, $2::uuid, $3::uuid, $4, $5, $6, $7, $8, $9, $10)
		`, rec.ID, rec.ScriptID, rec.TenantID, rec.Version, rec.Content, rec.ContentSHA256, rec.ParamsSchema, rec.CreatedBy, nullableUUID(rec.CreatedByID), rec.CreatedAt.UTC())
		return err
	})
	return rec, err
}

func (s *PgStore) GetScriptVersion(ctx context.Context, scriptID string, version int) (ScriptVersionRecord, error) {
	var rec ScriptVersionRecord
	// First get the tenant_id from the script
	var tenantID string
	err := s.in(ctx, "", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT tenant_id::text FROM script_library WHERE id = $1`, scriptID).Scan(&tenantID)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ScriptVersionRecord{}, ErrNotFound
		}
		return ScriptVersionRecord{}, err
	}
	err = s.in(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT `+scriptVersionCols+` FROM script_versions WHERE script_id = $1 AND version = $2`, scriptID, version).Scan(
			&rec.ID, &rec.ScriptID, &rec.TenantID, &rec.Version, &rec.Content, &rec.ContentSHA256, &rec.ParamsSchema, &rec.CreatedBy, &rec.CreatedByID, &rec.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return rec, err
}

func (s *PgStore) ListClientScriptLibrary(ctx context.Context, clientID string) ([]ScriptLibraryRecord, error) {
	var out []ScriptLibraryRecord
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+scriptLibraryCols+` FROM script_library WHERE tenant_id = $1 ORDER BY created_at DESC`, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanScriptLibrary(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// T-098 Built-in script catalogue (installation-scoped, read-only)
func (s *PgStore) ListBuiltinScriptCatalogue(ctx context.Context) ([]BuiltinScriptCatalogueRecord, error) {
	var out []BuiltinScriptCatalogueRecord
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+builtinScriptCatalogueCols+` FROM builtin_script_catalogue ORDER BY created_at DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanBuiltinScriptCatalogue(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) GetBuiltinScriptCatalogue(ctx context.Context, catalogueID string) (BuiltinScriptCatalogueRecord, error) {
	var rec BuiltinScriptCatalogueRecord
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT `+builtinScriptCatalogueCols+` FROM builtin_script_catalogue WHERE id = $1`, catalogueID).Scan(
			&rec.ID, &rec.Name, &rec.Description, &rec.ScriptType, &rec.Content, &rec.ContentSHA256, &rec.ParamsSchema, &rec.Version, &rec.CreatedBy, &rec.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return rec, err
}

func (s *PgStore) ListBuiltinScriptVersions(ctx context.Context, catalogueID string) ([]BuiltinScriptVersionRecord, error) {
	var out []BuiltinScriptVersionRecord
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+builtinScriptVersionCols+` FROM builtin_script_versions WHERE catalogue_id = $1 ORDER BY version DESC`, catalogueID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanBuiltinScriptVersion(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) GetBuiltinScriptVersion(ctx context.Context, catalogueID string, version int) (BuiltinScriptVersionRecord, error) {
	var rec BuiltinScriptVersionRecord
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT `+builtinScriptVersionCols+` FROM builtin_script_versions WHERE catalogue_id = $1 AND version = $2`, catalogueID, version).Scan(
			&rec.ID, &rec.CatalogueID, &rec.Version, &rec.Content, &rec.ContentSHA256, &rec.ParamsSchema, &rec.CreatedBy, &rec.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return rec, err
}

func (s *PgStore) RecordScriptExecution(ctx context.Context, rec ScriptExecutionRecord) error {
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return err
		}
		rec.ID = id
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = s.now().UTC()
	}
	paramsJSON := rec.ParamsJSON
	if len(paramsJSON) == 0 {
		paramsJSON = []byte(`{}`)
	}
	return s.in(ctx, rec.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO script_executions (id, tenant_id, script_id, script_version, device_id, command_id, params_json, status, exit_code, stdout, stderr, started_at, completed_at, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		`, rec.ID, rec.TenantID, rec.ScriptID, rec.ScriptVersion, rec.DeviceID, rec.CommandID, paramsJSON, rec.Status, rec.ExitCode, rec.Stdout, rec.Stderr, rec.StartedAt, rec.CompletedAt, rec.CreatedAt.UTC())
		return err
	})
}

func (s *PgStore) ListScriptExecutions(ctx context.Context, clientID string, limit int) ([]ScriptExecutionRecord, error) {
	var out []ScriptExecutionRecord
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		query := `SELECT ` + scriptExecutionCols + ` FROM script_executions WHERE tenant_id = $1 ORDER BY created_at DESC`
		args := []any{clientID}
		if limit > 0 {
			query += fmt.Sprintf(" LIMIT $%d", len(args)+1)
			args = append(args, limit)
		}
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanScriptExecution(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) ListDeviceScriptExecutions(ctx context.Context, clientID, deviceID string, limit int) ([]ScriptExecutionRecord, error) {
	var out []ScriptExecutionRecord
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		query := `SELECT ` + scriptExecutionCols + ` FROM script_executions WHERE tenant_id = $1 AND device_id = $2 ORDER BY created_at DESC`
		args := []any{clientID, deviceID}
		if limit > 0 {
			query += fmt.Sprintf(" LIMIT $%d", len(args)+1)
			args = append(args, limit)
		}
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanScriptExecution(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// BitLocker drive status ------------------------------------------------------

const bitlockerDriveStatusCols = `id::text, tenant_id::text, device_id::text, mount, drive_type, protection_status, encryption_method, conversion_status, tpm_protector, key_protector_types, reported_at`

func scanBitLockerDriveStatus(row pgx.Row) (BitLockerDriveStatus, error) {
	var r BitLockerDriveStatus
	err := row.Scan(&r.ID, &r.ClientID, &r.DeviceID, &r.Mount, &r.DriveType, &r.ProtectionStatus, &r.EncryptionMethod, &r.ConversionStatus, &r.TPMProtector, &r.KeyProtectorTypes, &r.ReportedAt)
	return r, err
}

func (s *PgStore) UpsertBitLockerDriveStatus(ctx context.Context, rec BitLockerDriveStatus) error {
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return err
		}
		rec.ID = id
	}
	if rec.ReportedAt.IsZero() {
		rec.ReportedAt = s.now().UTC()
	}
	return s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO bitlocker_drive_status (id, tenant_id, device_id, mount, drive_type, protection_status, encryption_method, conversion_status, tpm_protector, key_protector_types, reported_at)
			VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, $8, $9, $10, $11)
			ON CONFLICT (tenant_id, device_id, mount) DO UPDATE SET
				drive_type = EXCLUDED.drive_type,
				protection_status = EXCLUDED.protection_status,
				encryption_method = EXCLUDED.encryption_method,
				conversion_status = EXCLUDED.conversion_status,
				tpm_protector = EXCLUDED.tpm_protector,
				key_protector_types = EXCLUDED.key_protector_types,
				reported_at = EXCLUDED.reported_at`,
			rec.ID, rec.ClientID, rec.DeviceID, rec.Mount, rec.DriveType, rec.ProtectionStatus, rec.EncryptionMethod, rec.ConversionStatus, rec.TPMProtector, rec.KeyProtectorTypes, rec.ReportedAt)
		return err
	})
}

func (s *PgStore) ListBitLockerDriveStatus(ctx context.Context, clientID, deviceID string) ([]BitLockerDriveStatus, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(deviceID) {
		return nil, ErrNotFound
	}
	var out []BitLockerDriveStatus
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+bitlockerDriveStatusCols+` FROM bitlocker_drive_status WHERE tenant_id = $1 AND device_id = $2 ORDER BY mount`, clientID, deviceID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanBitLockerDriveStatus(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// BitLocker recovery key escrow ----------------------------------------------

const bitlockerRecoveryKeyCols = `id::text, tenant_id::text, device_id::text, mount, key_id, ciphertext, nonce, client_public_key, escrowed_at, rotation_due_at`

func scanBitLockerRecoveryKey(row pgx.Row) (BitLockerRecoveryKey, error) {
	var r BitLockerRecoveryKey
	var rotationDueAt sqlNullTime
	err := row.Scan(&r.ID, &r.ClientID, &r.DeviceID, &r.Mount, &r.KeyID, &r.Ciphertext, &r.Nonce, &r.ClientPublicKey, &r.EscrowedAt, &rotationDueAt)
	if err != nil {
		return r, err
	}
	if rotationDueAt.Valid {
		t := rotationDueAt.Time
		r.RotationDueAt = &t
	}
	return r, err
}

func (s *PgStore) CreateBitLockerRecoveryKey(ctx context.Context, rec BitLockerRecoveryKey) (BitLockerRecoveryKey, error) {
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return BitLockerRecoveryKey{}, err
		}
		rec.ID = id
	}
	if rec.EscrowedAt.IsZero() {
		rec.EscrowedAt = s.now().UTC()
	}
	var out BitLockerRecoveryKey
	err := s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			INSERT INTO bitlocker_recovery_keys (id, tenant_id, device_id, mount, key_id, ciphertext, nonce, client_public_key, escrowed_at, rotation_due_at)
			VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (tenant_id, device_id, mount, key_id) DO UPDATE SET
				ciphertext = EXCLUDED.ciphertext,
				nonce = EXCLUDED.nonce,
				client_public_key = EXCLUDED.client_public_key,
				escrowed_at = EXCLUDED.escrowed_at,
				rotation_due_at = EXCLUDED.rotation_due_at
			RETURNING `+bitlockerRecoveryKeyCols,
			rec.ID, rec.ClientID, rec.DeviceID, rec.Mount, rec.KeyID, rec.Ciphertext, rec.Nonce, rec.ClientPublicKey, rec.EscrowedAt, rec.RotationDueAt)
		var scanErr error
		out, scanErr = scanBitLockerRecoveryKey(row)
		return scanErr
	})
	return out, err
}

func (s *PgStore) GetBitLockerRecoveryKey(ctx context.Context, clientID, keyID string) (BitLockerRecoveryKey, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(keyID) {
		return BitLockerRecoveryKey{}, ErrNotFound
	}
	var out BitLockerRecoveryKey
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT `+bitlockerRecoveryKeyCols+` FROM bitlocker_recovery_keys WHERE tenant_id = $1 AND id = $2`, clientID, keyID).Scan(
			&out.ID, &out.ClientID, &out.DeviceID, &out.Mount, &out.KeyID, &out.Ciphertext, &out.Nonce, &out.ClientPublicKey, &out.EscrowedAt, &out.RotationDueAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return out, err
}

func (s *PgStore) ListBitLockerRecoveryKeys(ctx context.Context, clientID, deviceID string) ([]BitLockerRecoveryKey, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(deviceID) {
		return nil, ErrNotFound
	}
	var out []BitLockerRecoveryKey
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+bitlockerRecoveryKeyCols+` FROM bitlocker_recovery_keys WHERE tenant_id = $1 AND device_id = $2 ORDER BY escrowed_at DESC`, clientID, deviceID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanBitLockerRecoveryKey(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// BitLocker key access audit -------------------------------------------------

const bitlockerKeyAccessAuditCols = `id::text, tenant_id::text, key_id::text, device_id::text, COALESCE(admin_id::text,''), admin_email, reason, stepup_verified, accessed_at, COALESCE(client_ip::text,'')`

func scanBitLockerKeyAccessAudit(row pgx.Row) (BitLockerKeyAccessAudit, error) {
	var r BitLockerKeyAccessAudit
	err := row.Scan(&r.ID, &r.ClientID, &r.KeyID, &r.DeviceID, &r.AdminID, &r.AdminEmail, &r.Reason, &r.StepUpVerified, &r.AccessedAt, &r.ClientIP)
	return r, err
}

func (s *PgStore) CreateBitLockerKeyAccessAudit(ctx context.Context, rec BitLockerKeyAccessAudit) (BitLockerKeyAccessAudit, error) {
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return BitLockerKeyAccessAudit{}, err
		}
		rec.ID = id
	}
	if rec.AccessedAt.IsZero() {
		rec.AccessedAt = s.now().UTC()
	}
	var out BitLockerKeyAccessAudit
	err := s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			INSERT INTO bitlocker_key_access_audit (id, tenant_id, key_id, device_id, admin_id, admin_email, reason, stepup_verified, accessed_at, client_ip)
			VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid, $6, $7, $8, $9, $10)
			RETURNING `+bitlockerKeyAccessAuditCols,
			rec.ID, rec.ClientID, rec.KeyID, rec.DeviceID, rec.AdminID, rec.AdminEmail, rec.Reason, rec.StepUpVerified, rec.AccessedAt, rec.ClientIP)
		var scanErr error
		out, scanErr = scanBitLockerKeyAccessAudit(row)
		return scanErr
	})
	return out, err
}

func (s *PgStore) ListBitLockerKeyAccessAudit(ctx context.Context, clientID, keyID string) ([]BitLockerKeyAccessAudit, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(keyID) {
		return nil, ErrNotFound
	}
	var out []BitLockerKeyAccessAudit
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+bitlockerKeyAccessAuditCols+` FROM bitlocker_key_access_audit WHERE tenant_id = $1 AND key_id = $2 ORDER BY accessed_at DESC`, clientID, keyID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanBitLockerKeyAccessAudit(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// White label branding ----------------------------------------------------

// MSPBranding holds the white label branding for the installing MSP (IsSelf tenant).
// MSP branding is stored on the installation-wide "self" tenant.
func (s *PgStore) GetMSPBranding(ctx context.Context) (MSPBranding, error) {
	var b MSPBranding
	// Find the IsSelf tenant (the MSP)
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		var logo []byte
		err := tx.QueryRow(ctx, `SELECT msp_logo, msp_name, msp_colour FROM tenants WHERE is_self = true LIMIT 1`).Scan(&logo, &b.Name, &b.Colour)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		b.Logo = logo
		b.HasLogo = len(logo) > 0
		return err
	})
	return b, err
}

func (s *PgStore) SaveMSPBranding(ctx context.Context, b MSPBranding, updatedBy string) (MSPBranding, error) {
	now := s.now().UTC()
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE tenants SET msp_logo = $1, msp_name = $2, msp_colour = $3, updated_at = $4 WHERE is_self = true`,
			b.Logo, clip(b.Name, 128), b.Colour, now)
		return err
	})
	if err != nil {
		return MSPBranding{}, err
	}
	b.HasLogo = len(b.Logo) > 0
	return b, nil
}

// ClientBranding holds the white label branding for a Client (used in reports).
func (s *PgStore) GetClientBranding(ctx context.Context, clientID string) (ClientBranding, error) {
	var b ClientBranding
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var logo []byte
		err := tx.QueryRow(ctx, `SELECT client_logo FROM tenants WHERE id = $1`, clientID).Scan(&logo)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		b.Logo = logo
		b.HasLogo = len(logo) > 0
		return err
	})
	return b, err
}

func (s *PgStore) SaveClientBranding(ctx context.Context, clientID string, b ClientBranding, updatedBy string) (ClientBranding, error) {
	now := s.now().UTC()
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE tenants SET client_logo = $1, updated_at = $2 WHERE id = $3`,
			b.Logo, now, clientID)
		return err
	})
	if err != nil {
		return ClientBranding{}, err
	}
	b.HasLogo = len(b.Logo) > 0
	return b, nil
}

func (s *PgStore) DeleteMSPLogo(ctx context.Context) error {
	now := s.now().UTC()
	return s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE tenants SET msp_logo = NULL, updated_at = $1 WHERE is_self = true`, now)
		return err
	})
}

func (s *PgStore) DeleteClientLogo(ctx context.Context, clientID string) error {
	now := s.now().UTC()
	return s.in(ctx, clientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE tenants SET client_logo = NULL, updated_at = $1 WHERE id = $2`, now, clientID)
		return err
	})
}

// Shadow copy schedules ---------------------------------------------------------

const shadowCopyScheduleCols = `id::text, tenant_id::text, device_id::text, volume_path, schedule_cron, enabled, max_storage_pct, created_at, updated_at`

func scanShadowCopySchedule(row pgx.Row) (ShadowCopyScheduleRecord, error) {
	var r ShadowCopyScheduleRecord
	err := row.Scan(&r.ID, &r.TenantID, &r.DeviceID, &r.VolumePath, &r.ScheduleCron, &r.Enabled, &r.MaxStoragePct, &r.CreatedAt, &r.UpdatedAt)
	return r, err
}

func (s *PgStore) ListShadowCopySchedules(ctx context.Context, clientID string) ([]ShadowCopyScheduleRecord, error) {
	var out []ShadowCopyScheduleRecord
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+shadowCopyScheduleCols+` FROM shadow_copy_schedules WHERE tenant_id = $1 ORDER BY created_at DESC`, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanShadowCopySchedule(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) CreateShadowCopySchedule(ctx context.Context, clientID string, req ShadowCopyScheduleCreateRequest) (ShadowCopyScheduleRecord, error) {
	var rec ShadowCopyScheduleRecord
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		id, err := newUUIDv4()
		if err != nil {
			return err
		}
		now := s.now().UTC()
		_, err = tx.Exec(ctx, `
			INSERT INTO shadow_copy_schedules (id, tenant_id, device_id, volume_path, schedule_cron, enabled, max_storage_pct, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		`, id, clientID, req.DeviceID, req.VolumePath, req.ScheduleCron, true, req.MaxStoragePct, now, now)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT `+shadowCopyScheduleCols+` FROM shadow_copy_schedules WHERE id = $1 AND tenant_id = $2`, id, clientID).Scan(
			&rec.ID, &rec.TenantID, &rec.DeviceID, &rec.VolumePath, &rec.ScheduleCron, &rec.Enabled, &rec.MaxStoragePct, &rec.CreatedAt, &rec.UpdatedAt)
	})
	return rec, err
}

func (s *PgStore) GetShadowCopySchedule(ctx context.Context, clientID, scheduleID string) (ShadowCopyScheduleRecord, error) {
	var rec ShadowCopyScheduleRecord
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT `+shadowCopyScheduleCols+` FROM shadow_copy_schedules WHERE id = $1 AND tenant_id = $2`, scheduleID, clientID).Scan(
			&rec.ID, &rec.TenantID, &rec.DeviceID, &rec.VolumePath, &rec.ScheduleCron, &rec.Enabled, &rec.MaxStoragePct, &rec.CreatedAt, &rec.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return rec, err
}

func (s *PgStore) UpdateShadowCopySchedule(ctx context.Context, clientID, scheduleID string, req ShadowCopyScheduleUpdateRequest) (ShadowCopyScheduleRecord, error) {
	var rec ShadowCopyScheduleRecord
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		now := s.now().UTC()
		setParts := []string{"updated_at = $3"}
		args := []any{scheduleID, clientID, now}
		argIdx := 4

		// SQL injection safety: column names are hardcoded constants (schedule_cron, enabled, max_storage_pct),
		// not user input. The fmt.Sprintf only interpolates parameter position numbers ($4, $5, etc.).
		// User-controlled values (req.ScheduleCron, req.Enabled, req.MaxStoragePct) are passed as
		// parameterized query arguments, not interpolated into the query string.
		if req.ScheduleCron != "" {
			setParts = append(setParts, fmt.Sprintf("schedule_cron = $%d", argIdx))
			args = append(args, req.ScheduleCron)
			argIdx++
		}
		if req.Enabled != nil {
			setParts = append(setParts, fmt.Sprintf("enabled = $%d", argIdx))
			args = append(args, *req.Enabled)
			argIdx++
		}
		if req.MaxStoragePct > 0 {
			setParts = append(setParts, fmt.Sprintf("max_storage_pct = $%d", argIdx))
			args = append(args, req.MaxStoragePct)
		}

		query := fmt.Sprintf(`
			UPDATE shadow_copy_schedules SET %s WHERE id = $1 AND tenant_id = $2
		`, strings.Join(setParts, ", "))

		_, err := tx.Exec(ctx, query, args...)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT `+shadowCopyScheduleCols+` FROM shadow_copy_schedules WHERE id = $1 AND tenant_id = $2`, scheduleID, clientID).Scan(
			&rec.ID, &rec.TenantID, &rec.DeviceID, &rec.VolumePath, &rec.ScheduleCron, &rec.Enabled, &rec.MaxStoragePct, &rec.CreatedAt, &rec.UpdatedAt)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ShadowCopyScheduleRecord{}, ErrNotFound
		}
		return ShadowCopyScheduleRecord{}, err
	}
	return rec, nil
}

func (s *PgStore) DeleteShadowCopySchedule(ctx context.Context, clientID, scheduleID string) error {
	return s.in(ctx, clientID, func(tx pgx.Tx) error {
		result, err := tx.Exec(ctx, `DELETE FROM shadow_copy_schedules WHERE id = $1 AND tenant_id = $2`, scheduleID, clientID)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// Shadow copies ------------------------------------------------------------------

const shadowCopyCols = `id::text, tenant_id::text, device_id::text, schedule_id::text, volume_path, vss_snapshot_id, created_at, expires_at, size_bytes`

func scanShadowCopy(row pgx.Row) (ShadowCopyRecord, error) {
	var r ShadowCopyRecord
	err := row.Scan(&r.ID, &r.TenantID, &r.DeviceID, &r.ScheduleID, &r.VolumePath, &r.VSSSnapshotID, &r.CreatedAt, &r.ExpiresAt, &r.SizeBytes)
	return r, err
}

func (s *PgStore) ListShadowCopies(ctx context.Context, clientID, deviceID string, limit int) ([]ShadowCopyRecord, error) {
	var out []ShadowCopyRecord
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+shadowCopyCols+` FROM shadow_copies WHERE tenant_id = $1 AND device_id = $2 ORDER BY created_at DESC LIMIT $3`, clientID, deviceID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanShadowCopy(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) GetShadowCopy(ctx context.Context, clientID, copyID string) (ShadowCopyRecord, error) {
	var rec ShadowCopyRecord
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT `+shadowCopyCols+` FROM shadow_copies WHERE id = $1 AND tenant_id = $2`, copyID, clientID).Scan(
			&rec.ID, &rec.TenantID, &rec.DeviceID, &rec.ScheduleID, &rec.VolumePath, &rec.VSSSnapshotID, &rec.CreatedAt, &rec.ExpiresAt, &rec.SizeBytes)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return rec, err
}

// Ransomware restore requests ----------------------------------------------------

const ransomwareRestoreRequestCols = `id::text, tenant_id::text, device_id::text, COALESCE(alert_id::text,''), COALESCE(shadow_copy_id::text,''), COALESCE(process_guid,''), COALESCE(process_name,''), files_to_restore, status, COALESCE(requested_by::text,''), COALESCE(approved_by::text,''), approved_at, started_at, completed_at, COALESCE(result_detail,''), created_at`

func scanRansomwareRestoreRequest(row pgx.Row) (RansomwareRestoreRequestRecord, error) {
	var r RansomwareRestoreRequestRecord
	var approvedAt, startedAt, completedAt sqlNullTime
	err := row.Scan(&r.ID, &r.TenantID, &r.DeviceID, &r.AlertID, &r.ShadowCopyID, &r.ProcessGUID, &r.ProcessName, &r.FilesToRestore, &r.Status, &r.RequestedBy, &r.ApprovedBy, &approvedAt, &startedAt, &completedAt, &r.ResultDetail, &r.CreatedAt)
	if err != nil {
		return r, err
	}
	if approvedAt.Valid {
		r.ApprovedAt = &approvedAt.Time
	}
	if startedAt.Valid {
		r.StartedAt = &startedAt.Time
	}
	if completedAt.Valid {
		r.CompletedAt = &completedAt.Time
	}
	return r, err
}

func (s *PgStore) CreateRansomwareRestoreRequest(ctx context.Context, clientID string, req RansomwareRestoreCreateRequest, deviceID, requestedBy string) (RansomwareRestoreRequestRecord, error) {
	var rec RansomwareRestoreRequestRecord
	filesJSON, marshalErr := json.Marshal(req.FilesToRestore)
	if marshalErr != nil {
		return RansomwareRestoreRequestRecord{}, marshalErr
	}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		id, idErr := newUUIDv4()
		if idErr != nil {
			return idErr
		}
		now := s.now().UTC()
		_, execErr := tx.Exec(ctx, `
			INSERT INTO ransomware_restore_requests (id, tenant_id, device_id, alert_id, shadow_copy_id, process_guid, process_name, files_to_restore, status, requested_by, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		`, id, clientID, deviceID, req.AlertID, req.ShadowCopyID, req.ProcessGUID, req.ProcessName, filesJSON, "pending_approval", requestedBy, now)
		if execErr != nil {
			return execErr
		}
		row := tx.QueryRow(ctx, `SELECT `+ransomwareRestoreRequestCols+` FROM ransomware_restore_requests WHERE id = $1 AND tenant_id = $2`, id, clientID)
		var scanErr error
		rec, scanErr = scanRansomwareRestoreRequest(row)
		return scanErr
	})
	return rec, err
}

func (s *PgStore) ListRansomwareRestoreRequests(ctx context.Context, clientID string, limit int) ([]RansomwareRestoreRequestRecord, error) {
	var out []RansomwareRestoreRequestRecord
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+ransomwareRestoreRequestCols+` FROM ransomware_restore_requests WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2`, clientID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanRansomwareRestoreRequest(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) GetRansomwareRestoreRequest(ctx context.Context, clientID, requestID string) (RansomwareRestoreRequestRecord, error) {
	var rec RansomwareRestoreRequestRecord
	var err error
	err = s.in(ctx, clientID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+ransomwareRestoreRequestCols+` FROM ransomware_restore_requests WHERE id = $1 AND tenant_id = $2`, requestID, clientID)
		rec, err = scanRansomwareRestoreRequest(row)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return rec, err
}

func (s *PgStore) ApproveRansomwareRestoreRequest(ctx context.Context, clientID, requestID, approvedBy string) (RansomwareRestoreRequestRecord, error) {
	var rec RansomwareRestoreRequestRecord
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		now := s.now().UTC()
		// Use a single UPDATE with WHERE clause to avoid check-then-act race condition.
		result, err := tx.Exec(ctx, `
			UPDATE ransomware_restore_requests 
			SET status = 'approved', approved_by = $1, approved_at = $2 
			WHERE id = $3 AND tenant_id = $4 AND status = 'pending_approval'
		`, approvedBy, now, requestID, clientID)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			// Check if request exists but is not in pending_approval state
			var exists bool
			existsErr := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ransomware_restore_requests WHERE id = $1 AND tenant_id = $2)`, requestID, clientID).Scan(&exists)
			if existsErr != nil {
				return existsErr
			}
			if !exists {
				return ErrNotFound
			}
			return ErrInvalidState
		}
		row := tx.QueryRow(ctx, `SELECT `+ransomwareRestoreRequestCols+` FROM ransomware_restore_requests WHERE id = $1 AND tenant_id = $2`, requestID, clientID)
		var scanErr error
		rec, scanErr = scanRansomwareRestoreRequest(row)
		return scanErr
	})
	return rec, err
}

// Ransomware restore results -----------------------------------------------------

const ransomwareRestoreResultCols = `request_id::text, tenant_id::text, file_path, original_size, restored_size, status, COALESCE(error_detail,''), completed_at`

func scanRansomwareRestoreResult(row pgx.Row) (RansomwareRestoreResultRecord, error) {
	var r RansomwareRestoreResultRecord
	var completedAt sqlNullTime
	err := row.Scan(&r.RequestID, &r.TenantID, &r.FilePath, &r.OriginalSize, &r.RestoredSize, &r.Status, &r.ErrorDetail, &completedAt)
	if err != nil {
		return r, err
	}
	if completedAt.Valid {
		r.CompletedAt = &completedAt.Time
	}
	return r, err
}

func (s *PgStore) ListRansomwareRestoreResults(ctx context.Context, clientID, requestID string) ([]RansomwareRestoreResultRecord, error) {
	var out []RansomwareRestoreResultRecord
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+ransomwareRestoreResultCols+` FROM ransomware_restore_results WHERE tenant_id = $1 AND request_id = $2 ORDER BY completed_at`, clientID, requestID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanRansomwareRestoreResult(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// Monthly report settings and snapshots -----------------------------------

const monthlyReportSettingsColsPg = `id::text, tenant_id::text, enabled, cadence, day_of_month, detail_level, recipient_ids, msp_branding_override, COALESCE(created_by::text,''), created_at, updated_at`

func scanMonthlyReportSettingsPg(row pgx.Row) (MonthlyReportSettings, error) {
	var s MonthlyReportSettings
	var recipientIDs []string
	var createdBy string
	err := row.Scan(&s.ID, &s.ClientID, &s.Enabled, &s.Cadence, &s.DayOfMonth, &s.DetailLevel, &recipientIDs, &s.MSPBrandingOverride, &createdBy, &s.CreatedAt, &s.UpdatedAt)
	if err != nil {
		return s, err
	}
	s.RecipientIDs = recipientIDs
	s.CreatedBy = createdBy
	return s, nil
}

func (s *PgStore) GetMonthlyReportSettings(ctx context.Context, clientID string) (MonthlyReportSettings, error) {
	if !isUUIDLiteral(clientID) {
		return MonthlyReportSettings{}, ErrNotFound
	}
	var settings MonthlyReportSettings
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+monthlyReportSettingsColsPg+` FROM monthly_report_settings WHERE tenant_id = $1`, clientID)
		var err error
		settings, err = scanMonthlyReportSettingsPg(row)
		return err
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return MonthlyReportSettings{}, ErrNotFound
		}
		return MonthlyReportSettings{}, err
	}
	return settings, err
}

func (s *PgStore) UpsertMonthlyReportSettings(ctx context.Context, settings MonthlyReportSettings) (MonthlyReportSettings, error) {
	if !isUUIDLiteral(settings.ClientID) {
		return MonthlyReportSettings{}, ErrNotFound
	}
	now := s.now().UTC()
	if settings.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return MonthlyReportSettings{}, err
		}
		settings.ID = id
		settings.CreatedAt = now
	}
	if settings.Cadence == "" {
		settings.Cadence = "monthly"
	}
	if settings.RecipientIDs == nil {
		// recipient_ids is NOT NULL, a nil slice would be sent as NULL and the save would fail.
		settings.RecipientIDs = []string{}
	}
	settings.UpdatedAt = now
	var createdBy any
	if isUUIDLiteral(settings.CreatedBy) {
		createdBy = settings.CreatedBy
	}
	var returnedCreatedBy string
	err := s.in(ctx, settings.ClientID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO monthly_report_settings (id, tenant_id, enabled, cadence, day_of_month, detail_level, recipient_ids, msp_branding_override, created_by, created_at, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
			ON CONFLICT (tenant_id) DO UPDATE SET
				enabled = EXCLUDED.enabled,
				cadence = EXCLUDED.cadence,
				day_of_month = EXCLUDED.day_of_month,
				detail_level = EXCLUDED.detail_level,
				recipient_ids = EXCLUDED.recipient_ids,
				msp_branding_override = EXCLUDED.msp_branding_override,
				updated_at = EXCLUDED.updated_at
			RETURNING id::text, tenant_id::text, enabled, cadence, day_of_month, detail_level, recipient_ids, msp_branding_override, COALESCE(created_by::text,''), created_at, updated_at
		`, settings.ID, settings.ClientID, settings.Enabled, settings.Cadence, settings.DayOfMonth, settings.DetailLevel, settings.RecipientIDs, settings.MSPBrandingOverride, createdBy, settings.CreatedAt.UTC(), settings.UpdatedAt.UTC()).Scan(
			&settings.ID, &settings.ClientID, &settings.Enabled, &settings.Cadence, &settings.DayOfMonth, &settings.DetailLevel, &settings.RecipientIDs, &settings.MSPBrandingOverride, &returnedCreatedBy, &settings.CreatedAt, &settings.UpdatedAt)
	})
	if err != nil {
		return MonthlyReportSettings{}, err
	}
	settings.CreatedBy = returnedCreatedBy
	return settings, nil
}

const monthlyReportSnapshotColsPg = `id::text, tenant_id::text, period_start, period_end, detail_level, interim, json_data, pdf_sha256, pdf_data, pdf_size_bytes, signature, COALESCE(signed_by::text,''), signed_at, generated_at`
const monthlyReportSnapshotListColsPg = `id::text, tenant_id::text, period_start, period_end, detail_level, interim, json_data, pdf_sha256, pdf_size_bytes, signature, COALESCE(signed_by::text,''), signed_at, generated_at`

func scanMonthlyReportSnapshotPg(row pgx.Row) (MonthlyReportSnapshot, error) {
	var s MonthlyReportSnapshot
	var jsonData, pdfSHA256, signature []byte
	var pdfData []byte
	var signedBy sqlNullString
	var signedAt sqlNullTime
	err := row.Scan(&s.ID, &s.ClientID, &s.PeriodStart, &s.PeriodEnd, &s.DetailLevel, &s.Interim, &jsonData, &pdfSHA256, &pdfData, &s.PDFSizeBytes, &signature, &signedBy, &signedAt, &s.GeneratedAt)
	if err != nil {
		return s, err
	}
	s.JSONData = jsonData
	s.PDFSHA256 = hex.EncodeToString(pdfSHA256)
	s.PDFData = pdfData
	s.Signature = hex.EncodeToString(signature)
	s.SignedBy = signedBy.String
	if signedAt.Valid {
		s.SignedAt = signedAt.Time
	}
	return s, nil
}

func scanMonthlyReportSnapshotListPg(row pgx.Row) (MonthlyReportSnapshot, error) {
	var s MonthlyReportSnapshot
	var jsonData, pdfSHA256, signature []byte
	var signedBy sqlNullString
	var signedAt sqlNullTime
	err := row.Scan(&s.ID, &s.ClientID, &s.PeriodStart, &s.PeriodEnd, &s.DetailLevel, &s.Interim, &jsonData, &pdfSHA256, &s.PDFSizeBytes, &signature, &signedBy, &signedAt, &s.GeneratedAt)
	if err != nil {
		return s, err
	}
	s.JSONData = jsonData
	s.PDFSHA256 = hex.EncodeToString(pdfSHA256)
	s.PDFData = nil // not included in list view
	s.Signature = hex.EncodeToString(signature)
	s.SignedBy = signedBy.String
	if signedAt.Valid {
		s.SignedAt = signedAt.Time
	}
	return s, nil
}

func (s *PgStore) CreateMonthlyReportSnapshot(ctx context.Context, snapshot MonthlyReportSnapshot) (MonthlyReportSnapshot, error) {
	if !isUUIDLiteral(snapshot.ClientID) {
		return MonthlyReportSnapshot{}, ErrNotFound
	}
	if snapshot.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return MonthlyReportSnapshot{}, err
		}
		snapshot.ID = id
	}
	if snapshot.GeneratedAt.IsZero() {
		snapshot.GeneratedAt = s.now().UTC()
	}
	if snapshot.SignedAt.IsZero() {
		snapshot.SignedAt = s.now().UTC()
	}
	var signedBy any
	if isUUIDLiteral(snapshot.SignedBy) {
		signedBy = snapshot.SignedBy
	}
	pdfSHA256, err := hex.DecodeString(snapshot.PDFSHA256)
	if err != nil {
		return MonthlyReportSnapshot{}, err
	}
	signature, err := hex.DecodeString(snapshot.Signature)
	if err != nil {
		return MonthlyReportSnapshot{}, err
	}
	err = s.in(ctx, snapshot.ClientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO monthly_report_snapshots (id, tenant_id, period_start, period_end, detail_level, interim, json_data, pdf_sha256, pdf_data, pdf_size_bytes, signature, signed_by, signed_at, generated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		`, snapshot.ID, snapshot.ClientID, snapshot.PeriodStart.UTC(), snapshot.PeriodEnd.UTC(), snapshot.DetailLevel, snapshot.Interim, snapshot.JSONData, pdfSHA256, snapshot.PDFData, snapshot.PDFSizeBytes, signature, signedBy, snapshot.SignedAt.UTC(), snapshot.GeneratedAt.UTC())
		return err
	})
	return snapshot, err
}

func (s *PgStore) ListMonthlyReportSnapshots(ctx context.Context, clientID string, limit int) ([]MonthlyReportSnapshot, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	if limit <= 0 {
		limit = 50
	}
	var out []MonthlyReportSnapshot
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+monthlyReportSnapshotListColsPg+` FROM monthly_report_snapshots WHERE tenant_id = $1 ORDER BY generated_at DESC LIMIT $2`, clientID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			snap, err := scanMonthlyReportSnapshotListPg(rows)
			if err != nil {
				return err
			}
			out = append(out, snap)
		}
		return rows.Err()
	})
	return out, err
}

// GetMonthlyReportSnapshot returns a single monthly report snapshot with PDF data for download.
func (s *PgStore) GetMonthlyReportSnapshot(ctx context.Context, clientID, snapshotID string) (MonthlyReportSnapshot, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(snapshotID) {
		return MonthlyReportSnapshot{}, ErrNotFound
	}
	var snap MonthlyReportSnapshot
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+monthlyReportSnapshotColsPg+` FROM monthly_report_snapshots WHERE tenant_id = $1 AND id = $2`, clientID, snapshotID)
		var err error
		snap, err = scanMonthlyReportSnapshotPg(row)
		return err
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return MonthlyReportSnapshot{}, ErrNotFound
		}
		return MonthlyReportSnapshot{}, err
	}
	return snap, nil
}

const monthlyReportDeliveryLogColsPg = `id::text, tenant_id::text, snapshot_id::text, recipient_id::text, recipient_email, status, message_id, error_detail, pdf_attached, portal_link_sent, attempted_at, delivered_at`

func scanMonthlyReportDeliveryLogPg(row pgx.Row) (MonthlyReportDeliveryLog, error) {
	var l MonthlyReportDeliveryLog
	var messageID, errorDetail sqlNullString
	var deliveredAt sqlNullTime
	err := row.Scan(&l.ID, &l.ClientID, &l.SnapshotID, &l.RecipientID, &l.RecipientEmail, &l.Status, &messageID, &errorDetail, &l.PDFAttached, &l.PortalLinkSent, &l.AttemptedAt, &deliveredAt)
	if err != nil {
		return l, err
	}
	l.MessageID = messageID.String
	l.ErrorDetail = errorDetail.String
	if deliveredAt.Valid {
		l.DeliveredAt = &deliveredAt.Time
	}
	return l, nil
}

func (s *PgStore) CreateMonthlyReportDeliveryLog(ctx context.Context, log MonthlyReportDeliveryLog) (MonthlyReportDeliveryLog, error) {
	if !isUUIDLiteral(log.ClientID) || !isUUIDLiteral(log.SnapshotID) {
		return MonthlyReportDeliveryLog{}, ErrNotFound
	}
	if log.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return MonthlyReportDeliveryLog{}, err
		}
		log.ID = id
	}
	if log.AttemptedAt.IsZero() {
		log.AttemptedAt = s.now().UTC()
	}
	err := s.in(ctx, log.ClientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO monthly_report_delivery_log (id, tenant_id, snapshot_id, recipient_id, recipient_email, status, message_id, error_detail, pdf_attached, portal_link_sent, attempted_at, delivered_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		`, log.ID, log.ClientID, log.SnapshotID, log.RecipientID, log.RecipientEmail, log.Status, nullableString(log.MessageID), nullableString(log.ErrorDetail), log.PDFAttached, log.PortalLinkSent, log.AttemptedAt.UTC(), nullableTime(log.DeliveredAt))
		return err
	})
	return log, err
}

func (s *PgStore) ListMonthlyReportDeliveryLog(ctx context.Context, clientID, snapshotID string) ([]MonthlyReportDeliveryLog, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(snapshotID) {
		return nil, ErrNotFound
	}
	var out []MonthlyReportDeliveryLog
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+monthlyReportDeliveryLogColsPg+` FROM monthly_report_delivery_log WHERE tenant_id = $1 AND snapshot_id = $2 ORDER BY attempted_at DESC`, clientID, snapshotID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			l, err := scanMonthlyReportDeliveryLogPg(rows)
			if err != nil {
				return err
			}
			out = append(out, l)
		}
		return rows.Err()
	})
	return out, err
}

var _ Store = (*PgStore)(nil)

// B-064 External exposure monitoring PgStore implementations

const clientDomainColsPg = `id::text, tenant_id::text, domain, display_name, verification_status, verification_token, verified_at, verified_by::text, last_check_at, created_by::text, created_at, updated_at`

func scanClientDomainPg(row pgx.Row) (ClientDomain, error) {
	var d ClientDomain
	var verifiedAt, lastCheckAt pgtype.Timestamptz
	var verifiedBy, createdBy pgtype.Text
	err := row.Scan(&d.ID, &d.ClientID, &d.Domain, &d.DisplayName, &d.VerificationStatus, &d.VerificationToken,
		&verifiedAt, &verifiedBy, &lastCheckAt, &createdBy, &d.CreatedAt, &d.UpdatedAt)
	if err != nil {
		return d, err
	}
	d.VerifiedAt = scanTime(verifiedAt)
	d.VerifiedBy = scanString(verifiedBy)
	d.LastCheckAt = scanTime(lastCheckAt)
	d.CreatedBy = scanString(createdBy)
	return d, nil
}

func (s *PgStore) ListClientDomains(ctx context.Context, clientID string) ([]ClientDomain, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	var out []ClientDomain
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+clientDomainColsPg+` FROM client_domains WHERE tenant_id = $1::uuid ORDER BY domain ASC`, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			d, err := scanClientDomainPg(rows)
			if err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) GetClientDomain(ctx context.Context, clientID, domainID string) (ClientDomain, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(domainID) {
		return ClientDomain{}, ErrNotFound
	}
	var d ClientDomain
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+clientDomainColsPg+` FROM client_domains WHERE tenant_id = $1::uuid AND id = $2::uuid`, clientID, domainID)
		var err error
		d, err = scanClientDomainPg(row)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ClientDomain{}, ErrNotFound
	}
	return d, err
}

func (s *PgStore) CreateClientDomain(ctx context.Context, d ClientDomain) (ClientDomain, error) {
	if !isUUIDLiteral(d.ClientID) {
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
		token, err := generateVerificationToken()
		if err != nil {
			return ClientDomain{}, err
		}
		d.VerificationToken = token
	}
	d.CreatedAt = time.Now().UTC()
	d.UpdatedAt = d.CreatedAt

	var createdBy any
	if isUUIDLiteral(d.CreatedBy) {
		createdBy = d.CreatedBy
	}

	err := s.in(ctx, d.ClientID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO client_domains (id, tenant_id, domain, display_name, verification_status, verification_token, created_by, created_at, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			RETURNING `+clientDomainColsPg,
			d.ID, d.ClientID, d.Domain, d.DisplayName, d.VerificationStatus, d.VerificationToken, createdBy, d.CreatedAt, d.UpdatedAt,
		).Scan(&d.ID, &d.ClientID, &d.Domain, &d.DisplayName, &d.VerificationStatus, &d.VerificationToken,
			&d.VerifiedAt, &d.VerifiedBy, &d.LastCheckAt, &d.CreatedBy, &d.CreatedAt, &d.UpdatedAt)
	})
	return d, err
}

func (s *PgStore) UpdateClientDomain(ctx context.Context, d ClientDomain) (ClientDomain, error) {
	if !isUUIDLiteral(d.ClientID) || !isUUIDLiteral(d.ID) {
		return ClientDomain{}, ErrNotFound
	}
	d.UpdatedAt = time.Now().UTC()
	err := s.in(ctx, d.ClientID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			UPDATE client_domains
			SET display_name = $3, verification_status = $4, updated_at = $5
			WHERE tenant_id = $1::uuid AND id = $2::uuid
			RETURNING `+clientDomainColsPg,
			d.ClientID, d.ID, d.DisplayName, d.VerificationStatus, d.UpdatedAt,
		).Scan(&d.ID, &d.ClientID, &d.Domain, &d.DisplayName, &d.VerificationStatus, &d.VerificationToken,
			&d.VerifiedAt, &d.VerifiedBy, &d.LastCheckAt, &d.CreatedBy, &d.CreatedAt, &d.UpdatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ClientDomain{}, ErrNotFound
	}
	return d, err
}

func (s *PgStore) DeleteClientDomain(ctx context.Context, clientID, domainID string) error {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(domainID) {
		return ErrNotFound
	}
	deleted := false
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM client_domains WHERE tenant_id = $1::uuid AND id = $2::uuid`, clientID, domainID)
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

func (s *PgStore) UpdateClientDomainVerification(ctx context.Context, clientID, domainID, status, verifiedBy string) (ClientDomain, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(domainID) {
		return ClientDomain{}, ErrNotFound
	}
	now := time.Now().UTC()
	var verifiedByArg any
	if isUUIDLiteral(verifiedBy) {
		verifiedByArg = verifiedBy
	}

	var d ClientDomain
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			UPDATE client_domains
			SET verification_status = $3, verified_at = $4, verified_by = $5, updated_at = $6
			WHERE tenant_id = $1::uuid AND id = $2::uuid
			RETURNING `+clientDomainColsPg,
			clientID, domainID, status, now, verifiedByArg, now,
		).Scan(&d.ID, &d.ClientID, &d.Domain, &d.DisplayName, &d.VerificationStatus, &d.VerificationToken,
			&d.VerifiedAt, &d.VerifiedBy, &d.LastCheckAt, &d.CreatedBy, &d.CreatedAt, &d.UpdatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ClientDomain{}, ErrNotFound
	}
	return d, err
}

func (s *PgStore) UpdateClientDomainLastCheck(ctx context.Context, clientID, domainID string) error {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(domainID) {
		return ErrNotFound
	}
	now := time.Now().UTC()
	return s.in(ctx, clientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE client_domains SET last_check_at = $1, updated_at = $1 WHERE tenant_id = $2::uuid AND id = $3::uuid`, now, clientID, domainID)
		return err
	})
}

const domainCheckResultColsPg = `id::text, tenant_id::text, domain_id::text, check_type, status, summary, detail, error_message, started_at, completed_at, cache_until, created_at`

func scanDomainCheckResultPg(row pgx.Row) (DomainCheckResult, error) {
	var r DomainCheckResult
	var completedAt, cacheUntil pgtype.Timestamptz
	var detail, summary []byte
	var errorMsg pgtype.Text
	err := row.Scan(&r.ID, &r.ClientID, &r.DomainID, &r.CheckType, &r.Status,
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

func (s *PgStore) ListDomainCheckResults(ctx context.Context, clientID, domainID string) ([]DomainCheckResult, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(domainID) {
		return nil, ErrNotFound
	}
	var out []DomainCheckResult
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+domainCheckResultColsPg+` FROM domain_check_results WHERE tenant_id = $1::uuid AND domain_id = $2::uuid ORDER BY check_type, started_at DESC`, clientID, domainID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanDomainCheckResultPg(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) CreateDomainCheckResult(ctx context.Context, r DomainCheckResult) (DomainCheckResult, error) {
	if !isUUIDLiteral(r.ClientID) || !isUUIDLiteral(r.DomainID) {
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

	err := s.in(ctx, r.ClientID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO domain_check_results (id, tenant_id, domain_id, check_type, status, summary, detail, error_message, started_at, completed_at, cache_until, created_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
			RETURNING `+domainCheckResultColsPg,
			r.ID, r.ClientID, r.DomainID, r.CheckType, r.Status, summaryJSON, detailJSON, r.ErrorMessage,
			r.StartedAt, r.CompletedAt, r.CacheUntil, r.CreatedAt,
		).Scan(&r.ID, &r.ClientID, &r.DomainID, &r.CheckType, &r.Status,
			&r.Summary, &r.Detail, &r.ErrorMessage, &r.StartedAt, &r.CompletedAt, &r.CacheUntil, &r.CreatedAt)
	})
	return r, err
}

func (s *PgStore) GetLatestDomainCheckResult(ctx context.Context, clientID, domainID string, checkType string) (DomainCheckResult, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(domainID) {
		return DomainCheckResult{}, ErrNotFound
	}
	var r DomainCheckResult
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+domainCheckResultColsPg+` FROM domain_check_results WHERE tenant_id = $1::uuid AND domain_id = $2::uuid AND check_type = $3 ORDER BY started_at DESC LIMIT 1`, clientID, domainID, checkType)
		var err error
		r, err = scanDomainCheckResultPg(row)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return DomainCheckResult{}, ErrNotFound
	}
	return r, err
}

func (s *PgStore) UpdateDomainCheckResult(ctx context.Context, r DomainCheckResult) (DomainCheckResult, error) {
	if !isUUIDLiteral(r.ClientID) || !isUUIDLiteral(r.DomainID) || !isUUIDLiteral(r.ID) {
		return DomainCheckResult{}, ErrNotFound
	}
	summaryJSON, _ := json.Marshal(r.Summary)
	detailJSON, _ := json.Marshal(r.Detail)

	err := s.in(ctx, r.ClientID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			UPDATE domain_check_results
			SET status = $4, summary = $5, detail = $6, error_message = $7, completed_at = $8, cache_until = $9
			WHERE tenant_id = $1::uuid AND domain_id = $2::uuid AND id = $3::uuid
			RETURNING `+domainCheckResultColsPg,
			r.ClientID, r.DomainID, r.ID, r.Status, summaryJSON, detailJSON, r.ErrorMessage,
			r.CompletedAt, r.CacheUntil,
		).Scan(&r.ID, &r.ClientID, &r.DomainID, &r.CheckType, &r.Status,
			&r.Summary, &r.Detail, &r.ErrorMessage, &r.StartedAt, &r.CompletedAt, &r.CacheUntil, &r.CreatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return DomainCheckResult{}, ErrNotFound
	}
	return r, err
}

const connectorColsPg = `id::text, tenant_id::text, connector_type, name, api_key_encrypted, api_key_hmac, config_json, enabled, last_used_at, last_error, created_by::text, created_at, updated_at`

func scanConnectorPg(row pgx.Row) (ExternalBreachConnector, error) {
	var c ExternalBreachConnector
	var lastUsedAt pgtype.Timestamptz
	var lastError, createdBy pgtype.Text
	var config []byte
	err := row.Scan(&c.ID, &c.ClientID, &c.ConnectorType, &c.Name, &c.APIKeyEncrypted, &c.APIKeyHMAC,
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

func (s *PgStore) ListExternalBreachConnectors(ctx context.Context, clientID string) ([]ExternalBreachConnector, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	var out []ExternalBreachConnector
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+connectorColsPg+` FROM external_breach_connectors WHERE tenant_id = $1::uuid ORDER BY created_at DESC`, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanConnectorPg(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) GetExternalBreachConnector(ctx context.Context, clientID, connectorID string) (ExternalBreachConnector, error) {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(connectorID) {
		return ExternalBreachConnector{}, ErrNotFound
	}
	var c ExternalBreachConnector
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+connectorColsPg+` FROM external_breach_connectors WHERE tenant_id = $1::uuid AND id = $2::uuid`, clientID, connectorID)
		var err error
		c, err = scanConnectorPg(row)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ExternalBreachConnector{}, ErrNotFound
	}
	return c, err
}

func (s *PgStore) CreateExternalBreachConnector(ctx context.Context, c ExternalBreachConnector) (ExternalBreachConnector, error) {
	if !isUUIDLiteral(c.ClientID) {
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

	err := s.in(ctx, c.ClientID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO external_breach_connectors (id, tenant_id, connector_type, name, api_key_encrypted, api_key_hmac, config_json, enabled, created_by, created_at, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
			RETURNING `+connectorColsPg,
			c.ID, c.ClientID, c.ConnectorType, c.Name, c.APIKeyEncrypted, c.APIKeyHMAC, configJSON, c.Enabled, createdBy, c.CreatedAt, c.UpdatedAt,
		).Scan(&c.ID, &c.ClientID, &c.ConnectorType, &c.Name, &c.APIKeyEncrypted, &c.APIKeyHMAC,
			&c.Config, &c.Enabled, &c.LastUsedAt, &c.LastError, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt)
	})
	return c, err
}

func (s *PgStore) UpdateExternalBreachConnector(ctx context.Context, c ExternalBreachConnector) (ExternalBreachConnector, error) {
	if !isUUIDLiteral(c.ClientID) || !isUUIDLiteral(c.ID) {
		return ExternalBreachConnector{}, ErrNotFound
	}
	c.UpdatedAt = time.Now().UTC()
	configJSON, _ := json.Marshal(c.Config)

	err := s.in(ctx, c.ClientID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			UPDATE external_breach_connectors
			SET name = $3, api_key_encrypted = $4, api_key_hmac = $5, config_json = $6, enabled = $7, updated_at = $8
			WHERE tenant_id = $1::uuid AND id = $2::uuid
			RETURNING `+connectorColsPg,
			c.ClientID, c.ID, c.Name, c.APIKeyEncrypted, c.APIKeyHMAC, configJSON, c.Enabled, c.UpdatedAt,
		).Scan(&c.ID, &c.ClientID, &c.ConnectorType, &c.Name, &c.APIKeyEncrypted, &c.APIKeyHMAC,
			&c.Config, &c.Enabled, &c.LastUsedAt, &c.LastError, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ExternalBreachConnector{}, ErrNotFound
	}
	return c, err
}

func (s *PgStore) DeleteExternalBreachConnector(ctx context.Context, clientID, connectorID string) error {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(connectorID) {
		return ErrNotFound
	}
	deleted := false
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM external_breach_connectors WHERE tenant_id = $1::uuid AND id = $2::uuid`, clientID, connectorID)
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

const emailConnectorColsPg = `id::text, tenant_id::text, connector_type, name, app_id, secret_encrypted, secret_hmac, config_json, enabled, last_tested_at, last_test_result, created_by::text, created_at, updated_at`

func scanEmailConnectorPg(row pgx.Row) (EmailConnector, error) {
	var c EmailConnector
	var lastTestedAt pgtype.Timestamptz
	var lastTestResult, createdBy pgtype.Text
	var config []byte
	var secretEnc, secretHMAC []byte
	err := row.Scan(&c.ID, &c.TenantID, &c.ConnectorType, &c.Name, &c.AppID, &secretEnc, &secretHMAC,
		&config, &c.Enabled, &lastTestedAt, &lastTestResult, &createdBy, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return c, err
	}
	c.Config = scanJSONB(config)
	c.SecretEncrypted = secretEnc
	c.SecretHMAC = secretHMAC
	c.HasSecret = len(secretEnc) > 0
	c.LastTestedAt = scanTime(lastTestedAt)
	c.LastTestResult = scanString(lastTestResult)
	c.CreatedBy = scanString(createdBy)
	return c, nil
}

func (s *PgStore) ListEmailConnectors(ctx context.Context, tenantID string) ([]EmailConnector, error) {
	if !isUUIDLiteral(tenantID) {
		return nil, ErrNotFound
	}
	var out []EmailConnector
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+emailConnectorColsPg+` FROM email_connectors WHERE tenant_id = $1::uuid ORDER BY name ASC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanEmailConnectorPg(rows)
			if err != nil {
				return err
			}
			// Never return plaintext secrets.
			c.SecretEncrypted = nil
			c.SecretHMAC = nil
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) GetEmailConnector(ctx context.Context, tenantID, connectorID string) (EmailConnector, error) {
	if !isUUIDLiteral(tenantID) || !isUUIDLiteral(connectorID) {
		return EmailConnector{}, ErrNotFound
	}
	var c EmailConnector
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+emailConnectorColsPg+` FROM email_connectors WHERE tenant_id = $1::uuid AND id = $2::uuid`, tenantID, connectorID)
		var err error
		c, err = scanEmailConnectorPg(row)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return EmailConnector{}, ErrNotFound
	}
	if err != nil {
		return EmailConnector{}, err
	}
	// Never return plaintext secrets.
	c.SecretEncrypted = nil
	c.SecretHMAC = nil
	return c, nil
}

func (s *PgStore) CreateEmailConnector(ctx context.Context, c EmailConnector) (EmailConnector, error) {
	if !isUUIDLiteral(c.TenantID) {
		return EmailConnector{}, ErrNotFound
	}
	if c.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return EmailConnector{}, err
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

	var secretEnc, secretHMAC []byte
	if c.Secret != "" {
		var err error
		secretEnc, err = s.SealEmailConnector([]byte(c.Secret))
		if err != nil {
			return EmailConnector{}, err
		}
		hash := sha256.Sum256([]byte(c.Secret))
		secretHMAC = hash[:]
	}
	c.HasSecret = c.Secret != ""

	err := s.in(ctx, c.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO email_connectors (id, tenant_id, connector_type, name, app_id, secret_encrypted, secret_hmac, config_json, enabled, created_by, created_at, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
			RETURNING `+emailConnectorColsPg,
			c.ID, c.TenantID, c.ConnectorType, c.Name, c.AppID, secretEnc, secretHMAC, configJSON, c.Enabled, createdBy, c.CreatedAt, c.UpdatedAt,
		).Scan(&c.ID, &c.TenantID, &c.ConnectorType, &c.Name, &c.AppID, &secretEnc, &secretHMAC,
			&configJSON, &c.Enabled, &c.LastTestedAt, &c.LastTestResult, &createdBy, &c.CreatedAt, &c.UpdatedAt)
	})
	if err != nil {
		return c, err
	}
	// Never return plaintext secrets.
	c.SecretEncrypted = nil
	c.SecretHMAC = nil
	return c, nil
}

func (s *PgStore) UpdateEmailConnector(ctx context.Context, c EmailConnector) (EmailConnector, error) {
	if !isUUIDLiteral(c.TenantID) || !isUUIDLiteral(c.ID) {
		return EmailConnector{}, ErrNotFound
	}
	c.UpdatedAt = time.Now().UTC()
	configJSON, _ := json.Marshal(c.Config)

	var secretEnc, secretHMAC []byte
	if c.Secret != "" {
		var err error
		secretEnc, err = s.SealEmailConnector([]byte(c.Secret))
		if err != nil {
			return EmailConnector{}, err
		}
		hash := sha256.Sum256([]byte(c.Secret))
		secretHMAC = hash[:]
	} else {
		secretEnc = c.SecretEncrypted
		secretHMAC = c.SecretHMAC
	}
	c.HasSecret = c.Secret != "" || len(c.SecretEncrypted) > 0

	var createdBy any
	err := s.in(ctx, c.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			UPDATE email_connectors
			SET name = $3, app_id = $4, secret_encrypted = $5, secret_hmac = $6, config_json = $7, enabled = $8, last_tested_at = $9, last_test_result = $10, updated_at = $11
			WHERE tenant_id = $1::uuid AND id = $2::uuid
			RETURNING `+emailConnectorColsPg,
			c.TenantID, c.ID, c.Name, c.AppID, secretEnc, secretHMAC, configJSON, c.Enabled, c.LastTestedAt, c.LastTestResult, c.UpdatedAt,
		).Scan(&c.ID, &c.TenantID, &c.ConnectorType, &c.Name, &c.AppID, &secretEnc, &secretHMAC,
			&configJSON, &c.Enabled, &c.LastTestedAt, &c.LastTestResult, &createdBy, &c.CreatedAt, &c.UpdatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return EmailConnector{}, ErrNotFound
	}
	if err != nil {
		return EmailConnector{}, err
	}
	// Never return plaintext secrets.
	c.SecretEncrypted = nil
	c.SecretHMAC = nil
	return c, nil
}

func (s *PgStore) DeleteEmailConnector(ctx context.Context, tenantID, connectorID string) error {
	if !isUUIDLiteral(tenantID) || !isUUIDLiteral(connectorID) {
		return ErrNotFound
	}
	deleted := false
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM email_connectors WHERE tenant_id = $1::uuid AND id = $2::uuid`, tenantID, connectorID)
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

const exposureAlertColsPg = `id::text, tenant_id::text, domain_id::text, alert_type, severity, title, detail, acknowledged, acknowledged_by::text, acknowledged_at, created_at`

func scanExposureAlertPg(row pgx.Row) (ExposureAlert, error) {
	var a ExposureAlert
	var acknowledgedBy pgtype.Text
	var acknowledgedAt pgtype.Timestamptz
	var detail []byte
	err := row.Scan(&a.ID, &a.ClientID, &a.DomainID, &a.AlertType, &a.Severity, &a.Title, &detail, &a.Acknowledged, &acknowledgedBy, &acknowledgedAt, &a.CreatedAt)
	if err != nil {
		return a, err
	}
	a.Detail = scanJSONB(detail)
	a.AcknowledgedBy = scanString(acknowledgedBy)
	a.AcknowledgedAt = scanTime(acknowledgedAt)
	return a, nil
}

func (s *PgStore) ListExposureAlerts(ctx context.Context, clientID string, includeAcknowledged bool, limit int) ([]ExposureAlert, error) {
	if !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	var out []ExposureAlert
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		query := `SELECT ` + exposureAlertColsPg + ` FROM exposure_alerts WHERE tenant_id = $1::uuid`
		args := []any{clientID}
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
			a, err := scanExposureAlertPg(rows)
			if err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) CreateExposureAlert(ctx context.Context, a ExposureAlert) (ExposureAlert, error) {
	if !isUUIDLiteral(a.ClientID) || !isUUIDLiteral(a.DomainID) {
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

	err := s.in(ctx, a.ClientID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO exposure_alerts (id, tenant_id, domain_id, alert_type, severity, title, detail, acknowledged, acknowledged_by, acknowledged_at, created_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
			RETURNING `+exposureAlertColsPg,
			a.ID, a.ClientID, a.DomainID, a.AlertType, a.Severity, a.Title, detailJSON, a.Acknowledged, nil, nil, a.CreatedAt,
		).Scan(&a.ID, &a.ClientID, &a.DomainID, &a.AlertType, &a.Severity, &a.Title, &a.Detail, &a.Acknowledged, &a.AcknowledgedBy, &a.AcknowledgedAt, &a.CreatedAt)
	})
	return a, err
}

func (s *PgStore) AcknowledgeExposureAlert(ctx context.Context, clientID, alertID, adminID string) error {
	if !isUUIDLiteral(clientID) || !isUUIDLiteral(alertID) || !isUUIDLiteral(adminID) {
		return ErrNotFound
	}
	now := time.Now().UTC()
	updated := false
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE exposure_alerts
			SET acknowledged = true, acknowledged_by = $3, acknowledged_at = $4
			WHERE tenant_id = $1::uuid AND id = $2::uuid AND acknowledged = false`,
			clientID, alertID, adminID, now)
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

func defaultModulesJSON() []byte {
	b, _ := json.Marshal(DefaultRecommendedModules())
	return b
}

// B-100 Remote sessions -------------------------------------------------------

const remoteSessionCols = `id::text, tenant_id::text, device_id::text, COALESCE(admin_id::text, ''), mode, started_at, ended_at, COALESCE(end_reason, ''), COALESCE(host(viewer_ip), '')`

func scanRemoteSession(row pgx.Row) (RemoteSession, error) {
	var rs RemoteSession
	var endedAt pgtype.Timestamptz
	err := row.Scan(
		&rs.ID,
		&rs.TenantID,
		&rs.DeviceID,
		&rs.AdminID,
		&rs.Mode,
		&rs.StartedAt,
		&endedAt,
		&rs.EndReason,
		&rs.ViewerIP,
	)
	if err != nil {
		return RemoteSession{}, err
	}
	rs.EndedAt = scanTime(endedAt)
	return rs, nil
}

// SetDeviceRemoteOTP stores a SHA-256 hashed one-time password on the device row.
func (s *PgStore) SetDeviceRemoteOTP(ctx context.Context, clientID, deviceID, otp string, expiresAt time.Time) error {
	sum := sha256.Sum256([]byte(otp))
	var updated bool
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE devices
			   SET remote_otp_hash = $3,
			       remote_otp_expires_at = $4,
			       remote_otp_failures = 0
			 WHERE tenant_id = $1::uuid AND id = $2::uuid`,
			clientID, deviceID, sum[:], expiresAt.UTC())
		if err != nil {
			return err
		}
		updated = tag.RowsAffected() == 1
		return nil
	})
	if err != nil {
		return err
	}
	if !updated {
		return ErrNotFound
	}
	return nil
}

// VerifyAndConsumeDeviceRemoteOTP verifies the device's one-time password and
// clears it atomically if valid and unexpired.
func (s *PgStore) VerifyAndConsumeDeviceRemoteOTP(ctx context.Context, clientID, deviceID, otp string, now time.Time) (bool, error) {
	sum := sha256.Sum256([]byte(otp))
	var matched bool
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var storedHash []byte
		var expiresAt pgtype.Timestamptz
		err := tx.QueryRow(ctx, `
			SELECT remote_otp_hash, remote_otp_expires_at
			  FROM devices
			 WHERE tenant_id = $1::uuid AND id = $2::uuid
			 FOR UPDATE`,
			clientID, deviceID).Scan(&storedHash, &expiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if len(storedHash) != sha256.Size || !expiresAt.Valid {
			return nil
		}
		if !expiresAt.Time.After(now) {
			_, _ = tx.Exec(ctx, `
				UPDATE devices
				   SET remote_otp_hash = NULL, remote_otp_expires_at = NULL
				 WHERE tenant_id = $1::uuid AND id = $2::uuid`,
				clientID, deviceID)
			return nil
		}
		if subtle.ConstantTimeCompare(sum[:], storedHash) != 1 {
			// Brute force guard: 5 wrong guesses destroy the one time password.
			_, err = tx.Exec(ctx, `
				UPDATE devices
				   SET remote_otp_failures = remote_otp_failures + 1,
				       remote_otp_hash = CASE WHEN remote_otp_failures + 1 >= 5 THEN NULL ELSE remote_otp_hash END,
				       remote_otp_expires_at = CASE WHEN remote_otp_failures + 1 >= 5 THEN NULL ELSE remote_otp_expires_at END
				 WHERE tenant_id = $1::uuid AND id = $2::uuid`,
				clientID, deviceID)
			return err
		}
		_, err = tx.Exec(ctx, `
			UPDATE devices
			   SET remote_otp_hash = NULL, remote_otp_expires_at = NULL
			 WHERE tenant_id = $1::uuid AND id = $2::uuid`,
			clientID, deviceID)
		if err != nil {
			return err
		}
		matched = true
		return nil
	})
	return matched, err
}

// CreateRemoteSession inserts a new remote_sessions row under tenant RLS.
func (s *PgStore) CreateRemoteSession(ctx context.Context, sess RemoteSession) (RemoteSession, error) {
	var viewerIPArg any
	if addr, err := netip.ParseAddr(strings.TrimSpace(sess.ViewerIP)); err == nil && addr.IsValid() {
		viewerIPArg = addr
	}
	startedAt := sess.StartedAt
	if startedAt.IsZero() {
		startedAt = s.now()
	}
	var out RemoteSession
	err := s.in(ctx, sess.TenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			INSERT INTO remote_sessions (tenant_id, device_id, admin_id, mode, started_at, viewer_ip)
			VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6)
			RETURNING `+remoteSessionCols,
			sess.TenantID, sess.DeviceID, sess.AdminID, sess.Mode, startedAt.UTC(), viewerIPArg)
		var err error
		out, err = scanRemoteSession(row)
		return err
	})
	return out, err
}

// ListRemoteSessions lists remote_sessions rows for a client under tenant RLS.
func (s *PgStore) ListRemoteSessions(ctx context.Context, clientID, deviceID string, limit int) ([]RemoteSession, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	out := []RemoteSession{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var rows pgx.Rows
		var err error
		if deviceID != "" {
			rows, err = tx.Query(ctx, `
				SELECT `+remoteSessionCols+`
				  FROM remote_sessions
				 WHERE tenant_id = $1::uuid AND device_id = $2::uuid
				 ORDER BY started_at DESC
				 LIMIT $3`,
				clientID, deviceID, limit)
		} else {
			rows, err = tx.Query(ctx, `
				SELECT `+remoteSessionCols+`
				  FROM remote_sessions
				 WHERE tenant_id = $1::uuid
				 ORDER BY started_at DESC
				 LIMIT $2`,
				clientID, limit)
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			rs, err := scanRemoteSession(rows)
			if err != nil {
				return err
			}
			out = append(out, rs)
		}
		return rows.Err()
	})
	return out, err
}

// EndRemoteSession sets ended_at and end_reason on an active remote session.
func (s *PgStore) EndRemoteSession(ctx context.Context, clientID, sessionID, endReason string, endedAt time.Time) (RemoteSession, error) {
	if endedAt.IsZero() {
		endedAt = s.now()
	}
	var out RemoteSession
	var conflict bool
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			UPDATE remote_sessions
			   SET ended_at = $3,
			       end_reason = $4
			 WHERE tenant_id = $1::uuid AND id = $2::uuid AND ended_at IS NULL
			 RETURNING `+remoteSessionCols,
			clientID, sessionID, endedAt.UTC(), endReason)
		var err error
		out, err = scanRemoteSession(row)
		if errors.Is(err, pgx.ErrNoRows) {
			var existingEnded pgtype.Timestamptz
			checkErr := tx.QueryRow(ctx, `
				SELECT ended_at
				  FROM remote_sessions
				 WHERE tenant_id = $1::uuid AND id = $2::uuid`,
				clientID, sessionID).Scan(&existingEnded)
			if checkErr == nil && existingEnded.Valid {
				conflict = true
				return nil
			}
			return ErrNotFound
		}
		return err
	})
	if conflict {
		return RemoteSession{}, ErrConflict
	}
	return out, err
}

// GetRemoteRelaySettings loads the Client's self-hosted remote relay settings under RLS.
func (s *PgStore) GetRemoteRelaySettings(ctx context.Context, clientID string) (RemoteRelaySettings, error) {
	var out RemoteRelaySettings
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var updatedBy pgtype.Text
		err := tx.QueryRow(ctx, `
			SELECT tenant_id::text, relay_host, relay_public_key, COALESCE(updated_by::text, ''), updated_at
			  FROM remote_relay_settings
			 WHERE tenant_id = $1::uuid`,
			clientID).Scan(&out.TenantID, &out.RelayHost, &out.RelayPublicKey, &updatedBy, &out.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if updatedBy.Valid {
			out.UpdatedBy = updatedBy.String
		}
		out.Configured = strings.TrimSpace(out.RelayHost) != "" && strings.TrimSpace(out.RelayPublicKey) != ""
		return nil
	})
	return out, err
}

// UpsertRemoteRelaySettings inserts or updates the Client's remote relay settings under RLS.
func (s *PgStore) UpsertRemoteRelaySettings(ctx context.Context, cfg RemoteRelaySettings) (RemoteRelaySettings, error) {
	updatedAt := cfg.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = s.now()
	}
	var updatedByArg any
	if isUUIDLiteral(strings.TrimSpace(cfg.UpdatedBy)) {
		updatedByArg = strings.TrimSpace(cfg.UpdatedBy)
	}
	var out RemoteRelaySettings
	err := s.in(ctx, cfg.TenantID, func(tx pgx.Tx) error {
		var updatedBy pgtype.Text
		err := tx.QueryRow(ctx, `
			INSERT INTO remote_relay_settings (tenant_id, relay_host, relay_public_key, updated_by, updated_at)
			VALUES ($1::uuid, $2, $3, $4::uuid, $5)
			ON CONFLICT (tenant_id) DO UPDATE
			   SET relay_host = EXCLUDED.relay_host,
			       relay_public_key = EXCLUDED.relay_public_key,
			       updated_by = EXCLUDED.updated_by,
			       updated_at = EXCLUDED.updated_at
			RETURNING tenant_id::text, relay_host, relay_public_key, COALESCE(updated_by::text, ''), updated_at`,
			cfg.TenantID, cfg.RelayHost, cfg.RelayPublicKey, updatedByArg, updatedAt.UTC(),
		).Scan(&out.TenantID, &out.RelayHost, &out.RelayPublicKey, &updatedBy, &out.UpdatedAt)
		if err != nil {
			return err
		}
		if updatedBy.Valid {
			out.UpdatedBy = updatedBy.String
		}
		out.Configured = true
		return nil
	})
	return out, err
}
