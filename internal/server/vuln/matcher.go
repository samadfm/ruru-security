// SPDX-License-Identifier: AGPL-3.0-only
package vuln

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ruru-security/ruru/internal/serverdb"
	versionpkg "github.com/ruru-security/ruru/internal/version"
)

// Matcher matches installed software against OSV vulnerabilities.
type Matcher struct {
	DB  *serverdb.DB
	Now func() time.Time
}

// NewMatcher creates a new vulnerability matcher.
func NewMatcher(db *serverdb.DB) *Matcher {
	return &Matcher{
		DB:  db,
		Now: time.Now,
	}
}

// PackageKey is a normalized key for matching packages.
type PackageKey struct {
	Name      string
	Publisher string
}

// NormalizePackageKey creates a normalized key for a package.
func NormalizePackageKey(name, publisher string) PackageKey {
	return PackageKey{
		Name:      strings.ToLower(strings.TrimSpace(name)),
		Publisher: strings.ToLower(strings.TrimSpace(publisher)),
	}
}

// MatchPackages matches a list of installed packages against OSV entries.
// Returns a list of CVE matches.
func (m *Matcher) MatchPackages(ctx context.Context, tenantID, deviceID string, packages []InstalledPackage, osvEntries []OSVEntry) ([]DeviceCVEMatch, error) {
	index := make(map[string][]OSVEntry)
	for _, entry := range osvEntries {
		for _, aff := range entry.Affected {
			key := strings.ToLower(strings.TrimSpace(aff.Package.Name))
			index[key] = append(index[key], entry)
		}
	}

	var matches []DeviceCVEMatch
	snapshotVersion := m.determineSnapshotVersion(osvEntries)

	for _, pkg := range packages {
		pkgKey := NormalizePackageKey(pkg.Name, pkg.Publisher)
		osvEntriesForPkg := index[pkgKey.Name]

		for _, osvEntry := range osvEntriesForPkg {
			if m.isVersionAffected(pkg.Version, osvEntry) {
				matches = append(matches, m.createMatch(tenantID, deviceID, pkg, osvEntry, snapshotVersion, true))
			}
		}
	}

	return matches, nil
}

// InstalledPackage represents a package installed on a device.
type InstalledPackage struct {
	Name         string
	Version      string
	Publisher    string
	Architecture string
}

// isVersionAffected checks if a version is affected by an OSV entry.
func (m *Matcher) isVersionAffected(installedVersion string, entry OSVEntry) bool {
	for _, aff := range entry.Affected {
		if len(aff.Versions) > 0 {
			for _, v := range aff.Versions {
				if versionsEqual(installedVersion, v) {
					return true
				}
			}
		}

		for _, r := range aff.Ranges {
			if m.versionInRange(installedVersion, r) {
				return true
			}
		}
	}
	return false
}

// versionInRange checks if a version falls within an OSV range.
func (m *Matcher) versionInRange(version string, r OSVRange) bool {
	var introduced, fixed, lastAffected string
	for _, evt := range r.Events {
		if evt.Introduced != "" {
			introduced = evt.Introduced
		}
		if evt.Fixed != "" {
			fixed = evt.Fixed
		}
		if evt.LastAffected != "" {
			lastAffected = evt.LastAffected
		}
	}

	if fixed != "" && versionpkg.Compare(version, fixed) >= 0 {
		return false
	}

	if lastAffected != "" && versionpkg.Compare(version, lastAffected) > 0 {
		return false
	}

	if introduced != "" && versionpkg.Compare(version, introduced) < 0 {
		return false
	}

	return true
}

// versionsEqual checks if two version strings represent the same version.
func versionsEqual(v1, v2 string) bool {
	return versionpkg.Equal(v1, v2)
}

// createMatch creates a DeviceCVEMatch from a package and OSV entry.
func (m *Matcher) createMatch(tenantID, deviceID string, pkg InstalledPackage, entry OSVEntry, snapshotVersion string, versionAffected bool) DeviceCVEMatch {
	cveID := entry.ID
	for _, alias := range entry.Aliases {
		if strings.HasPrefix(strings.ToUpper(alias), "CVE-") {
			cveID = alias
			break
		}
	}

	severity := NormalizeSeverity(entry.DatabaseSpecific.Severity)
	cvssScore := entry.DatabaseSpecific.CVSSScore
	cvssVector := entry.DatabaseSpecific.CVSSVector
	exploited := entry.DatabaseSpecific.Exploited

	for _, aff := range entry.Affected {
		if aff.DatabaseSpecific != nil && aff.DatabaseSpecific.Severity != "" {
			severity = NormalizeSeverity(aff.DatabaseSpecific.Severity)
			break
		}
	}

	return DeviceCVEMatch{
		ID:                 "",
		TenantID:           tenantID,
		DeviceID:           deviceID,
		PackageName:        pkg.Name,
		PackageVersion:     pkg.Version,
		PackagePublisher:   pkg.Publisher,
		CVEID:              cveID,
		OSVID:              entry.ID,
		Severity:           severity,
		CVSSScore:          cvssScore,
		CVSSVector:         cvssVector,
		Exploited:          exploited,
		Summary:            truncateString(entry.Summary, 512),
		OSVSnapshotVersion: snapshotVersion,
		DetectedAt:         m.Now(),
		LastMatchedAt:      m.Now(),
		VersionAffected:    versionAffected,
	}
}

// truncateString truncates a string to maxLen characters.
func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

// determineSnapshotVersion extracts a version string from OSV entries.
func (m *Matcher) determineSnapshotVersion(entries []OSVEntry) string {
	var latest time.Time
	for _, e := range entries {
		if e.Modified != "" {
			if t, err := time.Parse(time.RFC3339, e.Modified); err == nil {
				if t.After(latest) {
					latest = t
				}
			}
		}
	}
	if latest.IsZero() {
		return m.Now().UTC().Format("2006-01-02")
	}
	return latest.UTC().Format("2006-01-02")
}

// RefreshDeviceMatches refreshes CVE matches for a single device.
// Called when a device reports new software inventory.
func (m *Matcher) RefreshDeviceMatches(ctx context.Context, tenantID, deviceID string, packages []InstalledPackage, osvEntries []OSVEntry) error {
	return m.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM device_cve_matches WHERE tenant_id = $1 AND device_id = $2`, tenantID, deviceID)
		if err != nil {
			return fmt.Errorf("delete old matches: %w", err)
		}

		matches, err := m.MatchPackages(ctx, tenantID, deviceID, packages, osvEntries)
		if err != nil {
			return fmt.Errorf("match packages: %w", err)
		}

		for _, match := range matches {
			_, err = tx.Exec(ctx, `
				INSERT INTO device_cve_matches (
					tenant_id, device_id, package_name, package_version, package_publisher,
					cve_id, osv_id, severity, cvss_score, cvss_vector, exploited, summary,
					osv_snapshot_version, detected_at, last_matched_at, version_affected
				) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
			`, match.TenantID, match.DeviceID, match.PackageName, match.PackageVersion, match.PackagePublisher,
				match.CVEID, match.OSVID, match.Severity, match.CVSSScore, match.CVSSVector,
				match.Exploited, match.Summary, match.OSVSnapshotVersion, match.DetectedAt, match.LastMatchedAt, match.VersionAffected)
			if err != nil {
				return fmt.Errorf("insert match: %w", err)
			}
		}

		// Get clientID for this device and refresh client summary once
		var clientID string
		err = tx.QueryRow(ctx, `SELECT tenant_id FROM devices WHERE id = $1`, deviceID).Scan(&clientID)
		if err == nil && clientID != "" {
			if err := m.refreshClientSummaryForClient(ctx, tx, tenantID, clientID); err != nil {
				return fmt.Errorf("refresh client summary: %w", err)
			}
		}

		return nil
	})
}

// refreshClientSummary updates the client_cve_summary table for a client.
// Starts by deleting all existing summaries for the client, then rebuilds from device_cve_matches.
func (m *Matcher) refreshClientSummaryForClient(ctx context.Context, tx pgx.Tx, tenantID, clientID string) error {
	// Delete all existing summaries for this client
	_, err := tx.Exec(ctx, `DELETE FROM client_cve_summary WHERE tenant_id = $1 AND client_id = $2`, tenantID, clientID)
	if err != nil {
		return fmt.Errorf("delete old summaries: %w", err)
	}

	rows, err := tx.Query(ctx, `
		SELECT dcm.cve_id, dcm.osv_id, dcm.severity, dcm.exploited, dcm.summary, dcm.osv_snapshot_version,
		       COUNT(DISTINCT dcm.device_id) as affected_count,
		       COUNT(DISTINCT CASE WHEN csc.catalogue_id IS NOT NULL THEN dcm.device_id END) as updatable_count
		FROM device_cve_matches dcm
		JOIN devices d ON d.id = dcm.device_id AND d.tenant_id = dcm.tenant_id
		LEFT JOIN client_software_catalogue csc ON csc.client_id = d.tenant_id
		LEFT JOIN software_catalogue sc ON sc.id = csc.catalogue_id
			AND (sc.package_id ILIKE dcm.package_name OR sc.display_name ILIKE dcm.package_name)
			AND sc.tenant_id = dcm.tenant_id
		WHERE dcm.tenant_id = $1 AND d.tenant_id = $2
		GROUP BY dcm.cve_id, dcm.osv_id, dcm.severity, dcm.exploited, dcm.summary, dcm.osv_snapshot_version
	`, tenantID, clientID)
	if err != nil {
		return fmt.Errorf("query client matches: %w", err)
	}
	defer rows.Close()

	now := m.Now()
	for rows.Next() {
		var cveID, osvID, severity, summary, snapshotVersion string
		var exploited bool
		var affectedCount, updatableCount int
		if err := rows.Scan(&cveID, &osvID, &severity, &exploited, &summary, &snapshotVersion, &affectedCount, &updatableCount); err != nil {
			return fmt.Errorf("scan client match: %w", err)
		}

		_, err = tx.Exec(ctx, `
			INSERT INTO client_cve_summary (
				tenant_id, client_id, cve_id, osv_id, max_severity, any_exploited,
				affected_device_count, updatable_device_count, summary, osv_snapshot_version, updated_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		`, tenantID, clientID, cveID, osvID, severity, exploited, affectedCount, updatableCount, summary, snapshotVersion, now)
		if err != nil {
			return fmt.Errorf("insert client summary: %w", err)
		}
	}

	return rows.Err()
}

// RefreshAllClientSummaries rebuilds client_cve_summary for all clients.
// Called after a full OSV database refresh.
func (m *Matcher) RefreshAllClientSummaries(ctx context.Context, tenantID string) error {
	return m.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM tenants WHERE id = $1`, tenantID)
		if err != nil {
			return fmt.Errorf("list clients: %w", err)
		}
		defer rows.Close()

		var clientIDs []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			clientIDs = append(clientIDs, id)
		}

		for _, clientID := range clientIDs {
			if err := m.refreshClientSummaryForClient(ctx, tx, tenantID, clientID); err != nil {
				return fmt.Errorf("refresh client %s: %w", clientID, err)
			}
		}
		return nil
	})
}

// GetOSVSnapshot returns the active OSV snapshot metadata.
func (m *Matcher) GetOSVSnapshot(ctx context.Context, tenantID string) (*OSVSnapshotMetadata, error) {
	var meta OSVSnapshotMetadata
	found := false
	err := m.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			SELECT id::text, tenant_id::text, snapshot_version, snapshot_sha256, entry_count, downloaded_at, is_active
			FROM osv_database_snapshots
			WHERE tenant_id = $1 AND is_active = true
		`, tenantID)

		err := row.Scan(&meta.ID, &meta.TenantID, &meta.SnapshotVersion, &meta.SnapshotSHA256, &meta.EntryCount, &meta.DownloadedAt, &meta.IsActive)
		if err != nil {
			if err == pgx.ErrNoRows {
				return nil
			}
			return err
		}
		found = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	return &meta, nil
}

// StoreOSVSnapshot stores a new OSV snapshot and marks it as active.
func (m *Matcher) StoreOSVSnapshot(ctx context.Context, tenantID, snapshotVersion, snapshotSHA256 string, entryCount int) error {
	return m.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE osv_database_snapshots SET is_active = false WHERE tenant_id = $1`, tenantID)
		if err != nil {
			return fmt.Errorf("deactivate old snapshots: %w", err)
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
		if err != nil {
			return fmt.Errorf("insert snapshot: %w", err)
		}

		return nil
	})
}

// GetDeviceCVEMatches returns CVE matches for a device.
func (m *Matcher) GetDeviceCVEMatches(ctx context.Context, tenantID, deviceID string, severityFilter string, exploitedOnly bool) ([]DeviceCVEMatch, error) {
	var matches []DeviceCVEMatch
	err := m.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		query := `
			SELECT id::text, tenant_id::text, device_id::text, package_name, package_version, package_publisher,
			       cve_id, osv_id, severity, cvss_score, cvss_vector, exploited, summary,
			       osv_snapshot_version, detected_at, last_matched_at, version_affected
			FROM device_cve_matches
			WHERE tenant_id = $1 AND device_id = $2
		`
		args := []any{tenantID, deviceID}
		argIdx := 3

		if severityFilter != "" && severityFilter != "All" {
			query += fmt.Sprintf(" AND severity = $%d", argIdx)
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
			matches = append(matches, m)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return matches, nil
}

// GetClientCVESummary returns aggregated CVE summary for a client.
func (m *Matcher) GetClientCVESummary(ctx context.Context, tenantID, clientID string, severityFilter string, exploitedOnly bool) ([]ClientCVESummary, error) {
	var summaries []ClientCVESummary
	err := m.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		query := `
			SELECT id::text, tenant_id::text, client_id::text, cve_id, osv_id, max_severity, any_exploited,
			       affected_device_count, updatable_device_count, summary, osv_snapshot_version, updated_at
			FROM client_cve_summary
			WHERE tenant_id = $1 AND client_id = $2
		`
		args := []any{tenantID, clientID}
		argIdx := 3

		if severityFilter != "" && severityFilter != "All" {
			query += fmt.Sprintf(" AND max_severity = $%d", argIdx)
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
			summaries = append(summaries, s)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return summaries, nil
}

// GetFleetCVESummary returns aggregated CVE summary across all clients for an MSP.
func (m *Matcher) GetFleetCVESummary(ctx context.Context, tenantID string, severityFilter string, exploitedOnly bool, clientIDs []string) ([]ClientCVESummary, error) {
	var summaries []ClientCVESummary
	err := m.DB.InTenants(ctx, []string{tenantID}, true, func(tx pgx.Tx) error {
		query := `
			SELECT id::text, tenant_id::text, client_id::text, cve_id, osv_id, max_severity, any_exploited,
			       affected_device_count, updatable_device_count, summary, osv_snapshot_version, updated_at
			FROM client_cve_summary
			WHERE tenant_id = $1
		`
		args := []any{tenantID}
		argIdx := 2

		if len(clientIDs) > 0 {
			placeholders := make([]string, len(clientIDs))
			for i := range clientIDs {
				placeholders[i] = fmt.Sprintf("$%d", argIdx+i)
				args = append(args, clientIDs[i])
			}
			query += " AND client_id IN (" + strings.Join(placeholders, ",") + ")"
			argIdx += len(clientIDs)
		}

		if severityFilter != "" && severityFilter != "All" {
			query += fmt.Sprintf(" AND max_severity = $%d", argIdx)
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
			summaries = append(summaries, s)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return summaries, nil
}

// GetCVEAffectedDevices returns devices affected by a specific CVE for a client.
func (m *Matcher) GetCVEAffectedDevices(ctx context.Context, tenantID, clientID, cveID string) ([]DeviceCVEMatch, error) {
	var matches []DeviceCVEMatch
	err := m.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT dcm.id::text, dcm.tenant_id::text, dcm.device_id::text, dcm.package_name, dcm.package_version, dcm.package_publisher,
			       dcm.cve_id, dcm.osv_id, dcm.severity, dcm.cvss_score, dcm.cvss_vector, dcm.exploited, dcm.summary,
			       dcm.osv_snapshot_version, dcm.detected_at, dcm.last_matched_at, dcm.version_affected,
			       d.hostname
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
			var hostname string
			if err := rows.Scan(&m.ID, &m.TenantID, &m.DeviceID, &m.PackageName, &m.PackageVersion, &m.PackagePublisher,
				&m.CVEID, &m.OSVID, &m.Severity, &cvssScore, &cvssVector, &m.Exploited, &m.Summary,
				&m.OSVSnapshotVersion, &m.DetectedAt, &m.LastMatchedAt, &m.VersionAffected, &hostname); err != nil {
				return err
			}
			if cvssScore.Valid {
				m.CVSSScore = cvssScore.Float64
			}
			if cvssVector.Valid {
				m.CVSSVector = cvssVector.String
			}
			matches = append(matches, m)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return matches, nil
}

// OSVRefreshJob runs the scheduled OSV database download and matching.
type OSVRefreshJob struct {
	Client   *OSVClient
	Matcher  *Matcher
	Interval time.Duration
	Now      func() time.Time
}

// NewOSVRefreshJob creates a new scheduled OSV refresh job.
func NewOSVRefreshJob(client *OSVClient, matcher *Matcher, interval time.Duration) *OSVRefreshJob {
	return &OSVRefreshJob{
		Client:   client,
		Matcher:  matcher,
		Interval: interval,
		Now:      time.Now,
	}
}

// RunOnce downloads the OSV database and refreshes all device matches.
// Returns the number of devices updated.
func (j *OSVRefreshJob) RunOnce(ctx context.Context, tenantID string) (int, error) {
	fresh, err := j.Client.IsCacheFresh(24 * time.Hour)
	if err == nil && fresh {
		cached, err := j.Client.LoadSnapshotFromCache()
		if err == nil {
			return j.refreshAllDevices(ctx, tenantID, cached.Entries)
		}
	}

	result, err := j.Client.DownloadAndProcess(ctx)
	if err != nil {
		return 0, fmt.Errorf("download OSV: %w", err)
	}

	if err := j.Client.SaveSnapshotToCache(result); err != nil {
		return 0, fmt.Errorf("save cache: %w", err)
	}

	if err := j.Matcher.StoreOSVSnapshot(ctx, tenantID, result.SnapshotVersion, result.SnapshotSHA256, result.EntryCount); err != nil {
		return 0, fmt.Errorf("store snapshot: %w", err)
	}

	return j.refreshAllDevices(ctx, tenantID, result.Entries)
}

// refreshAllDevices refreshes CVE matches for all devices in a tenant.
func (j *OSVRefreshJob) refreshAllDevices(ctx context.Context, tenantID string, osvEntries []OSVEntry) (int, error) {
	var devicePackages map[string][]InstalledPackage
	err := j.Matcher.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT d.id, d.tenant_id, si.name, si.version, si.publisher
			FROM devices d
			JOIN software_inventory si ON si.device_id = d.id AND si.tenant_id = d.tenant_id
			WHERE d.tenant_id = $1
		`, tenantID)
		if err != nil {
			return fmt.Errorf("query devices: %w", err)
		}
		defer rows.Close()

		devicePackages = make(map[string][]InstalledPackage)
		for rows.Next() {
			var deviceID, devTenantID, name, version, publisher string
			if err := rows.Scan(&deviceID, &devTenantID, &name, &version, &publisher); err != nil {
				return err
			}
			devicePackages[deviceID] = append(devicePackages[deviceID], InstalledPackage{
				Name:      name,
				Version:   version,
				Publisher: publisher,
			})
		}
		return rows.Err()
	})
	if err != nil {
		return 0, err
	}

	updated := 0
	for deviceID, packages := range devicePackages {
		if err := j.Matcher.RefreshDeviceMatches(ctx, tenantID, deviceID, packages, osvEntries); err != nil {
			continue
		}
		updated++
	}

	if err := j.Matcher.RefreshAllClientSummaries(ctx, tenantID); err != nil {
		return updated, fmt.Errorf("refresh client summaries: %w", err)
	}

	return updated, nil
}

// SortCVEMatches sorts CVE matches by severity (most severe first) and exploited status.
func SortCVEMatches(matches []DeviceCVEMatch) {
	sort.Slice(matches, func(i, j int) bool {
		si, sj := SeverityRank(matches[i].Severity), SeverityRank(matches[j].Severity)
		if si != sj {
			return si < sj
		}
		if matches[i].Exploited != matches[j].Exploited {
			return matches[i].Exploited
		}
		return matches[i].CVEID < matches[j].CVEID
	})
}

// SortClientCVESummaries sorts client CVE summaries by severity and exploited status.
func SortClientCVESummaries(summaries []ClientCVESummary) {
	sort.Slice(summaries, func(i, j int) bool {
		si, sj := SeverityRank(summaries[i].MaxSeverity), SeverityRank(summaries[j].MaxSeverity)
		if si != sj {
			return si < sj
		}
		if summaries[i].AnyExploited != summaries[j].AnyExploited {
			return summaries[i].AnyExploited
		}
		return summaries[i].CVEID < summaries[j].CVEID
	})
}
