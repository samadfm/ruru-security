// SPDX-License-Identifier: AGPL-3.0-only
package vuln

import "time"

// OSVSnapshotMetadata represents metadata about a downloaded OSV database snapshot.
type OSVSnapshotMetadata struct {
	ID              string    `json:"id"`
	TenantID        string    `json:"tenant_id"`
	SnapshotVersion string    `json:"snapshot_version"`
	SnapshotSHA256  string    `json:"snapshot_sha256"`
	EntryCount      int       `json:"entry_count"`
	DownloadedAt    time.Time `json:"downloaded_at"`
	IsActive        bool      `json:"is_active"`
}

// DeviceCVEMatch represents a CVE match for a specific device and package.
type DeviceCVEMatch struct {
	ID                 string    `json:"id"`
	TenantID           string    `json:"tenant_id"`
	DeviceID           string    `json:"device_id"`
	PackageName        string    `json:"package_name"`
	PackageVersion     string    `json:"package_version"`
	PackagePublisher   string    `json:"package_publisher"`
	CVEID              string    `json:"cve_id"`
	OSVID              string    `json:"osv_id"`
	Severity           string    `json:"severity"` // Critical, High, Medium, Low, None
	CVSSScore          float64   `json:"cvss_score,omitempty"`
	CVSSVector         string    `json:"cvss_vector,omitempty"`
	Exploited          bool      `json:"exploited"`
	Summary            string    `json:"summary"`
	OSVSnapshotVersion string    `json:"osv_snapshot_version"`
	DetectedAt         time.Time `json:"detected_at"`
	LastMatchedAt      time.Time `json:"last_matched_at"`
	VersionAffected    bool      `json:"version_affected"`
}

// ClientCVESummary represents an aggregated CVE view per client.
type ClientCVESummary struct {
	ID                   string    `json:"id"`
	TenantID             string    `json:"tenant_id"`
	ClientID             string    `json:"client_id"`
	CVEID                string    `json:"cve_id"`
	OSVID                string    `json:"osv_id"`
	MaxSeverity          string    `json:"max_severity"`
	AnyExploited         bool      `json:"any_exploited"`
	AffectedDeviceCount  int       `json:"affected_device_count"`
	UpdatableDeviceCount int       `json:"updatable_device_count"`
	Summary              string    `json:"summary"`
	OSVSnapshotVersion   string    `json:"osv_snapshot_version"`
	UpdatedAt            time.Time `json:"updated_at"`
}

// OSVEntry represents a single vulnerability entry from the OSV database.
type OSVEntry struct {
	ID               string               `json:"id"` // e.g., "CVE-2024-3094" or "GHSA-xxxx-xxxx-xxxx"
	Summary          string               `json:"summary"`
	Details          string               `json:"details"`
	Aliases          []string             `json:"aliases"`   // CVE IDs
	Modified         string               `json:"modified"`  // RFC3339
	Published        string               `json:"published"` // RFC3339
	Withdrawn        string               `json:"withdrawn"` // RFC3339 if withdrawn
	DatabaseSpecific *OSVDatabaseSpecific `json:"database_specific,omitempty"`
	Affected         []OSVAffected        `json:"affected"`
	References       []OSVReference       `json:"references"`
	SchemaVersion    string               `json:"schema_version"`
}

// OSVDatabaseSpecific contains OSV-specific metadata like severity.
type OSVDatabaseSpecific struct {
	Severity   string  `json:"severity"`   // CRITICAL, HIGH, MEDIUM, LOW, NONE
	CVSSScore  float64 `json:"cvss_score"` // 0.0 to 10.0
	CVSSVector string  `json:"cvss_vector"`
	Exploited  bool    `json:"exploited"` // Known exploited in the wild
	Source     string  `json:"source"`    // e.g., "CISA KEV"
}

// OSVAffected represents an affected package in an OSV entry.
type OSVAffected struct {
	Package          OSVPackage           `json:"package"`
	Ranges           []OSVRange           `json:"ranges,omitempty"`
	Versions         []string             `json:"versions,omitempty"` // Specific affected versions
	DatabaseSpecific *OSVAffectedSpecific `json:"database_specific,omitempty"`
}

// OSVPackage represents a package in the OSV database.
type OSVPackage struct {
	Name      string `json:"name"`           // e.g., "xz", "Microsoft.VSCode"
	Ecosystem string `json:"ecosystem"`      // e.g., "Go", "npm", "PyPI", "crates.io", "winget"
	PURL      string `json:"purl,omitempty"` // Package URL
}

// OSVRange represents a version range in OSV.
type OSVRange struct {
	Type   string     `json:"type"` // "ECOSYSTEM", "SEMVER", "GIT"
	Events []OSVEvent `json:"events"`
}

// OSVEvent represents a version range event (introduced, fixed, etc.).
type OSVEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// OSVReference represents a reference link in an OSV entry.
type OSVReference struct {
	Type string `json:"type"` // e.g., "WEB", "ADVISORY", "FIX"
	URL  string `json:"url"`
}

// OSVAffectedSpecific contains OSV-specific metadata for an affected package.
type OSVAffectedSpecific struct {
	Severity string `json:"severity"`
}

// SeverityRank returns a numeric rank for sorting (lower = more severe).
func SeverityRank(sev string) int {
	switch sev {
	case "Critical":
		return 0
	case "High":
		return 1
	case "Medium":
		return 2
	case "Low":
		return 3
	case "None":
		return 4
	default:
		return 5
	}
}

// NormalizeSeverity converts OSV severity strings to our standard format.
func NormalizeSeverity(sev string) string {
	switch sev {
	case "CRITICAL":
		return "Critical"
	case "HIGH":
		return "High"
	case "MEDIUM":
		return "Medium"
	case "LOW":
		return "Low"
	case "NONE", "":
		return "None"
	default:
		return "None"
	}
}
