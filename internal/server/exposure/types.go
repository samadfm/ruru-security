// SPDX-License-Identifier: AGPL-3.0-only
package exposure

import (
	"context"
	"strings"
	"time"
)

// ClientDomain represents a verified domain for a Client.
type ClientDomain struct {
	ID                 string     `json:"id"`
	TenantID           string     `json:"tenant_id"`
	Domain             string     `json:"domain"`
	DisplayName        string     `json:"display_name"`
	VerificationStatus string     `json:"verification_status"`          // pending, verified, failed, expired
	VerificationToken  string     `json:"verification_token,omitempty"` // only returned on create
	VerifiedAt         *time.Time `json:"verified_at,omitempty"`
	VerifiedBy         string     `json:"verified_by,omitempty"`
	LastCheckAt        *time.Time `json:"last_check_at,omitempty"`
	NextCheckAt        *time.Time `json:"next_check_at,omitempty"`
	CheckInterval      string     `json:"check_interval"` // daily, weekly
	CreatedBy          string     `json:"created_by,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

// DomainCheckType is the type of check performed on a domain.
type DomainCheckType string

const (
	CheckTypeCTSubdomains          DomainCheckType = "ct_subdomains"
	CheckTypeCTLookalikes          DomainCheckType = "ct_lookalikes"
	CheckTypeDNSSPF                DomainCheckType = "dns_spf"
	CheckTypeDKIM                  DomainCheckType = "dns_dkim"
	CheckTypeDMARC                 DomainCheckType = "dns_dmarc"
	CheckTypeBIMI                  DomainCheckType = "dns_bimi"
	CheckTypeMXTLS                 DomainCheckType = "dns_mx_tls"
	CheckTypeTLSWebExpiry          DomainCheckType = "tls_web_expiry"
	CheckTypeTLSWebWeak            DomainCheckType = "tls_web_weak"
	CheckTypeTLSMailExpiry         DomainCheckType = "tls_mail_expiry"
	CheckTypeTLSMailWeak           DomainCheckType = "tls_mail_weak"
	CheckTypeHIBPBreach            DomainCheckType = "hibp_breach"
	CheckTypeHudsonRockInfostealer DomainCheckType = "hudsonrock_infostealer"
)

// DomainCheckStatus is the status of a domain check.
type DomainCheckStatus string

const (
	CheckStatusPending           DomainCheckStatus = "pending"
	CheckStatusRunning           DomainCheckStatus = "running"
	CheckStatusCompleted         DomainCheckStatus = "completed"
	CheckStatusFailed            DomainCheckStatus = "failed"
	CheckStatusSkippedUnverified DomainCheckStatus = "skipped_unverified"
)

// DomainCheckResult represents the result of a single check on a domain.
type DomainCheckResult struct {
	ID           string            `json:"id"`
	TenantID     string            `json:"tenant_id"`
	DomainID     string            `json:"domain_id"`
	CheckType    DomainCheckType   `json:"check_type"`
	Status       DomainCheckStatus `json:"status"`
	Summary      map[string]any    `json:"summary"`          // structured, queryable, no secrets
	Detail       map[string]any    `json:"detail,omitempty"` // full raw response (cached)
	ErrorMessage string            `json:"error_message,omitempty"`
	StartedAt    time.Time         `json:"started_at"`
	CompletedAt  *time.Time        `json:"completed_at,omitempty"`
	CacheUntil   *time.Time        `json:"cache_until,omitempty"`
	CreatedAt    time.Time         `json:"created_at"`
}

// ExternalBreachConnector represents a BYOK connector for breach data.
type ExternalBreachConnector struct {
	ID              string         `json:"id"`
	TenantID        string         `json:"tenant_id"`
	ConnectorType   string         `json:"connector_type"` // hibp, hudsonrock
	Name            string         `json:"name"`
	APIKeyEncrypted []byte         `json:"-"`
	APIKeyHMAC      []byte         `json:"-"`
	Config          map[string]any `json:"config"`
	Enabled         bool           `json:"enabled"`
	LastUsedAt      *time.Time     `json:"last_used_at,omitempty"`
	LastError       string         `json:"last_error,omitempty"`
	CreatedBy       string         `json:"created_by,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

// ExposureAlert represents an alert from exposure monitoring.
type ExposureAlert struct {
	ID             string         `json:"id"`
	TenantID       string         `json:"tenant_id"`
	DomainID       string         `json:"domain_id"`
	AlertType      string         `json:"alert_type"` // new_breach, new_lookalike, cert_expiring_web, cert_expiring_mail, weak_tls_detected
	Severity       string         `json:"severity"`   // low, medium, high, critical
	Title          string         `json:"title"`
	Detail         map[string]any `json:"detail"` // masked emails, no passwords
	Acknowledged   bool           `json:"acknowledged"`
	AcknowledgedBy string         `json:"acknowledged_by,omitempty"`
	AcknowledgedAt *time.Time     `json:"acknowledged_at,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
}

// DomainVerificationResult is the result of a DNS TXT verification attempt.
type DomainVerificationResult struct {
	Verified   bool   `json:"verified"`
	TokenFound bool   `json:"token_found"`
	Record     string `json:"record,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Store defines the persistence interface for exposure monitoring.
type Store interface {
	// Domains
	CreateDomain(ctx context.Context, d ClientDomain) (ClientDomain, error)
	GetDomain(ctx context.Context, tenantID, domainID string) (ClientDomain, error)
	ListDomains(ctx context.Context, tenantID string) ([]ClientDomain, error)
	UpdateDomain(ctx context.Context, d ClientDomain) (ClientDomain, error)
	DeleteDomain(ctx context.Context, tenantID, domainID string) error
	UpdateDomainVerification(ctx context.Context, tenantID, domainID string, status string, verifiedBy string) (ClientDomain, error)
	UpdateDomainLastCheck(ctx context.Context, tenantID, domainID string) error

	// Check Results
	CreateCheckResult(ctx context.Context, r DomainCheckResult) (DomainCheckResult, error)
	GetLatestCheckResult(ctx context.Context, tenantID, domainID string, checkType DomainCheckType) (DomainCheckResult, error)
	ListCheckResults(ctx context.Context, tenantID, domainID string) ([]DomainCheckResult, error)
	UpdateCheckResult(ctx context.Context, r DomainCheckResult) (DomainCheckResult, error)

	// Connectors
	CreateConnector(ctx context.Context, c ExternalBreachConnector) (ExternalBreachConnector, error)
	GetConnector(ctx context.Context, tenantID, connectorID string) (ExternalBreachConnector, error)
	ListConnectors(ctx context.Context, tenantID string) ([]ExternalBreachConnector, error)
	UpdateConnector(ctx context.Context, c ExternalBreachConnector) (ExternalBreachConnector, error)
	DeleteConnector(ctx context.Context, tenantID, connectorID string) error

	// Alerts
	CreateAlert(ctx context.Context, a ExposureAlert) (ExposureAlert, error)
	ListAlerts(ctx context.Context, tenantID string, includeAcknowledged bool, limit int) ([]ExposureAlert, error)
	AcknowledgeAlert(ctx context.Context, tenantID, alertID, adminID string) error
}

// Checker defines the interface for performing domain checks.
type Checker interface {
	// VerifyDomain checks for the DNS TXT verification token.
	VerifyDomain(ctx context.Context, domain string, token string) (DomainVerificationResult, error)

	// RunChecks executes all enabled checks for a verified domain.
	// Returns the check results and any alerts generated.
	RunChecks(ctx context.Context, tenantID string, domain ClientDomain, connectors []ExternalBreachConnector) ([]DomainCheckResult, []ExposureAlert, error)

	// RunSingleCheck executes a single check type for a domain.
	RunSingleCheck(ctx context.Context, tenantID string, domain ClientDomain, checkType DomainCheckType, connectors []ExternalBreachConnector) (DomainCheckResult, error)
}

// MaskedEmail represents an email with the local part masked (first letter + domain).
type MaskedEmail struct {
	Masked string `json:"masked"` // e.g., "j***@example.com"
	Domain string `json:"domain"` // e.g., "example.com"
}

// MaskEmail masks an email address for safe display.
func MaskEmail(email string) MaskedEmail {
	at := -1
	for i := len(email) - 1; i >= 0; i-- {
		if email[i] == '@' {
			at = i
			break
		}
	}
	if at < 0 {
		return MaskedEmail{Masked: "***", Domain: ""}
	}
	local := email[:at]
	domain := email[at+1:]
	if len(local) == 0 {
		return MaskedEmail{Masked: "***@" + domain, Domain: domain}
	}
	masked := string(local[0]) + "***" + "@" + domain
	return MaskedEmail{Masked: masked, Domain: domain}
}

// BreachSummary represents a breach entry for a domain (no passwords, masked emails).
type BreachSummary struct {
	Name             string        `json:"name"`
	Domain           string        `json:"domain"`
	BreachDate       string        `json:"breach_date"`
	AddedDate        string        `json:"added_date"`
	DataClasses      []string      `json:"data_classes"`
	AccountsAffected int           `json:"accounts_affected"`
	Emails           []MaskedEmail `json:"emails"` // masked
	Description      string        `json:"description"`
	Source           string        `json:"source"`         // "hibp" or "hudsonrock"
	Mode             string        `json:"mode,omitempty"` // "breacheddomain", "sitebreach", "paid", "free"
}

// DNSRecord represents a DNS record result.
type DNSRecord struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
	TTL   int    `json:"ttl"`
}

// TLSConfig represents TLS configuration details.
type TLSConfig struct {
	Host            string   `json:"host"`
	Port            int      `json:"port"`
	ProtocolVersion string   `json:"protocol_version"`
	CipherSuite     string   `json:"cipher_suite"`
	CertExpiry      string   `json:"cert_expiry"`
	CertSubject     string   `json:"cert_subject"`
	CertIssuer      string   `json:"cert_issuer"`
	IsWeak          bool     `json:"is_weak"`
	WeakReasons     []string `json:"weak_reasons,omitempty"`
}

// ScanConfig holds configuration for exposure scanning.
type ScanConfig struct {
	CTLogServers          []string `json:"ct_log_servers"`
	DNSResolver           string   `json:"dns_resolver"`
	HIBPBaseURL           string   `json:"hibp_base_url"`
	HudsonRockBaseURL     string   `json:"hudsonrock_base_url"`
	HudsonRockFreeBaseURL string   `json:"hudsonrock_free_base_url"`
	RateLimitRPS          float64  `json:"rate_limit_rps"`
	CacheTTLCT            int      `json:"cache_ttl_ct_hours"`     // default 168 (weekly)
	CacheTTLDNS           int      `json:"cache_ttl_dns_hours"`    // default 168 (weekly)
	CacheTTLBreach        int      `json:"cache_ttl_breach_hours"` // default 720 (monthly)
	CertExpiryWarnDays    int      `json:"cert_expiry_warn_days"`  // default 30
}

// DefaultScanConfig returns the default scan configuration.
func DefaultScanConfig() ScanConfig {
	return ScanConfig{
		CTLogServers:          []string{"https://ct.cloudflare.com/logs/ct.googleapis.com/aviator"},
		DNSResolver:           "8.8.8.8:53",
		HIBPBaseURL:           "https://haveibeenpwned.com/api/v3",
		HudsonRockBaseURL:     "https://api.hudsonrock.com/json/v3",
		HudsonRockFreeBaseURL: "https://cavalier.hudsonrock.com/api/json/v2/osint-tools",
		RateLimitRPS:          1.0,
		CacheTTLCT:            168,
		CacheTTLDNS:           168,
		CacheTTLBreach:        720,
		CertExpiryWarnDays:    30,
	}
}

func isValidDomain(domain string) bool {
	// Basic domain validation
	if len(domain) > 253 {
		return false
	}
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}
