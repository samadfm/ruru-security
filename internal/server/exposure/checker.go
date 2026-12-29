// SPDX-License-Identifier: AGPL-3.0-only
package exposure

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/patrickmn/go-cache"
	"golang.org/x/time/rate"
)

// CheckerImpl implements the Checker interface.
type CheckerImpl struct {
	store         Store
	dnsResolver   *DNSResolver
	ctClient      *CTClient
	httpClient    *SafeHTTPClient
	config        ScanConfig
	rateLimiter   *rate.Limiter
	checkCache    *cache.Cache
	decryptAPIKey func(tenantID, provider string, encrypted []byte) (string, error)
}

// NewChecker creates a new exposure checker.
// decryptAPIKey is used to decrypt exposure connector API keys. It receives the tenant ID,
// provider name (hibp/hudsonrock), and the encrypted key bytes. It returns the plaintext key
// or an error if decryption fails (e.g., wrong tenant, wrong provider, tampered ciphertext,
// or legacy plaintext format).
func NewChecker(store Store, config ScanConfig, allowedPrivateHost string, decryptAPIKey func(tenantID, provider string, encrypted []byte) (string, error)) (*CheckerImpl, error) {
	httpClient, err := NewSafeHTTPClient(allowedPrivateHost, config.RateLimitRPS, time.Duration(config.CacheTTLDNS)*time.Hour, nil, false)
	if err != nil {
		return nil, err
	}

	dnsResolver := NewDNSResolver(config.DNSResolver)
	ctClient := NewCTClient(httpClient, config.CTLogServers)

	return &CheckerImpl{
		store:         store,
		dnsResolver:   dnsResolver,
		ctClient:      ctClient,
		httpClient:    httpClient,
		config:        config,
		rateLimiter:   rate.NewLimiter(rate.Limit(config.RateLimitRPS), 1),
		checkCache:    cache.New(time.Duration(config.CacheTTLDNS)*time.Hour, time.Hour),
		decryptAPIKey: decryptAPIKey,
	}, nil
}

// VerifyDomain checks for the DNS TXT verification token.
func (c *CheckerImpl) VerifyDomain(ctx context.Context, domain string, token string) (DomainVerificationResult, error) {
	expectedToken := "ruru-verify=" + token
	txts, err := c.dnsResolver.ResolveTXT(ctx, domain)
	if err != nil {
		return DomainVerificationResult{}, err
	}

	for _, txt := range txts {
		if strings.Contains(txt, expectedToken) {
			return DomainVerificationResult{
				Verified:   true,
				TokenFound: true,
				Record:     txt,
			}, nil
		}
	}

	return DomainVerificationResult{
		Verified:   false,
		TokenFound: false,
		Error:      "verification token not found in DNS TXT records",
	}, nil
}

// RunChecks executes all enabled checks for a verified domain.
// Returns skipped results for unverified domains (no external queries made).
func (c *CheckerImpl) RunChecks(ctx context.Context, tenantID string, domain ClientDomain, connectors []ExternalBreachConnector) ([]DomainCheckResult, []ExposureAlert, error) {
	if domain.VerificationStatus != "verified" {
		checkTypes := []DomainCheckType{
			CheckTypeCTSubdomains,
			CheckTypeCTLookalikes,
			CheckTypeDNSSPF,
			CheckTypeDKIM,
			CheckTypeDMARC,
			CheckTypeBIMI,
			CheckTypeMXTLS,
			CheckTypeTLSWebExpiry,
			CheckTypeTLSWebWeak,
			CheckTypeTLSMailExpiry,
			CheckTypeTLSMailWeak,
		}
		var results []DomainCheckResult
		for _, checkType := range checkTypes {
			results = append(results, DomainCheckResult{
				DomainID:  domain.ID,
				CheckType: checkType,
				Status:    CheckStatusSkippedUnverified,
				Summary:   map[string]any{"reason": "domain not verified"},
				StartedAt: time.Now().UTC(),
			})
		}
		return results, nil, nil
	}

	var results []DomainCheckResult
	var alerts []ExposureAlert

	// Initialize per-tenant breach clients for this RunChecks invocation
	var hibpClient *HIBPClient
	var hrClient *HudsonRockClient
	for _, conn := range connectors {
		if !conn.Enabled {
			continue
		}
		var apiKey string
		if c.decryptAPIKey != nil {
			var err error
			apiKey, err = c.decryptAPIKey(tenantID, conn.ConnectorType, conn.APIKeyEncrypted)
			if err != nil {
				slog.Warn("failed to decrypt exposure API key", "tenant", tenantID, "provider", conn.ConnectorType, "connector", conn.ID, "error", err)
				continue
			}
		}
		if conn.ConnectorType == "hibp" {
			hibpClient = NewHIBPClient(c.httpClient, apiKey, c.config.HIBPBaseURL)
		} else if conn.ConnectorType == "hudsonrock" {
			hrClient = NewHudsonRockClient(c.httpClient, apiKey, c.config.HudsonRockBaseURL, c.config.HudsonRockFreeBaseURL)
		}
	}

	checkTypes := []DomainCheckType{
		CheckTypeCTSubdomains,
		CheckTypeCTLookalikes,
		CheckTypeDNSSPF,
		CheckTypeDKIM,
		CheckTypeDMARC,
		CheckTypeBIMI,
		CheckTypeMXTLS,
		CheckTypeTLSWebExpiry,
		CheckTypeTLSWebWeak,
		CheckTypeTLSMailExpiry,
		CheckTypeTLSMailWeak,
	}

	for _, checkType := range checkTypes {
		result, err := c.RunSingleCheck(ctx, tenantID, domain, checkType, connectors)
		if err != nil {
			slog.Error("check failed", "tenant", tenantID, "domain", domain.Domain, "type", checkType, "error", err)
			result = DomainCheckResult{
				DomainID:     domain.ID,
				CheckType:    checkType,
				Status:       CheckStatusFailed,
				ErrorMessage: err.Error(),
				StartedAt:    time.Now().UTC(),
			}
		}
		results = append(results, result)

		// Store result
		if _, err := c.store.CreateCheckResult(ctx, result); err != nil {
			slog.Error("failed to store check result", "error", err)
		}

		// Generate alerts from results
		newAlerts := c.generateAlerts(ctx, tenantID, domain, result)
		alerts = append(alerts, newAlerts...)
	}

	// Run breach checks if connectors are available
	if hibpClient != nil {
		result, err := c.runHIBPCheck(ctx, tenantID, domain, hibpClient)
		if err != nil {
			slog.Error("hibp check failed", "error", err)
		} else {
			results = append(results, result)
			if _, err := c.store.CreateCheckResult(ctx, result); err != nil {
				slog.Error("failed to store hibp result", "error", err)
			}
			newAlerts := c.generateAlerts(ctx, tenantID, domain, result)
			alerts = append(alerts, newAlerts...)
		}
	}

	if hrClient != nil {
		result, err := c.runHudsonRockCheck(ctx, tenantID, domain, hrClient)
		if err != nil {
			slog.Error("hudsonrock check failed", "error", err)
		} else {
			results = append(results, result)
			if _, err := c.store.CreateCheckResult(ctx, result); err != nil {
				slog.Error("failed to store hudsonrock result", "error", err)
			}
			newAlerts := c.generateAlerts(ctx, tenantID, domain, result)
			alerts = append(alerts, newAlerts...)
		}
	}

	// Update domain last check time
	if err := c.store.UpdateDomainLastCheck(ctx, tenantID, domain.ID); err != nil {
		slog.Error("failed to update domain last check", "error", err)
	}

	// Store alerts
	for _, alert := range alerts {
		if _, err := c.store.CreateAlert(ctx, alert); err != nil {
			slog.Error("failed to store alert", "error", err)
		}
	}

	return results, alerts, nil
}

// RunSingleCheck executes a single check type for a domain.
func (c *CheckerImpl) RunSingleCheck(ctx context.Context, tenantID string, domain ClientDomain, checkType DomainCheckType, connectors []ExternalBreachConnector) (DomainCheckResult, error) {
	if domain.VerificationStatus != "verified" {
		return DomainCheckResult{
			DomainID:  domain.ID,
			CheckType: checkType,
			Status:    CheckStatusSkippedUnverified,
			Summary:   map[string]any{"reason": "domain not verified"},
			StartedAt: time.Now().UTC(),
		}, nil
	}

	// Check cache
	cacheKey := fmt.Sprintf("%s:%s:%s", tenantID, domain.ID, checkType)
	if cached, found := c.checkCache.Get(cacheKey); found {
		if result, ok := cached.(DomainCheckResult); ok {
			result.Status = CheckStatusCompleted
			return result, nil
		}
	}

	result := DomainCheckResult{
		DomainID:  domain.ID,
		CheckType: checkType,
		Status:    CheckStatusRunning,
		StartedAt: time.Now().UTC(),
	}

	var summary map[string]any
	var detail map[string]any
	var err error

	switch checkType {
	case CheckTypeCTSubdomains:
		summary, detail, err = c.runCTSubdomainsCheck(ctx, domain)
	case CheckTypeCTLookalikes:
		summary, detail, err = c.runCTLookalikesCheck(ctx, domain)
	case CheckTypeDNSSPF:
		summary, detail, err = c.runSPFCheck(ctx, domain)
	case CheckTypeDKIM:
		summary, detail, err = c.runDKIMCheck(ctx, domain)
	case CheckTypeDMARC:
		summary, detail, err = c.runDMARCCheck(ctx, domain)
	case CheckTypeBIMI:
		summary, detail, err = c.runBIMICheck(ctx, domain)
	case CheckTypeMXTLS:
		summary, detail, err = c.runMXTLSCheck(ctx, domain)
	case CheckTypeTLSWebExpiry, CheckTypeTLSWebWeak:
		summary, detail, err = c.runTLSWebCheck(ctx, domain)
	case CheckTypeTLSMailExpiry, CheckTypeTLSMailWeak:
		summary, detail, err = c.runTLSMailCheck(ctx, domain)
	default:
		err = fmt.Errorf("unknown check type: %s", checkType)
	}

	completedAt := time.Now().UTC()
	result.CompletedAt = &completedAt
	result.Summary = summary
	result.Detail = detail

	if err != nil {
		result.Status = CheckStatusFailed
		result.ErrorMessage = err.Error()
	} else {
		result.Status = CheckStatusCompleted
		// Set cache expiry based on check type
		var cacheTTL time.Duration
		switch checkType {
		case CheckTypeCTSubdomains, CheckTypeCTLookalikes:
			cacheTTL = time.Duration(c.config.CacheTTLCT) * time.Hour
		case CheckTypeDNSSPF, CheckTypeDKIM, CheckTypeDMARC, CheckTypeBIMI, CheckTypeMXTLS:
			cacheTTL = time.Duration(c.config.CacheTTLDNS) * time.Hour
		case CheckTypeTLSWebExpiry, CheckTypeTLSWebWeak, CheckTypeTLSMailExpiry, CheckTypeTLSMailWeak:
			cacheTTL = 24 * time.Hour // daily for TLS
		default:
			cacheTTL = time.Duration(c.config.CacheTTLDNS) * time.Hour
		}
		cacheUntil := time.Now().UTC().Add(cacheTTL)
		result.CacheUntil = &cacheUntil
		c.checkCache.Set(cacheKey, result, cacheTTL)
	}

	return result, nil
}

// runCTSubdomainsCheck searches CT logs for subdomains.
func (c *CheckerImpl) runCTSubdomainsCheck(ctx context.Context, domain ClientDomain) (map[string]any, map[string]any, error) {
	subdomains, err := c.ctClient.SearchSubdomains(ctx, domain.Domain)
	if err != nil {
		return nil, nil, err
	}

	summary := map[string]any{
		"domain":          domain.Domain,
		"subdomain_count": len(subdomains),
		"subdomains":      subdomains,
	}

	detail := map[string]any{
		"subdomains":  subdomains,
		"searched_at": time.Now().UTC().Format(time.RFC3339),
	}

	return summary, detail, nil
}

// runCTLookalikesCheck searches CT logs for look-alike domains.
func (c *CheckerImpl) runCTLookalikesCheck(ctx context.Context, domain ClientDomain) (map[string]any, map[string]any, error) {
	lookalikes, err := c.ctClient.SearchLookalikes(ctx, domain.Domain)
	if err != nil {
		return nil, nil, err
	}

	summary := map[string]any{
		"domain":          domain.Domain,
		"lookalike_count": len(lookalikes),
		"lookalikes":      lookalikes,
	}

	detail := map[string]any{
		"lookalikes":  lookalikes,
		"searched_at": time.Now().UTC().Format(time.RFC3339),
	}

	return summary, detail, nil
}

// runSPFCheck checks SPF record.
func (c *CheckerImpl) runSPFCheck(ctx context.Context, domain ClientDomain) (map[string]any, map[string]any, error) {
	result, err := c.dnsResolver.CheckSPF(ctx, domain.Domain)
	if err != nil {
		return nil, nil, err
	}

	summary := map[string]any{
		"domain": domain.Domain,
		"found":  result.Found,
		"valid":  result.Valid,
	}

	detail := map[string]any{
		"record":     result.Record,
		"mechanisms": result.Mechanisms,
		"checked_at": time.Now().UTC().Format(time.RFC3339),
	}

	return summary, detail, nil
}

// runDKIMCheck checks DKIM records.
func (c *CheckerImpl) runDKIMCheck(ctx context.Context, domain ClientDomain) (map[string]any, map[string]any, error) {
	result, err := c.dnsResolver.CheckDKIM(ctx, domain.Domain)
	if err != nil {
		return nil, nil, err
	}

	summary := map[string]any{
		"domain": domain.Domain,
		"found":  result.Found,
		"count":  len(result.Records),
	}

	detail := map[string]any{
		"records":    result.Records,
		"checked_at": time.Now().UTC().Format(time.RFC3339),
	}

	return summary, detail, nil
}

// runDMARCCheck checks DMARC record.
func (c *CheckerImpl) runDMARCCheck(ctx context.Context, domain ClientDomain) (map[string]any, map[string]any, error) {
	result, err := c.dnsResolver.CheckDMARC(ctx, domain.Domain)
	if err != nil {
		return nil, nil, err
	}

	summary := map[string]any{
		"domain": domain.Domain,
		"found":  result.Found,
		"policy": result.Policy,
		"valid":  result.Valid,
	}

	detail := map[string]any{
		"record":     result.Record,
		"checked_at": time.Now().UTC().Format(time.RFC3339),
	}

	return summary, detail, nil
}

// runBIMICheck checks BIMI record.
func (c *CheckerImpl) runBIMICheck(ctx context.Context, domain ClientDomain) (map[string]any, map[string]any, error) {
	result, err := c.dnsResolver.CheckBIMI(ctx, domain.Domain)
	if err != nil {
		return nil, nil, err
	}

	summary := map[string]any{
		"domain": domain.Domain,
		"found":  result.Found,
		"valid":  result.Valid,
	}

	detail := map[string]any{
		"record":     result.Record,
		"checked_at": time.Now().UTC().Format(time.RFC3339),
	}

	return summary, detail, nil
}

// runMXTLSCheck checks TLS on MX hosts.
func (c *CheckerImpl) runMXTLSCheck(ctx context.Context, domain ClientDomain) (map[string]any, map[string]any, error) {
	results, err := c.dnsResolver.CheckMXTLS(ctx, domain.Domain)
	if err != nil {
		return nil, nil, err
	}

	var mxResults []map[string]any
	hasTLS := false
	for _, r := range results {
		mxResult := map[string]any{
			"host":     r.Host,
			"priority": r.Priority,
		}
		if r.TLS.Host != "" {
			hasTLS = true
			mxResult["tls"] = r.TLS
		}
		if r.Error != "" {
			mxResult["error"] = r.Error
		}
		mxResults = append(mxResults, mxResult)
	}

	summary := map[string]any{
		"domain":     domain.Domain,
		"mx_count":   len(results),
		"has_tls":    hasTLS,
		"mx_results": mxResults,
	}

	detail := map[string]any{
		"mx_results": mxResults,
		"checked_at": time.Now().UTC().Format(time.RFC3339),
	}

	return summary, detail, nil
}

// runTLSWebCheck checks TLS on web hosts.
func (c *CheckerImpl) runTLSWebCheck(ctx context.Context, domain ClientDomain) (map[string]any, map[string]any, error) {
	allowedIP := c.httpClient.AllowedIP()
	results, err := CheckTLSWeb(ctx, domain.Domain, c.dnsResolver, allowedIP)
	if err != nil {
		return nil, nil, err
	}

	var tlsResults []map[string]any
	weakCount := 0
	expiringCount := 0
	for _, r := range results {
		tlsResult := map[string]any{
			"host":             r.Host,
			"port":             r.Port,
			"protocol_version": r.ProtocolVersion,
			"cipher_suite":     r.CipherSuite,
			"cert_expiry":      r.CertExpiry,
			"cert_subject":     r.CertSubject,
			"cert_issuer":      r.CertIssuer,
			"is_weak":          r.IsWeak,
			"weak_reasons":     r.WeakReasons,
		}
		if r.IsWeak {
			weakCount++
		}
		// Check if expiring within warning period
		if expiry, err := time.Parse(time.RFC3339, r.CertExpiry); err == nil {
			days := int(time.Until(expiry).Hours() / 24)
			if days <= c.config.CertExpiryWarnDays {
				expiringCount++
			}
		}
		tlsResults = append(tlsResults, tlsResult)
	}

	summary := map[string]any{
		"domain":         domain.Domain,
		"host_count":     len(results),
		"weak_count":     weakCount,
		"expiring_count": expiringCount,
		"tls_results":    tlsResults,
	}

	detail := map[string]any{
		"tls_results": tlsResults,
		"checked_at":  time.Now().UTC().Format(time.RFC3339),
	}

	return summary, detail, nil
}

// runTLSMailCheck checks TLS on mail hosts.
func (c *CheckerImpl) runTLSMailCheck(ctx context.Context, domain ClientDomain) (map[string]any, map[string]any, error) {
	allowedIP := c.httpClient.AllowedIP()
	results, err := CheckTLSMail(ctx, domain.Domain, c.dnsResolver, allowedIP)
	if err != nil {
		return nil, nil, err
	}

	var tlsResults []map[string]any
	weakCount := 0
	expiringCount := 0
	for _, r := range results {
		tlsResult := map[string]any{
			"host":             r.Host,
			"port":             r.Port,
			"protocol_version": r.ProtocolVersion,
			"cipher_suite":     r.CipherSuite,
			"cert_expiry":      r.CertExpiry,
			"cert_subject":     r.CertSubject,
			"cert_issuer":      r.CertIssuer,
			"is_weak":          r.IsWeak,
			"weak_reasons":     r.WeakReasons,
		}
		if r.IsWeak {
			weakCount++
		}
		if expiry, err := time.Parse(time.RFC3339, r.CertExpiry); err == nil {
			days := int(time.Until(expiry).Hours() / 24)
			if days <= c.config.CertExpiryWarnDays {
				expiringCount++
			}
		}
		tlsResults = append(tlsResults, tlsResult)
	}

	summary := map[string]any{
		"domain":         domain.Domain,
		"host_count":     len(results),
		"weak_count":     weakCount,
		"expiring_count": expiringCount,
		"tls_results":    tlsResults,
	}

	detail := map[string]any{
		"tls_results": tlsResults,
		"checked_at":  time.Now().UTC().Format(time.RFC3339),
	}

	return summary, detail, nil
}

// runHIBPCheck runs Have I Been Pwned breach search (both breacheddomain and sitebreach).
func (c *CheckerImpl) runHIBPCheck(ctx context.Context, tenantID string, domain ClientDomain, client *HIBPClient) (DomainCheckResult, error) {
	if client == nil {
		return DomainCheckResult{
			DomainID:  domain.ID,
			CheckType: CheckTypeHIBPBreach,
			Status:    CheckStatusSkippedUnverified,
			Summary:   map[string]any{"reason": "HIBP connector not configured"},
			StartedAt: time.Now().UTC(),
		}, nil
	}

	// First, run the breacheddomain check (requires API key, returns breached accounts for verified domain)
	var allBreaches []BreachSummary
	var hibpErr error

	breachedDomainBreaches, err := client.SearchDomainBreaches(ctx, domain.Domain)
	if err != nil {
		// If domain not verified on HIBP (403), we still want to run site breach check
		// For other errors, record but continue to site breach
		hibpErr = err
		if IsHIBPDomainNotVerified(err) {
			// Domain not verified - this is expected for many domains, not a failure
			hibpErr = nil
		}
	} else {
		allBreaches = append(allBreaches, breachedDomainBreaches...)
	}

	// Also run site breach check (keyless, returns breaches of the website itself)
	siteBreaches, err := client.SearchSiteBreaches(ctx, domain.Domain)
	if err != nil {
		if hibpErr == nil {
			hibpErr = err
		}
	} else {
		allBreaches = append(allBreaches, siteBreaches...)
	}

	if hibpErr != nil {
		return DomainCheckResult{
			DomainID:     domain.ID,
			CheckType:    CheckTypeHIBPBreach,
			Status:       CheckStatusFailed,
			ErrorMessage: hibpErr.Error(),
			StartedAt:    time.Now().UTC(),
		}, hibpErr
	}

	var breachSummaries []map[string]any
	for _, b := range allBreaches {
		breachSummaries = append(breachSummaries, map[string]any{
			"name":              b.Name,
			"breach_date":       b.BreachDate,
			"data_classes":      b.DataClasses,
			"accounts_affected": b.AccountsAffected,
			"emails":            b.Emails,
			"description":       b.Description,
			"mode":              b.Mode,
		})
	}

	summary := map[string]any{
		"domain":       domain.Domain,
		"breach_count": len(allBreaches),
		"breaches":     breachSummaries,
	}

	detail := map[string]any{
		"breaches":    breachSummaries,
		"source":      "hibp",
		"searched_at": time.Now().UTC().Format(time.RFC3339),
	}

	return DomainCheckResult{
		DomainID:    domain.ID,
		CheckType:   CheckTypeHIBPBreach,
		Status:      CheckStatusCompleted,
		Summary:     summary,
		Detail:      detail,
		StartedAt:   time.Now().UTC(),
		CompletedAt: func() *time.Time { t := time.Now().UTC(); return &t }(),
	}, nil
}

// runHudsonRockCheck runs Hudson Rock infostealer search.
func (c *CheckerImpl) runHudsonRockCheck(ctx context.Context, tenantID string, domain ClientDomain, client *HudsonRockClient) (DomainCheckResult, error) {
	if client == nil {
		return DomainCheckResult{
			DomainID:  domain.ID,
			CheckType: CheckTypeHudsonRockInfostealer,
			Status:    CheckStatusSkippedUnverified,
			Summary:   map[string]any{"reason": "Hudson Rock connector not configured"},
			StartedAt: time.Now().UTC(),
		}, nil
	}

	breaches, err := client.SearchDomainInfostealers(ctx, domain.Domain)
	if err != nil {
		return DomainCheckResult{
			DomainID:     domain.ID,
			CheckType:    CheckTypeHudsonRockInfostealer,
			Status:       CheckStatusFailed,
			ErrorMessage: err.Error(),
			StartedAt:    time.Now().UTC(),
		}, err
	}

	var breachSummaries []map[string]any
	for _, b := range breaches {
		breachSummaries = append(breachSummaries, map[string]any{
			"name":              b.Name,
			"breach_date":       b.BreachDate,
			"data_classes":      b.DataClasses,
			"accounts_affected": b.AccountsAffected,
			"emails":            b.Emails,
			"description":       b.Description,
			"mode":              b.Mode,
		})
	}

	summary := map[string]any{
		"domain":       domain.Domain,
		"breach_count": len(breaches),
		"breaches":     breachSummaries,
	}

	detail := map[string]any{
		"breaches":    breachSummaries,
		"source":      "hudsonrock",
		"searched_at": time.Now().UTC().Format(time.RFC3339),
	}

	return DomainCheckResult{
		DomainID:    domain.ID,
		CheckType:   CheckTypeHudsonRockInfostealer,
		Status:      CheckStatusCompleted,
		Summary:     summary,
		Detail:      detail,
		StartedAt:   time.Now().UTC(),
		CompletedAt: func() *time.Time { t := time.Now().UTC(); return &t }(),
	}, nil
}

// generateAlerts creates alerts from check results.
func (c *CheckerImpl) generateAlerts(ctx context.Context, tenantID string, domain ClientDomain, result DomainCheckResult) []ExposureAlert {
	var alerts []ExposureAlert

	switch result.CheckType {
	case CheckTypeCTLookalikes:
		if lookalikes, ok := result.Summary["lookalikes"].([]string); ok && len(lookalikes) > 0 {
			for _, l := range lookalikes {
				alerts = append(alerts, ExposureAlert{
					TenantID:  tenantID,
					DomainID:  domain.ID,
					AlertType: "new_lookalike",
					Severity:  "medium",
					Title:     fmt.Sprintf("New look-alike domain found: %s", l),
					Detail: map[string]any{
						"domain":     domain.Domain,
						"lookalike":  l,
						"check_type": string(result.CheckType),
					},
				})
			}
		}
	case CheckTypeHIBPBreach, CheckTypeHudsonRockInfostealer:
		if breaches, ok := result.Summary["breaches"].([]map[string]any); ok {
			for _, b := range breaches {
				severity := "high"
				if count, ok := b["accounts_affected"].(int); ok && count > 10000 {
					severity = "critical"
				}
				alerts = append(alerts, ExposureAlert{
					TenantID:  tenantID,
					DomainID:  domain.ID,
					AlertType: "new_breach",
					Severity:  severity,
					Title:     fmt.Sprintf("New breach detected: %s", b["name"]),
					Detail: map[string]any{
						"domain":            domain.Domain,
						"breach_name":       b["name"],
						"breach_date":       b["breach_date"],
						"accounts_affected": b["accounts_affected"],
						"data_classes":      b["data_classes"],
						"source":            result.Summary["source"],
					},
				})
			}
		}
	case CheckTypeTLSWebExpiry, CheckTypeTLSMailExpiry:
		if expiring, ok := result.Summary["expiring_count"].(int); ok && expiring > 0 {
			alertType := "cert_expiring_web"
			if result.CheckType == CheckTypeTLSMailExpiry {
				alertType = "cert_expiring_mail"
			}
			alerts = append(alerts, ExposureAlert{
				TenantID:  tenantID,
				DomainID:  domain.ID,
				AlertType: alertType,
				Severity:  "medium",
				Title:     fmt.Sprintf("%d TLS certificate(s) expiring soon", expiring),
				Detail: map[string]any{
					"domain":         domain.Domain,
					"expiring_count": expiring,
					"check_type":     string(result.CheckType),
				},
			})
		}
	case CheckTypeTLSWebWeak, CheckTypeTLSMailWeak:
		if weak, ok := result.Summary["weak_count"].(int); ok && weak > 0 {
			alerts = append(alerts, ExposureAlert{
				TenantID:  tenantID,
				DomainID:  domain.ID,
				AlertType: "weak_tls_detected",
				Severity:  "high",
				Title:     fmt.Sprintf("%d host(s) with weak TLS configuration", weak),
				Detail: map[string]any{
					"domain":     domain.Domain,
					"weak_count": weak,
					"check_type": string(result.CheckType),
				},
			})
		}
	}

	return alerts
}

// GenerateVerificationToken generates a secure random token for DNS verification.
func GenerateVerificationToken() (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}
