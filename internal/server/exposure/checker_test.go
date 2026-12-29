// SPDX-License-Identifier: AGPL-3.0-only
package exposure

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMaskEmail(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected MaskedEmail
	}{
		{
			name:     "standard email",
			input:    "john.doe@example.com",
			expected: MaskedEmail{Masked: "j***@example.com", Domain: "example.com"},
		},
		{
			name:     "single char local part",
			input:    "a@example.com",
			expected: MaskedEmail{Masked: "a***@example.com", Domain: "example.com"},
		},
		{
			name:     "no at sign",
			input:    "invalid",
			expected: MaskedEmail{Masked: "***", Domain: ""},
		},
		{
			name:     "empty local part",
			input:    "@example.com",
			expected: MaskedEmail{Masked: "***@example.com", Domain: "example.com"},
		},
		{
			name:     "multiple at signs",
			input:    "user@domain@example.com",
			expected: MaskedEmail{Masked: "u***@example.com", Domain: "example.com"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := MaskEmail(tc.input)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestGenerateVerificationToken(t *testing.T) {
	token1, err := GenerateVerificationToken()
	require.NoError(t, err)
	require.Len(t, token1, 64) // 32 bytes = 64 hex chars

	token2, err := GenerateVerificationToken()
	require.NoError(t, err)
	require.NotEqual(t, token1, token2)
}

func TestDefaultScanConfig(t *testing.T) {
	config := DefaultScanConfig()
	assert.Equal(t, 168, config.CacheTTLCT)
	assert.Equal(t, 168, config.CacheTTLDNS)
	assert.Equal(t, 720, config.CacheTTLBreach)
	assert.Equal(t, 30, config.CertExpiryWarnDays)
	assert.Equal(t, 1.0, config.RateLimitRPS)
	// CTLogServers contains full URLs; check that at least one contains cloudflare
	found := false
	for _, s := range config.CTLogServers {
		if strings.Contains(s, "ct.cloudflare.com") {
			found = true
			break
		}
	}
	assert.True(t, found, "CTLogServers should contain a cloudflare CT log")
	assert.Equal(t, "8.8.8.8:53", config.DNSResolver)
	assert.Equal(t, "https://haveibeenpwned.com/api/v3", config.HIBPBaseURL)
	assert.Equal(t, "https://api.hudsonrock.com/json/v3", config.HudsonRockBaseURL)
	assert.Equal(t, "https://cavalier.hudsonrock.com/api/json/v2/osint-tools", config.HudsonRockFreeBaseURL)
}

func TestExtractBaseDomain(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"example.com", "example.com"},
		{"www.example.com", "example.com"},
		{"mail.sub.example.com", "example.com"},
		{"sub.domain.co.uk", "domain.co.uk"}, // simplified
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			result := extractBaseDomain(tc.input)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestParseCTNames(t *testing.T) {
	input := "example.com\nwww.example.com\nmail.example.com\n"
	names := parseCTNames(input)
	assert.Len(t, names, 3)
	assert.Contains(t, names, "example.com")
	assert.Contains(t, names, "www.example.com")
	assert.Contains(t, names, "mail.example.com")
}

func TestChecker_VerifyDomain_UnverifiedSkipped(t *testing.T) {
	// This test verifies that unverified domains are never queried externally
	// The checker should return skipped_unverified status for all check types
	store := &mockStore{
		domains: map[string]ClientDomain{
			"dom1": {ID: "dom1", TenantID: "tenant1", Domain: "example.com", VerificationStatus: "pending"},
		},
	}

	checker := &CheckerImpl{store: store}

	// Try to run checks on unverified domain
	domain := store.domains["dom1"]
	results, alerts, err := checker.RunChecks(context.Background(), "tenant1", domain, nil)

	require.NoError(t, err)
	// Should return skipped results for all check types, not empty
	require.Len(t, results, 11) // 11 check types
	for _, r := range results {
		assert.Equal(t, CheckStatusSkippedUnverified, r.Status)
		assert.Equal(t, domain.ID, r.DomainID)
	}
	assert.Empty(t, alerts)
}

type mockStore struct {
	domains map[string]ClientDomain
}

func (m *mockStore) CreateDomain(ctx context.Context, d ClientDomain) (ClientDomain, error) {
	return d, nil
}
func (m *mockStore) GetDomain(ctx context.Context, tenantID, domainID string) (ClientDomain, error) {
	if d, ok := m.domains[domainID]; ok {
		return d, nil
	}
	return ClientDomain{}, ErrNotFound
}
func (m *mockStore) ListDomains(ctx context.Context, tenantID string) ([]ClientDomain, error) {
	var out []ClientDomain
	for _, d := range m.domains {
		if d.TenantID == tenantID {
			out = append(out, d)
		}
	}
	return out, nil
}
func (m *mockStore) UpdateDomain(ctx context.Context, d ClientDomain) (ClientDomain, error) {
	m.domains[d.ID] = d
	return d, nil
}
func (m *mockStore) DeleteDomain(ctx context.Context, tenantID, domainID string) error {
	delete(m.domains, domainID)
	return nil
}
func (m *mockStore) UpdateDomainVerification(ctx context.Context, tenantID, domainID, status, verifiedBy string) (ClientDomain, error) {
	if d, ok := m.domains[domainID]; ok {
		now := time.Now().UTC()
		d.VerificationStatus = status
		d.VerifiedAt = &now
		d.VerifiedBy = verifiedBy
		d.UpdatedAt = now
		m.domains[domainID] = d
		return d, nil
	}
	return ClientDomain{}, ErrNotFound
}
func (m *mockStore) UpdateDomainLastCheck(ctx context.Context, tenantID, domainID string) error {
	if d, ok := m.domains[domainID]; ok {
		now := time.Now().UTC()
		d.LastCheckAt = &now
		d.UpdatedAt = now
		m.domains[domainID] = d
	}
	return nil
}
func (m *mockStore) CreateCheckResult(ctx context.Context, r DomainCheckResult) (DomainCheckResult, error) {
	return r, nil
}
func (m *mockStore) GetLatestCheckResult(ctx context.Context, tenantID, domainID string, checkType DomainCheckType) (DomainCheckResult, error) {
	return DomainCheckResult{}, ErrNotFound
}
func (m *mockStore) ListCheckResults(ctx context.Context, tenantID, domainID string) ([]DomainCheckResult, error) {
	return nil, nil
}
func (m *mockStore) UpdateCheckResult(ctx context.Context, r DomainCheckResult) (DomainCheckResult, error) {
	return r, nil
}
func (m *mockStore) CreateConnector(ctx context.Context, c ExternalBreachConnector) (ExternalBreachConnector, error) {
	return c, nil
}
func (m *mockStore) GetConnector(ctx context.Context, tenantID, connectorID string) (ExternalBreachConnector, error) {
	return ExternalBreachConnector{}, ErrNotFound
}
func (m *mockStore) ListConnectors(ctx context.Context, tenantID string) ([]ExternalBreachConnector, error) {
	return nil, nil
}
func (m *mockStore) UpdateConnector(ctx context.Context, c ExternalBreachConnector) (ExternalBreachConnector, error) {
	return c, nil
}
func (m *mockStore) DeleteConnector(ctx context.Context, tenantID, connectorID string) error {
	return nil
}
func (m *mockStore) CreateAlert(ctx context.Context, a ExposureAlert) (ExposureAlert, error) {
	return a, nil
}
func (m *mockStore) ListAlerts(ctx context.Context, tenantID string, includeAcknowledged bool, limit int) ([]ExposureAlert, error) {
	return nil, nil
}
func (m *mockStore) AcknowledgeAlert(ctx context.Context, tenantID, alertID, adminID string) error {
	return nil
}

func TestIsValidDomain(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected bool
	}{
		{"valid domain", "example.com", true},
		{"valid subdomain", "www.example.com", true},
		{"valid multi-label", "mail.sub.example.com", true},
		{"empty", "", false},
		{"too long", "a" + string(make([]byte, 253)) + ".com", false},
		{"label too long", "a" + string(make([]byte, 64)) + ".com", false},
		{"starts with hyphen", "-example.com", false},
		{"ends with hyphen", "example-.com", false},
		{"invalid char", "exa_mple.com", false},
		{"uppercase", "EXAMPLE.COM", false}, // we lowercase before validation
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := isValidDomain(tc.input)
			assert.Equal(t, tc.expected, result)
		})
	}
}
