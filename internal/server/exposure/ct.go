// SPDX-License-Identifier: AGPL-3.0-only
package exposure

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/patrickmn/go-cache"
)

// CTClient queries Certificate Transparency logs.
type CTClient struct {
	httpClient *SafeHTTPClient
	logServers []string
	cache      *cache.Cache
}

// CTLogEntry represents a certificate transparency log entry.
type CTLogEntry struct {
	IssuerCAID     int    `json:"issuer_ca_id"`
	IssuerName     string `json:"issuer_name"`
	CommonName     string `json:"common_name"`
	NameValue      string `json:"name_value"`
	NotBefore      string `json:"not_before"`
	NotAfter       string `json:"not_after"`
	SerialNumber   string `json:"serial_number"`
	EntryTimestamp string `json:"entry_timestamp"`
}

// NewCTClient creates a new CT client.
func NewCTClient(httpClient *SafeHTTPClient, logServers []string) *CTClient {
	if len(logServers) == 0 {
		logServers = []string{
			"https://ct.cloudflare.com/logs/ct.googleapis.com/aviator",
			"https://ct.googleapis.com/logs/argon2025",
		}
	}
	return &CTClient{
		httpClient: httpClient,
		logServers: logServers,
		cache:      cache.New(168*time.Hour, 24*time.Hour), // weekly cache
	}
}

// SearchSubdomains searches CT logs for subdomains of a domain.
func (c *CTClient) SearchSubdomains(ctx context.Context, domain string) ([]string, error) {
	cacheKey := "subdomains:" + domain
	if cached, found := c.cache.Get(cacheKey); found {
		if subs, ok := cached.([]string); ok {
			return subs, nil
		}
	}

	var allEntries []CTLogEntry
	for _, server := range c.logServers {
		entries, err := c.queryCTLog(ctx, server, domain)
		if err != nil {
			continue // try next server
		}
		allEntries = append(allEntries, entries...)
	}

	subdomains := extractSubdomains(allEntries, domain)
	c.cache.Set(cacheKey, subdomains, cache.DefaultExpiration)
	return subdomains, nil
}

// SearchLookalikes searches CT logs for look-alike domains.
func (c *CTClient) SearchLookalikes(ctx context.Context, domain string) ([]string, error) {
	cacheKey := "lookalikes:" + domain
	if cached, found := c.cache.Get(cacheKey); found {
		if subs, ok := cached.([]string); ok {
			return subs, nil
		}
	}

	// Extract base domain (e.g., example.com from www.example.com)
	baseDomain := extractBaseDomain(domain)
	if baseDomain == domain {
		// Already a base domain
		return []string{}, nil
	}

	var allEntries []CTLogEntry
	for _, server := range c.logServers {
		entries, err := c.queryCTLog(ctx, server, baseDomain)
		if err != nil {
			continue
		}
		allEntries = append(allEntries, entries...)
	}

	lookalikes := extractLookalikes(allEntries, baseDomain)
	c.cache.Set(cacheKey, lookalikes, cache.DefaultExpiration)
	return lookalikes, nil
}

func (c *CTClient) queryCTLog(ctx context.Context, server, domain string) ([]CTLogEntry, error) {
	// CT log API: GET /ct/v1/get-entries?domain=example.com
	// Or use the /ct/v1/get-entries-by-name endpoint
	u, err := url.Parse(strings.TrimSuffix(server, "/") + "/ct/v1/get-entries")
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("domain", domain)
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(ctx, req, true)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ct log returned %d", resp.StatusCode)
	}

	var result struct {
		Entries []json.RawMessage `json:"entries"`
	}
	// nosemgrep: ruru-go-unbounded-body - reading response body from external CT log API, not request body
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	var entries []CTLogEntry
	for _, raw := range result.Entries {
		var entry CTLogEntry
		if err := json.Unmarshal(raw, &entry); err != nil {
			continue
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func extractSubdomains(entries []CTLogEntry, domain string) []string {
	subSet := make(map[string]bool)
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))

	for _, e := range entries {
		names := parseCTNames(e.NameValue)
		for _, n := range names {
			n = strings.ToLower(strings.TrimSuffix(n, "."))
			if n == domain || strings.HasSuffix(n, "."+domain) {
				subSet[n] = true
			}
		}
	}

	var subs []string
	for s := range subSet {
		subs = append(subs, s)
	}
	return subs
}

func extractLookalikes(entries []CTLogEntry, baseDomain string) []string {
	// Look for domains that look similar but aren't subdomains
	// This is a simplified version - real implementation would use edit distance, etc.
	seen := make(map[string]bool)
	baseDomain = strings.ToLower(strings.TrimSuffix(baseDomain, "."))

	for _, e := range entries {
		names := parseCTNames(e.NameValue)
		for _, n := range names {
			n = strings.ToLower(strings.TrimSuffix(n, "."))
			if n == baseDomain || strings.HasSuffix(n, "."+baseDomain) {
				continue
			}
			// Check if it looks similar (contains the base domain as substring but not as suffix)
			if strings.Contains(n, baseDomain) && !strings.HasSuffix(n, "."+baseDomain) {
				seen[n] = true
			}
		}
	}

	var lookalikes []string
	for l := range seen {
		lookalikes = append(lookalikes, l)
	}
	return lookalikes
}

func parseCTNames(nameValue string) []string {
	var names []string
	for _, line := range strings.Split(nameValue, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			names = append(names, line)
		}
	}
	return names
}

func extractBaseDomain(domain string) string {
	parts := strings.Split(domain, ".")
	if len(parts) <= 2 {
		return domain
	}
	// Handle common multi-level TLDs (simplified - in production use a proper public suffix list)
	multiLevelTLDs := map[string]bool{
		"co.uk": true, "org.uk": true, "me.uk": true, "net.uk": true, "ltd.uk": true, "plc.uk": true,
		"co.jp": true, "ne.jp": true, "or.jp": true, "ac.jp": true, "go.jp": true, "ed.jp": true,
		"com.au": true, "net.au": true, "org.au": true, "edu.au": true, "gov.au": true, "id.au": true, "asn.au": true,
		"com.br": true, "net.br": true, "org.br": true, "gov.br": true, "edu.br": true,
		"com.mx": true, "org.mx": true, "gob.mx": true, "edu.mx": true,
		"co.nz": true, "net.nz": true, "org.nz": true, "gen.nz": true, "kiwi.nz": true, "maori.nz": true, "school.nz": true, "ac.nz": true, "geek.nz": true,
		"co.za": true, "net.za": true, "org.za": true, "web.za": true,
		"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true, "edu.cn": true,
		"co.kr": true, "ne.kr": true, "or.kr": true, "pe.kr": true, "go.kr": true, "re.kr": true, "hs.kr": true, "ac.kr": true,
	}
	// Check if last two parts form a known multi-level TLD
	if len(parts) >= 3 {
		lastTwo := strings.Join(parts[len(parts)-2:], ".")
		if multiLevelTLDs[lastTwo] {
			return strings.Join(parts[len(parts)-3:], ".")
		}
	}
	// Default: return last two parts
	return strings.Join(parts[len(parts)-2:], ".")
}
