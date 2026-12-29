// SPDX-License-Identifier: AGPL-3.0-only
package exposure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/patrickmn/go-cache"
)

// HIBPClient queries Have I Been Pwned API.
type HIBPClient struct {
	httpClient *SafeHTTPClient
	baseURL    string
	apiKey     string
	cache      *cache.Cache
}

// NewHIBPClient creates a new HIBP client.
func NewHIBPClient(httpClient *SafeHTTPClient, apiKey, baseURL string) *HIBPClient {
	if baseURL == "" {
		baseURL = "https://haveibeenpwned.com/api/v3"
	}
	return &HIBPClient{
		httpClient: httpClient,
		baseURL:    strings.TrimSuffix(baseURL, "/"),
		apiKey:     apiKey,
		cache:      cache.New(720*time.Hour, 24*time.Hour), // monthly cache
	}
}

// SearchDomainBreaches searches for breached email aliases for a verified domain.
// Uses GET /breacheddomain/{domain} which requires an API key and returns
// breached accounts for a domain verified on HIBP.
// Returns HIBPBreachError for non-200 responses with details.
func (c *HIBPClient) SearchDomainBreaches(ctx context.Context, domain string) ([]BreachSummary, error) {
	cacheKey := "hibp:breacheddomain:" + domain
	if cached, found := c.cache.Get(cacheKey); found {
		if breaches, ok := cached.([]BreachSummary); ok {
			return breaches, nil
		}
	}

	// Build URL with path escape for domain
	escapedDomain := url.PathEscape(domain)
	u, err := url.Parse(c.baseURL + "/breacheddomain/" + escapedDomain)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("hibp-api-key", c.apiKey)
	req.Header.Set("User-Agent", "Ruru-Exposure-Monitor")

	resp, err := c.httpClient.Do(ctx, req, false) // authenticated requests are not cached by SafeHTTPClient
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		// Success, continue to decode
	case http.StatusNotFound:
		// 404 = no breaches found for this domain
		c.cache.Set(cacheKey, []BreachSummary{}, cache.DefaultExpiration)
		return []BreachSummary{}, nil
	case http.StatusUnauthorized:
		return nil, &HIBPBreachError{Code: 401, Message: "invalid or missing HIBP API key"}
	case http.StatusForbidden:
		// 403 = domain not verified on HIBP
		return nil, &HIBPBreachError{Code: 403, Message: "domain not verified on HIBP"}
	case http.StatusTooManyRequests:
		retryAfter := resp.Header.Get("Retry-After")
		return nil, &HIBPBreachError{Code: 429, Message: "rate limited", RetryAfter: retryAfter}
	default:
		return nil, &HIBPBreachError{Code: resp.StatusCode, Message: fmt.Sprintf("hibp returned %d", resp.StatusCode)}
	}

	// Response format for /breacheddomain/{domain} (HIBP v3):
	// {"alias1": ["Adobe", "LinkedIn"], "alias2": ["Adobe"]}
	// Map of alias (local part) to array of breach names.
	var aliasMap map[string][]string

	// Limit response body to 10 MiB.
	// nosemgrep: ruru-go-unbounded-body - reading response body from external HIBP API, not request body
	if err := json.NewDecoder(io.LimitReader(resp.Body, 10<<20)).Decode(&aliasMap); err != nil {
		return nil, err
	}

	// Aggregate unique breach names with count of affected aliases and masked emails.
	breachMap := make(map[string]*BreachSummary)
	for alias, breachNames := range aliasMap {
		masked := MaskEmail(alias + "@" + domain)
		for _, breachName := range breachNames {
			if _, exists := breachMap[breachName]; !exists {
				breachMap[breachName] = &BreachSummary{
					Name:             breachName,
					Domain:           domain,
					BreachDate:       "",
					AddedDate:        "",
					DataClasses:      []string{},
					AccountsAffected: 0,
					Emails:           []MaskedEmail{},
					Description:      "",
					Source:           "hibp",
					Mode:             "breacheddomain",
				}
			}
			breachMap[breachName].AccountsAffected++
			if len(breachMap[breachName].Emails) < 50 {
				breachMap[breachName].Emails = append(breachMap[breachName].Emails, masked)
			}
		}
	}

	var breaches []BreachSummary
	for _, b := range breachMap {
		breaches = append(breaches, *b)
	}

	c.cache.Set(cacheKey, breaches, cache.DefaultExpiration)
	return breaches, nil
}

// SearchSiteBreaches searches for breaches of a website itself (keyless, public endpoint).
// Uses GET /breaches?domain= which lists breaches where the domain itself was breached.
// This is a separate signal from SearchDomainBreaches and does not require an API key.
func (c *HIBPClient) SearchSiteBreaches(ctx context.Context, domain string) ([]BreachSummary, error) {
	cacheKey := "hibp:sitebreach:" + domain
	if cached, found := c.cache.Get(cacheKey); found {
		if breaches, ok := cached.([]BreachSummary); ok {
			return breaches, nil
		}
	}

	u, err := url.Parse(c.baseURL + "/breaches")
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
	// No API key for keyless endpoint
	req.Header.Set("User-Agent", "Ruru-Exposure-Monitor")

	resp, err := c.httpClient.Do(ctx, req, true) // keyless GET can be cached
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		c.cache.Set(cacheKey, []BreachSummary{}, cache.DefaultExpiration)
		return []BreachSummary{}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("hibp site breaches returned %d", resp.StatusCode)
	}

	var hibpBreaches []struct {
		Name         string   `json:"Name"`
		Title        string   `json:"Title"`
		Domain       string   `json:"Domain"`
		BreachDate   string   `json:"BreachDate"`
		AddedDate    string   `json:"AddedDate"`
		ModifiedDate string   `json:"ModifiedDate"`
		PwnCount     int      `json:"PwnCount"`
		Description  string   `json:"Description"`
		DataClasses  []string `json:"DataClasses"`
		IsVerified   bool     `json:"IsVerified"`
		IsFabricated bool     `json:"IsFabricated"`
		IsSensitive  bool     `json:"IsSensitive"`
		IsRetired    bool     `json:"IsRetired"`
		IsSpamList   bool     `json:"IsSpamList"`
		LogoPath     string   `json:"LogoPath"`
	}

	// Limit response body to 10 MiB.
	// nosemgrep: ruru-go-unbounded-body - reading response body from external HIBP API, not request body
	if err := json.NewDecoder(io.LimitReader(resp.Body, 10<<20)).Decode(&hibpBreaches); err != nil {
		return nil, err
	}

	var breaches []BreachSummary
	for _, b := range hibpBreaches {
		// /breaches?domain returns breaches where the website itself was compromised
		breaches = append(breaches, BreachSummary{
			Name:             b.Name,
			Domain:           b.Domain,
			BreachDate:       b.BreachDate,
			AddedDate:        b.AddedDate,
			DataClasses:      b.DataClasses,
			AccountsAffected: b.PwnCount,
			Emails:           []MaskedEmail{},
			Description:      b.Description,
			Source:           "hibp",
			Mode:             "sitebreach",
		})
	}

	c.cache.Set(cacheKey, breaches, cache.DefaultExpiration)
	return breaches, nil
}

// HIBPBreachError represents an error from the HIBP API with details for the user.
type HIBPBreachError struct {
	Code       int
	Message    string
	RetryAfter string // for 429 responses
}

func (e *HIBPBreachError) Error() string {
	if e.RetryAfter != "" {
		return fmt.Sprintf("hibp error %d: %s (retry after: %s)", e.Code, e.Message, e.RetryAfter)
	}
	return fmt.Sprintf("hibp error %d: %s", e.Code, e.Message)
}

// IsHIBPDomainNotVerified returns true if the error indicates the domain is not verified on HIBP.
func IsHIBPDomainNotVerified(err error) bool {
	var hErr *HIBPBreachError
	return err != nil && errors.As(err, &hErr) && hErr.Code == 403
}

// IsHIBPRateLimited returns true if the error indicates rate limiting.
func IsHIBPRateLimited(err error) bool {
	var hErr *HIBPBreachError
	return err != nil && errors.As(err, &hErr) && hErr.Code == 429
}

// HudsonRockClient queries Hudson Rock API.
// Supports two modes:
// - Paid mode: POST to api.hudsonrock.com/json/v3/search-by-domain with api-key header
// - Free mode: GET to cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain (statistics only)
type HudsonRockClient struct {
	httpClient  *SafeHTTPClient
	paidBaseURL string
	freeBaseURL string
	apiKey      string
	cache       *cache.Cache
}

// NewHudsonRockClient creates a new Hudson Rock client.
// If apiKey is provided, paid mode is available. Free mode is always available.
func NewHudsonRockClient(httpClient *SafeHTTPClient, apiKey, paidBaseURL, freeBaseURL string) *HudsonRockClient {
	if paidBaseURL == "" {
		paidBaseURL = "https://api.hudsonrock.com/json/v3"
	}
	if freeBaseURL == "" {
		freeBaseURL = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"
	}
	return &HudsonRockClient{
		httpClient:  httpClient,
		paidBaseURL: strings.TrimSuffix(paidBaseURL, "/"),
		freeBaseURL: strings.TrimSuffix(freeBaseURL, "/"),
		apiKey:      apiKey,
		cache:       cache.New(720*time.Hour, 24*time.Hour), // monthly cache
	}
}

// HudsonRockMode represents the API mode used.
type HudsonRockMode string

const (
	HudsonRockModePaid HudsonRockMode = "paid"
	HudsonRockModeFree HudsonRockMode = "free"
)

// SearchDomainInfostealers searches for infostealer infections for a domain.
// Uses paid mode if API key is set, otherwise falls back to free mode.
// Returns breach summaries with Mode field indicating which mode was used.
func (c *HudsonRockClient) SearchDomainInfostealers(ctx context.Context, domain string) ([]BreachSummary, error) {
	// Try paid mode first if API key is available
	if c.apiKey != "" {
		breaches, err := c.searchPaid(ctx, domain)
		if err == nil {
			return breaches, nil
		}
		// If paid mode fails with auth error, fall back to free mode
		if isAuthError(err) {
			return c.searchFree(ctx, domain)
		}
		// For other errors, return the error
		return nil, err
	}
	// No API key, use free mode
	return c.searchFree(ctx, domain)
}

// searchPaid uses the paid Hudson Rock API (POST with api-key).
func (c *HudsonRockClient) searchPaid(ctx context.Context, domain string) ([]BreachSummary, error) {
	cacheKey := "hudsonrock:paid:" + domain
	if cached, found := c.cache.Get(cacheKey); found {
		if breaches, ok := cached.([]BreachSummary); ok {
			return breaches, nil
		}
	}

	u, err := url.Parse(c.paidBaseURL + "/search-by-domain")
	if err != nil {
		return nil, err
	}

	body := map[string]any{"domains": []string{domain}}
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(string(bodyBytes)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("api-key", c.apiKey)
	req.Header.Set("User-Agent", "Ruru-Exposure-Monitor")

	resp, err := c.httpClient.Do(ctx, req, false) // authenticated, not cached by SafeHTTPClient
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		// Success, continue to decode
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, &HudsonRockError{Code: resp.StatusCode, Message: "invalid or missing Hudson Rock API key", Mode: HudsonRockModePaid}
	case http.StatusNotFound:
		c.cache.Set(cacheKey, []BreachSummary{}, cache.DefaultExpiration)
		return []BreachSummary{}, nil
	case http.StatusTooManyRequests:
		retryAfter := resp.Header.Get("Retry-After")
		return nil, &HudsonRockError{Code: 429, Message: "rate limited", Mode: HudsonRockModePaid, RetryAfter: retryAfter}
	default:
		return nil, &HudsonRockError{Code: resp.StatusCode, Message: fmt.Sprintf("hudsonrock paid returned %d", resp.StatusCode), Mode: HudsonRockModePaid}
	}

	// Paid API response format:
	// {"data":[{"email":"user@example.com","password":"...","url":"...","computer_name":"...","os":"...","antivirus":"...","browser":"...","date":"2024-01-15","source":"redline"}]}
	var hrResponse struct {
		Data []struct {
			Email        string `json:"email"`
			Password     string `json:"password"` // we will NOT store this
			URL          string `json:"url"`
			ComputerName string `json:"computer_name"`
			OS           string `json:"os"`
			Antivirus    string `json:"antivirus"`
			Browser      string `json:"browser"`
			Date         string `json:"date"`
			Source       string `json:"source"`
		} `json:"data"`
	}

	// Limit response body to 10 MiB.
	// nosemgrep: ruru-go-unbounded-body - reading response body from external HudsonRock API, not request body
	if err := json.NewDecoder(io.LimitReader(resp.Body, 10<<20)).Decode(&hrResponse); err != nil {
		return nil, err
	}

	breaches := c.groupBySourceAndDate(hrResponse.Data, domain, HudsonRockModePaid)

	c.cache.Set(cacheKey, breaches, cache.DefaultExpiration)
	return breaches, nil
}

// searchFree uses the free Hudson Rock API (GET statistics only).
func (c *HudsonRockClient) searchFree(ctx context.Context, domain string) ([]BreachSummary, error) {
	cacheKey := "hudsonrock:free:" + domain
	if cached, found := c.cache.Get(cacheKey); found {
		if breaches, ok := cached.([]BreachSummary); ok {
			return breaches, nil
		}
	}

	// Build URL with query parameters using url.Values
	u, err := url.Parse(c.freeBaseURL + "/search-by-domain")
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
	req.Header.Set("User-Agent", "Ruru-Exposure-Monitor")

	resp, err := c.httpClient.Do(ctx, req, true) // keyless GET can be cached
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		// Success, continue to decode
	case http.StatusNotFound:
		c.cache.Set(cacheKey, []BreachSummary{}, cache.DefaultExpiration)
		return []BreachSummary{}, nil
	case http.StatusTooManyRequests:
		retryAfter := resp.Header.Get("Retry-After")
		return nil, &HudsonRockError{Code: 429, Message: "rate limited", Mode: HudsonRockModeFree, RetryAfter: retryAfter}
	default:
		return nil, &HudsonRockError{Code: resp.StatusCode, Message: fmt.Sprintf("hudsonrock free returned %d", resp.StatusCode), Mode: HudsonRockModeFree}
	}

	// Free API response format (statistics only, no individual records):
	// {"total":123,"by_source":{"redline":45,"raccon":32,"vidar":28},"by_os":{"Windows 10":89,"Windows 11":34}}
	var hrResponse struct {
		Total     int            `json:"total"`
		BySource  map[string]int `json:"by_source"`
		ByOS      map[string]int `json:"by_os"`
		ByBrowser map[string]int `json:"by_browser"`
	}

	// Limit response body to 10 MiB.
	// nosemgrep: ruru-go-unbounded-body - reading response body from external HudsonRock API, not request body
	if err := json.NewDecoder(io.LimitReader(resp.Body, 10<<20)).Decode(&hrResponse); err != nil {
		return nil, err
	}

	// Free mode only returns statistics, no individual emails
	// Create a single summary breach entry with the statistics
	var breaches []BreachSummary
	if hrResponse.Total > 0 {
		desc := fmt.Sprintf("Infostealer statistics: %d total infections", hrResponse.Total)
		if len(hrResponse.BySource) > 0 {
			sources := make([]string, 0, len(hrResponse.BySource))
			for src, count := range hrResponse.BySource {
				sources = append(sources, fmt.Sprintf("%s: %d", src, count))
			}
			desc += " (" + strings.Join(sources, ", ") + ")"
		}

		breaches = append(breaches, BreachSummary{
			Name:             "Infostealer Statistics",
			Domain:           domain,
			BreachDate:       time.Now().UTC().Format(time.RFC3339),
			AddedDate:        time.Now().UTC().Format(time.RFC3339),
			DataClasses:      []string{"credentials", "cookies", "browser_data"},
			AccountsAffected: hrResponse.Total,
			Emails:           []MaskedEmail{}, // free mode doesn't return individual emails
			Description:      desc,
			Source:           "hudsonrock",
			Mode:             string(HudsonRockModeFree),
		})
	}

	c.cache.Set(cacheKey, breaches, cache.DefaultExpiration)
	return breaches, nil
}

// groupBySourceAndDate groups Hudson Rock records by source and date into breach summaries.
// Drops password field and masks emails.
func (c *HudsonRockClient) groupBySourceAndDate(records []struct {
	Email        string `json:"email"`
	Password     string `json:"password"`
	URL          string `json:"url"`
	ComputerName string `json:"computer_name"`
	OS           string `json:"os"`
	Antivirus    string `json:"antivirus"`
	Browser      string `json:"browser"`
	Date         string `json:"date"`
	Source       string `json:"source"`
}, domain string, mode HudsonRockMode) []BreachSummary {
	breachMap := make(map[string]*BreachSummary)
	for _, item := range records {
		key := item.Source + "|" + item.Date
		if _, exists := breachMap[key]; !exists {
			breachMap[key] = &BreachSummary{
				Name:             "Infostealer: " + item.Source,
				Domain:           domain,
				BreachDate:       item.Date,
				AddedDate:        time.Now().UTC().Format(time.RFC3339),
				DataClasses:      []string{"credentials", "cookies", "browser_data"},
				AccountsAffected: 0,
				Emails:           []MaskedEmail{},
				Description:      fmt.Sprintf("Infostealer infection from %s", item.Source),
				Source:           "hudsonrock",
				Mode:             string(mode),
			}
		}
		breachMap[key].AccountsAffected++
		breachMap[key].Emails = append(breachMap[key].Emails, MaskEmail(item.Email))
	}

	var breaches []BreachSummary
	for _, b := range breachMap {
		breaches = append(breaches, *b)
	}
	sort.Slice(breaches, func(i, j int) bool {
		if breaches[i].BreachDate != breaches[j].BreachDate {
			return breaches[i].BreachDate < breaches[j].BreachDate
		}
		return breaches[i].Name < breaches[j].Name
	})
	return breaches
}

// isAuthError checks if an error is an authentication/authorization error.
func isAuthError(err error) bool {
	var hrErr *HudsonRockError
	if err != nil && errors.As(err, &hrErr) && (hrErr.Code == 401 || hrErr.Code == 403) {
		return true
	}
	// Also check for generic error messages indicating auth failure
	errStr := strings.ToLower(err.Error())
	return strings.Contains(errStr, "unauthorized") || strings.Contains(errStr, "forbidden") || strings.Contains(errStr, "invalid.*key")
}

// HudsonRockError represents an error from the Hudson Rock API with details.
type HudsonRockError struct {
	Code       int
	Message    string
	Mode       HudsonRockMode
	RetryAfter string // for 429 responses
}

func (e *HudsonRockError) Error() string {
	if e.RetryAfter != "" {
		return fmt.Sprintf("hudsonrock %s error %d: %s (retry after: %s)", e.Mode, e.Code, e.Message, e.RetryAfter)
	}
	return fmt.Sprintf("hudsonrock %s error %d: %s", e.Mode, e.Code, e.Message)
}

// IsHudsonRockRateLimited returns true if the error indicates rate limiting.
func IsHudsonRockRateLimited(err error) bool {
	var hrErr *HudsonRockError
	return err != nil && errors.As(err, &hrErr) && hrErr.Code == 429
}

// IsHudsonRockAuthError returns true if the error indicates auth failure.
func IsHudsonRockAuthError(err error) bool {
	var hrErr *HudsonRockError
	return err != nil && errors.As(err, &hrErr) && (hrErr.Code == 401 || hrErr.Code == 403)
}
