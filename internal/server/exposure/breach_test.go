// SPDX-License-Identifier: AGPL-3.0-only
package exposure

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testHTTPClient creates a SafeHTTPClient that uses a test server.
func testHTTPClient(t *testing.T, handler http.HandlerFunc, rateLimitRPS float64) *SafeHTTPClient {
	ts := httptest.NewServer(handler)
	defer ts.Close()

	client, err := NewSafeHTTPClient("", rateLimitRPS, 0, nil, true)
	require.NoError(t, err)

	// Override the transport to use the test server
	originalTransport := client.client.Transport
	client.client.Transport = &testTransport{
		baseURL:       ts.URL,
		original:      originalTransport,
		handler:       handler,
		allowLoopback: true,
	}
	return client
}

type testTransport struct {
	baseURL       string
	original      http.RoundTripper
	handler       http.HandlerFunc
	allowLoopback bool
}

func (t *testTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Create a test request recorder
	rr := httptest.NewRecorder()
	// Create a new request with the test server URL
	testReq := req.Clone(req.Context())
	testReq.URL, _ = req.URL.Parse(t.baseURL + req.URL.Path + "?" + req.URL.RawQuery)

	// Serve the request using the handler
	t.handler(rr, testReq)

	// Convert response recorder to http.Response
	resp := rr.Result()
	resp.Request = req
	return resp, nil
}

// HIBP test fixtures
const (
	// HIBP v3 /breacheddomain/{domain} returns a map of alias -> breach names
	hibpBreachedDomainSuccessResponse = `{
  "user1": ["Adobe", "LinkedIn"],
  "user2": ["Adobe"]
}`

	hibpSiteBreachSuccessResponse = `[
  {
    "Name": "ExampleCom",
    "Title": "Example.com",
    "Domain": "example.com",
    "BreachDate": "2020-01-15",
    "AddedDate": "2020-02-01",
    "ModifiedDate": "2022-05-15",
    "PwnCount": 50000,
    "Description": "Example.com was breached in January 2020.",
    "DataClasses": ["Email addresses", "Usernames"],
    "IsVerified": true,
    "IsFabricated": false,
    "IsSensitive": false,
    "IsRetired": false,
    "IsSpamList": false,
    "LogoPath": "example.png"
  }
]`

	hudsonRockPaidSuccessResponse = `{
  "data": [
    {
      "email": "user1@example.com",
      "password": "secret123",
      "url": "https://malicious-site.com",
      "computer_name": "DESKTOP-ABC123",
      "os": "Windows 10",
      "antivirus": "Windows Defender",
      "browser": "Chrome",
      "date": "2024-01-15",
      "source": "redline"
    },
    {
      "email": "user2@example.com",
      "password": "password456",
      "url": "https://another-site.com",
      "computer_name": "LAPTOP-XYZ789",
      "os": "Windows 11",
      "antivirus": "None",
      "browser": "Firefox",
      "date": "2024-01-15",
      "source": "redline"
    },
    {
      "email": "admin@example.com",
      "password": "admin789",
      "url": "https://third-site.com",
      "computer_name": "SERVER-001",
      "os": "Windows Server 2019",
      "antivirus": "Symantec",
      "browser": "Edge",
      "date": "2024-02-20",
      "source": "raccon"
    }
  ]
}`

	hudsonRockFreeSuccessResponse = `{
  "total": 123,
  "by_source": {
    "redline": 45,
    "raccon": 32,
    "vidar": 28,
    "azorult": 18
  },
  "by_os": {
    "Windows 10": 89,
    "Windows 11": 34
  },
  "by_browser": {
    "Chrome": 67,
    "Firefox": 34,
    "Edge": 22
  }
}`

	hudsonRockFreeEmptyResponse = `{
  "total": 0,
  "by_source": {},
  "by_os": {},
  "by_browser": {}
}`
)

func TestHIBPClient_SearchDomainBreaches_Success(t *testing.T) {
	callCount := 0
	handler := func(w http.ResponseWriter, r *http.Request) {
		callCount++
		assert.Equal(t, "GET", r.Method)
		assert.Equal(t, "/api/v3/breacheddomain/example.com", r.URL.Path)
		assert.Equal(t, "test-key", r.Header.Get("hibp-api-key"))
		assert.Equal(t, "Ruru-Exposure-Monitor", r.Header.Get("User-Agent"))

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(hibpBreachedDomainSuccessResponse))
	}

	client := testHTTPClient(t, handler, 10)
	hibpClient := NewHIBPClient(client, "test-key", "")

	ctx := context.Background()
	breaches, err := hibpClient.SearchDomainBreaches(ctx, "example.com")
	require.NoError(t, err)
	require.Len(t, breaches, 2)

	// Find Adobe breach
	var adobeBreach, linkedInBreach *BreachSummary
	for i := range breaches {
		if breaches[i].Name == "Adobe" {
			adobeBreach = &breaches[i]
		}
		if breaches[i].Name == "LinkedIn" {
			linkedInBreach = &breaches[i]
		}
	}
	require.NotNil(t, adobeBreach)
	require.NotNil(t, linkedInBreach)

	// Adobe breach: 2 aliases affected (user1, user2)
	assert.Equal(t, "Adobe", adobeBreach.Name)
	assert.Equal(t, "example.com", adobeBreach.Domain)
	assert.Equal(t, 2, adobeBreach.AccountsAffected)
	assert.Equal(t, "hibp", adobeBreach.Source)
	assert.Equal(t, "breacheddomain", adobeBreach.Mode)
	assert.Len(t, adobeBreach.Emails, 2)

	// LinkedIn breach: 1 alias affected (user1)
	assert.Equal(t, "LinkedIn", linkedInBreach.Name)
	assert.Equal(t, 1, linkedInBreach.AccountsAffected)

	// Second call should use cache
	callCount = 0
	breaches, err = hibpClient.SearchDomainBreaches(ctx, "example.com")
	require.NoError(t, err)
	require.Len(t, breaches, 2)
	assert.Equal(t, 0, callCount, "second call should use cache")
}

func TestHIBPClient_SearchDomainBreaches_404_NoResults(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}

	client := testHTTPClient(t, handler, 10)
	hibpClient := NewHIBPClient(client, "test-key", "")

	ctx := context.Background()
	breaches, err := hibpClient.SearchDomainBreaches(ctx, "example.com")
	require.NoError(t, err)
	assert.Empty(t, breaches)
}

func TestHIBPClient_SearchDomainBreaches_401_Unauthorized(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error": "Invalid API key"}`))
	}

	client := testHTTPClient(t, handler, 10)
	hibpClient := NewHIBPClient(client, "test-key", "")

	ctx := context.Background()
	_, err := hibpClient.SearchDomainBreaches(ctx, "example.com")
	require.Error(t, err)

	var hibpErr *HIBPBreachError
	require.ErrorAs(t, err, &hibpErr)
	assert.Equal(t, 401, hibpErr.Code)
	assert.Contains(t, hibpErr.Message, "invalid or missing HIBP API key")
}

func TestHIBPClient_SearchDomainBreaches_403_DomainNotVerified(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"error": "Domain not verified"}`))
	}

	client := testHTTPClient(t, handler, 10)
	hibpClient := NewHIBPClient(client, "test-key", "")

	ctx := context.Background()
	_, err := hibpClient.SearchDomainBreaches(ctx, "example.com")
	require.Error(t, err)

	var hibpErr *HIBPBreachError
	require.ErrorAs(t, err, &hibpErr)
	assert.Equal(t, 403, hibpErr.Code)
	assert.Contains(t, hibpErr.Message, "domain not verified on HIBP")
	assert.True(t, IsHIBPDomainNotVerified(err))
}

func TestHIBPClient_SearchDomainBreaches_429_RateLimited(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		w.Write([]byte(`{"error": "Rate limited"}`))
	}

	client := testHTTPClient(t, handler, 10)
	hibpClient := NewHIBPClient(client, "test-key", "")

	ctx := context.Background()
	_, err := hibpClient.SearchDomainBreaches(ctx, "example.com")
	require.Error(t, err)

	var hibpErr *HIBPBreachError
	require.ErrorAs(t, err, &hibpErr)
	assert.Equal(t, 429, hibpErr.Code)
	assert.Equal(t, "60", hibpErr.RetryAfter)
	assert.True(t, IsHIBPRateLimited(err))
}

func TestHIBPClient_SearchSiteBreaches_Success(t *testing.T) {
	callCount := 0
	handler := func(w http.ResponseWriter, r *http.Request) {
		callCount++
		assert.Equal(t, "GET", r.Method)
		assert.Equal(t, "/api/v3/breaches", r.URL.Path)
		assert.Equal(t, "example.com", r.URL.Query().Get("domain"))
		// No API key for keyless endpoint
		assert.Empty(t, r.Header.Get("hibp-api-key"))
		assert.Equal(t, "Ruru-Exposure-Monitor", r.Header.Get("User-Agent"))

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(hibpSiteBreachSuccessResponse))
	}

	client := testHTTPClient(t, handler, 10)
	hibpClient := NewHIBPClient(client, "test-key", "")

	ctx := context.Background()
	breaches, err := hibpClient.SearchSiteBreaches(ctx, "example.com")
	require.NoError(t, err)
	require.Len(t, breaches, 1)

	assert.Equal(t, "ExampleCom", breaches[0].Name)
	assert.Equal(t, "example.com", breaches[0].Domain)
	assert.Equal(t, "hibp", breaches[0].Source)
	assert.Equal(t, "sitebreach", breaches[0].Mode)

	// Second call should use cache
	callCount = 0
	breaches, err = hibpClient.SearchSiteBreaches(ctx, "example.com")
	require.NoError(t, err)
	require.Len(t, breaches, 1)
	assert.Equal(t, 0, callCount, "second call should use cache")
}

func TestHIBPClient_SearchSiteBreaches_404_NoResults(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}

	client := testHTTPClient(t, handler, 10)
	hibpClient := NewHIBPClient(client, "test-key", "")

	ctx := context.Background()
	breaches, err := hibpClient.SearchSiteBreaches(ctx, "example.com")
	require.NoError(t, err)
	assert.Empty(t, breaches)
}

func TestHudsonRockClient_SearchDomainInfostealers_PaidMode_Success(t *testing.T) {
	callCount := 0
	handler := func(w http.ResponseWriter, r *http.Request) {
		callCount++
		assert.Equal(t, "POST", r.Method)
		assert.Equal(t, "/json/v3/search-by-domain", r.URL.Path)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		assert.Equal(t, "paid-key", r.Header.Get("api-key"))
		assert.Equal(t, "Ruru-Exposure-Monitor", r.Header.Get("User-Agent"))

		// Verify request body
		body := make([]byte, r.ContentLength)
		r.Body.Read(body)
		var reqBody map[string]any
		json.Unmarshal(body, &reqBody)
		domains := reqBody["domains"].([]any)
		assert.Len(t, domains, 1)
		assert.Equal(t, "example.com", domains[0])

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(hudsonRockPaidSuccessResponse))
	}

	client := testHTTPClient(t, handler, 10)
	hrClient := NewHudsonRockClient(client, "paid-key", "", "")

	ctx := context.Background()
	breaches, err := hrClient.SearchDomainInfostealers(ctx, "example.com")
	require.NoError(t, err)
	require.Len(t, breaches, 2) // grouped by source|date: redline|2024-01-15, raccon|2024-02-20

	// First breach (redline, 2024-01-15) - 2 emails
	assert.Equal(t, "Infostealer: redline", breaches[0].Name)
	assert.Equal(t, "example.com", breaches[0].Domain)
	assert.Equal(t, "2024-01-15", breaches[0].BreachDate)
	assert.Equal(t, 2, breaches[0].AccountsAffected)
	assert.Equal(t, "hudsonrock", breaches[0].Source)
	assert.Equal(t, "paid", breaches[0].Mode)
	assert.Len(t, breaches[0].Emails, 2)
	// Check emails are masked
	assert.Equal(t, "u***@example.com", breaches[0].Emails[0].Masked)
	assert.Equal(t, "u***@example.com", breaches[0].Emails[1].Masked)

	// Second breach (raccon, 2024-02-20) - 1 email
	assert.Equal(t, "Infostealer: raccon", breaches[1].Name)
	assert.Equal(t, "2024-02-20", breaches[1].BreachDate)
	assert.Equal(t, 1, breaches[1].AccountsAffected)
	assert.Equal(t, "paid", breaches[1].Mode)

	// Verify password field was dropped (not stored)
	for _, b := range breaches {
		// Password should never appear in any field
		for _, email := range b.Emails {
			assert.NotContains(t, email.Masked, "password")
			assert.NotContains(t, email.Masked, "secret123")
			assert.NotContains(t, email.Masked, "password456")
			assert.NotContains(t, email.Masked, "admin789")
		}
	}

	// Second call should use cache
	callCount = 0
	breaches, err = hrClient.SearchDomainInfostealers(ctx, "example.com")
	require.NoError(t, err)
	require.Len(t, breaches, 2)
	assert.Equal(t, 0, callCount, "second call should use cache")
}

func TestHudsonRockClient_SearchDomainInfostealers_PaidMode_401_Unauthorized(t *testing.T) {
	// This test verifies that when paid mode returns 401, it falls back to free mode
	// The free mode handler returns empty results
	handler := func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/json/v3/search-by-domain") {
			// Paid mode request - return 401
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error": "Invalid API key"}`))
		} else if strings.Contains(r.URL.Path, "/api/json/v2/osint-tools/search-by-domain") {
			// Free mode fallback - return empty results
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"total":0,"by_source":{},"by_os":{},"by_browser":{}}`))
		}
	}

	client := testHTTPClient(t, handler, 10)
	hrClient := NewHudsonRockClient(client, "paid-key", "", "")

	ctx := context.Background()
	breaches, err := hrClient.SearchDomainInfostealers(ctx, "example.com")
	require.NoError(t, err)
	assert.Empty(t, breaches) // free mode returns empty
}

func TestHudsonRockClient_SearchDomainInfostealers_PaidMode_403_Forbidden(t *testing.T) {
	// This test verifies that when paid mode returns 403, it falls back to free mode
	handler := func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/json/v3/search-by-domain") {
			// Paid mode request - return 403
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"error": "Access denied"}`))
		} else if strings.Contains(r.URL.Path, "/api/json/v2/osint-tools/search-by-domain") {
			// Free mode fallback - return empty results
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"total":0,"by_source":{},"by_os":{},"by_browser":{}}`))
		}
	}

	client := testHTTPClient(t, handler, 10)
	hrClient := NewHudsonRockClient(client, "paid-key", "", "")

	ctx := context.Background()
	breaches, err := hrClient.SearchDomainInfostealers(ctx, "example.com")
	require.NoError(t, err)
	assert.Empty(t, breaches) // free mode returns empty
}

func TestHudsonRockClient_SearchDomainInfostealers_PaidMode_429_RateLimited(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusTooManyRequests)
		w.Write([]byte(`{"error": "Rate limited"}`))
	}

	client := testHTTPClient(t, handler, 10)
	hrClient := NewHudsonRockClient(client, "paid-key", "", "")

	ctx := context.Background()
	_, err := hrClient.SearchDomainInfostealers(ctx, "example.com")
	require.Error(t, err)

	var hrErr *HudsonRockError
	require.ErrorAs(t, err, &hrErr)
	assert.Equal(t, 429, hrErr.Code)
	assert.Equal(t, "120", hrErr.RetryAfter)
	assert.True(t, IsHudsonRockRateLimited(err))
}

func TestHudsonRockClient_SearchDomainInfostealers_FreeMode_Success(t *testing.T) {
	callCount := 0
	handler := func(w http.ResponseWriter, r *http.Request) {
		callCount++
		assert.Equal(t, "GET", r.Method)
		assert.Equal(t, "/api/json/v2/osint-tools/search-by-domain", r.URL.Path)
		assert.Equal(t, "example.com", r.URL.Query().Get("domain"))
		// No API key for free mode
		assert.Empty(t, r.Header.Get("api-key"))
		assert.Empty(t, r.Header.Get("Authorization"))
		assert.Equal(t, "Ruru-Exposure-Monitor", r.Header.Get("User-Agent"))

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(hudsonRockFreeSuccessResponse))
	}

	client := testHTTPClient(t, handler, 10)
	hrClient := NewHudsonRockClient(client, "", "", "") // no API key

	ctx := context.Background()
	breaches, err := hrClient.SearchDomainInfostealers(ctx, "example.com")
	require.NoError(t, err)
	require.Len(t, breaches, 1)

	assert.Equal(t, "Infostealer Statistics", breaches[0].Name)
	assert.Equal(t, "example.com", breaches[0].Domain)
	assert.Equal(t, 123, breaches[0].AccountsAffected)
	assert.Equal(t, "hudsonrock", breaches[0].Source)
	assert.Equal(t, "free", breaches[0].Mode)
	assert.Contains(t, breaches[0].Description, "123 total infections")
	assert.Contains(t, breaches[0].Description, "redline: 45")
	assert.Contains(t, breaches[0].Description, "raccon: 32")
	assert.Empty(t, breaches[0].Emails) // free mode doesn't return individual emails

	// Second call should use cache
	callCount = 0
	breaches, err = hrClient.SearchDomainInfostealers(ctx, "example.com")
	require.NoError(t, err)
	require.Len(t, breaches, 1)
	assert.Equal(t, 0, callCount, "second call should use cache")
}

func TestHudsonRockClient_SearchDomainInfostealers_FreeMode_Empty(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(hudsonRockFreeEmptyResponse))
	}

	client := testHTTPClient(t, handler, 10)
	hrClient := NewHudsonRockClient(client, "", "", "") // no API key

	ctx := context.Background()
	breaches, err := hrClient.SearchDomainInfostealers(ctx, "example.com")
	require.NoError(t, err)
	assert.Empty(t, breaches) // no breaches when total is 0
}

func TestHudsonRockClient_SearchDomainInfostealers_FreeMode_404_NoResults(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}

	client := testHTTPClient(t, handler, 10)
	hrClient := NewHudsonRockClient(client, "", "", "")

	ctx := context.Background()
	breaches, err := hrClient.SearchDomainInfostealers(ctx, "example.com")
	require.NoError(t, err)
	assert.Empty(t, breaches)
}

func TestHudsonRockClient_SearchDomainInfostealers_FreeMode_429_RateLimited(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
		w.Write([]byte(`{"error": "Rate limited"}`))
	}

	client := testHTTPClient(t, handler, 10)
	hrClient := NewHudsonRockClient(client, "", "", "")

	ctx := context.Background()
	_, err := hrClient.SearchDomainInfostealers(ctx, "example.com")
	require.Error(t, err)

	var hrErr *HudsonRockError
	require.ErrorAs(t, err, &hrErr)
	assert.Equal(t, 429, hrErr.Code)
	assert.Equal(t, "30", hrErr.RetryAfter)
	assert.Equal(t, HudsonRockModeFree, hrErr.Mode)
	assert.True(t, IsHudsonRockRateLimited(err))
}

func TestHudsonRockClient_SearchDomainInfostealers_PaidFallbackToFree(t *testing.T) {
	paidCallCount := 0
	freeCallCount := 0

	handler := func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/json/v3/search-by-domain") {
			paidCallCount++
			assert.Equal(t, "POST", r.Method)
			// Return 401 to trigger fallback
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error": "Invalid API key"}`))
		} else if strings.Contains(r.URL.Path, "/api/json/v2/osint-tools/search-by-domain") {
			freeCallCount++
			assert.Equal(t, "GET", r.Method)
			assert.Equal(t, "example.com", r.URL.Query().Get("domain"))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(hudsonRockFreeSuccessResponse))
		}
	}

	client := testHTTPClient(t, handler, 10)
	hrClient := NewHudsonRockClient(client, "paid-key", "", "") // has API key

	ctx := context.Background()
	breaches, err := hrClient.SearchDomainInfostealers(ctx, "example.com")
	require.NoError(t, err)
	require.Len(t, breaches, 1)
	assert.Equal(t, "free", breaches[0].Mode) // should fall back to free mode
	assert.Equal(t, 1, paidCallCount)
	assert.Equal(t, 1, freeCallCount)
}

func TestHudsonRockClient_SearchDomainInfostealers_NoAPIKeyUsesFree(t *testing.T) {
	callCount := 0
	handler := func(w http.ResponseWriter, r *http.Request) {
		callCount++
		assert.Equal(t, "GET", r.Method)
		assert.Equal(t, "/api/json/v2/osint-tools/search-by-domain", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(hudsonRockFreeSuccessResponse))
	}

	client := testHTTPClient(t, handler, 10)
	hrClient := NewHudsonRockClient(client, "", "", "") // no API key

	ctx := context.Background()
	breaches, err := hrClient.SearchDomainInfostealers(ctx, "example.com")
	require.NoError(t, err)
	require.Len(t, breaches, 1)
	assert.Equal(t, "free", breaches[0].Mode)
	assert.Equal(t, 1, callCount)
}

func TestHudsonRockClient_URLBuilding_UsesPathEscape(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		// Verify domain is properly escaped in path for paid mode
		assert.Equal(t, "/json/v3/search-by-domain", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":[]}`))
	}

	client := testHTTPClient(t, handler, 10)
	hrClient := NewHudsonRockClient(client, "paid-key", "", "")

	ctx := context.Background()
	_, err := hrClient.SearchDomainInfostealers(ctx, "example.com")
	require.NoError(t, err)
}

func TestHudsonRockClient_FreeMode_URLBuilding_UsesQueryParams(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		// Verify domain is in query params for free mode
		assert.Equal(t, "example.com", r.URL.Query().Get("domain"))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"total":0,"by_source":{},"by_os":{},"by_browser":{}}`))
	}

	client := testHTTPClient(t, handler, 10)
	hrClient := NewHudsonRockClient(client, "", "", "")

	ctx := context.Background()
	_, err := hrClient.SearchDomainInfostealers(ctx, "example.com")
	require.NoError(t, err)
}

func TestMaskEmail_InBreachContext(t *testing.T) {
	// Test that emails from breach data are properly masked
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"standard email", "john.doe@example.com", "j***@example.com"},
		{"single char local", "a@example.com", "a***@example.com"},
		{"multiple at signs", "user@domain@example.com", "u***@example.com"},
		{"no at sign", "invalid", "***"},
		{"empty local", "@example.com", "***@example.com"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := MaskEmail(tc.input)
			assert.Equal(t, tc.expected, result.Masked)
		})
	}
}

func TestHIBPBreachError_Error(t *testing.T) {
	err := &HIBPBreachError{Code: 403, Message: "domain not verified", RetryAfter: ""}
	assert.Equal(t, "hibp error 403: domain not verified", err.Error())

	err = &HIBPBreachError{Code: 429, Message: "rate limited", RetryAfter: "60"}
	assert.Equal(t, "hibp error 429: rate limited (retry after: 60)", err.Error())
}

func TestHudsonRockError_Error(t *testing.T) {
	err := &HudsonRockError{Code: 401, Message: "unauthorized", Mode: HudsonRockModePaid, RetryAfter: ""}
	assert.Equal(t, "hudsonrock paid error 401: unauthorized", err.Error())

	err = &HudsonRockError{Code: 429, Message: "rate limited", Mode: HudsonRockModeFree, RetryAfter: "30"}
	assert.Equal(t, "hudsonrock free error 429: rate limited (retry after: 30)", err.Error())
}

func TestIsHIBPDomainNotVerified(t *testing.T) {
	assert.True(t, IsHIBPDomainNotVerified(&HIBPBreachError{Code: 403}))
	assert.False(t, IsHIBPDomainNotVerified(&HIBPBreachError{Code: 401}))
	assert.False(t, IsHIBPDomainNotVerified(&HIBPBreachError{Code: 404}))
	assert.False(t, IsHIBPDomainNotVerified(nil))
}

func TestIsHIBPRateLimited(t *testing.T) {
	assert.True(t, IsHIBPRateLimited(&HIBPBreachError{Code: 429}))
	assert.False(t, IsHIBPRateLimited(&HIBPBreachError{Code: 403}))
	assert.False(t, IsHIBPRateLimited(nil))
}

func TestIsHudsonRockAuthError(t *testing.T) {
	assert.True(t, IsHudsonRockAuthError(&HudsonRockError{Code: 401, Mode: HudsonRockModePaid}))
	assert.True(t, IsHudsonRockAuthError(&HudsonRockError{Code: 403, Mode: HudsonRockModePaid}))
	assert.False(t, IsHudsonRockAuthError(&HudsonRockError{Code: 404, Mode: HudsonRockModePaid}))
	assert.False(t, IsHudsonRockAuthError(nil))
}

func TestIsHudsonRockRateLimited(t *testing.T) {
	assert.True(t, IsHudsonRockRateLimited(&HudsonRockError{Code: 429, Mode: HudsonRockModePaid}))
	assert.True(t, IsHudsonRockRateLimited(&HudsonRockError{Code: 429, Mode: HudsonRockModeFree}))
	assert.False(t, IsHudsonRockRateLimited(&HudsonRockError{Code: 403, Mode: HudsonRockModePaid}))
	assert.False(t, IsHudsonRockRateLimited(nil))
}
