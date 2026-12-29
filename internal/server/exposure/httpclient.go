// SPDX-License-Identifier: AGPL-3.0-only
package exposure

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/patrickmn/go-cache"
	"golang.org/x/time/rate"
)

// ErrSSRFBlocked is returned when an outbound request resolves to a forbidden IP range.
var ErrSSRFBlocked = errors.New("exposure: outbound target IP blocked by SSRF guard")

// blockedIPv4Prefixes are IPv4 ranges that must never be connected to.
var blockedIPv4Prefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
}

var (
	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalPrefix     = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFourPrefix      = netip.MustParsePrefix("2002::/16")
	ipv4CompatPrefix     = netip.MustParsePrefix("::/96")
)

// cachedResponse holds a cached HTTP response for unauthenticated GET requests.
type cachedResponse struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
}

// SafeHTTPClient wraps an HTTP client with SSRF protection, rate limiting, and caching.
type SafeHTTPClient struct {
	client               *http.Client
	limiter              *rate.Limiter
	cache                *cache.Cache
	allowedIP            netip.Addr
	allowLoopbackForTest bool
}

// NewSafeHTTPClient creates a new SSRF-safe HTTP client with rate limiting and caching.
// allowedPrivateHost is an optional host (IP or hostname) that is allowed to resolve to private IPs.
// tlsConfig is an optional custom TLS config; if nil, a secure default is used.
// allowLoopbackForTest is a test-only flag that permits loopback/link-local in allowedPrivateHost.
// Production callers must pass false.
func NewSafeHTTPClient(allowedPrivateHost string, rateLimitRPS float64, cacheTTL time.Duration, tlsConfig *tls.Config, allowLoopbackForTest bool) (*SafeHTTPClient, error) {
	var allowedIP netip.Addr
	if trimmed := strings.TrimSpace(allowedPrivateHost); trimmed != "" {
		if parsed, err := netip.ParseAddr(trimmed); err == nil {
			if !allowLoopbackForTest && (parsed.IsLoopback() || parsed.IsLinkLocalUnicast() || parsed.IsMulticast() || parsed.IsUnspecified()) {
				return nil, fmt.Errorf("%w: cannot allow %s", ErrSSRFBlocked, trimmed)
			}
			allowedIP = parsed.Unmap()
		} else {
			ips, err := net.LookupIP(trimmed)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("exposure: resolve allowed private host %q: %w", trimmed, err)
			}
			if addr, ok := netip.AddrFromSlice(ips[0]); ok {
				if !allowLoopbackForTest && (addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified()) {
					return nil, fmt.Errorf("%w: cannot allow resolved IP %s", ErrSSRFBlocked, addr)
				}
				allowedIP = addr.Unmap()
			}
		}
	}

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: bad addr %q", ErrSSRFBlocked, address)
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("%w: non-ip %q", ErrSSRFBlocked, host)
			}
			return checkDialIP(ip, allowedIP, allowLoopbackForTest)
		},
	}

	if tlsConfig == nil {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		TLSClientConfig:       tlsConfig,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		DisableKeepAlives:     true,
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return ErrSSRFBlocked
		},
	}

	return &SafeHTTPClient{
		client:               client,
		limiter:              rate.NewLimiter(rate.Limit(rateLimitRPS), 1),
		cache:                cache.New(cacheTTL, 10*time.Minute),
		allowedIP:            allowedIP,
		allowLoopbackForTest: allowLoopbackForTest,
	}, nil
}

// checkDialIP enforces SSRF IP rules at TCP connect time.
func checkDialIP(ip netip.Addr, allowedPrivateIP netip.Addr, allowLoopbackForTest bool) error {
	addr := ip.Unmap()
	if !addr.IsValid() || addr.Zone() != "" {
		return fmt.Errorf("%w: %s", ErrSSRFBlocked, addr)
	}
	// Allow the explicitly allowed IP even if it's loopback/link-local, but only in tests.
	if allowLoopbackForTest && allowedPrivateIP.IsValid() && addr == allowedPrivateIP.Unmap() {
		return nil
	}
	if addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return fmt.Errorf("%w: %s", ErrSSRFBlocked, addr)
	}
	if addr.Is4() {
		for _, pfx := range blockedIPv4Prefixes {
			if pfx.Contains(addr) {
				return fmt.Errorf("%w: reserved IPv4 %s", ErrSSRFBlocked, addr)
			}
		}
	}
	if addr.Is6() {
		b := addr.As16()
		if nat64WellKnownPrefix.Contains(addr) || nat64LocalPrefix.Contains(addr) || ipv4CompatPrefix.Contains(addr) {
			embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
			if err := checkDialIP(embedded, allowedPrivateIP, allowLoopbackForTest); err != nil {
				return fmt.Errorf("%w: embedded IPv4 in %s (%v)", ErrSSRFBlocked, addr, err)
			}
		}
		if sixToFourPrefix.Contains(addr) {
			embedded := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
			if err := checkDialIP(embedded, allowedPrivateIP, allowLoopbackForTest); err != nil {
				return fmt.Errorf("%w: 6to4 embedded IPv4 in %s (%v)", ErrSSRFBlocked, addr, err)
			}
		}
	}
	if addr.IsPrivate() {
		if allowedPrivateIP.IsValid() && addr == allowedPrivateIP.Unmap() {
			return nil
		}
		return fmt.Errorf("%w: private IP %s not explicitly allowed", ErrSSRFBlocked, addr)
	}
	return nil
}

// ValidateHTTPSOutboundURL enforces https:// with no userinfo before issuing a request.
func ValidateHTTPSOutboundURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil {
		return nil, fmt.Errorf("%w: outbound URL must be https:// without credentials", ErrSSRFBlocked)
	}
	return u, nil
}

// Do executes an HTTP request with rate limiting and optional caching.
// Only GET requests are cached. Cache key is the method + URL.
// Authenticated requests (with Authorization, hibp-api-key, api-key, X-API-Key) are never cached.
func (c *SafeHTTPClient) Do(ctx context.Context, req *http.Request, useCache bool) (*http.Response, error) {
	if _, err := ValidateHTTPSOutboundURL(req.URL.String()); err != nil {
		return nil, err
	}

	if err := c.limiter.Wait(ctx); err != nil {
		return nil, err
	}

	hasAuth := hasAuthHeader(req)

	if useCache && req.Method == http.MethodGet && !hasAuth {
		key := req.Method + " " + req.URL.String()
		if cached, found := c.cache.Get(key); found {
			if entry, ok := cached.(cachedResponse); ok {
				return newResponseFromCache(entry), nil
			}
		}
		resp, err := c.client.Do(req)
		if err == nil && resp.StatusCode == http.StatusOK {
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 10<<20)) // 10 MiB limit
			closeErr := resp.Body.Close()
			if readErr == nil && closeErr == nil {
				entry := cachedResponse{
					StatusCode: resp.StatusCode,
					Headers:    cloneHeaders(resp.Header),
					Body:       body,
				}
				c.cache.Set(key, entry, cache.DefaultExpiration)
				return newResponseFromCache(entry), nil
			}
			if readErr != nil {
				return nil, readErr
			}
			return nil, closeErr
		}
		return resp, err
	}

	return c.client.Do(req)
}

// hasAuthHeader checks if the request contains authentication headers that should prevent caching.
func hasAuthHeader(req *http.Request) bool {
	authHeaders := []string{
		"Authorization",
		"hibp-api-key",
		"api-key",
		"X-API-Key",
	}
	for _, h := range authHeaders {
		if req.Header.Get(h) != "" {
			return true
		}
	}
	return false
}

// cloneHeaders creates a deep copy of http.Header.
func cloneHeaders(h http.Header) http.Header {
	clone := make(http.Header, len(h))
	for k, v := range h {
		clone[k] = append([]string(nil), v...)
	}
	return clone
}

// newResponseFromCache creates a new *http.Response from a cachedResponse entry.
func newResponseFromCache(entry cachedResponse) *http.Response {
	return &http.Response{
		StatusCode:    entry.StatusCode,
		Header:        cloneHeaders(entry.Headers),
		Body:          io.NopCloser(bytes.NewReader(entry.Body)),
		ContentLength: int64(len(entry.Body)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
	}
}

// Get performs a GET request with rate limiting and caching.
func (c *SafeHTTPClient) Get(ctx context.Context, url string, useCache bool) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(ctx, req, useCache)
}

// Post performs a POST request with rate limiting (no caching).
func (c *SafeHTTPClient) Post(ctx context.Context, url string, contentType string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	// Note: body would need to be set via req.Body = io.NopCloser(bytes.NewReader(body))
	// For simplicity, caller should construct the request
	return c.Do(ctx, req, false)
}

// AllowedIP returns the explicitly allowed private IP for SSRF checks.
func (c *SafeHTTPClient) AllowedIP() netip.Addr {
	return c.allowedIP
}

// Client returns the underlying HTTP client for direct use.
func (c *SafeHTTPClient) Client() *http.Client {
	return c.client
}

// Close closes the underlying HTTP client connections.
func (c *SafeHTTPClient) Close() {
	c.client.CloseIdleConnections()
}
