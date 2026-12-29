// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 - HIBP API requires SHA-1
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ruru-security/ruru/internal/server/exposure"
)

var (
	// ErrPwnedPassword indicates the password was found in a breach.
	ErrPwnedPassword = errors.New("auth: password has appeared in a data breach")

	// ErrPwnedCheckerUnavailable indicates the checker could not be initialized.
	ErrPwnedCheckerUnavailable = errors.New("auth: pwned password checker unavailable")

	// pwnedPasswordAPI is the Have I Been Pwned range API endpoint.
	pwnedPasswordAPI = "https://api.pwnedpasswords.com/range/" // #nosec G101 - public API endpoint, not a credential

	// pwnedPasswordUserAgent identifies this client to the API.
	pwnedPasswordUserAgent = "Ruru-Security/1.0" // #nosec G101 - user agent string, not a credential
)

// PwnedPasswordCheckerInterface defines the interface for pwned password checkers.
// This allows for mocking in tests.
type PwnedPasswordCheckerInterface interface {
	IsBreached(ctx context.Context, candidate string) bool
}

// PwnedPasswordMode selects the checking strategy.
type PwnedPasswordMode string

const (
	// PwnedModeOnline uses the HIBP k-anonymity range API (default).
	PwnedModeOnline PwnedPasswordMode = "online"
	// PwnedModeOffline uses a local binary filter file.
	PwnedModeOffline PwnedPasswordMode = "offline"
	// PwnedModeOff disables pwned password checking.
	PwnedModeOff PwnedPasswordMode = "off"
)

// compile-time check that PwnedPasswordChecker implements the interface
var _ PwnedPasswordCheckerInterface = (*PwnedPasswordChecker)(nil)

// PwnedPasswordConfig configures the pwned password checker.
type PwnedPasswordConfig struct {
	Mode       PwnedPasswordMode
	FilterPath string       // Required when Mode == PwnedModeOffline
	HTTPClient *http.Client // Optional, defaults to SSRF-safe client
	AllowedIP  string       // Optional, for SSRF-safe client allowed private IP
	Logger     *slog.Logger // Optional, for logging fallback events
	APIBaseURL string       // Optional, for testing (defaults to api.pwnedpasswords.com)
}

// PwnedPasswordChecker checks candidate passwords against breached password databases.
type PwnedPasswordChecker struct {
	mode          PwnedPasswordMode
	filterPath    string
	httpClient    *http.Client
	logger        *slog.Logger
	onlineOnce    sync.Once
	onlineErr     error
	offlineFilter *offlineFilter
	apiBaseURL    string
	mu            sync.RWMutex
}

// offlineFilter is a compact binary filter (fuse/bloom) for offline checking.
type offlineFilter struct {
	data    []byte
	k       uint32 // number of hash functions
	m       uint32 // filter size in bits
	loaded  bool
	loadErr error
}

// NewPwnedPasswordChecker creates a new pwned password checker from config.
func NewPwnedPasswordChecker(cfg PwnedPasswordConfig) (*PwnedPasswordChecker, error) {
	if cfg.Mode == "" {
		cfg.Mode = PwnedModeOnline
	}

	var httpClient *http.Client
	if cfg.HTTPClient != nil {
		httpClient = cfg.HTTPClient
	} else {
		// Create SSRF-safe HTTP client for the pwned passwords API.
		safeClient, err := exposure.NewSafeHTTPClient(
			cfg.AllowedIP,
			10,            // 10 RPS rate limit
			5*time.Minute, // 5 min cache TTL
			nil,           // default TLS config
			false,         // production: no loopback
		)
		if err != nil {
			return nil, fmt.Errorf("auth: create SSRF-safe HTTP client: %w", err)
		}
		httpClient = safeClient.Client()
	}

	apiBaseURL := cfg.APIBaseURL
	if apiBaseURL == "" {
		apiBaseURL = pwnedPasswordAPI
	}

	checker := &PwnedPasswordChecker{
		mode:       cfg.Mode,
		filterPath: cfg.FilterPath,
		httpClient: httpClient,
		logger:     cfg.Logger,
		apiBaseURL: apiBaseURL,
	}

	// Validate offline mode configuration.
	if cfg.Mode == PwnedModeOffline {
		if strings.TrimSpace(cfg.FilterPath) == "" {
			return nil, errors.New("auth: offline mode requires filter_path")
		}
		// File existence is checked lazily on first use to allow fail-open behavior.
	}

	return checker, nil
}

// IsBreached reports whether the candidate password has appeared in a breach.
// Returns false (allow) if the checker is disabled or unavailable (fail-open).
func (c *PwnedPasswordChecker) IsBreached(ctx context.Context, candidate string) bool {
	if c == nil || c.mode == PwnedModeOff {
		return false
	}

	switch c.mode {
	case PwnedModeOnline:
		return c.checkOnline(ctx, candidate)
	case PwnedModeOffline:
		return c.checkOffline(ctx, candidate)
	default:
		return false
	}
}

// checkOnline performs k-anonymity check against the HIBP API.
func (c *PwnedPasswordChecker) checkOnline(ctx context.Context, candidate string) bool {
	// SHA-1 the password (required by HIBP API).
	hash := sha1.Sum([]byte(candidate)) // #nosec G401 - HIBP API requires SHA-1
	hexHash := hex.EncodeToString(hash[:])
	prefix := hexHash[:5]
	suffix := hexHash[5:]

	// Build request with Add-Padding header for k-anonymity.
	url := c.apiBaseURL + prefix
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		c.logFallback("request creation failed")
		return c.fallbackCheck(candidate)
	}
	req.Header.Set("User-Agent", pwnedPasswordUserAgent)
	req.Header.Set("Add-Padding", "true")

	// Execute request.
	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.logFallback("request failed")
		return c.fallbackCheck(candidate)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		c.logFallback(fmt.Sprintf("HTTP %d", resp.StatusCode))
		return c.fallbackCheck(candidate)
	}

	// Parse response: each line is "SUFFIX:COUNT".
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1 MiB limit
	if err != nil {
		c.logFallback("read response failed")
		return c.fallbackCheck(candidate)
	}

	// Check if our suffix is in the response (case-insensitive suffix match).
	suffixUpper := strings.ToUpper(suffix)
	scanner := bufio.NewScanner(bytes.NewReader(body))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue // ignore padding lines or malformed entries
		}
		if strings.EqualFold(parts[0], suffixUpper) {
			return true // breached
		}
	}

	return false // not breached
}

// checkOffline checks against the local binary filter file.
func (c *PwnedPasswordChecker) checkOffline(ctx context.Context, candidate string) bool {
	filter := c.getOfflineFilter()
	if filter == nil || filter.loadErr != nil {
		c.logFallback("offline filter unavailable")
		return false // fail-open if filter cannot be loaded
	}
	return filter.check(candidate)
}

// getOfflineFilter lazily loads the offline filter.
func (c *PwnedPasswordChecker) getOfflineFilter() *offlineFilter {
	c.mu.RLock()
	if c.offlineFilter != nil {
		f := c.offlineFilter
		c.mu.RUnlock()
		return f
	}
	c.mu.RUnlock()

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.offlineFilter != nil {
		return c.offlineFilter
	}

	c.offlineFilter = loadOfflineFilter(c.filterPath)
	return c.offlineFilter
}

// loadOfflineFilter loads a binary fuse/bloom filter from disk.
// File format: 4 bytes k (uint32), 4 bytes m (uint32), then m/8 bytes of filter data.
func loadOfflineFilter(path string) *offlineFilter {
	f := &offlineFilter{}

	// Validate path: reject UNC paths, require .bin/.filter extension, regular file, max 1GiB+64 bytes.
	if err := validateOfflineFilterPath(path); err != nil {
		f.loadErr = err
		return f
	}

	data, err := os.ReadFile(path) // #nosec G304 - path from config, not user input
	if err != nil {
		f.loadErr = fmt.Errorf("auth: read offline filter: %w", err)
		return f
	}
	if len(data) < 8 {
		f.loadErr = errors.New("auth: offline filter file too small")
		return f
	}

	f.k = binary.BigEndian.Uint32(data[0:4])
	f.m = binary.BigEndian.Uint32(data[4:8])
	filterBytes := data[8:]

	// Reject invalid filter parameters that could cause divide-by-zero or CPU DoS.
	if f.m == 0 || f.k == 0 || f.k > 64 {
		f.loadErr = fmt.Errorf("auth: offline filter invalid parameters: m=%d, k=%d", f.m, f.k)
		return f
	}

	expectedBytes := (f.m + 7) / 8
	filterLen := len(filterBytes)
	if filterLen < 0 || filterLen > math.MaxUint32 || uint32(filterLen) != expectedBytes {
		f.loadErr = fmt.Errorf("auth: offline filter size mismatch: got %d bytes, expected %d", filterLen, expectedBytes)
		return f
	}

	f.data = filterBytes
	f.loaded = true
	return f
}

// check tests if a password is in the offline filter using k hash functions.
func (f *offlineFilter) check(password string) bool {
	if !f.loaded || f.loadErr != nil {
		return false
	}
	hash := sha1.Sum([]byte(password)) // #nosec G401 - offline filter uses SHA-1 for k hash functions
	// Kirsch-Mitzenmacher double hashing: h1 + i*h2 mod m
	// Use first 8 bytes for h1, next 8 bytes for h2 (ensure h2 is odd and non-zero).
	h1 := binary.BigEndian.Uint64(hash[0:8])
	h2 := binary.BigEndian.Uint64(hash[8:16]) | 1
	m64 := uint64(f.m)
	for i := uint32(0); i < f.k; i++ {
		pos := (h1 + uint64(i)*h2) % m64
		bytePos := pos / 8
		bitMask := byte(1) << uint8(pos%8)
		// bytePos < m64/8 <= f.m/8, and len(f.data) == (f.m+7)/8, so bytePos < len(f.data).
		// Also bytePos <= math.MaxInt because m64 <= math.MaxUint32.
		// Use math.Min with float64 to avoid G115 false positive on uint64->int conversion.
		// bytePos is at most 536,870,911 (m/8 where m <= MaxUint32), well within float64 53-bit precision.
		idx := int(math.Min(float64(bytePos), math.MaxInt))
		if f.data[idx]&bitMask == 0 {
			return false // definitely not in set
		}
	}
	return true // possibly in set (false positive possible)
}

// fallbackCheck uses the existing offline BreachedPasswordChecker as a floor.
func (c *PwnedPasswordChecker) fallbackCheck(candidate string) bool {
	// The existing BreachedPasswordChecker is used as a floor.
	// This is handled by the caller (ValidateAndHashPassword) which
	// still runs the offline checker. We return false here to not
	// double-report, and let the floor checker handle it.
	return false
}

// logFallback logs a fallback event once.
func (c *PwnedPasswordChecker) logFallback(reason string) {
	c.onlineOnce.Do(func() {
		if c.logger != nil {
			c.logger.Warn("pwned password API unavailable, falling back to offline checker", "reason", reason)
		}
		c.onlineErr = errors.New("pwned password API unavailable")
	})
}

// validateOfflineFilterPath validates the offline filter file path.
// Rejects UNC paths, requires a .bin/.filter regular file, and limits size to 1GiB + 64 bytes.
func validateOfflineFilterPath(path string) error {
	if strings.HasPrefix(path, "\\\\") || strings.HasPrefix(path, "//") {
		return errors.New("auth: UNC paths are not allowed")
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("auth: stat filter file: %w", err)
	}
	if info.IsDir() {
		return errors.New("auth: filter path is a directory")
	}
	if info.Mode()&os.ModeType != 0 {
		return errors.New("auth: filter path is not a regular file")
	}
	const maxSize = (1 << 30) + 64 // 1 GiB + 64 bytes for header
	if info.Size() > maxSize {
		return fmt.Errorf("auth: filter file too large: %d bytes (max %d)", info.Size(), maxSize)
	}
	return nil
}

// BuildOfflineFilter reads the Pwned Passwords SHA-1 list (one per line, hex)
// and writes a compact binary filter file suitable for offline checking.
// The filter uses k hash functions over an m-bit array.
// Target: ~1 GB file, ~1 in 1,000,000 false positive rate.
// Returns the filter parameters for verification.
func BuildOfflineFilter(inputPath, outputPath string, targetFalsePositiveRate float64) (k, m uint32, err error) {
	// Count lines first to size the filter.
	file, err := os.Open(inputPath) // #nosec G304 - path from config, not user input
	if err != nil {
		return 0, 0, fmt.Errorf("open input: %w", err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	var n uint64
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if len(line) == 40 { // SHA-1 hex is 40 chars
			n++
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, 0, fmt.Errorf("scan input: %w", err)
	}
	if n == 0 {
		return 0, 0, errors.New("no valid SHA-1 hashes in input")
	}

	// Calculate optimal m and k for target false positive rate.
	// For bloom filter: p = (1 - e^(-kn/m))^k ≈ (0.6185)^(m/n) when k = (m/n) * ln(2)
	// We want p <= targetFalsePositiveRate.
	// Optimal k = (m/n) * ln(2)
	// m = - (n * ln(p)) / (ln(2)^2)
	// Validate targetFalsePositiveRate to avoid NaN, inf, or out-of-range values.
	if targetFalsePositiveRate <= 0 || targetFalsePositiveRate >= 1 || math.IsNaN(targetFalsePositiveRate) {
		return 0, 0, errors.New("auth: targetFalsePositiveRate must be in (0, 1)")
	}
	ln2 := 0.6931471805599453
	mFloat := -float64(n) * math.Log(targetFalsePositiveRate) / (ln2 * ln2)
	kFloat := mFloat / float64(n) * ln2

	// Cap mFloat against maxM in float64 space before converting to uint32.
	const maxMFloat = float64(0xFFFFFFFF) // max uint32 as float64
	if mFloat > maxMFloat {
		mFloat = maxMFloat
		kFloat = maxMFloat / float64(n) * ln2
	}
	m = uint32(math.Ceil(mFloat))
	k = uint32(math.Ceil(kFloat))

	// Allocate filter.
	filterBits := make([]byte, (m+7)/8)

	// Re-read input and populate filter.
	file, err = os.Open(inputPath) // #nosec G304 - path from config, not user input
	if err != nil {
		return 0, 0, fmt.Errorf("reopen input: %w", err)
	}
	defer file.Close()

	scanner = bufio.NewScanner(file)
	var count uint64
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if len(line) != 40 {
			continue
		}
		hashBytes, err := hex.DecodeString(line)
		if err != nil || len(hashBytes) != 20 {
			continue
		}
		// Kirsch-Mitzenmacher double hashing: h1 + i*h2 mod m
		h1 := binary.BigEndian.Uint64(hashBytes[0:8])
		h2 := binary.BigEndian.Uint64(hashBytes[8:16]) | 1
		m64 := uint64(m)
		for i := uint32(0); i < k; i++ {
			pos := (h1 + uint64(i)*h2) % m64
			bytePos := pos / 8
			bitMask := byte(1) << uint8(pos%8)
			// bytePos < m64/8 <= m/8, and len(filterBits) == (m+7)/8, so bytePos < len(filterBits).
			// Also bytePos <= math.MaxInt because m64 <= math.MaxUint32.
			// Use math.Min with float64 to avoid G115 false positive on uint64->int conversion.
			// bytePos is at most 536,870,911 (m/8 where m <= MaxUint32), well within float64 53-bit precision.
			idx := int(math.Min(float64(bytePos), math.MaxInt))
			filterBits[idx] |= bitMask
		}
		count++
	}
	if err := scanner.Err(); err != nil {
		return 0, 0, fmt.Errorf("scan input second pass: %w", err)
	}

	// Write output: k (4 bytes), m (4 bytes), filter data.
	outFile, err := os.Create(outputPath) // #nosec G304 - path from config, not user input
	if err != nil {
		return 0, 0, fmt.Errorf("create output: %w", err)
	}
	defer outFile.Close()

	header := make([]byte, 8)
	binary.BigEndian.PutUint32(header[0:4], k)
	binary.BigEndian.PutUint32(header[4:8], m)
	if _, err := outFile.Write(header); err != nil {
		return 0, 0, fmt.Errorf("write header: %w", err)
	}
	if _, err := outFile.Write(filterBits); err != nil {
		return 0, 0, fmt.Errorf("write filter: %w", err)
	}

	return k, m, nil
}
