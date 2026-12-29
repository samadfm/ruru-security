// SPDX-License-Identifier: AGPL-3.0-only
package setup

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Defaults for first-start bootstrap code generation and per-source rate limits.
const (
	BootstrapCodeBytes       = 16 // 128 bits entropy
	DefaultCodeTTL           = 24 * time.Hour
	DefaultMaxFailedAttempts = 5
	DefaultLockoutWindow     = 15 * time.Minute
	DefaultMaxRateBuckets    = 4096
	BootstrapHeaderName      = "X-Ruru-Setup-Code"
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// Sentinel errors returned by Gate.
var (
	ErrSetupAlreadyCompleted = errors.New("setup: installation is already initialized")
	ErrInvalidBootstrapCode  = errors.New("setup: invalid or missing bootstrap code")
	ErrBootstrapCodeExpired  = errors.New("setup: bootstrap code expired; restart ruru-server to generate a new code")
	ErrRateLimited           = errors.New("setup: too many failed bootstrap attempts from this address")
)

// StateStore persists the irreversible installation.setup_done flag (backed by
// PostgreSQL table installation with the 0003_setup_done_lock.sql trigger).
type StateStore interface {
	IsSetupDone(ctx context.Context) (bool, error)
	MarkSetupDone(ctx context.Context) error
}

// Config tunes Gate behavior.
type Config struct {
	CodeTTL           time.Duration
	MaxFailedAttempts int
	LockoutWindow     time.Duration
	MaxRateBuckets    int
	Now               func() time.Time
	// PrintWriter receives the one-time operator message on the interactive
	// local console only (never wire this to a shipped log sink).
	PrintWriter io.Writer
	// BootstrapFilePath, when non-empty, writes the single-use code to a
	// restricted operator-only file (SYSTEM+Administrators ACL on Windows,
	// 0600 on Linux) and deletes it as soon as setup completes.
	BootstrapFilePath string
}

// Gate protects the first-start setup wizard against unauthenticated takeover
// and permanently detaches the wizard handler once setup finishes.
//
// Rate-limiting design: failed guesses are tracked per source IP
// (or /64 prefix for IPv6) inside a bounded map, and a request carrying the
// exact valid 128-bit bootstrap code is NEVER blocked by prior wrong guesses,
// so an attacker cannot lock the Owner out of first-start setup.
type Gate struct {
	store             StateStore
	codeTTL           time.Duration
	maxFailures       int
	lockoutWindow     time.Duration
	maxRateBuckets    int
	bootstrapFilePath string
	now               func() time.Time

	done atomic.Bool

	mu             sync.Mutex
	codeHash       []byte
	issuedAt       time.Time
	failedBySource map[string][]time.Time
	wizardHandler  http.Handler
}

// NewGate initializes a setup Gate. If store reports setup is already complete,
// NO bootstrap code is generated, wizardHandler is ignored, and all setup calls
// fail closed with ErrSetupAlreadyCompleted (HTTP 410 Gone).
//
// When setup is not yet complete, NewGate generates a fresh 128-bit bootstrap
// code, writes it once to cfg.PrintWriter (interactive console) and/or
// cfg.BootstrapFilePath (SYSTEM+Administrators / 0600 only), and stores only
// its SHA-256 hash. If the 24-hour TTL expires before setup completes, restart
// ruru-server to mint a new bootstrap code.
func NewGate(ctx context.Context, store StateStore, wizardHandler http.Handler, cfg Config) (*Gate, string, error) {
	if store == nil {
		return nil, "", errors.New("setup: StateStore is required")
	}
	if cfg.CodeTTL <= 0 {
		cfg.CodeTTL = DefaultCodeTTL
	}
	if cfg.MaxFailedAttempts <= 0 {
		cfg.MaxFailedAttempts = DefaultMaxFailedAttempts
	}
	if cfg.LockoutWindow <= 0 {
		cfg.LockoutWindow = DefaultLockoutWindow
	}
	if cfg.MaxRateBuckets <= 0 {
		cfg.MaxRateBuckets = DefaultMaxRateBuckets
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	alreadyDone, err := store.IsSetupDone(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("setup: check setup_done: %w", err)
	}

	g := &Gate{
		store:             store,
		codeTTL:           cfg.CodeTTL,
		maxFailures:       cfg.MaxFailedAttempts,
		lockoutWindow:     cfg.LockoutWindow,
		maxRateBuckets:    cfg.MaxRateBuckets,
		bootstrapFilePath: strings.TrimSpace(cfg.BootstrapFilePath),
		now:               cfg.Now,
		failedBySource:    make(map[string][]time.Time),
	}
	if alreadyDone {
		g.done.Store(true)
		return g, "", nil
	}

	code, hash, err := generateBootstrapCode()
	if err != nil {
		return nil, "", err
	}
	g.codeHash = hash
	g.issuedAt = g.now().UTC()
	g.wizardHandler = wizardHandler

	msg := fmt.Sprintf("Ruru first-start setup bootstrap code (single-use, valid %s; restart service if expired): %s\n",
		cfg.CodeTTL, code)
	if g.bootstrapFilePath != "" {
		if err := writeBootstrapFile(g.bootstrapFilePath, msg); err != nil {
			return nil, "", fmt.Errorf("setup: write restricted bootstrap file: %w", err)
		}
	}
	if cfg.PrintWriter != nil {
		_, _ = io.WriteString(cfg.PrintWriter, msg)
	}
	return g, code, nil
}

// IsDone reports whether first-start setup has permanently completed.
func (g *Gate) IsDone() bool {
	return g.done.Load()
}

// VerifyCode validates code from sourceAddr in constant time without completing
// setup. A request with the exact valid 128-bit code is never blocked by prior
// failures; invalid guesses are rate-limited per source IP (or IPv6 /64).
func (g *Gate) VerifyCode(sourceAddr, code string) error {
	if g.done.Load() {
		return ErrSetupAlreadyCompleted
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.verifyCodeLocked(sourceAddr, code)
}

// Complete atomically verifies code, executes setupFn (which creates the Owner
// account and initial installation record), marks setup_done=true in store,
// zeroes the bootstrap code hash, removes any restricted bootstrap file, and
// permanently detaches the wizard HTTP handler.
func (g *Gate) Complete(ctx context.Context, sourceAddr, code string, setupFn func(context.Context) error) error {
	if g.done.Load() {
		return ErrSetupAlreadyCompleted
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if g.done.Load() {
		return ErrSetupAlreadyCompleted
	}
	if dbDone, err := g.store.IsSetupDone(ctx); err != nil {
		return fmt.Errorf("setup: verify setup_done: %w", err)
	} else if dbDone {
		g.disarmLocked()
		return ErrSetupAlreadyCompleted
	}

	if err := g.verifyCodeLocked(sourceAddr, code); err != nil {
		return err
	}

	if setupFn != nil {
		if err := setupFn(ctx); err != nil {
			return err
		}
	}
	if err := g.store.MarkSetupDone(ctx); err != nil {
		return fmt.Errorf("setup: persist setup_done: %w", err)
	}

	g.disarmLocked()
	return nil
}

// Handler returns an http.Handler guarding the setup wizard endpoints.
// Once setup completes, the underlying wizard handler is detached and every
// request receives 410 Gone.
func (g *Gate) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.done.Load() {
			http.Error(w, "setup already completed", http.StatusGone)
			return
		}

		code := strings.TrimSpace(r.Header.Get(BootstrapHeaderName))
		if err := g.VerifyCode(r.RemoteAddr, code); err != nil {
			switch {
			case errors.Is(err, ErrSetupAlreadyCompleted):
				http.Error(w, "setup already completed", http.StatusGone)
			case errors.Is(err, ErrRateLimited):
				http.Error(w, "too many failed setup attempts", http.StatusTooManyRequests)
			case errors.Is(err, ErrBootstrapCodeExpired):
				http.Error(w, "bootstrap code expired", http.StatusForbidden)
			default:
				http.Error(w, "valid bootstrap code required", http.StatusForbidden)
			}
			return
		}

		g.mu.Lock()
		h := g.wizardHandler
		done := g.done.Load()
		g.mu.Unlock()

		if done || h == nil {
			http.Error(w, "setup already completed", http.StatusGone)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func (g *Gate) verifyCodeLocked(sourceAddr, code string) error {
	if g.done.Load() || len(g.codeHash) != sha256.Size {
		return ErrSetupAlreadyCompleted
	}

	now := g.now().UTC()
	if now.Sub(g.issuedAt) > g.codeTTL {
		return ErrBootstrapCodeExpired
	}

	// Never block the exact valid 128-bit bootstrap code (prevents setup DoS).
	if canonical, ok := normalizeCode(code); ok {
		got := sha256.Sum256([]byte(canonical))
		if subtle.ConstantTimeCompare(got[:], g.codeHash) == 1 {
			return nil
		}
	}

	// Invalid code: enforce per-source-IP (or IPv6 /64) rate limit.
	bucket := SourceBucketKey(sourceAddr)
	attempts := g.pruneBucketLocked(bucket, now)
	if len(attempts) >= g.maxFailures {
		return ErrRateLimited
	}
	if _, exists := g.failedBySource[bucket]; !exists && len(g.failedBySource) >= g.maxRateBuckets {
		g.evictStaleBucketsLocked(now)
	}
	g.failedBySource[bucket] = append(attempts, now)
	return ErrInvalidBootstrapCode
}

func (g *Gate) disarmLocked() {
	g.done.Store(true)
	for i := range g.codeHash {
		g.codeHash[i] = 0
	}
	g.codeHash = nil
	g.failedBySource = nil
	g.wizardHandler = nil
	if g.bootstrapFilePath != "" {
		_ = os.Remove(g.bootstrapFilePath)
		g.bootstrapFilePath = ""
	}
}

func (g *Gate) pruneBucketLocked(bucket string, now time.Time) []time.Time {
	cutoff := now.Add(-g.lockoutWindow)
	attempts := g.failedBySource[bucket]
	kept := attempts[:0]
	for _, ts := range attempts {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(g.failedBySource, bucket)
		return nil
	}
	g.failedBySource[bucket] = kept
	return kept
}

func (g *Gate) evictStaleBucketsLocked(now time.Time) {
	cutoff := now.Add(-g.lockoutWindow)
	for k, attempts := range g.failedBySource {
		allExpired := true
		for _, ts := range attempts {
			if ts.After(cutoff) {
				allExpired = false
				break
			}
		}
		if allExpired {
			delete(g.failedBySource, k)
		}
	}
	// If still at capacity, evict oldest bucket so map stays strictly bounded.
	if len(g.failedBySource) >= g.maxRateBuckets {
		var oldestKey string
		var oldestTime time.Time
		for k, attempts := range g.failedBySource {
			if len(attempts) == 0 {
				delete(g.failedBySource, k)
				return
			}
			last := attempts[len(attempts)-1]
			if oldestKey == "" || last.Before(oldestTime) {
				oldestKey = k
				oldestTime = last
			}
		}
		if oldestKey != "" {
			delete(g.failedBySource, oldestKey)
		}
	}
}

// SourceBucketKey normalizes remoteAddr to an exact IPv4 address or an IPv6 /64
// network prefix for bounded per-source rate limiting.
func SourceBucketKey(remoteAddr string) string {
	raw := strings.TrimSpace(remoteAddr)
	if raw == "" {
		return "unknown"
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return "unknown"
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

func generateBootstrapCode() (string, []byte, error) {
	raw := make([]byte, BootstrapCodeBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("setup: generate bootstrap code: %w", err)
	}
	enc := base32NoPad.EncodeToString(raw)
	formatted := fmt.Sprintf("%s-%s-%s-%s-%s",
		enc[0:5], enc[5:10], enc[10:15], enc[15:20], enc[20:26])
	sum := sha256.Sum256([]byte(enc))
	return formatted, sum[:], nil
}

func normalizeCode(code string) (string, bool) {
	cleaned := strings.ToUpper(strings.TrimSpace(code))
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	if cleaned == "" {
		return "", false
	}
	raw, err := base32NoPad.DecodeString(cleaned)
	if err != nil || len(raw) < BootstrapCodeBytes {
		return "", false
	}
	return cleaned, true
}
