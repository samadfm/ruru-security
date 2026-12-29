// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const maxAuthRateBuckets = 4096

// RateLimiter enforces sliding-window failure caps per account AND per source
// IP (IPv4 /32 or IPv6 /64) inside bounded maps.
type RateLimiter struct {
	accountMax int
	ipMax      int
	window     time.Duration
	now        func() time.Time

	mu        sync.Mutex
	byAccount map[string][]time.Time
	byIP      map[string][]time.Time
}

// NewRateLimiter constructs a dual-bucket (account + source IP) rate limiter.
func NewRateLimiter(accountMax, ipMax int, window time.Duration, now func() time.Time) *RateLimiter {
	if accountMax <= 0 {
		accountMax = DefaultAccountMaxFailures
	}
	if ipMax <= 0 {
		ipMax = DefaultIPMaxFailures
	}
	if window <= 0 {
		window = DefaultRateWindow
	}
	if now == nil {
		now = time.Now
	}
	return &RateLimiter{
		accountMax: accountMax,
		ipMax:      ipMax,
		window:     window,
		now:        now,
		byAccount:  make(map[string][]time.Time),
		byIP:       make(map[string][]time.Time),
	}
}

// CheckIP returns ErrRateLimited if sourceIP exceeded its failure cap.
func (r *RateLimiter) CheckIP(sourceIP string) error {
	now := r.now().UTC()
	ipKey := normalizeIPBucket(sourceIP)
	if ipKey == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.pruneLocked(r.byIP, ipKey, now)) >= r.ipMax {
		return ErrRateLimited
	}
	return nil
}

// AccountBackoff returns a progressive delay (capped at 30s) based on recent
// failures for account without ever hard-locking a valid passkey login
// .
func (r *RateLimiter) AccountBackoff(account string) time.Duration {
	acctKey := strings.ToLower(strings.TrimSpace(account))
	if acctKey == "" {
		return 0
	}
	now := r.now().UTC()
	r.mu.Lock()
	n := len(r.pruneLocked(r.byAccount, acctKey, now))
	r.mu.Unlock()
	if n < r.accountMax {
		return 0
	}
	shift := n - r.accountMax
	if shift > 5 {
		shift = 5
	}
	d := time.Second << shift
	if d > 30*time.Second {
		return 30 * time.Second
	}
	return d
}

// Check returns ErrRateLimited if sourceIP exceeded its per-address cap.
// Per-account failures use AccountBackoff instead of hard lockout so attackers
// cannot lock out a known admin email from passkey sign-in.
func (r *RateLimiter) Check(account, sourceIP string) error {
	_ = account
	return r.CheckIP(sourceIP)
}

// RecordFailure records a failed authentication attempt against both account
// and sourceIP buckets.
func (r *RateLimiter) RecordFailure(account, sourceIP string) {
	now := r.now().UTC()
	acctKey := strings.ToLower(strings.TrimSpace(account))
	ipKey := normalizeIPBucket(sourceIP)

	r.mu.Lock()
	defer r.mu.Unlock()

	if acctKey != "" {
		r.appendLocked(r.byAccount, acctKey, now)
	}
	if ipKey != "" {
		r.appendLocked(r.byIP, ipKey, now)
	}
}

// ResetAccount clears failed attempts for account after a verified login.
func (r *RateLimiter) ResetAccount(account string) {
	acctKey := strings.ToLower(strings.TrimSpace(account))
	if acctKey == "" {
		return
	}
	r.mu.Lock()
	delete(r.byAccount, acctKey)
	r.mu.Unlock()
}

func (r *RateLimiter) appendLocked(m map[string][]time.Time, key string, now time.Time) {
	kept := r.pruneLocked(m, key, now)
	if _, exists := m[key]; !exists && len(m) >= maxAuthRateBuckets {
		r.evictOldestLocked(m, now)
	}
	m[key] = append(kept, now)
}

func (r *RateLimiter) pruneLocked(m map[string][]time.Time, key string, now time.Time) []time.Time {
	cutoff := now.Add(-r.window)
	list := m[key]
	kept := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(m, key)
		return nil
	}
	m[key] = kept
	return kept
}

func (r *RateLimiter) evictOldestLocked(m map[string][]time.Time, now time.Time) {
	cutoff := now.Add(-r.window)
	for k, list := range m {
		if len(list) == 0 || !list[len(list)-1].After(cutoff) {
			delete(m, k)
		}
	}
	if len(m) < maxAuthRateBuckets {
		return
	}
	var oldestK string
	var oldestT time.Time
	for k, list := range m {
		last := list[len(list)-1]
		if oldestK == "" || last.Before(oldestT) {
			oldestK = k
			oldestT = last
		}
	}
	if oldestK != "" {
		delete(m, oldestK)
	}
}

func normalizeIPBucket(remoteAddr string) string {
	raw := strings.TrimSpace(remoteAddr)
	if raw == "" {
		return ""
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}
