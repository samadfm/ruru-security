// SPDX-License-Identifier: AGPL-3.0-only
package sync

import (
	"crypto/tls"
	"errors"
	"net/http"
	"sync"
	"time"
)

// Default per-certificate HTTP/2 stream and frame limits (T-056).
const (
	DefaultMaxStreamsPerCert  = 1
	DefaultMaxFramesPerMinute = 120
	DefaultMaxFrameBytes      = 64 << 10 // 64 KiB
	DefaultReadHeaderTimeout  = 10 * time.Second
	DefaultIdleTimeout        = 2 * time.Minute
	DefaultMaxHeaderBytes     = 16 << 10
	defaultRateWindow         = time.Minute
)

// Sentinel errors returned when an agent exceeds its per-certificate limits.
var (
	ErrStreamLimitExceeded = errors.New("sync: concurrent stream limit exceeded for agent certificate")
	ErrRateLimitExceeded   = errors.New("sync: frame rate limit exceeded for agent certificate")
	ErrFrameTooLarge       = errors.New("sync: frame exceeds maximum allowed byte size")
)

// AgentLimitsConfig sets strict per-certificate connection and frame limits.
type AgentLimitsConfig struct {
	MaxConcurrentStreamsPerCert int
	MaxFramesPerMinute          int
	MaxFrameBytes               int
	Now                         func() time.Time
}

type certUsage struct {
	activeStreams int
	windowStart   time.Time
	framesInWin   int
}

// StreamLimiter enforces per-certificate HTTP/2 concurrent stream limits and
// frame size/rate quotas so one misbehaving or compromised agent cannot starve
// the Server or other tenants.
type StreamLimiter struct {
	maxStreams int
	maxFrames  int
	maxBytes   int
	now        func() time.Time

	mu    sync.Mutex
	usage map[deviceKey]*certUsage
}

// NewStreamLimiter constructs a StreamLimiter with safe defaults.
func NewStreamLimiter(cfg AgentLimitsConfig) *StreamLimiter {
	if cfg.MaxConcurrentStreamsPerCert <= 0 {
		cfg.MaxConcurrentStreamsPerCert = DefaultMaxStreamsPerCert
	}
	if cfg.MaxFramesPerMinute <= 0 {
		cfg.MaxFramesPerMinute = DefaultMaxFramesPerMinute
	}
	if cfg.MaxFrameBytes <= 0 {
		cfg.MaxFrameBytes = DefaultMaxFrameBytes
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &StreamLimiter{
		maxStreams: cfg.MaxConcurrentStreamsPerCert,
		maxFrames:  cfg.MaxFramesPerMinute,
		maxBytes:   cfg.MaxFrameBytes,
		now:        cfg.Now,
		usage:      make(map[deviceKey]*certUsage),
	}
}

// AcquireStream reserves 1 active live-sync stream slot for id. Callers must
// invoke the returned release function when the stream closes.
func (l *StreamLimiter) AcquireStream(id DeviceIdentity) (func(), error) {
	if !IsValidUUID(id.TenantID) || !IsValidUUID(id.DeviceID) {
		return nil, ErrCertIdentityInvalid
	}
	key := deviceKey{tenantID: id.TenantID, deviceID: id.DeviceID}

	l.mu.Lock()
	u, ok := l.usage[key]
	if !ok {
		u = &certUsage{windowStart: l.now().UTC()}
		l.usage[key] = u
	}
	if u.activeStreams >= l.maxStreams {
		l.mu.Unlock()
		return nil, ErrStreamLimitExceeded
	}
	u.activeStreams++
	l.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if cur, exists := l.usage[key]; exists {
				if cur.activeStreams > 0 {
					cur.activeStreams--
				}
				if cur.activeStreams == 0 && l.now().UTC().Sub(cur.windowStart) >= defaultRateWindow {
					delete(l.usage, key)
				}
			}
		})
	}, nil
}

// AllowFrame verifies frameBytes <= MaxFrameBytes and enforces the per-cert
// frames-per-minute quota.
func (l *StreamLimiter) AllowFrame(id DeviceIdentity, frameBytes int) error {
	if !IsValidUUID(id.TenantID) || !IsValidUUID(id.DeviceID) {
		return ErrCertIdentityInvalid
	}
	if frameBytes < 0 || frameBytes > l.maxBytes {
		return ErrFrameTooLarge
	}

	key := deviceKey{tenantID: id.TenantID, deviceID: id.DeviceID}
	now := l.now().UTC()

	l.mu.Lock()
	defer l.mu.Unlock()
	u, ok := l.usage[key]
	if !ok {
		u = &certUsage{windowStart: now}
		l.usage[key] = u
	}
	if now.Sub(u.windowStart) >= defaultRateWindow {
		u.windowStart = now
		u.framesInWin = 0
	}
	if u.framesInWin >= l.maxFrames {
		return ErrRateLimitExceeded
	}
	u.framesInWin++
	return nil
}

// ActiveStreams returns the total active agent streams across all certificates.
func (l *StreamLimiter) ActiveStreams() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	total := 0
	for _, u := range l.usage {
		total += u.activeStreams
	}
	return total
}

// HardenAgentHTTPServer applies TLS 1.3 mTLS, ALPN HTTP/2, and strict HTTP/2
// framing/header/idle timeouts to an *http.Server serving the agent port (8443).
func HardenAgentHTTPServer(srv *http.Server, tlsCfg *tls.Config) {
	if srv == nil {
		return
	}
	srv.ReadHeaderTimeout = DefaultReadHeaderTimeout
	srv.IdleTimeout = DefaultIdleTimeout
	srv.MaxHeaderBytes = DefaultMaxHeaderBytes
	srv.HTTP2 = &http.HTTP2Config{
		MaxConcurrentStreams:         4,
		MaxReadFrameSize:             DefaultMaxFrameBytes,
		MaxDecoderHeaderTableSize:    4096,
		MaxEncoderHeaderTableSize:    4096,
		PingTimeout:                  15 * time.Second,
		SendPingTimeout:              60 * time.Second,
		WriteByteTimeout:             30 * time.Second,
		PermitProhibitedCipherSuites: false,
	}
	if tlsCfg != nil {
		cloned := tlsCfg.Clone()
		cloned.MinVersion = tls.VersionTLS13
		cloned.ClientAuth = tls.RequireAndVerifyClientCert
		cloned.NextProtos = []string{"h2"}
		srv.TLSConfig = cloned
	}
}
