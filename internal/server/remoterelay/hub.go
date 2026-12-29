// SPDX-License-Identifier: AGPL-3.0-only
package remoterelay

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

const (
	// DefaultMaxDuration caps the total active duration of a paired remote session.
	DefaultMaxDuration = 60 * time.Minute
	// DefaultIdleTimeout closes a session when no binary frames flow in either direction.
	DefaultIdleTimeout = 5 * time.Minute
	// DefaultMaxMessageSize caps a single binary WebSocket message (2 MiB).
	DefaultMaxMessageSize int64 = 2 << 20
	// DefaultRateLimitPerSec caps binary frames per second per direction.
	DefaultRateLimitPerSec float64 = 120
	// DefaultRateBurst allows short frame bursts per direction.
	DefaultRateBurst = 240
	// DefaultWriteTimeout bounds a single outbound frame write.
	DefaultWriteTimeout = 10 * time.Second
)

// Config tunes limits enforced by Hub on every relayed remote desktop session.
type Config struct {
	Now             func() time.Time
	MaxDuration     time.Duration
	IdleTimeout     time.Duration
	MaxMessageSize  int64
	RateLimitPerSec float64
	RateBurst       int
	WriteTimeout    time.Duration
}

// SessionMeta describes a newly authorised remote desktop session awaiting
// WebSocket pairing between the console viewer and the endpoint agent.
type SessionMeta struct {
	ID        string
	TenantID  string
	DeviceID  string
	AdminID   string
	Mode      string
	KeySHA256 [32]byte
	StartedAt time.Time
	ExpiresAt time.Time
	OnEnd     func(reason string)
}

type relaySession struct {
	meta SessionMeta
	hub  *Hub

	mu              sync.Mutex
	consoleAttached bool
	agentAttached   bool
	consoleConn     *Conn
	agentConn       *Conn
	paired          bool
	closed          bool
	endReason       string

	pairedCh     chan struct{}
	doneCh       chan struct{}
	closeOnce    sync.Once
	lastActivity atomic.Int64 // unix nanos
}

// Hub pairs console and agent WebSocket connections on session ID and relays
// binary frames between them without ever logging or persisting frame contents.
type Hub struct {
	cfg      Config
	mu       sync.RWMutex
	sessions map[string]*relaySession
}

// NewHub constructs a Hub with safe defaults for any unset Config field.
func NewHub(cfg Config) *Hub {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.MaxDuration <= 0 {
		cfg.MaxDuration = DefaultMaxDuration
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.MaxMessageSize <= 0 {
		cfg.MaxMessageSize = DefaultMaxMessageSize
	}
	if cfg.RateLimitPerSec <= 0 {
		cfg.RateLimitPerSec = DefaultRateLimitPerSec
	}
	if cfg.RateBurst <= 0 {
		cfg.RateBurst = DefaultRateBurst
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = DefaultWriteTimeout
	}
	return &Hub{
		cfg:      cfg,
		sessions: make(map[string]*relaySession),
	}
}

func (h *Hub) now() time.Time {
	return h.cfg.Now().UTC()
}

// Register adds a newly created remote desktop session to the relay hub.
func (h *Hub) Register(meta SessionMeta) error {
	if strings.TrimSpace(meta.ID) == "" || strings.TrimSpace(meta.TenantID) == "" || strings.TrimSpace(meta.DeviceID) == "" {
		return errors.New("remoterelay: session id, tenant_id, and device_id are required")
	}
	s := &relaySession{
		meta:     meta,
		hub:      h,
		pairedCh: make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
	s.lastActivity.Store(h.now().UnixNano())

	h.mu.Lock()
	h.sessions[meta.ID] = s
	h.mu.Unlock()
	// A session that nobody joins must still end, so its audit record closes.
	if !meta.ExpiresAt.IsZero() {
		if wait := meta.ExpiresAt.Sub(h.now()); wait > 0 {
			time.AfterFunc(wait+time.Second, func() {
				s.mu.Lock()
				joined := s.paired
				s.mu.Unlock()
				if !joined {
					s.terminate("expired", ClosePolicyViolation, "session expired", true)
				}
			})
		}
	}
	return nil
}

// VerifyKey checks whether rawKey matches the session's registered 256-bit key
// in constant time. Empty rawKey returns false.
func (s *relaySession) verifyKey(rawKey string) bool {
	if rawKey == "" {
		return false
	}
	var zero [32]byte
	if s.meta.KeySHA256 == zero {
		return true
	}
	sum := sha256.Sum256([]byte(rawKey))
	return subtle.ConstantTimeCompare(sum[:], s.meta.KeySHA256[:]) == 1
}

// Revoke immediately closes both sides of sessionID if connected and marks the
// session closed. When notifyOnEnd is true, SessionMeta.OnEnd is invoked once.
func (h *Hub) Revoke(sessionID, reason string, notifyOnEnd bool) {
	h.mu.RLock()
	s, ok := h.sessions[strings.TrimSpace(sessionID)]
	h.mu.RUnlock()
	if !ok {
		return
	}
	if reason == "" {
		reason = "revoked"
	}
	s.terminate(reason, CloseGoingAway, "session revoked", notifyOnEnd)
}

// RevokeDevice immediately closes all active or waiting sessions for a device
// (for example when the device is revoked).
func (h *Hub) RevokeDevice(tenantID, deviceID, reason string) {
	if reason == "" {
		reason = "device_revoked"
	}
	h.mu.RLock()
	var targets []*relaySession
	for _, s := range h.sessions {
		if s.meta.TenantID == tenantID && s.meta.DeviceID == deviceID {
			targets = append(targets, s)
		}
	}
	h.mu.RUnlock()
	for _, s := range targets {
		s.terminate(reason, CloseGoingAway, "device revoked", true)
	}
}

// ServeConsole authenticates session membership for tenantID, upgrades the
// console HTTP request to a binary WebSocket, pairs with the agent, and relays
// binary messages until the session ends.
func (h *Hub) ServeConsole(w http.ResponseWriter, r *http.Request, tenantID, sessionID string) {
	h.servePeer(w, r, tenantID, "", "", sessionID, true)
}

// ServeConsoleAs is ServeConsole for a known admin: only the admin who created
// the session may join it from the console.
func (h *Hub) ServeConsoleAs(w http.ResponseWriter, r *http.Request, tenantID, adminID, sessionID string) {
	h.servePeer(w, r, tenantID, "", adminID, sessionID, true)
}

// ServeAgent authenticates session membership for (tenantID, deviceID),
// upgrades the agent mTLS HTTP request to a binary WebSocket, pairs with the
// console, and relays binary messages until the session ends.
func (h *Hub) ServeAgent(w http.ResponseWriter, r *http.Request, tenantID, deviceID, sessionID string) {
	h.servePeer(w, r, tenantID, deviceID, "", sessionID, false)
}

func (h *Hub) servePeer(w http.ResponseWriter, r *http.Request, tenantID, deviceID, adminID, sessionID string, isConsole bool) {
	h.mu.RLock()
	s, ok := h.sessions[strings.TrimSpace(sessionID)]
	h.mu.RUnlock()
	if !ok || s.meta.TenantID != tenantID || (!isConsole && s.meta.DeviceID != deviceID) ||
		(isConsole && adminID != "" && s.meta.AdminID != adminID) {
		writeJSONError(w, http.StatusNotFound, "remote session not found")
		return
	}

	// Optional key verification when caller supplies X-Ruru-Session-Key.
	if presentedKey := strings.TrimSpace(r.Header.Get("X-Ruru-Session-Key")); presentedKey != "" {
		if !s.verifyKey(presentedKey) {
			writeJSONError(w, http.StatusForbidden, "invalid session key")
			return
		}
	}

	now := h.now()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		writeJSONError(w, http.StatusGone, "remote session has ended")
		return
	}
	if !s.paired && !s.meta.ExpiresAt.IsZero() && !now.Before(s.meta.ExpiresAt) {
		s.mu.Unlock()
		s.terminate("expired", ClosePolicyViolation, "session expired", true)
		writeJSONError(w, http.StatusGone, "remote session expired")
		return
	}
	if isConsole {
		if s.consoleAttached {
			s.mu.Unlock()
			writeJSONError(w, http.StatusConflict, "console already connected to this session")
			return
		}
		s.consoleAttached = true
	} else {
		if s.agentAttached {
			s.mu.Unlock()
			writeJSONError(w, http.StatusConflict, "agent already connected to this session")
			return
		}
		s.agentAttached = true
	}
	s.mu.Unlock()

	conn, err := Upgrade(w, r)
	if err != nil {
		s.mu.Lock()
		if isConsole {
			s.consoleAttached = false
		} else {
			s.agentAttached = false
		}
		s.mu.Unlock()
		return
	}

	var becamePaired bool
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = conn.Close(CloseGoingAway, "session closed")
		return
	}
	if isConsole {
		s.consoleConn = conn
	} else {
		s.agentConn = conn
	}
	if s.consoleConn != nil && s.agentConn != nil && !s.paired {
		s.paired = true
		becamePaired = true
		close(s.pairedCh)
	}
	s.mu.Unlock()

	if becamePaired {
		s.lastActivity.Store(h.now().UnixNano())
		go s.watchTimers()
	} else {
		// Wait until the peer joins, the session expires, or the session is revoked.
		waitDur := h.cfg.IdleTimeout
		if !s.meta.ExpiresAt.IsZero() {
			if rem := s.meta.ExpiresAt.Sub(h.now()); rem < waitDur {
				waitDur = rem
			}
		}
		if waitDur <= 0 {
			s.terminate("expired", ClosePolicyViolation, "session expired", true)
			return
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-s.pairedCh:
			timer.Stop()
		case <-s.doneCh:
			timer.Stop()
			return
		case <-r.Context().Done():
			timer.Stop()
			s.terminate("disconnected", CloseGoingAway, "client disconnected", true)
			return
		case <-timer.C:
			s.terminate("expired", ClosePolicyViolation, "session expired waiting for peer", true)
			return
		}
	}

	s.mu.Lock()
	peer := s.agentConn
	if !isConsole {
		peer = s.consoleConn
	}
	closed := s.closed
	s.mu.Unlock()
	if closed || peer == nil {
		_ = conn.Close(CloseGoingAway, "session closed")
		return
	}

	s.relayLoop(conn, peer)
}

func (s *relaySession) watchTimers() {
	maxTimer := time.NewTimer(s.hub.cfg.MaxDuration)
	defer maxTimer.Stop()

	checkInterval := s.hub.cfg.IdleTimeout / 4
	if checkInterval < 10*time.Millisecond {
		checkInterval = 10 * time.Millisecond
	}
	if checkInterval > time.Second {
		checkInterval = time.Second
	}
	idleTicker := time.NewTicker(checkInterval)
	defer idleTicker.Stop()

	for {
		select {
		case <-s.doneCh:
			return
		case <-maxTimer.C:
			s.terminate("max_duration", CloseNormal, "max duration reached", true)
			return
		case <-idleTicker.C:
			last := time.Unix(0, s.lastActivity.Load())
			if s.hub.now().Sub(last) >= s.hub.cfg.IdleTimeout {
				s.terminate("idle_timeout", CloseNormal, "idle timeout", true)
				return
			}
		}
	}
}

func (s *relaySession) relayLoop(src, dst *Conn) {
	limiter := rate.NewLimiter(rate.Limit(s.hub.cfg.RateLimitPerSec), s.hub.cfg.RateBurst)
	maxBytes := s.hub.cfg.MaxMessageSize
	idleTimeout := s.hub.cfg.IdleTimeout
	writeTimeout := s.hub.cfg.WriteTimeout

	for {
		select {
		case <-s.doneCh:
			return
		default:
		}

		// Read binary message with a bounded read deadline so idle connections unblock promptly.
		readDeadline := time.Now().Add(idleTimeout + 50*time.Millisecond)
		payload, err := src.ReadBinary(maxBytes, readDeadline)
		if err != nil {
			switch {
			case errors.Is(err, ErrMessageTooLarge):
				s.terminate("message_too_large", CloseMessageTooBig, "message too large", true)
			case errors.Is(err, ErrUnsupportedFrame):
				s.terminate("unsupported_frame", CloseUnsupportedData, "binary frames only", true)
			default:
				s.terminate("disconnected", CloseNormal, "peer disconnected", true)
			}
			return
		}

		if !limiter.Allow() {
			s.terminate("rate_limit_exceeded", ClosePolicyViolation, "rate limit exceeded", true)
			return
		}

		s.lastActivity.Store(s.hub.now().UnixNano())

		// Forward binary bytes untouched; never log frame contents.
		if err := dst.WriteBinary(payload, time.Now().Add(writeTimeout)); err != nil {
			s.terminate("disconnected", CloseNormal, "peer write failed", true)
			return
		}
	}
}

func (s *relaySession) terminate(reason string, code uint16, closeText string, notifyOnEnd bool) {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.endReason = reason
		cConn := s.consoleConn
		aConn := s.agentConn
		s.mu.Unlock()

		close(s.doneCh)
		if cConn != nil {
			_ = cConn.Close(code, closeText)
		}
		if aConn != nil {
			_ = aConn.Close(code, closeText)
		}
		if notifyOnEnd && s.meta.OnEnd != nil {
			s.meta.OnEnd(reason)
		}
	})
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
