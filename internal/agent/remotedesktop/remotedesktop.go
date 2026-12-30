// SPDX-License-Identifier: AGPL-3.0-only

// Package remotedesktop implements Ruru's built-in endpoint remote desktop
// session manager: local tray consent and kill switch state, 64x64 JPEG tile
// diffing, Windows GDI screen capture, Windows SendInput injection, and
// outbound mTLS WebSocket transport to the Ruru server relay.
package remotedesktop

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/ruru-security/ruru/internal/ipc"
)

const (
	// DefaultConsentTimeout is how long attended mode waits for the local user to click Accept.
	DefaultConsentTimeout = 60 * time.Second
	// DefaultInputRateLimit caps incoming mouse/keyboard events per second.
	DefaultInputRateLimit float64 = 120
	// DefaultInputRateBurst allows short bursts of mouse/keyboard events.
	DefaultInputRateBurst = 240
)

// Config configures a Manager.
type Config struct {
	Now            func() time.Time
	OnDisconnect   func(sessionID string)
	Connector      DesktopConnector
	Capturer       Capturer
	Input          InputApplier
	ConsentTimeout time.Duration
	MaxFPS         int
	InputRateLimit float64
	InputRateBurst int
}

// Manager coordinates local tray consent, active session banner, the red
// Disconnect now kill switch, and the active remote desktop session runner.
type Manager struct {
	mu             sync.RWMutex
	nowFn          func() time.Time
	onDisconnect   func(sessionID string)
	connector      DesktopConnector
	consentTimeout time.Duration
	maxFPS         int
	inputRateLimit float64
	inputRateBurst int

	pendingConsent *ipc.RemoteConsentRequest
	consentCh      chan bool
	activeSession  *ipc.RemoteActiveSession
	activeCancel   context.CancelFunc
}

// NewManager creates a new remote desktop state manager.
func NewManager(cfg Config) *Manager {
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	connector := cfg.Connector
	if connector == nil {
		if cfg.Capturer != nil || cfg.Input != nil {
			connector = &inProcessPipeConnector{
				capturer: cfg.Capturer,
				input:    cfg.Input,
			}
		} else {
			connector = NewOSDesktopConnector()
		}
	}
	consentTimeout := cfg.ConsentTimeout
	if consentTimeout <= 0 {
		consentTimeout = DefaultConsentTimeout
	}
	maxFPS := cfg.MaxFPS
	if maxFPS <= 0 || maxFPS > MaxCaptureFPS {
		maxFPS = MaxCaptureFPS
	}
	inputRate := cfg.InputRateLimit
	if inputRate <= 0 {
		inputRate = DefaultInputRateLimit
	}
	inputBurst := cfg.InputRateBurst
	if inputBurst <= 0 {
		inputBurst = DefaultInputRateBurst
	}
	return &Manager{
		nowFn:          nowFn,
		onDisconnect:   cfg.OnDisconnect,
		connector:      connector,
		consentTimeout: consentTimeout,
		maxFPS:         maxFPS,
		inputRateLimit: inputRate,
		inputRateBurst: inputBurst,
	}
}

func (m *Manager) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn().UTC()
	}
	return time.Now().UTC()
}

// LocalIPCStatus returns the local remote desktop state for the tray over the
// local user IPC pipe.
func (m *Manager) LocalIPCStatus() *ipc.RemoteDesktopStatus {
	if m == nil {
		return &ipc.RemoteDesktopStatus{Configured: true}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := &ipc.RemoteDesktopStatus{
		Configured: true,
	}
	if m.pendingConsent != nil {
		cp := *m.pendingConsent
		st.PendingConsent = &cp
	}
	if m.activeSession != nil {
		cp := *m.activeSession
		st.ActiveSession = &cp
	}
	return st
}

// RequestConsent queues an attended session consent notice for the local tray
// and returns a channel that receives true (Accept) or false (Deny).
func (m *Manager) RequestConsent(sessionID, technicianName, clientName string) <-chan bool {
	ch := make(chan bool, 1)
	m.mu.Lock()
	m.pendingConsent = &ipc.RemoteConsentRequest{
		SessionID:      strings.TrimSpace(sessionID),
		TechnicianName: strings.TrimSpace(technicianName),
		ClientName:     strings.TrimSpace(clientName),
		RequestedAt:    m.now().Format(time.RFC3339),
	}
	m.consentCh = ch
	m.mu.Unlock()
	return ch
}

// SetActiveSession records an active remote session so the tray displays the
// active banner and Disconnect now kill switch.
func (m *Manager) SetActiveSession(sessionID, technicianName, clientName string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pendingConsent = nil
	m.activeSession = &ipc.RemoteActiveSession{
		SessionID:      strings.TrimSpace(sessionID),
		TechnicianName: strings.TrimSpace(technicianName),
		ClientName:     strings.TrimSpace(clientName),
		StartedAt:      m.now().Format(time.RFC3339),
	}
}

// ClearActiveSession clears the active session banner and pending consent for sessionID.
func (m *Manager) ClearActiveSession(sessionID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sid := strings.TrimSpace(sessionID)
	if m.activeSession != nil && (sid == "" || m.activeSession.SessionID == sid) {
		m.activeSession = nil
		m.activeCancel = nil
	}
	if m.pendingConsent != nil && (sid == "" || m.pendingConsent.SessionID == sid) {
		m.pendingConsent = nil
		m.consentCh = nil
	}
}

// AcceptRemoteConsent implements ipc.RemoteDesktopActions.
func (m *Manager) AcceptRemoteConsent(sessionID string) (ipc.RemoteActionAck, *ipc.Error) {
	m.mu.Lock()
	if m.pendingConsent == nil || m.pendingConsent.SessionID != strings.TrimSpace(sessionID) {
		m.mu.Unlock()
		return ipc.RemoteActionAck{}, &ipc.Error{Code: ipc.ErrNotFound, Message: "no matching remote session request is waiting"}
	}
	m.activeSession = &ipc.RemoteActiveSession{
		SessionID:      m.pendingConsent.SessionID,
		TechnicianName: m.pendingConsent.TechnicianName,
		ClientName:     m.pendingConsent.ClientName,
		StartedAt:      m.now().Format(time.RFC3339),
	}
	m.pendingConsent = nil
	ch := m.consentCh
	m.consentCh = nil
	m.mu.Unlock()

	if ch != nil {
		select {
		case ch <- true:
		default:
		}
	}
	return ipc.RemoteActionAck{OK: true, Message: "Remote session accepted."}, nil
}

// DenyRemoteConsent implements ipc.RemoteDesktopActions.
func (m *Manager) DenyRemoteConsent(sessionID string) (ipc.RemoteActionAck, *ipc.Error) {
	m.mu.Lock()
	if m.pendingConsent == nil || m.pendingConsent.SessionID != strings.TrimSpace(sessionID) {
		m.mu.Unlock()
		return ipc.RemoteActionAck{}, &ipc.Error{Code: ipc.ErrNotFound, Message: "no matching remote session request is waiting"}
	}
	deniedID := m.pendingConsent.SessionID
	m.pendingConsent = nil
	ch := m.consentCh
	m.consentCh = nil
	cb := m.onDisconnect
	m.mu.Unlock()

	if ch != nil {
		select {
		case ch <- false:
		default:
		}
	}
	if cb != nil {
		cb(deniedID)
	}
	return ipc.RemoteActionAck{OK: true, Message: "Remote session denied."}, nil
}

// DisconnectRemoteSession implements ipc.RemoteDesktopActions. It clears any
// pending consent or active session, cancels the live session runner, and
// invokes the local kill switch callback.
func (m *Manager) DisconnectRemoteSession() (ipc.RemoteActionAck, *ipc.Error) {
	m.mu.Lock()
	var activeID string
	if m.activeSession != nil {
		activeID = m.activeSession.SessionID
	} else if m.pendingConsent != nil {
		activeID = m.pendingConsent.SessionID
	}
	m.pendingConsent = nil
	m.activeSession = nil
	ch := m.consentCh
	m.consentCh = nil
	cancel := m.activeCancel
	m.activeCancel = nil
	cb := m.onDisconnect
	m.mu.Unlock()

	if ch != nil {
		select {
		case ch <- false:
		default:
		}
	}
	if cancel != nil {
		cancel()
	}
	if cb != nil {
		cb(activeID)
	}
	return ipc.RemoteActionAck{OK: true, Message: "Remote session disconnected."}, nil
}
