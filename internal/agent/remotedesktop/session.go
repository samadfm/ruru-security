// SPDX-License-Identifier: AGPL-3.0-only
package remotedesktop

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/ruru-security/ruru/internal/remotews"
)

// SessionRequest describes a verified remote.session.start command received by the agent.
type SessionRequest struct {
	SessionID      string
	SessionKey     string
	Mode           string
	TechnicianName string
	ClientName     string
	ServerBase     string
	TLSConfig      *tls.Config
}

// RunSession connects outbound to the Ruru server relay over mTLS WebSocket,
// establishes a local ACL-restricted IPC session with the logged-in user's
// Ruru tray process (failing with a clear status message if no user is signed
// in or the tray is not running), enforces local tray consent for attended
// mode, streams changed 64x64 JPEG tiles at up to MaxFPS, and forwards
// validated, rate-capped input events until either side disconnects.
func (m *Manager) RunSession(ctx context.Context, req SessionRequest) error {
	sid := strings.TrimSpace(req.SessionID)
	key := strings.TrimSpace(req.SessionKey)
	if sid == "" || key == "" {
		return errors.New("remotedesktop: session_id and session_key are required")
	}
	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		mode = "attended"
	}
	if mode != "attended" && mode != "unattended" {
		return fmt.Errorf("remotedesktop: unsupported session mode %q", mode)
	}

	wsURL, err := buildAgentWSURL(req.ServerBase, sid)
	if err != nil {
		return err
	}

	sessCtx, cancel := context.WithCancel(ctx)
	m.mu.Lock()
	if m.activeCancel != nil {
		m.activeCancel()
	}
	m.activeCancel = cancel
	m.mu.Unlock()
	defer func() {
		cancel()
		m.ClearActiveSession(sid)
	}()

	headers := http.Header{}
	headers.Set("X-Ruru-Session-Key", key)

	conn, _, err := remotews.Dial(sessCtx, wsURL, headers, req.TLSConfig)
	if err != nil {
		return fmt.Errorf("remotedesktop: dial relay: %w", err)
	}
	defer func() {
		_ = conn.Close(remotews.CloseNormal, "session ended")
	}()

	// Connect to the user-session tray helper before entering the session loop.
	// If no user is logged in or the tray is not running, notify the console
	// with a clear status code rather than streaming a black screen.
	desk, err := m.connector.Connect(sessCtx)
	if err != nil {
		statusCode := StatusTrayUnavailable
		if errors.Is(err, ErrNoInteractiveUser) {
			statusCode = StatusNoUserSession
		}
		_ = conn.WriteBinary(EncodeSessionStatus(statusCode), time.Now().Add(2*time.Second))
		return err
	}
	defer func() {
		_ = desk.Close()
	}()

	var consentGranted atomic.Bool
	var sessionEnded atomic.Bool
	peerClosed := make(chan struct{})

	// Input reader goroutine: drops all input while consent is pending or after
	// session end, applies the service-side rate cap, validates the binary
	// protocol message, and forwards it to the user-session tray over IPC.
	go func() {
		defer close(peerClosed)
		limiter := rate.NewLimiter(rate.Limit(m.inputRateLimit), m.inputRateBurst)
		for {
			if sessionEnded.Load() || sessCtx.Err() != nil {
				return
			}
			data, err := conn.ReadBinary(64<<10, time.Now().Add(30*time.Second))
			if err != nil {
				if ne, ok := err.(interface{ Timeout() bool }); ok && ne.Timeout() {
					continue
				}
				return
			}
			// Ignore all input while the consent prompt is open or after session end.
			if !consentGranted.Load() || sessionEnded.Load() {
				continue
			}
			if !limiter.Allow() {
				continue
			}
			if _, err := DecodeInput(data); err != nil {
				continue
			}
			_ = desk.SendInput(sessCtx, data)
		}
	}()

	if mode == "attended" {
		_ = conn.WriteBinary(EncodeSessionStatus(StatusAwaitingConsent), time.Now().Add(5*time.Second))
		consentCh := m.RequestConsent(sid, req.TechnicianName, req.ClientName)
		timer := time.NewTimer(m.consentTimeout)
		var accepted bool
		select {
		case accepted = <-consentCh:
			timer.Stop()
		case <-timer.C:
			accepted = false
		case <-sessCtx.Done():
			timer.Stop()
			sessionEnded.Store(true)
			_ = conn.WriteBinary(EncodeSessionStatus(StatusEnded), time.Now().Add(2*time.Second))
			return nil
		case <-desk.Done():
			timer.Stop()
			sessionEnded.Store(true)
			_ = conn.WriteBinary(EncodeSessionStatus(StatusTrayUnavailable), time.Now().Add(2*time.Second))
			return ErrTrayUnavailable
		case <-peerClosed:
			timer.Stop()
			sessionEnded.Store(true)
			return nil
		}
		if !accepted {
			sessionEnded.Store(true)
			_ = conn.WriteBinary(EncodeSessionStatus(StatusDenied), time.Now().Add(2*time.Second))
			return nil
		}
	} else {
		m.SetActiveSession(sid, req.TechnicianName, req.ClientName)
	}

	consentGranted.Store(true)
	if err := conn.WriteBinary(EncodeSessionStatus(StatusAccepted), time.Now().Add(5*time.Second)); err != nil {
		sessionEnded.Store(true)
		return err
	}

	frameInterval := time.Second / time.Duration(m.maxFPS)
	ticker := time.NewTicker(frameInterval)
	defer ticker.Stop()

	sendFrame := func(forceKeyframe bool) error {
		raw, err := desk.RequestFrame(sessCtx, forceKeyframe)
		if err != nil {
			return err
		}
		if len(raw) < 7 || raw[0] != MsgTypeFrame {
			return ErrInvalidMessage
		}
		// Skip writing empty diffs (tile_count == 0) to the relay.
		tileCount := binary.BigEndian.Uint16(raw[5:7])
		if tileCount == 0 {
			return nil
		}
		return conn.WriteBinary(raw, time.Now().Add(10*time.Second))
	}

	// Send first keyframe immediately after consent/accept.
	if err := sendFrame(true); err != nil {
		sessionEnded.Store(true)
		if errors.Is(err, ErrTrayUnavailable) {
			_ = conn.WriteBinary(EncodeSessionStatus(StatusTrayUnavailable), time.Now().Add(2*time.Second))
		} else {
			_ = conn.WriteBinary(EncodeSessionStatus(StatusEnded), time.Now().Add(2*time.Second))
		}
		return err
	}

	for {
		select {
		case <-sessCtx.Done():
			sessionEnded.Store(true)
			_ = conn.WriteBinary(EncodeSessionStatus(StatusEnded), time.Now().Add(2*time.Second))
			return nil
		case <-peerClosed:
			sessionEnded.Store(true)
			return nil
		case <-desk.Done():
			sessionEnded.Store(true)
			_ = conn.WriteBinary(EncodeSessionStatus(StatusEnded), time.Now().Add(2*time.Second))
			return nil
		case <-ticker.C:
			if err := sendFrame(false); err != nil {
				sessionEnded.Store(true)
				if sessCtx.Err() != nil {
					_ = conn.WriteBinary(EncodeSessionStatus(StatusEnded), time.Now().Add(2*time.Second))
					return nil
				}
				if errors.Is(err, ErrTrayUnavailable) {
					_ = conn.WriteBinary(EncodeSessionStatus(StatusTrayUnavailable), time.Now().Add(2*time.Second))
				} else {
					_ = conn.WriteBinary(EncodeSessionStatus(StatusEnded), time.Now().Add(2*time.Second))
				}
				return err
			}
		}
	}
}

func buildAgentWSURL(serverBase, sessionID string) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(serverBase), "/")
	if base == "" {
		return "", errors.New("remotedesktop: server base URL is required")
	}
	switch {
	case strings.HasPrefix(base, "https://"):
		base = "wss://" + strings.TrimPrefix(base, "https://")
	case strings.HasPrefix(base, "http://"):
		base = "ws://" + strings.TrimPrefix(base, "http://")
	case strings.HasPrefix(base, "wss://"), strings.HasPrefix(base, "ws://"):
	default:
		return "", fmt.Errorf("remotedesktop: unsupported server scheme in %q", base)
	}
	return base + "/agent/v1/remote-sessions/" + sessionID + "/ws", nil
}
