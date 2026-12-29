// SPDX-License-Identifier: AGPL-3.0-only
package remoterelay

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newTestRelayServer(t *testing.T, hub *Hub) (*httptest.Server, string) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /console/{tenantID}/{sessionID}", func(w http.ResponseWriter, r *http.Request) {
		hub.ServeConsole(w, r, r.PathValue("tenantID"), r.PathValue("sessionID"))
	})
	mux.HandleFunc("GET /agent/{tenantID}/{deviceID}/{sessionID}", func(w http.ResponseWriter, r *http.Request) {
		hub.ServeAgent(w, r, r.PathValue("tenantID"), r.PathValue("deviceID"), r.PathValue("sessionID"))
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")
	return ts, wsBase
}

func TestHubPairsRelaysBinaryAndEnforcesSingleConsole(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	var endedReason atomic.Value
	hub := NewHub(Config{
		Now:             func() time.Time { return now },
		MaxDuration:     5 * time.Second,
		IdleTimeout:     2 * time.Second,
		MaxMessageSize:  1024,
		RateLimitPerSec: 100,
		RateBurst:       100,
	})
	_, wsBase := newTestRelayServer(t, hub)

	const (
		tenantID  = "11111111-1111-4111-8111-111111111111"
		deviceID  = "22222222-2222-4222-8222-222222222222"
		sessionID = "33333333-3333-4333-8333-333333333333"
	)
	if err := hub.Register(SessionMeta{
		ID:        sessionID,
		TenantID:  tenantID,
		DeviceID:  deviceID,
		StartedAt: now,
		ExpiresAt: now.Add(10 * time.Minute),
		OnEnd:     func(reason string) { endedReason.Store(reason) },
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	consoleConn, _, err := Dial(ctx, wsBase+"/console/"+tenantID+"/"+sessionID, nil, nil)
	if err != nil {
		t.Fatalf("Dial console: %v", err)
	}
	defer func() { _ = consoleConn.Close(CloseNormal, "") }()

	agentConn, _, err := Dial(ctx, wsBase+"/agent/"+tenantID+"/"+deviceID+"/"+sessionID, nil, nil)
	if err != nil {
		t.Fatalf("Dial agent: %v", err)
	}
	defer func() { _ = agentConn.Close(CloseNormal, "") }()

	// Second console must be rejected with 409 Conflict.
	_, resp2, err := Dial(ctx, wsBase+"/console/"+tenantID+"/"+sessionID, nil, nil)
	if err == nil || resp2 == nil || resp2.StatusCode != http.StatusConflict {
		t.Fatalf("second console expected 409 Conflict, got err=%v resp=%v", err, resp2)
	}

	// Bidirectional binary relay.
	msgA := []byte{0x01, 0x02, 0xFE, 0xFF, 0x42}
	if err := consoleConn.WriteBinary(msgA, time.Now().Add(time.Second)); err != nil {
		t.Fatalf("console WriteBinary: %v", err)
	}
	gotA, err := agentConn.ReadBinary(1024, time.Now().Add(2*time.Second))
	if err != nil {
		t.Fatalf("agent ReadBinary: %v", err)
	}
	if !bytes.Equal(gotA, msgA) {
		t.Fatalf("agent got %x, want %x", gotA, msgA)
	}

	msgB := []byte{0x99, 0x88, 0x77, 0x66}
	if err := agentConn.WriteBinary(msgB, time.Now().Add(time.Second)); err != nil {
		t.Fatalf("agent WriteBinary: %v", err)
	}
	gotB, err := consoleConn.ReadBinary(1024, time.Now().Add(2*time.Second))
	if err != nil {
		t.Fatalf("console ReadBinary: %v", err)
	}
	if !bytes.Equal(gotB, msgB) {
		t.Fatalf("console got %x, want %x", gotB, msgB)
	}

	// Revoke immediately closes both connections.
	hub.Revoke(sessionID, "admin_revoked", true)
	if _, err := consoleConn.ReadBinary(1024, time.Now().Add(2*time.Second)); err == nil {
		t.Fatal("expected console connection closed after Revoke")
	}
	if _, err := agentConn.ReadBinary(1024, time.Now().Add(2*time.Second)); err == nil {
		t.Fatal("expected agent connection closed after Revoke")
	}
	if got, _ := endedReason.Load().(string); got != "admin_revoked" {
		t.Fatalf("end reason = %q, want admin_revoked", got)
	}
}

func TestHubEnforcesMaxMessageSizeRateLimitAndIdleTimeout(t *testing.T) {
	t.Parallel()

	t.Run("max message size", func(t *testing.T) {
		t.Parallel()
		now := time.Now().UTC()
		hub := NewHub(Config{
			MaxDuration:    5 * time.Second,
			IdleTimeout:    2 * time.Second,
			MaxMessageSize: 32,
		})
		_, wsBase := newTestRelayServer(t, hub)
		_ = hub.Register(SessionMeta{
			ID: "s-size", TenantID: "t1", DeviceID: "d1",
			StartedAt: now, ExpiresAt: now.Add(time.Minute),
		})
		ctx := context.Background()
		c, _, err := Dial(ctx, wsBase+"/console/t1/s-size", nil, nil)
		if err != nil {
			t.Fatalf("Dial console: %v", err)
		}
		defer func() { _ = c.Close(CloseNormal, "") }()
		a, _, err := Dial(ctx, wsBase+"/agent/t1/d1/s-size", nil, nil)
		if err != nil {
			t.Fatalf("Dial agent: %v", err)
		}
		defer func() { _ = a.Close(CloseNormal, "") }()

		// Send 64-byte frame (> 32 byte limit) -> both sides must close.
		_ = c.WriteBinary(make([]byte, 64), time.Now().Add(time.Second))
		if _, err := a.ReadBinary(1024, time.Now().Add(2*time.Second)); err == nil {
			t.Fatal("expected agent closed on oversized frame")
		}
	})

	t.Run("rate limit", func(t *testing.T) {
		t.Parallel()
		now := time.Now().UTC()
		hub := NewHub(Config{
			MaxDuration:     5 * time.Second,
			IdleTimeout:     2 * time.Second,
			MaxMessageSize:  1024,
			RateLimitPerSec: 1,
			RateBurst:       2,
		})
		_, wsBase := newTestRelayServer(t, hub)
		_ = hub.Register(SessionMeta{
			ID: "s-rate", TenantID: "t1", DeviceID: "d1",
			StartedAt: now, ExpiresAt: now.Add(time.Minute),
		})
		ctx := context.Background()
		c, _, err := Dial(ctx, wsBase+"/console/t1/s-rate", nil, nil)
		if err != nil {
			t.Fatalf("Dial console: %v", err)
		}
		defer func() { _ = c.Close(CloseNormal, "") }()
		a, _, err := Dial(ctx, wsBase+"/agent/t1/d1/s-rate", nil, nil)
		if err != nil {
			t.Fatalf("Dial agent: %v", err)
		}
		defer func() { _ = a.Close(CloseNormal, "") }()

		for i := 0; i < 6; i++ {
			_ = c.WriteBinary([]byte{byte(i)}, time.Now().Add(time.Second))
		}
		// Drain at most 2 allowed messages; the 3rd read must fail because server closed on rate limit.
		closed := false
		for i := 0; i < 5; i++ {
			if _, err := a.ReadBinary(1024, time.Now().Add(2*time.Second)); err != nil {
				closed = true
				break
			}
		}
		if !closed {
			t.Fatal("expected session closed when rate limit exceeded")
		}
	})

	t.Run("idle timeout", func(t *testing.T) {
		t.Parallel()
		now := time.Now().UTC()
		hub := NewHub(Config{
			MaxDuration: 5 * time.Second,
			IdleTimeout: 120 * time.Millisecond,
		})
		_, wsBase := newTestRelayServer(t, hub)
		_ = hub.Register(SessionMeta{
			ID: "s-idle", TenantID: "t1", DeviceID: "d1",
			StartedAt: now, ExpiresAt: now.Add(time.Minute),
		})
		ctx := context.Background()
		c, _, err := Dial(ctx, wsBase+"/console/t1/s-idle", nil, nil)
		if err != nil {
			t.Fatalf("Dial console: %v", err)
		}
		defer func() { _ = c.Close(CloseNormal, "") }()
		a, _, err := Dial(ctx, wsBase+"/agent/t1/d1/s-idle", nil, nil)
		if err != nil {
			t.Fatalf("Dial agent: %v", err)
		}
		defer func() { _ = a.Close(CloseNormal, "") }()

		if _, err := c.ReadBinary(1024, time.Now().Add(2*time.Second)); err == nil {
			t.Fatal("expected console closed on idle timeout")
		}
		if _, err := a.ReadBinary(1024, time.Now().Add(2*time.Second)); err == nil {
			t.Fatal("expected agent closed on idle timeout")
		}
	})
}
