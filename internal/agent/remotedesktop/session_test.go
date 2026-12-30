// SPDX-License-Identifier: AGPL-3.0-only
package remotedesktop

import (
	"context"
	"crypto/sha256"
	"errors"
	"image"
	"image/color"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/remotews"
	"github.com/ruru-security/ruru/internal/server/remoterelay"
)

type fakeCapturer struct {
	mu    sync.Mutex
	calls int
}

func (f *fakeCapturer) Capture() (*image.RGBA, error) {
	f.mu.Lock()
	f.calls++
	n := f.calls
	f.mu.Unlock()
	img := image.NewRGBA(image.Rect(0, 0, 128, 64))
	c := color.RGBA{R: uint8((n * 37) % 255), G: 80, B: 120, A: 255}
	img.SetRGBA(10, 10, c)
	return img, nil
}

type fakeInput struct {
	mu     sync.Mutex
	moves  int
	clicks int
	keys   int
}

func (f *fakeInput) MouseMove(_, _, _, _ int) error {
	f.mu.Lock()
	f.moves++
	f.mu.Unlock()
	return nil
}

func (f *fakeInput) MouseButton(_ byte, _ bool, _, _, _, _ int) error {
	f.mu.Lock()
	f.clicks++
	f.mu.Unlock()
	return nil
}

func (f *fakeInput) MouseWheel(_, _ int16) error { return nil }

func (f *fakeInput) KeyEvent(_ uint16, _ bool) error {
	f.mu.Lock()
	f.keys++
	f.mu.Unlock()
	return nil
}

func (f *fakeInput) counts() (moves, clicks, keys int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.moves, f.clicks, f.keys
}

func TestRunSessionConsentIgnoresInputStreamsTilesCapsRatesAndStopsOnKillSwitch(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	const (
		tenantID   = "11111111-1111-4111-8111-111111111111"
		deviceID   = "22222222-2222-4222-8222-222222222222"
		sessionID  = "33333333-3333-4333-8333-333333333333"
		sessionKey = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789-"
	)

	hub := remoterelay.NewHub(remoterelay.Config{
		Now:         func() time.Time { return now },
		MaxDuration: 10 * time.Second,
		IdleTimeout: 5 * time.Second,
	})
	if err := hub.Register(remoterelay.SessionMeta{
		ID:        sessionID,
		TenantID:  tenantID,
		DeviceID:  deviceID,
		KeySHA256: sha256.Sum256([]byte(sessionKey)),
		StartedAt: now,
		ExpiresAt: now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /console/{sessionID}/ws", func(w http.ResponseWriter, r *http.Request) {
		hub.ServeConsole(w, r, tenantID, r.PathValue("sessionID"))
	})
	mux.HandleFunc("GET /agent/v1/remote-sessions/{sessionID}/ws", func(w http.ResponseWriter, r *http.Request) {
		hub.ServeAgent(w, r, tenantID, deviceID, r.PathValue("sessionID"))
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	capStub := &fakeCapturer{}
	inStub := &fakeInput{}
	mgr := NewManager(Config{
		Capturer:       capStub,
		Input:          inStub,
		ConsentTimeout: 5 * time.Second,
		MaxFPS:         10,
		InputRateLimit: 5,
		InputRateBurst: 3,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Console connects first.
	consoleConn, _, err := remotews.Dial(ctx, wsBase+"/console/"+sessionID+"/ws", nil, nil)
	if err != nil {
		t.Fatalf("Dial console: %v", err)
	}
	defer func() { _ = consoleConn.Close(remotews.CloseNormal, "") }()

	// Launch agent session in attended mode.
	var runErr atomic.Value
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := mgr.RunSession(ctx, SessionRequest{
			SessionID:      sessionID,
			SessionKey:     sessionKey,
			Mode:           "attended",
			TechnicianName: "Sam Support",
			ClientName:     "Acme Ltd",
			ServerBase:     ts.URL,
		}); err != nil {
			runErr.Store(err)
		}
	}()

	// Console should receive StatusAwaitingConsent.
	msg1, err := consoleConn.ReadBinary(64<<10, time.Now().Add(2*time.Second))
	if err != nil {
		t.Fatalf("ReadBinary awaiting consent: %v", err)
	}
	st1, err := DecodeSessionStatus(msg1)
	if err != nil || st1.Status != StatusAwaitingConsent {
		t.Fatalf("expected StatusAwaitingConsent, got %+v err=%v", st1, err)
	}

	// Send input while consent prompt is open -> must be ignored!
	_ = consoleConn.WriteBinary(EncodeKeyEvent(KeyEventMessage{VKCode: 0x41, Down: true}), time.Now().Add(time.Second))
	time.Sleep(80 * time.Millisecond)
	if _, _, keys := inStub.counts(); keys != 0 {
		t.Fatalf("input must be ignored while consent prompt is open, got %d key events", keys)
	}

	// User clicks Accept in tray.
	if _, ipcErr := mgr.AcceptRemoteConsent(sessionID); ipcErr != nil {
		t.Fatalf("AcceptRemoteConsent: %+v", ipcErr)
	}

	// Console receives StatusAccepted, then a binary Frame with tiles.
	msg2, err := consoleConn.ReadBinary(64<<10, time.Now().Add(2*time.Second))
	if err != nil {
		t.Fatalf("ReadBinary accepted: %v", err)
	}
	st2, err := DecodeSessionStatus(msg2)
	if err != nil || st2.Status != StatusAccepted {
		t.Fatalf("expected StatusAccepted, got %+v err=%v", st2, err)
	}

	frameRaw, err := consoleConn.ReadBinary(2<<20, time.Now().Add(2*time.Second))
	if err != nil {
		t.Fatalf("ReadBinary frame: %v", err)
	}
	frame, err := DecodeFrame(frameRaw)
	if err != nil || frame.Width != 128 || frame.Height != 64 || len(frame.Tiles) == 0 {
		t.Fatalf("unexpected frame: %+v err=%v", frame, err)
	}

	// Send a burst of 15 key events -> input rate cap (burst=3, 5/s) must cap how many are applied.
	for i := 0; i < 15; i++ {
		_ = consoleConn.WriteBinary(EncodeKeyEvent(KeyEventMessage{VKCode: 0x42, Down: true}), time.Now().Add(time.Second))
	}
	time.Sleep(100 * time.Millisecond)
	_, _, keysApplied := inStub.counts()
	if keysApplied == 0 || keysApplied > 5 {
		t.Fatalf("expected input rate cap to apply 1..5 keys out of 15 burst, got %d", keysApplied)
	}

	// Local user clicks red Disconnect now kill switch -> session ends cleanly.
	if _, ipcErr := mgr.DisconnectRemoteSession(); ipcErr != nil {
		t.Fatalf("DisconnectRemoteSession: %+v", ipcErr)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunSession did not exit after DisconnectRemoteSession")
	}
	if v := runErr.Load(); v != nil {
		t.Fatalf("RunSession returned unexpected error: %v", v)
	}
}

func TestRunSessionDeniedSendsStatusDeniedAndCloses(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	const (
		tenantID   = "11111111-1111-4111-8111-111111111111"
		deviceID   = "22222222-2222-4222-8222-222222222222"
		sessionID  = "44444444-4444-4444-8444-444444444444"
		sessionKey = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789-"
	)

	hub := remoterelay.NewHub(remoterelay.Config{Now: func() time.Time { return now }})
	_ = hub.Register(remoterelay.SessionMeta{
		ID: sessionID, TenantID: tenantID, DeviceID: deviceID,
		KeySHA256: sha256.Sum256([]byte(sessionKey)),
		StartedAt: now, ExpiresAt: now.Add(10 * time.Minute),
	})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /console/{sessionID}/ws", func(w http.ResponseWriter, r *http.Request) {
		hub.ServeConsole(w, r, tenantID, r.PathValue("sessionID"))
	})
	mux.HandleFunc("GET /agent/v1/remote-sessions/{sessionID}/ws", func(w http.ResponseWriter, r *http.Request) {
		hub.ServeAgent(w, r, tenantID, deviceID, r.PathValue("sessionID"))
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	mgr := NewManager(Config{Capturer: &fakeCapturer{}, Input: &fakeInput{}, ConsentTimeout: 5 * time.Second})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	consoleConn, _, err := remotews.Dial(ctx, wsBase+"/console/"+sessionID+"/ws", nil, nil)
	if err != nil {
		t.Fatalf("Dial console: %v", err)
	}
	defer func() { _ = consoleConn.Close(remotews.CloseNormal, "") }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = mgr.RunSession(ctx, SessionRequest{
			SessionID: sessionID, SessionKey: sessionKey, Mode: "attended",
			TechnicianName: "Alex", ClientName: "Northwind", ServerBase: ts.URL,
		})
	}()

	// Wait for awaiting consent status.
	msg1, err := consoleConn.ReadBinary(64<<10, time.Now().Add(2*time.Second))
	if err != nil {
		t.Fatalf("ReadBinary awaiting consent: %v", err)
	}
	if st, err := DecodeSessionStatus(msg1); err != nil || st.Status != StatusAwaitingConsent {
		t.Fatalf("expected StatusAwaitingConsent, got %+v err=%v", st, err)
	}

	// User denies consent.
	if _, ipcErr := mgr.DenyRemoteConsent(sessionID); ipcErr != nil {
		t.Fatalf("DenyRemoteConsent: %+v", ipcErr)
	}

	msg2, err := consoleConn.ReadBinary(64<<10, time.Now().Add(2*time.Second))
	if err != nil {
		t.Fatalf("ReadBinary denied: %v", err)
	}
	if st, err := DecodeSessionStatus(msg2); err != nil || st.Status != StatusDenied {
		t.Fatalf("expected StatusDenied, got %+v err=%v", st, err)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunSession did not exit after DenyRemoteConsent")
	}
}

type failingConnector struct {
	err error
}

func (f failingConnector) Connect(_ context.Context) (DesktopSession, error) {
	return nil, f.err
}

func TestRunSessionFailsClearlyWhenTrayAbsentOrNoUserLoggedIn(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		connErr    error
		wantStatus byte
	}{
		{name: "no_user_logged_in", connErr: ErrNoInteractiveUser, wantStatus: StatusNoUserSession},
		{name: "tray_absent", connErr: ErrTrayUnavailable, wantStatus: StatusTrayUnavailable},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			now := time.Now().UTC()
			const (
				tenantID   = "11111111-1111-4111-8111-111111111111"
				deviceID   = "22222222-2222-4222-8222-222222222222"
				sessionID  = "55555555-5555-4555-8555-555555555555"
				sessionKey = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789-"
			)

			hub := remoterelay.NewHub(remoterelay.Config{Now: func() time.Time { return now }})
			if err := hub.Register(remoterelay.SessionMeta{
				ID: sessionID, TenantID: tenantID, DeviceID: deviceID,
				KeySHA256: sha256.Sum256([]byte(sessionKey)),
				StartedAt: now, ExpiresAt: now.Add(10 * time.Minute),
			}); err != nil {
				t.Fatalf("Register: %v", err)
			}

			mux := http.NewServeMux()
			mux.HandleFunc("GET /console/{sessionID}/ws", func(w http.ResponseWriter, r *http.Request) {
				hub.ServeConsole(w, r, tenantID, r.PathValue("sessionID"))
			})
			mux.HandleFunc("GET /agent/v1/remote-sessions/{sessionID}/ws", func(w http.ResponseWriter, r *http.Request) {
				hub.ServeAgent(w, r, tenantID, deviceID, r.PathValue("sessionID"))
			})
			ts := httptest.NewServer(mux)
			defer ts.Close()
			wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

			mgr := NewManager(Config{
				Connector: failingConnector{err: tc.connErr},
			})

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			consoleConn, _, err := remotews.Dial(ctx, wsBase+"/console/"+sessionID+"/ws", nil, nil)
			if err != nil {
				t.Fatalf("Dial console: %v", err)
			}
			defer func() { _ = consoleConn.Close(remotews.CloseNormal, "") }()

			runErrCh := make(chan error, 1)
			go func() {
				runErrCh <- mgr.RunSession(ctx, SessionRequest{
					SessionID: sessionID, SessionKey: sessionKey, Mode: "unattended",
					TechnicianName: "Sam", ClientName: "Acme", ServerBase: ts.URL,
				})
			}()

			msg, err := consoleConn.ReadBinary(64<<10, time.Now().Add(2*time.Second))
			if err != nil {
				t.Fatalf("ReadBinary status: %v", err)
			}
			st, err := DecodeSessionStatus(msg)
			if err != nil || st.Status != tc.wantStatus {
				t.Fatalf("expected status %d, got %+v err=%v", tc.wantStatus, st, err)
			}

			select {
			case err := <-runErrCh:
				if !errors.Is(err, tc.connErr) {
					t.Fatalf("expected RunSession error %v, got %v", tc.connErr, err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("RunSession did not return after desktop connect failure")
			}
		})
	}
}

type trackedPipeConnector struct {
	capturer Capturer
	input    InputApplier
	trayDone chan struct{}
}

func (c *trackedPipeConnector) Connect(ctx context.Context) (DesktopSession, error) {
	srvEnd, trayEnd := net.Pipe()
	go func() {
		defer close(c.trayDone)
		defer func() { _ = trayEnd.Close() }()
		_ = ServeDesktopIPC(ctx, trayEnd, c.capturer, c.input)
	}()
	return NewPipeDesktopSession(srvEnd), nil
}

func TestRunSessionConsoleDisconnectClosesTrayIPC(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	const (
		tenantID   = "11111111-1111-4111-8111-111111111111"
		deviceID   = "22222222-2222-4222-8222-222222222222"
		sessionID  = "66666666-6666-4666-8666-666666666666"
		sessionKey = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789-"
	)

	hub := remoterelay.NewHub(remoterelay.Config{Now: func() time.Time { return now }})
	_ = hub.Register(remoterelay.SessionMeta{
		ID: sessionID, TenantID: tenantID, DeviceID: deviceID,
		KeySHA256: sha256.Sum256([]byte(sessionKey)),
		StartedAt: now, ExpiresAt: now.Add(10 * time.Minute),
	})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /console/{sessionID}/ws", func(w http.ResponseWriter, r *http.Request) {
		hub.ServeConsole(w, r, tenantID, r.PathValue("sessionID"))
	})
	mux.HandleFunc("GET /agent/v1/remote-sessions/{sessionID}/ws", func(w http.ResponseWriter, r *http.Request) {
		hub.ServeAgent(w, r, tenantID, deviceID, r.PathValue("sessionID"))
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	conn := &trackedPipeConnector{
		capturer: &fakeCapturer{},
		input:    &fakeInput{},
		trayDone: make(chan struct{}),
	}
	mgr := NewManager(Config{Connector: conn, MaxFPS: 10})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	consoleConn, _, err := remotews.Dial(ctx, wsBase+"/console/"+sessionID+"/ws", nil, nil)
	if err != nil {
		t.Fatalf("Dial console: %v", err)
	}

	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = mgr.RunSession(ctx, SessionRequest{
			SessionID: sessionID, SessionKey: sessionKey, Mode: "unattended",
			TechnicianName: "Sam", ClientName: "Acme", ServerBase: ts.URL,
		})
	}()

	// Expect StatusAccepted then initial keyframe.
	msg1, err := consoleConn.ReadBinary(64<<10, time.Now().Add(2*time.Second))
	if err != nil {
		t.Fatalf("ReadBinary accepted: %v", err)
	}
	if st, err := DecodeSessionStatus(msg1); err != nil || st.Status != StatusAccepted {
		t.Fatalf("expected StatusAccepted, got %+v err=%v", st, err)
	}
	if _, err := consoleConn.ReadBinary(2<<20, time.Now().Add(2*time.Second)); err != nil {
		t.Fatalf("ReadBinary frame: %v", err)
	}

	// Admin disconnects from the console side.
	_ = consoleConn.Close(remotews.CloseNormal, "ended by admin")

	select {
	case <-conn.trayDone:
	case <-time.After(2 * time.Second):
		t.Fatal("tray IPC worker did not close after console disconnected")
	}
	select {
	case <-runDone:
	case <-time.After(2 * time.Second):
		t.Fatal("RunSession did not exit after console disconnected")
	}
	if st := mgr.LocalIPCStatus(); st.ActiveSession != nil {
		t.Fatalf("expected active session cleared after console disconnect, got %+v", st.ActiveSession)
	}
}
