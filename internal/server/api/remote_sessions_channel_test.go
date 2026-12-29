// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/remoterelay"
)

func TestRemoteSessionChannelCreationSecurityLimitsAndAudit(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	mem := &remoteSessionTestStore{MemStore: NewMemStore()}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{
		RP:    rp,
		Store: authStore,
		Now:   nowFn,
	})
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}

	relayHub := remoterelay.NewHub(remoterelay.Config{
		Now:             nowFn,
		MaxDuration:     250 * time.Millisecond,
		IdleTimeout:     2 * time.Second,
		MaxMessageSize:  4096,
		RateLimitPerSec: 100,
		RateBurst:       100,
	})

	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           mem,
		Auth:            authSvc,
		Now:             nowFn,
		RemoteRelay:     relayHub,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Mount both console API and a test agent WS route backed by the same Hub.
	combinedMux := http.NewServeMux()
	combinedMux.Handle("/api/", srv.Handler())
	combinedMux.HandleFunc("GET /agent/v1/remote-sessions/{sessionID}/ws", func(w http.ResponseWriter, r *http.Request) {
		relayHub.ServeAgent(w, r, r.Header.Get("X-Test-Tenant"), r.Header.Get("X-Test-Device"), r.PathValue("sessionID"))
	})
	ts := httptest.NewServer(combinedMux)
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	owner, ownerKey, ownerCookie, ownerCSRF := registerTestAdminWithPasskey(t, authSvc, rp, "owner-ch@ruru.local", auth.RoleOwner, nil, "")

	clientA, err := mem.CreateClient(ctx, Client{Name: "Company A"})
	if err != nil {
		t.Fatalf("CreateClient A: %v", err)
	}
	clientB, err := mem.CreateClient(ctx, Client{Name: "Company B"})
	if err != nil {
		t.Fatalf("CreateClient B: %v", err)
	}

	devA := "22222222-2222-4222-8222-222222222201"
	devB := "22222222-2222-4222-8222-222222222202"
	if err := mem.UpsertDevice(ctx, Device{ID: devA, TenantID: clientA.ID, Hostname: "PC-A", OSName: "Windows 11", Status: "active", Online: true}); err != nil {
		t.Fatalf("UpsertDevice A: %v", err)
	}
	if err := mem.UpsertDevice(ctx, Device{ID: devB, TenantID: clientB.ID, Hostname: "PC-B", OSName: "Windows 11", Status: "active", Online: true}); err != nil {
		t.Fatalf("UpsertDevice B: %v", err)
	}

	_, adminAKey, adminACookie, adminACSRF := registerTestAdminWithPasskey(t, authSvc, rp, "admin-a@ruru.local", auth.RoleClientAdmin, []string{clientA.ID}, owner.ID)
	_, _, viewerCookie, viewerCSRF := registerTestAdminWithPasskey(t, authSvc, rp, "viewer-a@ruru.local", auth.RoleMSPReadOnly, nil, owner.ID)

	wsHeaders := func(cookie string) http.Header {
		h := http.Header{}
		h.Set("Cookie", auth.BuildSessionCookie(cookie).String())
		h.Set("Origin", rp.Origin)
		return h
	}

	// 1. Wrong role (read-only viewer) gets 403 on POST /remote-sessions.
	rec := doAuthedJSONReq(t, srv, rp, viewerCookie, viewerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/remote-sessions", map[string]any{
		"device_id": devA,
		"mode":      "attended",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST remote-sessions: got %d, want 403 (%s)", rec.Code, rec.Body.String())
	}

	// 2. Unattended mode rejected when company policy does not allow it.
	unattProof := mintRemoteSessionStepUp(t, srv, rp, ownerKey, ownerCookie, ownerCSRF, clientA.ID, devA, "unattended")
	rec = doAuthedJSONReq(t, srv, rp, ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/remote-sessions", map[string]any{
		"device_id": devA,
		"mode":      "unattended",
		"stepup":    unattProof,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unattended without policy: got %d, want 403 (%s)", rec.Code, rec.Body.String())
	}

	// 3. Cross-Company access fails: Company A admin cannot create a session in Company B.
	rec = doAuthedJSONReq(t, srv, rp, adminACookie, adminACSRF, http.MethodPost, "/api/v1/clients/"+clientB.ID+"/remote-sessions", map[string]any{
		"device_id": devB,
		"mode":      "attended",
	})
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Fatalf("cross-company POST remote-sessions: got %d, want 403 or 404 (%s)", rec.Code, rec.Body.String())
	}

	// 4. Create valid attended session in Company A: returns random 256-bit key and 10-minute expiry.
	proofA := mintRemoteSessionStepUp(t, srv, rp, adminAKey, adminACookie, adminACSRF, clientA.ID, devA, "attended")
	rec = doAuthedJSONReq(t, srv, rp, adminACookie, adminACSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/remote-sessions", map[string]any{
		"device_id": devA,
		"mode":      "attended",
		"stepup":    proofA,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create session A: got %d (%s)", rec.Code, rec.Body.String())
	}
	var sessA RemoteSession
	if err := json.Unmarshal(rec.Body.Bytes(), &sessA); err != nil {
		t.Fatalf("decode session A: %v", err)
	}
	rawKey, err := base64.RawURLEncoding.DecodeString(sessA.SessionKey)
	if err != nil || len(rawKey) != 32 {
		t.Fatalf("session_key must decode to 32 bytes (256-bit), got len=%d err=%v", len(rawKey), err)
	}
	if sessA.ExpiresAt == nil || sessA.ExpiresAt.Sub(sessA.StartedAt) != 10*time.Minute {
		t.Fatalf("expected 10-minute expiry, got started=%v expires=%v", sessA.StartedAt, sessA.ExpiresAt)
	}

	// 5. Wrong role (viewer) gets 403 on console WS endpoint.
	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()
	_, respViewerWS, err := remoterelay.Dial(dialCtx, wsBase+"/api/v1/clients/"+clientA.ID+"/remote-sessions/"+sessA.ID+"/ws", wsHeaders(viewerCookie), nil)
	if err == nil || respViewerWS == nil || respViewerWS.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer console WS expected 403, got err=%v resp=%v", err, respViewerWS)
	}

	// 6. Cross-Company access fails on console WS and agent WS.
	_, respCrossWS, err := remoterelay.Dial(dialCtx, wsBase+"/api/v1/clients/"+clientB.ID+"/remote-sessions/"+sessA.ID+"/ws", wsHeaders(ownerCookie), nil)
	if err == nil || respCrossWS == nil || respCrossWS.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-company console WS expected 404, got err=%v resp=%v", err, respCrossWS)
	}
	crossAgentHdr := http.Header{}
	crossAgentHdr.Set("X-Test-Tenant", clientB.ID)
	crossAgentHdr.Set("X-Test-Device", devB)
	_, respCrossAgent, err := remoterelay.Dial(dialCtx, wsBase+"/agent/v1/remote-sessions/"+sessA.ID+"/ws", crossAgentHdr, nil)
	if err == nil || respCrossAgent == nil || respCrossAgent.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-company agent WS expected 404, got err=%v resp=%v", err, respCrossAgent)
	}

	// 7. Pair console and agent, verify binary relay, reject second console (409), and close at max duration.
	consoleWS, _, err := remoterelay.Dial(dialCtx, wsBase+"/api/v1/clients/"+clientA.ID+"/remote-sessions/"+sessA.ID+"/ws", wsHeaders(adminACookie), nil)
	if err != nil {
		t.Fatalf("Dial console WS: %v", err)
	}
	defer func() { _ = consoleWS.Close(remoterelay.CloseNormal, "") }()

	agentHdr := http.Header{}
	agentHdr.Set("X-Test-Tenant", clientA.ID)
	agentHdr.Set("X-Test-Device", devA)
	agentWS, _, err := remoterelay.Dial(dialCtx, wsBase+"/agent/v1/remote-sessions/"+sessA.ID+"/ws", agentHdr, nil)
	if err != nil {
		t.Fatalf("Dial agent WS: %v", err)
	}
	defer func() { _ = agentWS.Close(remoterelay.CloseNormal, "") }()

	// A different admin of the same Company cannot join a session they did not start.
	_, respOtherAdmin, err := remoterelay.Dial(dialCtx, wsBase+"/api/v1/clients/"+clientA.ID+"/remote-sessions/"+sessA.ID+"/ws", wsHeaders(ownerCookie), nil)
	if err == nil || respOtherAdmin == nil || respOtherAdmin.StatusCode != http.StatusNotFound {
		t.Fatalf("other admin console expected 404, got err=%v resp=%v", err, respOtherAdmin)
	}

	// Second console of the same admin cannot join a paired session.
	_, respSecondConsole, err := remoterelay.Dial(dialCtx, wsBase+"/api/v1/clients/"+clientA.ID+"/remote-sessions/"+sessA.ID+"/ws", wsHeaders(adminACookie), nil)
	if err == nil || respSecondConsole == nil || respSecondConsole.StatusCode != http.StatusConflict {
		t.Fatalf("second console expected 409 Conflict, got err=%v resp=%v", err, respSecondConsole)
	}

	// Relay a binary frame before max duration fires.
	frame := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	if err := consoleWS.WriteBinary(frame, time.Now().Add(time.Second)); err != nil {
		t.Fatalf("console WriteBinary: %v", err)
	}
	gotFrame, err := agentWS.ReadBinary(4096, time.Now().Add(time.Second))
	if err != nil || !bytes.Equal(gotFrame, frame) {
		t.Fatalf("agent ReadBinary: got %x err=%v", gotFrame, err)
	}

	// Session must close at max duration (250ms).
	if _, err := consoleWS.ReadBinary(4096, time.Now().Add(2*time.Second)); err == nil {
		t.Fatal("expected console WS to close at max duration")
	}
	if _, err := agentWS.ReadBinary(4096, time.Now().Add(2*time.Second)); err == nil {
		t.Fatal("expected agent WS to close at max duration")
	}

	// Audit rows written on start and end (give OnEnd goroutine a brief moment).
	var foundStart, foundEnd bool
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		audits, err := mem.ListAudit(ctx, AuditQuery{ClientID: clientA.ID})
		if err != nil {
			t.Fatalf("ListAudit: %v", err)
		}
		for _, a := range audits {
			if a.Action == "remote.session.start" && a.Details["session_id"] == sessA.ID {
				foundStart = true
			}
			if a.Action == "remote.session.end" && a.Details["session_id"] == sessA.ID && a.Details["end_reason"] == "max_duration" {
				foundEnd = true
			}
		}
		if foundStart && foundEnd {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !foundStart {
		t.Fatal("missing remote.session.start audit row")
	}
	if !foundEnd {
		t.Fatal("missing remote.session.end audit row after max_duration close")
	}

	// 8. Expired session rejected: create a session, advance clock 10 minutes, verify WS rejected with 410 Gone.
	proofExp := mintRemoteSessionStepUp(t, srv, rp, adminAKey, adminACookie, adminACSRF, clientA.ID, devA, "attended")
	rec = doAuthedJSONReq(t, srv, rp, adminACookie, adminACSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/remote-sessions", map[string]any{
		"device_id": devA,
		"mode":      "attended",
		"stepup":    proofExp,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create expired test session: got %d (%s)", rec.Code, rec.Body.String())
	}
	var sessExp RemoteSession
	if err := json.Unmarshal(rec.Body.Bytes(), &sessExp); err != nil {
		t.Fatalf("decode expired session: %v", err)
	}

	advanceClock(10*time.Minute + time.Second)

	_, respExp, err := remoterelay.Dial(dialCtx, wsBase+"/api/v1/clients/"+clientA.ID+"/remote-sessions/"+sessExp.ID+"/ws", wsHeaders(adminACookie), nil)
	if err == nil || respExp == nil || respExp.StatusCode != http.StatusGone {
		t.Fatalf("expired session console WS expected 410 Gone, got err=%v resp=%v", err, respExp)
	}
}
