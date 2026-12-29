// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestRemoteSessionStartWritesAuditEvent verifies that starting a remote
// session writes a remote.session.start audit entry whose Actor is the admin
// ID and whose Target is the device ID.
func TestRemoteSessionStartWritesAuditEvent(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	srv, mem, authSvc, _, rp := setupRemoteRelayTestEnv(t)
	owner, ownerKey, ownerToken, ownerCSRF := registerTestAdminWithPasskey(t, authSvc, rp, "owner-audit-start@example.com", auth.RoleOwner, nil, "")

	client, err := mem.CreateClient(ctx, Client{Name: "Acme Ltd"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	if _, err := mem.UpsertRemoteRelaySettings(ctx, RemoteRelaySettings{
		TenantID:       client.ID,
		RelayHost:      "relay.acme.nz:21116",
		RelayPublicKey: "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+=",
		UpdatedBy:      owner.ID,
	}); err != nil {
		t.Fatalf("UpsertRemoteRelaySettings: %v", err)
	}
	deviceID := "22222222-2222-4222-8222-222222222222"
	if err := mem.UpsertDevice(ctx, Device{ID: deviceID, TenantID: client.ID, Hostname: "REMOTE-PC", OSName: "Windows 11", Status: "active", RemoteDesktopID: "123456789"}); err != nil {
		t.Fatalf("UpsertDevice: %v", err)
	}

	proof := mintRemoteSessionStepUp(t, srv, rp, ownerKey, ownerToken, ownerCSRF, client.ID, deviceID, "attended")
	rec := doAuthedJSONReq(t, srv, rp, ownerToken, ownerCSRF, http.MethodPost, "/api/v1/clients/"+client.ID+"/remote/sessions", map[string]any{
		"device_id": deviceID,
		"mode":      "attended",
		"stepup":    proof,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("start session returned %d: %s", rec.Code, rec.Body.String())
	}

	var sessOut RemoteSession
	if err := json.Unmarshal(rec.Body.Bytes(), &sessOut); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	if sessOut.DeviceID != deviceID || sessOut.Mode != "attended" {
		t.Fatalf("unexpected session: %+v", sessOut)
	}

	audits, err := mem.ListAudit(ctx, AuditQuery{ClientID: client.ID})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	found := false
	for _, a := range audits {
		if a.Action == "remote.session.start" && a.Target == deviceID {
			if a.Actor != owner.ID {
				t.Fatalf("audit actor = %q, want admin id %q", a.Actor, owner.ID)
			}
			if a.ClientID != client.ID {
				t.Fatalf("audit client_id = %q, want %q", a.ClientID, client.ID)
			}
			if a.Details["device_id"] != deviceID {
				t.Fatalf("audit device_id = %q, want %q", a.Details["device_id"], deviceID)
			}
			if a.Details["mode"] != "attended" {
				t.Fatalf("audit mode = %q, want %q", a.Details["mode"], "attended")
			}
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no remote.session.start audit entry found after starting remote session")
	}
}

// TestRemoteSessionEndWritesAuditEvent verifies that ending a remote session
// writes a remote.session.end audit entry whose Actor is the admin ID and
// whose Target is the device ID.
func TestRemoteSessionEndWritesAuditEvent(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	srv, mem, authSvc, _, rp := setupRemoteRelayTestEnv(t)
	owner, ownerKey, ownerToken, ownerCSRF := registerTestAdminWithPasskey(t, authSvc, rp, "owner-audit-end@example.com", auth.RoleOwner, nil, "")

	client, err := mem.CreateClient(ctx, Client{Name: "Acme Ltd"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	if _, err := mem.UpsertRemoteRelaySettings(ctx, RemoteRelaySettings{
		TenantID:       client.ID,
		RelayHost:      "relay.acme.nz:21116",
		RelayPublicKey: "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+=",
		UpdatedBy:      owner.ID,
	}); err != nil {
		t.Fatalf("UpsertRemoteRelaySettings: %v", err)
	}
	deviceID := "33333333-3333-4333-8333-333333333333"
	if err := mem.UpsertDevice(ctx, Device{ID: deviceID, TenantID: client.ID, Hostname: "REMOTE-PC", OSName: "Windows 11", Status: "active", RemoteDesktopID: "987654321"}); err != nil {
		t.Fatalf("UpsertDevice: %v", err)
	}

	proof := mintRemoteSessionStepUp(t, srv, rp, ownerKey, ownerToken, ownerCSRF, client.ID, deviceID, "attended")
	startRec := doAuthedJSONReq(t, srv, rp, ownerToken, ownerCSRF, http.MethodPost, "/api/v1/clients/"+client.ID+"/remote/sessions", map[string]any{
		"device_id": deviceID,
		"mode":      "attended",
		"stepup":    proof,
	})
	if startRec.Code != http.StatusCreated {
		t.Fatalf("start session returned %d: %s", startRec.Code, startRec.Body.String())
	}
	var out RemoteSession
	if err := json.Unmarshal(startRec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	sessionID := out.ID

	rec := doAuthedJSONReq(t, srv, rp, ownerToken, ownerCSRF, http.MethodPost, "/api/v1/clients/"+client.ID+"/remote/sessions/"+sessionID+"/end", map[string]any{
		"end_reason": "support_complete",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("end session returned %d: %s", rec.Code, rec.Body.String())
	}

	var ended RemoteSession
	if err := json.Unmarshal(rec.Body.Bytes(), &ended); err != nil {
		t.Fatalf("decode ended session: %v", err)
	}
	if ended.EndedAt == nil || ended.EndReason != "support_complete" {
		t.Fatalf("expected ended_at and end_reason, got %+v", ended)
	}

	audits, err := mem.ListAudit(ctx, AuditQuery{ClientID: client.ID})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	foundEnd := false
	for _, a := range audits {
		if a.Action == "remote.session.end" && a.Target == deviceID {
			if a.Actor != owner.ID {
				t.Fatalf("audit actor = %q, want admin id %q", a.Actor, owner.ID)
			}
			if a.ClientID != client.ID {
				t.Fatalf("audit client_id = %q, want %q", a.ClientID, client.ID)
			}
			if a.Details["device_id"] != deviceID {
				t.Fatalf("audit device_id = %q, want %q", a.Details["device_id"], deviceID)
			}
			if a.Details["session_id"] != sessionID {
				t.Fatalf("audit session_id = %q, want %q", a.Details["session_id"], sessionID)
			}
			foundEnd = true
			break
		}
	}
	if !foundEnd {
		t.Fatal("no remote.session.end audit entry found after ending remote session")
	}
}

// TestRemoteSessionViewerCannotStart verifies that a RoleViewer cannot start
// a remote session: requireWriteRole rejects with 403 before any store access
// or audit write.
func TestRemoteSessionViewerCannotStart(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	client, err := store.CreateClient(ctx, Client{Name: "Viewer Remote Client", Country: "NZ", ContactEmail: "it@viewer.co.nz"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	srv := &Server{deps: Dependencies{Store: store}}

	viewer := &auth.Admin{
		ID:          "viewer-remote",
		Role:        auth.RoleViewer,
		TenantIDs:   []string{client.ID},
		TenantRoles: map[string]auth.Role{client.ID: auth.RoleViewer},
	}

	deviceID := "22222222-2222-4222-8222-222222222222"
	sessionID := "11111111-1111-4111-8111-111111111111"

	type route struct {
		path      string
		body      any
		sessionID string
		handle    func(s *Server, w http.ResponseWriter, r *http.Request)
	}

	routes := []route{
		{
			path:   "/api/v1/clients/" + client.ID + "/remote/sessions",
			body:   map[string]any{"device_id": deviceID, "mode": "attended"},
			handle: (*Server).handleCreateRemoteSession,
		},
		{
			path:      "/api/v1/clients/" + client.ID + "/remote/sessions/" + sessionID + "/end",
			body:      nil,
			sessionID: sessionID,
			handle:    (*Server).handleEndRemoteSession,
		},
	}

	for _, rt := range routes {
		t.Run(rt.path, func(t *testing.T) {
			t.Run("viewer gets 403", func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, rt.path, jsonBody(rt.body))
				req.SetPathValue("clientID", client.ID)
				if rt.sessionID != "" {
					req.SetPathValue("sessionID", rt.sessionID)
				}
				req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
				rec := httptest.NewRecorder()
				rt.handle(srv, rec, req)
				if !roleForbidden(rec) {
					t.Fatalf("viewer POST %s = %d, want 403 write permission required: %s", rt.path, rec.Code, rec.Body.String())
				}
			})
		})
	}
}
