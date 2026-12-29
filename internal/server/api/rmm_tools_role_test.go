// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/enroll"
)

// TestRMMToolsRoleChecks verifies the role gate on the six RMM remote tool
// routes: processes list/kill, services list/restart, eventlog read, files
// browse. A viewer and a read-only MSP admin must be rejected with 403 on every
// route, while a client_admin and a technician scoped to the client must pass
// the role check (the request may still fail later, for example missing step-up,
// but must not be rejected for role).
func TestRMMToolsRoleChecks(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "rmm-client-a", Name: "Client A"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	devA := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	devB := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	for _, d := range []string{devA, devB} {
		if err := store.CreateDevice(ctx, enroll.NewDevice{
			TenantID: clientA.ID, DeviceID: d, Status: "approved", Hostname: "host-" + d[:4],
		}); err != nil {
			t.Fatalf("create device %s: %v", d, err)
		}
	}

	srv := &Server{deps: Dependencies{Store: store}}

	viewer := &auth.Admin{ID: "viewer", Role: auth.RoleViewer, TenantIDs: []string{clientA.ID}}
	mspReadOnly := &auth.Admin{ID: "msp-readonly", Role: auth.RoleMSPReadOnly, TenantIDs: []string{clientA.ID}}
	clientAdmin := &auth.Admin{
		ID:        "client-admin",
		Role:      auth.RoleClientAdmin,
		TenantIDs: []string{clientA.ID},
		TenantRoles: map[string]auth.Role{
			clientA.ID: auth.RoleClientAdmin,
		},
	}
	technician := &auth.Admin{
		ID:        "technician",
		Role:      auth.RoleTechnician,
		TenantIDs: []string{clientA.ID},
		TenantRoles: map[string]auth.Role{
			clientA.ID: auth.RoleClientAdmin,
		},
	}

	targets := []string{devA, devB}

	type route struct {
		path   string
		body   any
		handle func(s *Server, w http.ResponseWriter, r *http.Request)
	}

	routes := []route{
		{
			path:   fmt.Sprintf("/api/v1/clients/%s/rmm/processes/list", clientA.ID),
			body:   rmmProcessListRequest{Targets: targets},
			handle: (*Server).handleListProcesses,
		},
		{
			path:   fmt.Sprintf("/api/v1/clients/%s/rmm/processes/kill", clientA.ID),
			body:   rmmProcessKillRequest{Targets: targets, ProcessName: "notepad.exe"},
			handle: (*Server).handleKillProcess,
		},
		{
			path:   fmt.Sprintf("/api/v1/clients/%s/rmm/services/list", clientA.ID),
			body:   rmmServiceListRequest{Targets: targets},
			handle: (*Server).handleListServices,
		},
		{
			path:   fmt.Sprintf("/api/v1/clients/%s/rmm/services/restart", clientA.ID),
			body:   rmmServiceRestartRequest{Targets: targets, ServiceName: "spooler"},
			handle: (*Server).handleRestartService,
		},
		{
			path:   fmt.Sprintf("/api/v1/clients/%s/rmm/eventlog/read", clientA.ID),
			body:   rmmEventLogReadRequest{Targets: targets, LogName: "System", MaxEntries: 10},
			handle: (*Server).handleReadEventLog,
		},
		{
			path:   fmt.Sprintf("/api/v1/clients/%s/rmm/files/browse", clientA.ID),
			body:   rmmFileBrowseRequest{Targets: targets, Path: `C:\`},
			handle: (*Server).handleBrowseFiles,
		},
	}

	blocked := []struct {
		label string
		adm   *auth.Admin
	}{
		{"viewer", viewer},
		{"read-only MSP admin", mspReadOnly},
	}
	passing := []*auth.Admin{clientAdmin, technician}

	for _, rt := range routes {
		t.Run(rt.path, func(t *testing.T) {
			// Blocked roles must receive 403 from the role check before anything else.
			for _, b := range blocked {
				req := httptest.NewRequest(http.MethodPost, rt.path, jsonBody(rt.body))
				req.SetPathValue("clientID", clientA.ID)
				req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, b.adm))
				rec := httptest.NewRecorder()
				rt.handle(srv, rec, req)
				if rec.Code != http.StatusForbidden {
					t.Fatalf("%s: %s returned %d, want 403: %s", b.label, rt.path, rec.Code, rec.Body.String())
				}
			}
			// Passing roles must not be rejected for role. Read-only tools create
			// the command; destructive tools require step-up (403 step_up, which
			// is not a role rejection).
			for _, adm := range passing {
				req := httptest.NewRequest(http.MethodPost, rt.path, jsonBody(rt.body))
				req.SetPathValue("clientID", clientA.ID)
				req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, adm))
				rec := httptest.NewRecorder()
				rt.handle(srv, rec, req)
				if roleForbidden(rec) {
					t.Fatalf("%s: %s rejected for role (%d): %s", adm.ID, rt.path, rec.Code, rec.Body.String())
				}
			}
		})
	}
}

func jsonBody(v any) *bytes.Buffer {
	buf := &bytes.Buffer{}
	_ = json.NewEncoder(buf).Encode(v)
	return buf
}

// roleForbidden reports whether rec is a 403 whose error is the write-role
// rejection from requireWriteRole, as distinct from a later step-up rejection.
func roleForbidden(rec *httptest.ResponseRecorder) bool {
	if rec.Code != http.StatusForbidden {
		return false
	}
	var m map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		return false
	}
	return strings.Contains(m["error"], "write permission required")
}
