// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestDevicesViewerList200Delete403 verifies that a viewer (read-only role)
// gets HTTP 200 on the device list route and HTTP 403 on the device delete
// (revoke) route.
//
// The list route (handleListDevices) is read-only and scoped by the withClient
// guard, so a viewer on the client receives its devices with 200. The delete
// route (handleRevokeDevice) is gated by requireWriteRole before any store
// access, so a viewer is rejected with 403 even though it belongs to the
// client. The test fails if the viewer gate is removed from the delete handler
// or if the list route stops returning the viewer's own devices.
func TestDevicesViewerList200Delete403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "device-list-viewer-client", Name: "Viewer Client"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	viewer := &auth.Admin{
		ID:          "viewer",
		Role:        auth.RoleViewer,
		TenantIDs:   []string{clientA.ID},
		TenantRoles: map[string]auth.Role{clientA.ID: auth.RoleViewer},
	}
	srv := &Server{deps: Dependencies{Store: store}}

	deviceID := "device-list-viewer-1"
	if err := store.UpsertDevice(ctx, Device{ID: deviceID, TenantID: clientA.ID, Hostname: "VIEWER-PC-01", OSName: "Windows 11", Status: "active"}); err != nil {
		t.Fatalf("upsert device: %v", err)
	}

	type route struct {
		method string
		path   string
		body   any
		handle func(s *Server, w http.ResponseWriter, r *http.Request)
		want   int
	}

	routes := []route{
		{
			method: http.MethodGet,
			path:   fmt.Sprintf("/api/v1/clients/%s/devices", clientA.ID),
			handle: (*Server).handleListDevices,
			want:   http.StatusOK,
		},
		{
			method: http.MethodPost,
			path:   fmt.Sprintf("/api/v1/clients/%s/devices/%s/revoke", clientA.ID, deviceID),
			body:   map[string]any{},
			handle: (*Server).handleRevokeDevice,
			want:   http.StatusForbidden,
		},
	}

	for _, rt := range routes {
		t.Run(rt.path, func(t *testing.T) {
			req := httptest.NewRequest(rt.method, rt.path, jsonBody(rt.body))
			req.SetPathValue("clientID", clientA.ID)
			if rt.method == http.MethodPost {
				req.SetPathValue("deviceID", deviceID)
			}
			req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
			rec := httptest.NewRecorder()
			rt.handle(srv, rec, req)
			if rec.Code != rt.want {
				t.Fatalf("viewer: %s %s returned %d, want %d: %s", rt.method, rt.path, rec.Code, rt.want, rec.Body.String())
			}
			if rt.want == http.StatusForbidden {
				var m map[string]string
				if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
					t.Fatalf("viewer: %s %s body not valid JSON: %v", rt.method, rt.path, err)
				}
				if m["error"] != "write permission required for this Client" {
					t.Fatalf("viewer: %s %s error = %q, want %q", rt.method, rt.path, m["error"], "write permission required for this Client")
				}
			} else {
				var body struct {
					Devices []struct {
						ID string `json:"id"`
					} `json:"devices"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatalf("viewer: %s %s body not valid JSON: %v", rt.method, rt.path, err)
				}
				found := false
				for _, d := range body.Devices {
					if d.ID == deviceID {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("viewer: %s %s devices = %v, want device %q present", rt.method, rt.path, body.Devices, deviceID)
				}
			}
		})
	}
}
