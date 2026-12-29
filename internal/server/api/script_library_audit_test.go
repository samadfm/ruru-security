// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestScriptLibraryAuditEvents verifies that script library create, update and
// delete write script.created, script.updated and script.deleted audit entries
// with the admin id, client id and script id. If any AppendAudit call is
// removed from the create, update or delete handler, this test fails because no
// matching audit row exists.
func TestScriptLibraryAuditEvents(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemStore()
	srv := &Server{deps: Dependencies{Store: store}}

	clientID := "11111111-2222-4333-8444-555555555555"
	if _, err := store.CreateClient(ctx, Client{ID: clientID, Name: "Audit Client"}); err != nil {
		t.Fatalf("create client: %v", err)
	}

	admin := &auth.Admin{
		ID:        "script-audit-admin-1",
		Email:     "audit-admin@ruru.local",
		Role:      auth.RoleMSPAdmin,
		TenantIDs: []string{clientID},
	}
	ctx = auth.WithPrincipal(ctx, &auth.Session{}, admin)

	serve := func(method, path string, body any, pathValues map[string]string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r = r.WithContext(ctx)
		for k, v := range pathValues {
			r.SetPathValue(k, v)
		}
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		switch method {
		case http.MethodPost:
			srv.handleCreateScriptLibrary(rec, r)
		case http.MethodPatch:
			srv.handleUpdateScriptLibrary(rec, r)
		case http.MethodDelete:
			srv.handleDeleteScriptLibrary(rec, r)
		}
		return rec
	}

	scriptID := ""
	// create writes script.created with admin id, client id and script id
	rec := serve(http.MethodPost, "/api/v1/script-library", map[string]any{
		"name":        "Deploy agent",
		"script_type": "powershell",
		"tenant_id":   clientID,
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create script = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("parse create response: %v", err)
	}
	scriptID = created.ID
	if scriptID == "" {
		t.Fatal("expected non-empty script id")
	}

	// update writes script.updated
	rec = serve(http.MethodPatch, "/api/v1/script-library/"+scriptID, map[string]any{
		"name": "Deploy agent v2",
	}, map[string]string{"scriptID": scriptID})
	if rec.Code != http.StatusOK {
		t.Fatalf("update script = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// delete writes script.deleted
	rec = serve(http.MethodDelete, "/api/v1/script-library/"+scriptID, nil, map[string]string{"scriptID": scriptID})
	if rec.Code != http.StatusOK {
		t.Fatalf("delete script = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	audits, err := store.ListAudit(context.Background(), AuditQuery{ClientID: clientID})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}

	want := []struct {
		action string
		target string
	}{
		{action: "script.created", target: scriptID},
		{action: "script.updated", target: scriptID},
		{action: "script.deleted", target: scriptID},
	}
	for _, w := range want {
		found := false
		for _, a := range audits {
			if a.Action == w.action && a.Target == w.target {
				if a.Actor != admin.ID {
					t.Fatalf("audit actor = %q for %s, want admin id %q", a.Actor, w.action, admin.ID)
				}
				if a.ClientID != clientID {
					t.Fatalf("audit client_id = %q for %s, want %q", a.ClientID, w.action, clientID)
				}
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("no %s audit entry found with target %q", w.action, w.target)
		}
	}
}
