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

// TestSiteAuditEvents verifies that site create, update and delete write
// site.created, site.updated and site.deleted audit entries with the admin id,
// client id and site id. If any AppendAudit call is removed from the create,
// update or delete handler, this test fails because no matching audit row exists.
func TestSiteAuditEvents(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemStore()
	srv := &Server{deps: Dependencies{Store: store}}

	clientID := "11111111-2222-4333-8444-555555555555"
	if _, err := store.CreateClient(ctx, Client{ID: clientID, Name: "Audit Client"}); err != nil {
		t.Fatalf("create client: %v", err)
	}

	admin := &auth.Admin{
		ID:        "site-audit-admin-1",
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
			srv.handleCreateClientSite(rec, r)
		case http.MethodPatch:
			srv.handleRenameClientSite(rec, r)
		case http.MethodDelete:
			srv.handleDeleteClientSite(rec, r)
		}
		return rec
	}

	siteID := ""
	// create writes site.created with admin id, client id and site id
	rec := serve(http.MethodPost, "/api/v1/clients/"+clientID+"/sites", map[string]any{
		"name": "Auckland HQ",
	}, map[string]string{"clientID": clientID})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create site = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("parse create response: %v", err)
	}
	siteID = created.ID
	if siteID == "" {
		t.Fatal("expected non-empty site id")
	}

	// update writes site.updated
	rec = serve(http.MethodPatch, "/api/v1/clients/"+clientID+"/sites/"+siteID, map[string]any{
		"name": "Auckland Main Office",
	}, map[string]string{"clientID": clientID, "siteID": siteID})
	if rec.Code != http.StatusOK {
		t.Fatalf("rename site = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// delete writes site.deleted
	rec = serve(http.MethodDelete, "/api/v1/clients/"+clientID+"/sites/"+siteID, nil, map[string]string{"clientID": clientID, "siteID": siteID})
	if rec.Code != http.StatusOK {
		t.Fatalf("delete site = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	audits, err := store.ListAudit(context.Background(), AuditQuery{ClientID: clientID})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}

	want := []struct {
		action string
		target string
	}{
		{action: "site.created", target: siteID},
		{action: "site.updated", target: siteID},
		{action: "site.deleted", target: siteID},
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
