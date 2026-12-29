// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// newClientAuditServer builds a test server backed by MemStore for the client
// audit tests.
func newClientAuditServer(t *testing.T) (*Server, *MemStore) {
	t.Helper()
	s, mem, _ := newTestServer(t)
	return s, mem
}

// renameClientDirect calls handleUpdateClient directly with a new client name,
// mirroring how the router routes PATCH /api/v1/clients/{clientID}.
func renameClientDirect(srv *Server, ctx context.Context, clientID, name string) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(map[string]string{"name": name})
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/clients/"+clientID, &buf)
	req = req.WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	req.SetPathValue("clientID", clientID)
	rec := httptest.NewRecorder()
	srv.handleUpdateClient(rec, req)
	return rec
}

// TestRenameClientWritesAuditEvent verifies that renaming a client writes a
// client.renamed audit entry with the admin ID as Actor. If the AppendAudit
// call is removed from handleUpdateClient, this test fails because no matching
// audit row exists.
func TestRenameClientWritesAuditEvent(t *testing.T) {
	t.Parallel()
	srv, mem := newClientAuditServer(t)

	client, err := mem.CreateClient(context.Background(), Client{Name: "Tui Manufacturing", Country: "NZ"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}

	rec := renameClientDirect(srv, mspAdminCtx(), client.ID, "Tui Manufacturing Ltd")
	if rec.Code != http.StatusOK {
		t.Fatalf("rename client = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	audits, err := mem.ListAudit(context.Background(), AuditQuery{})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	found := false
	for _, a := range audits {
		if a.Action == "client.renamed" && a.Target == client.ID {
			if a.Actor != "msp-admin-1" {
				t.Errorf("audit actor = %q, want %q", a.Actor, "msp-admin-1")
			}
			if a.Details["name"] != "Tui Manufacturing Ltd" {
				t.Errorf("audit name = %q, want %q", a.Details["name"], "Tui Manufacturing Ltd")
			}
			if a.Details["previous_name"] != "Tui Manufacturing" {
				t.Errorf("audit previous_name = %q, want %q", a.Details["previous_name"], "Tui Manufacturing")
			}
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no client.renamed audit entry found after renaming client")
	}
}
