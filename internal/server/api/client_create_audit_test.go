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

// newClientCreateAuditServer builds a test server backed by MemStore for the
// client create audit test.
func newClientCreateAuditServer(t *testing.T) (*Server, *MemStore) {
	t.Helper()
	s, mem, _ := newTestServer(t)
	return s, mem
}

func postCreateClient(srv *Server, ctx context.Context, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients", &buf)
	req = req.WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.handleCreateClient(rec, req)
	return rec
}

// TestCreateClientWritesAuditEvent verifies that creating a client writes a
// client.created audit entry with the actor and the new client id. If the
// AppendAudit call is removed from handleCreateClient, this test fails because
// no matching audit row exists.
func TestCreateClientWritesAuditEvent(t *testing.T) {
	t.Parallel()
	srv, mem := newClientCreateAuditServer(t)

	rec := postCreateClient(srv, mspAdminCtx(), map[string]any{
		"name": "Audit Client",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create client = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var got Client
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("parse response: %v", err)
	}
	if got.ID == "" {
		t.Fatal("expected non-empty client id")
	}

	audits, err := mem.ListAudit(context.Background(), AuditQuery{})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	found := false
	for _, a := range audits {
		if a.Action == "client.created" && a.Target == got.ID {
			if a.Actor != "msp-admin-1" {
				t.Errorf("audit actor = %q, want %q", a.Actor, "msp-admin-1")
			}
			if a.Details["name"] != "Audit Client" {
				t.Errorf("audit name = %q, want %q", a.Details["name"], "Audit Client")
			}
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no client.created audit entry found after creating client")
	}
}
