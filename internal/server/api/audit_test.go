// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
)

const testClientUUID = "11111111-2222-4333-8444-555555555555"

// A2: secrets never reach the audit log, text is sanitised and capped.
func TestAuditNormalizeDropsSecretsAndSanitises(t *testing.T) {
	t.Parallel()
	e := normalizeAuditEntry(AuditEntry{
		ClientID: "not-a-uuid",
		Actor:    "",
		Action:   "auth.login\u202e\u0007",
		Target:   strings.Repeat("x", 1000),
		Details: map[string]string{
			"password":      "hunter2",
			"totp_code":     "123456",
			"recovery_code": "AAAA-BBBB",
			"api_token":     "tok",
			"Authorization": "Bearer x",
			"outcome":       "success\u200b",
		},
	})
	if e.ClientID != "" {
		t.Fatalf("invalid client id must be dropped, got %q", e.ClientID)
	}
	if e.Actor != "anonymous" {
		t.Fatalf("empty actor must become anonymous, got %q", e.Actor)
	}
	if e.Action != "auth.login" {
		t.Fatalf("bidi and control characters must be stripped, got %q", e.Action)
	}
	if len([]rune(e.Target)) != auditMaxField {
		t.Fatalf("target must be capped at %d runes, got %d", auditMaxField, len([]rune(e.Target)))
	}
	for k := range e.Details {
		if k != "outcome" {
			t.Fatalf("secret like detail key %q must never be stored", k)
		}
	}
	if e.Details["outcome"] != "success" {
		t.Fatalf("zero width characters must be stripped, got %q", e.Details["outcome"])
	}
}

func newAuditTestServer() (*Server, *MemStore) {
	mem := NewMemStore()
	return &Server{deps: Dependencies{Store: mem}}, mem
}

// Every state changing request is recorded with route, status and actor, never the body.
func TestWithAuditRecordsMutationsNotBodies(t *testing.T) {
	t.Parallel()
	s, mem := newAuditTestServer()
	pattern := "/api/v1/clients/{clientID}/tokens"
	mux := http.NewServeMux()
	mux.Handle("POST "+pattern, s.withAudit(http.MethodPost, pattern, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
	})))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+testClientUUID+"/tokens", strings.NewReader(`{"password":"hunter2"}`))
	mux.ServeHTTP(httptest.NewRecorder(), req)

	items, _ := mem.ListAudit(context.Background(), AuditQuery{})
	if len(items) != 1 {
		t.Fatalf("expected 1 audit row, got %d", len(items))
	}
	got := items[0]
	if got.Action != "api.POST "+pattern || got.ClientID != testClientUUID || got.Details["status"] != "201" || got.Details["outcome"] != "success" {
		t.Fatalf("unexpected audit row: %+v", got)
	}
	for _, v := range got.Details {
		if strings.Contains(v, "hunter2") {
			t.Fatal("request body leaked into the audit log")
		}
	}
}

// A rejected request never attributes the row to the Client named in the URL.
func TestWithAuditFailureIsInstallationScoped(t *testing.T) {
	t.Parallel()
	s, mem := newAuditTestServer()
	pattern := "/api/v1/clients/{clientID}"
	mux := http.NewServeMux()
	mux.Handle("PATCH "+pattern, s.withAudit(http.MethodPatch, pattern, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})))
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPatch, "/api/v1/clients/"+testClientUUID, nil))
	items, _ := mem.ListAudit(context.Background(), AuditQuery{})
	if len(items) != 1 || items[0].ClientID != "" || items[0].Details["outcome"] != "failure" {
		t.Fatalf("forbidden request must be an installation scoped failure row: %+v", items)
	}
}

// Reads are not audited.
func TestWithAuditSkipsReads(t *testing.T) {
	t.Parallel()
	s, mem := newAuditTestServer()
	h := s.withAudit(http.MethodGet, "/api/v1/clients", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/v1/clients", nil))
	if items, _ := mem.ListAudit(context.Background(), AuditQuery{}); len(items) != 0 {
		t.Fatalf("GET must not be audited, got %d rows", len(items))
	}
}

// Route invariant: every authenticated state changing route is wrapped by withAudit.
func TestEveryAuthedMutatingRouteIsAudited(t *testing.T) {
	t.Parallel()
	s, mem := newAuditTestServer()
	s.mux = http.NewServeMux()
	s.routes = nil
	passthrough := func(h http.Handler) http.Handler { return h }
	marker := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		s.registerAuthed(m, "/api/v1/test/"+strings.ToLower(m), passthrough, marker)
	}
	for _, rt := range s.routes {
		s.mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(rt.Method, rt.Path, nil))
	}
	items, _ := mem.ListAudit(context.Background(), AuditQuery{})
	if len(items) != 4 {
		t.Fatalf("expected every mutating authed route to be audited, got %d rows", len(items))
	}
}

// Auth events map to installation rows and keep the outcome.
func TestAuthAuditSinkRecordsEvents(t *testing.T) {
	t.Parallel()
	mem := NewMemStore()
	AuthAuditSink{Store: mem}.RecordAuthEvent(context.Background(), auth.AuditEvent{
		Action: "auth.login", Outcome: "failure", Email: "a@b.nz", SourceIP: "192.168.1.5", Detail: "bad_password",
	})
	items, _ := mem.ListAudit(context.Background(), AuditQuery{})
	if len(items) != 1 || items[0].Action != "auth.login" || items[0].ClientID != "" || items[0].Actor != "anonymous" || items[0].Details["outcome"] != "failure" {
		t.Fatalf("unexpected auth audit row: %+v", items)
	}
}

// Fix: secrets pasted into a path segment never reach the log.
func TestAuditTargetRedactsNonIdentifierPathValues(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	var got string
	mux.HandleFunc("POST /api/v1/clients/{clientID}/tokens/{tokenID}/revoke", func(_ http.ResponseWriter, r *http.Request) {
		got = auditTarget("/api/v1/clients/{clientID}/tokens/{tokenID}/revoke", r)
	})
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+testClientUUID+"/tokens/ruru_SECRET%20TOKEN%21%21/revoke", nil))
	want := "/api/v1/clients/" + testClientUUID + "/tokens/[redacted]/revoke"
	if got != want {
		t.Fatalf("auditTarget = %q, want %q", got, want)
	}
}

// Fix: one actor cannot flood the audit log with failed requests.
func TestFailureLimiterCapsPerActorPerMinute(t *testing.T) {
	t.Parallel()
	var f failureLimiter
	now := time.Date(2026, 12, 3, 6, 0, 10, 0, time.UTC)
	allowed := 0
	for i := 0; i < 100; i++ {
		if f.allow("admin-a", now) {
			allowed++
		}
	}
	if allowed != 30 {
		t.Fatalf("expected 30 allowed failures per minute, got %d", allowed)
	}
	if !f.allow("admin-b", now) {
		t.Fatal("other actors must not be limited")
	}
	if !f.allow("admin-a", now.Add(time.Minute)) {
		t.Fatal("limit must reset in the next minute")
	}
}
