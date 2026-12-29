// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestAlertRuleUpdateRouteRejectsMalformedJSONBody verifies that an
// authenticated Owner sending a body that is not valid JSON to the alert rule
// update route PATCH /api/v1/clients/{clientID}/alert-rules/{ruleID}
// (router.go:977) gets HTTP 400. handleUpdateAlertRule decodes the body with
// decodeJSONStrict before reading path values or touching the store
// (monitors.go:1108), so invalid JSON is rejected with 400 before any role,
// tenant or store check. If the strict decode is removed from
// handleUpdateAlertRule, malformed bodies are no longer rejected at the route
// and this test fails. Only the HTTP status code is asserted, never the
// message text.
func TestAlertRuleUpdateRouteRejectsMalformedJSONBody(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	srv := &Server{deps: Dependencies{Store: store, Auth: authSvc}}

	client, err := store.CreateClient(ctx, Client{Name: "AlertRuleCo Ltd"})
	if err != nil {
		t.Fatal(err)
	}

	owner := makeTestAdmin("owner-1", auth.RoleOwner, []string{client.ID})

	req := httptest.NewRequest(http.MethodPatch, "/api/v1/clients/"+client.ID+"/alert-rules/rule-1", strings.NewReader("{not valid json"))
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-owner"}, owner))
	req.Header.Set("Origin", "https://test.ruru.local")
	req.Header.Set("X-Ruru-Request", "1")
	req.Header.Set("Content-Type", "application/json")
	req.SetPathValue("clientID", client.ID)
	req.SetPathValue("ruleID", "rule-1")

	rec := httptest.NewRecorder()
	srv.handleUpdateAlertRule(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PATCH /api/v1/clients/{clientID}/alert-rules/{ruleID} with malformed JSON: expected 400, got %d: %s", rec.Code, rec.Body.String())
	}
}
