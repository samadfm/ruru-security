// SPDX-License-Identifier: AGPL-3.0-only
package remoterelay

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Only the admin who created a session may join it from the console.
func TestServeConsoleAsRejectsOtherAdmin(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	hub := NewHub(Config{Now: func() time.Time { return now }, MaxDuration: 5 * time.Second, IdleTimeout: 2 * time.Second, MaxMessageSize: 1024, RateLimitPerSec: 100, RateBurst: 100})
	const (
		tenantID  = "11111111-1111-4111-8111-111111111111"
		sessionID = "33333333-3333-4333-8333-333333333333"
	)
	if err := hub.Register(SessionMeta{ID: sessionID, TenantID: tenantID, DeviceID: "dev", AdminID: "admin-a", StartedAt: now, ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /console/{adminID}", func(w http.ResponseWriter, r *http.Request) {
		hub.ServeConsoleAs(w, r, tenantID, r.PathValue("adminID"), sessionID)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, resp, err := Dial(ctx, "ws"+ts.URL[len("http"):]+"/console/admin-b", nil, nil)
	if err == nil {
		t.Fatal("expected the other admin to be rejected")
	}
	if resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("want 404, got %v", resp)
	}
}
