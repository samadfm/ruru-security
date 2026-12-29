// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestLoginRateLimitPerAddress proves login returns 429 after
// DefaultIPMaxFailures failed attempts from a single address, and that a
// different address is not affected by that address's failures.
func TestLoginRateLimitPerAddress(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{
		RP:    rp,
		Store: authStore,
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	s, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		Store:           NewMemStore(),
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	attackerAddr := "198.51.100.20:5000"
	cleanAddr := "198.51.100.21:6000"
	badKey := newAPITestKey(t, "attacker-key")

	doReq := func(remoteAddr, path string, body any) *httptest.ResponseRecorder {
		buf, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(buf))
		req.RemoteAddr = remoteAddr
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Exhaust the per-address failure cap. Each attempt uses a unique email so
	// the per-account cap cannot trip first; only the source-IP bucket fills.
	for i := 0; i < auth.DefaultIPMaxFailures; i++ {
		email := fmt.Sprintf("attacker-%d@example.net", i)
		beg := doReq(attackerAddr, "/api/v1/auth/login/begin", map[string]string{"email": email})
		if beg.Code != http.StatusOK {
			t.Fatalf("begin %d: %d %s", i, beg.Code, beg.Body.String())
		}
		var ch struct {
			ChallengeID string `json:"challenge_id"`
			Challenge   string `json:"challenge"`
		}
		if err := json.Unmarshal(beg.Body.Bytes(), &ch); err != nil {
			t.Fatalf("decode begin %d: %v", i, err)
		}
		comp := doReq(attackerAddr, "/api/v1/auth/login/complete", map[string]any{
			"challenge_id": ch.ChallengeID,
			"email":        email,
			"assertion":    badKey.assert(t, ch.Challenge, rp),
		})
		if comp.Code != http.StatusUnauthorized {
			t.Fatalf("complete %d: %d %s, want 401", i, comp.Code, comp.Body.String())
		}
	}

	// The next attempt from the same address is rate limited (429).
	if rec := doReq(attackerAddr, "/api/v1/auth/login/begin", map[string]string{"email": "attacker-final@example.net"}); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after %d failures from one address, got %d: %s",
			auth.DefaultIPMaxFailures, rec.Code, rec.Body.String())
	}

	// A failed complete from the same address is also rate limited.
	if rec := doReq(attackerAddr, "/api/v1/auth/login/complete", map[string]any{
		"challenge_id": "stale",
		"email":        "attacker@example.net",
		"assertion":    badKey.assert(t, "stale", rp),
	}); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected complete 429 from rate-limited address, got %d", rec.Code)
	}

	// A different address is not rate limited by the first address's failures.
	if rec := doReq(cleanAddr, "/api/v1/auth/login/begin", map[string]string{"email": "attacker-other@example.net"}); rec.Code != http.StatusOK {
		t.Fatalf("begin from clean address: %d %s, want 200", rec.Code, rec.Body.String())
	}
}
