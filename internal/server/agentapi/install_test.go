// SPDX-License-Identifier: AGPL-3.0-only
package agentapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/api"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

func TestInstallHandlerLinuxScriptAndWindowsBundle(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	ca, err := serverenroll.NewCA("Ruru Test CA", now)
	if err != nil {
		t.Fatal(err)
	}
	store := api.NewMemStore()
	c, err := store.CreateClient(ctx, api.Client{Name: "Test Co"})
	if err != nil {
		t.Fatal(err)
	}
	_, tok, err := store.CreateToken(ctx, c.ID, "Install", 3, 24*time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := store.CreateInstallShortCode(ctx, c.ID, tok.ID, api.InstallCodeKindWindows, 24*time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}

	h := &InstallHandler{
		Store:   store,
		CA:      ca,
		Limiter: api.NewInstallCodeLimiter(func() time.Time { return now }),
		AgentBinaryHashes: func() map[string]string {
			return map[string]string{
				"linux/amd64":         strings.Repeat("a", 64),
				"linux/amd64-updater": strings.Repeat("e", 64),
				"linux/arm64":         strings.Repeat("b", 64),
				"windows/amd64":       strings.Repeat("c", 64),
				"windows/tray":        strings.Repeat("d", 64),
			}
		},
		SignDownloadQuery: func(target, tokenID string, _ time.Time) string {
			return "tid=" + tokenID + "&t=" + target
		},
		Servers: func(_ context.Context) []string { return []string{"https://ruru.lan:8443"} },
		Now:     func() time.Time { return now },
	}
	mux := http.NewServeMux()
	h.Routes(mux)

	// 1. Linux script redemption returns main()-wrapped script.
	req := httptest.NewRequest(http.MethodGet, "/agent/v1/install/"+code, nil)
	req.RemoteAddr = "10.0.0.5:12345"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /agent/v1/install/{code} = %d: %s", rec.Code, rec.Body.String())
	}
	script := rec.Body.String()
	for _, want := range []string{
		"main() {",
		`main "$@"`,
		"sha256sum -c -",
		"ExecStart=/usr/local/bin/ruru-agent run --data-dir /var/lib/ruru/agent",
		"ExecStart=/usr/local/bin/ruru-agent-updater --install-dir /usr/local/bin --data-dir /var/lib/ruru/agent",
		"systemctl enable --now ruru-agent.service ruru-agent-updater.service",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("Linux script missing %q", want)
		}
	}

	// 2. Windows bundle redemption returns enrollment_bundle + signed download URLs.
	req2 := httptest.NewRequest(http.MethodGet, "/agent/v1/install/"+code+"/bundle", nil)
	req2.RemoteAddr = "10.0.0.6:54321"
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET /agent/v1/install/{code}/bundle = %d: %s", rec2.Code, rec2.Body.String())
	}
	var out struct {
		Bundle    map[string]any               `json:"enrollment_bundle"`
		Downloads map[string]map[string]string `json:"downloads"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode bundle response: %v", err)
	}
	if out.Bundle["token"] == "" || out.Downloads["windows/amd64"]["sha256"] != strings.Repeat("c", 64) {
		t.Fatalf("unexpected bundle payload: %+v", out)
	}

	// 3. Per-IP 10 failed lookups blocks that IP (429) without blocking another IP.
	for i := 0; i < 10; i++ {
		bad := httptest.NewRequest(http.MethodGet, "/agent/v1/install/000000000000/bundle", nil)
		bad.RemoteAddr = "10.0.0.99:9999"
		r := httptest.NewRecorder()
		mux.ServeHTTP(r, bad)
		if r.Code != http.StatusNotFound {
			t.Fatalf("bad attempt %d status = %d, want 404", i+1, r.Code)
		}
	}
	blocked := httptest.NewRequest(http.MethodGet, "/agent/v1/install/"+code+"/bundle", nil)
	blocked.RemoteAddr = "10.0.0.99:9999"
	rBlocked := httptest.NewRecorder()
	mux.ServeHTTP(rBlocked, blocked)
	if rBlocked.Code != http.StatusTooManyRequests {
		t.Fatalf("11th attempt from blocked IP = %d, want 429", rBlocked.Code)
	}

	// Different IP still succeeds (3rd of 3 uses).
	okReq := httptest.NewRequest(http.MethodGet, "/agent/v1/install/"+code+"/bundle", nil)
	okReq.RemoteAddr = "10.0.0.7:1111"
	rOK := httptest.NewRecorder()
	mux.ServeHTTP(rOK, okReq)
	if rOK.Code != http.StatusOK {
		t.Fatalf("valid IP 3rd use = %d, want 200", rOK.Code)
	}
}
