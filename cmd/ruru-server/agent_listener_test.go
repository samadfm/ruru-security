// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	agentenroll "github.com/ruru-security/ruru/internal/agent/enroll"
	serverapi "github.com/ruru-security/ruru/internal/server/api"
)

// TestAgentListener8443InstallAllowedWithoutClientCertAndOtherRoutesRefused verifies
// on the port 8443 VerifyClientCertIfGiven listener, B-045 install
// short-code redemption works without a client certificate, while every other
// operational agent route (heartbeat, report, policy) still refuses requests
// without a client certificate with 401.
func TestAgentListener8443InstallAllowedWithoutClientCertAndOtherRoutesRefused(t *testing.T) {
	rt, err := NewRuntime(Config{
		AgentAddr:             "127.0.0.1:0",
		ConsoleAddr:           "127.0.0.1:0",
		DataDir:               t.TempDir(),
		ConsoleDir:            t.TempDir(),
		AllowInMemoryForTests: true,
	})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- rt.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	deadline := time.Now().Add(2 * time.Second)
	for rt.AgentAddress() == "" {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for agent listener")
		}
		time.Sleep(10 * time.Millisecond)
	}

	c, err := rt.store.CreateClient(ctx, serverapi.Client{Name: "Listener Test Co"})
	if err != nil {
		t.Fatal(err)
	}
	_, tok, err := rt.store.CreateToken(ctx, c.ID, "B-045", 5, 24*time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := rt.store.CreateInstallShortCode(ctx, c.ID, tok.ID, serverapi.InstallCodeKindWindows, 24*time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}

	// Client with pinned CA and NO client certificate.
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: agentenroll.PinnedTLSConfig(rt.ca.Pin(), "127.0.0.1", time.Now),
		},
		Timeout: 5 * time.Second,
	}
	base := "https://" + rt.AgentAddress()

	// 1. B-045 install bundle redemption succeeds without a client certificate.
	resp, err := client.Get(base + "/agent/v1/install/" + code + "/bundle")
	if err != nil {
		t.Fatalf("GET install bundle without client cert: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET install bundle status = %d, want 200", resp.StatusCode)
	}

	// 2. Every other operational agent route strictly refuses requests without a client certificate.
	protected := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/agent/v1/heartbeat", "{}"},
		{http.MethodPost, "/agent/v1/report", "{}"},
		{http.MethodGet, "/agent/v1/policy", ""},
	}
	for _, tc := range protected {
		req, err := http.NewRequest(tc.method, base+tc.path, strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", tc.method, tc.path, err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s %s without client cert = %d, want 401", tc.method, tc.path, res.StatusCode)
		}
	}
}

// TestInstallCodeSpikeRaisesConsoleAlert verifies when the failed
// lookup spike fires, a console alert titled "Many wrong installer codes were tried"
// is created on the installation's self-client tenant.
func TestInstallCodeSpikeRaisesConsoleAlert(t *testing.T) {
	ctx := context.Background()
	store := serverapi.NewMemStore()
	c, err := store.CreateClient(ctx, serverapi.Client{Name: "My Office", IsSelf: true})
	if err != nil {
		t.Fatal(err)
	}
	recordInstallCodeSpikeAlert(ctx, store, "192.168.1.99", time.Now().UTC())

	alerts, err := store.ListAlerts(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].Title != "Many wrong installer codes were tried" {
		t.Fatalf("unexpected alerts after spike: %+v", alerts)
	}
}
