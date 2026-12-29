// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"testing"

	serverapi "github.com/ruru-security/ruru/internal/server/api"
)

func TestLoadConfigInstallMode(t *testing.T) {
	t.Parallel()

	env := func(vals map[string]string) func(string) string {
		return func(k string) string { return vals[k] }
	}

	// Default when unset is single_company.
	cfg, err := LoadConfig(env(map[string]string{}))
	if err != nil {
		t.Fatalf("LoadConfig default: %v", err)
	}
	if cfg.InstallMode != serverapi.InstallModeSingleCompany {
		t.Fatalf("default InstallMode = %q, want %q", cfg.InstallMode, serverapi.InstallModeSingleCompany)
	}

	// Explicit single_company.
	cfg, err = LoadConfig(env(map[string]string{"RURU_INSTALL_MODE": "single_company"}))
	if err != nil {
		t.Fatalf("LoadConfig single_company: %v", err)
	}
	if cfg.InstallMode != serverapi.InstallModeSingleCompany {
		t.Fatalf("InstallMode = %q, want %q", cfg.InstallMode, serverapi.InstallModeSingleCompany)
	}

	// Explicit provider.
	cfg, err = LoadConfig(env(map[string]string{"RURU_INSTALL_MODE": "provider"}))
	if err != nil {
		t.Fatalf("LoadConfig provider: %v", err)
	}
	if cfg.InstallMode != serverapi.InstallModeProvider {
		t.Fatalf("InstallMode = %q, want %q", cfg.InstallMode, serverapi.InstallModeProvider)
	}

	// Invalid values MUST be rejected at startup.
	for _, bad := range []string{"msp", "home", "enterprise", "true"} {
		if _, err := LoadConfig(env(map[string]string{"RURU_INSTALL_MODE": bad})); err == nil {
			t.Errorf("LoadConfig accepted invalid RURU_INSTALL_MODE=%q; want error", bad)
		}
	}
}

func TestNewRuntimeAuditsInstallModeAtBoot(t *testing.T) {
	t.Parallel()

	for _, mode := range []string{serverapi.InstallModeSingleCompany, serverapi.InstallModeProvider} {
		t.Run(mode, func(t *testing.T) {
			cfg := Config{
				AgentAddr:             "127.0.0.1:0",
				ConsoleAddr:           "127.0.0.1:0",
				ConsoleMode:           ConsoleModeLocalhost,
				InstallMode:           mode,
				DataDir:               t.TempDir(),
				PlainHTTPForTests:     true,
				AllowInMemoryForTests: true,
			}
			rt, err := NewRuntime(cfg)
			if err != nil {
				t.Fatalf("NewRuntime(%s): %v", mode, err)
			}
			entries, err := rt.store.ListAudit(context.Background(), serverapi.AuditQuery{Limit: 50})
			if err != nil {
				t.Fatalf("ListAudit: %v", err)
			}
			found := false
			for _, e := range entries {
				if e.Action == "server.boot" && e.Details["install_mode"] == mode {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected server.boot audit entry with install_mode=%q, got %+v", mode, entries)
			}
		})
	}
}
