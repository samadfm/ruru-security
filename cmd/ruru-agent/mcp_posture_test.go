// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ruru-security/ruru/internal/agent/ai_posture"
)

func TestAIPostureChecksReportsMCPServersWithoutSecrets(t *testing.T) {
	const (
		secretToken  = "ruru-secret-token-42"
		secretHeader = "Bearer ruru-secret-header-43"
		secretEnv    = "ruru-secret-env-44"
	)
	root := t.TempDir()
	configDir := filepath.Join(root, "alice", ".cursor")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	config := `{"mcpServers":{
		"filesystem":{"command":"npx","env":{"API_TOKEN":"` + secretEnv + `"}},
		"github":{"url":"https://mcp.example.com/github","headers":{"Authorization":"` + secretHeader + `","X-Key":"` + secretToken + `"}}
	}}`
	if err := os.WriteFile(filepath.Join(configDir, "mcp.json"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}

	d := &ai_posture.Detector{
		ListProcesses: func() ([]ai_posture.Process, error) { return nil, nil },
		InstallPaths:  func() ([]string, error) { return nil, nil },
		ListListeners: func() ([]ai_posture.TCPListener, error) { return nil, nil },
		UsersRoot:     root,
	}
	checks := aiPostureChecks(d)

	sup05Index := -1
	for i := range checks {
		if checks[i].ID == ai_posture.SUP05CheckID {
			sup05Index = i
			break
		}
	}
	if sup05Index < 0 {
		t.Fatalf("SUP-05 check missing from %+v", checks)
	}
	sup05 := checks[sup05Index]
	if sup05.State != "fail" {
		t.Fatalf("expected SUP-05 fail, got %q (%s)", sup05.State, sup05.Reason)
	}
	if sup05.Group != "supply_chain" {
		t.Errorf("expected supply_chain group, got %q", sup05.Group)
	}
	if !strings.Contains(sup05.Reason, "filesystem (local)") || !strings.Contains(sup05.Reason, "github (remote)") {
		t.Errorf("reason missing server names or transport: %q", sup05.Reason)
	}
	for _, secret := range []string{secretToken, secretHeader, secretEnv} {
		if strings.Contains(sup05.Reason, secret) {
			t.Fatalf("secret %q leaked into telemetry reason: %q", secret, sup05.Reason)
		}
	}
}

func TestAIPostureChecksMCPPassWhenNoConfig(t *testing.T) {
	d := &ai_posture.Detector{
		ListProcesses: func() ([]ai_posture.Process, error) { return nil, nil },
		InstallPaths:  func() ([]string, error) { return nil, nil },
		ListListeners: func() ([]ai_posture.TCPListener, error) { return nil, nil },
		UsersRoot:     t.TempDir(),
	}
	var gotState, gotReason string
	for _, check := range aiPostureChecks(d) {
		if check.ID == ai_posture.SUP05CheckID {
			gotState, gotReason = check.State, check.Reason
		}
	}
	if gotState != "pass" {
		t.Fatalf("expected SUP-05 pass with no config files, got %q (%s)", gotState, gotReason)
	}
}
