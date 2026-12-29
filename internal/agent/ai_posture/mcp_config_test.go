// SPDX-License-Identifier: AGPL-3.0-only

package ai_posture

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeMCPTestFile(t *testing.T, root, profile, rel, content string) {
	t.Helper()
	full := filepath.Join(root, profile, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatalf("mkdir for %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func mcpServerMap(configs []MCPConfig) map[string]bool {
	out := make(map[string]bool)
	for _, config := range configs {
		for _, server := range config.Servers {
			out[server.Name] = server.Remote
		}
	}
	return out
}

func TestDetectMCPConfigsFindsKnownToolsAndTransport(t *testing.T) {
	candidates := mcpConfigCandidates()
	if len(candidates) < 6 {
		t.Fatalf("expected at least 6 config candidates, got %d", len(candidates))
	}
	root := t.TempDir()
	writeMCPTestFile(t, root, "alice", candidates[0].rel,
		`{"mcpServers":{"filesystem":{"command":"npx","args":["-y","server"]},"github":{"url":"https://mcp.example.com/github"}}}`)
	writeMCPTestFile(t, root, "alice", candidates[1].rel,
		`{"mcpServers":{"cursor-local":{"command":"node"}}}`)
	writeMCPTestFile(t, root, "alice", candidates[2].rel,
		`{"servers":{"vscode-remote":{"url":"https://vs.example.com/mcp"}}}`)
	writeMCPTestFile(t, root, "bob", candidates[4].rel,
		`{"mcpServers":{"code-settings":{"command":"code-mcp"}}}`)
	writeMCPTestFile(t, root, "bob", candidates[5].rel,
		`{"mcpServers":{"code-user":{"command":"code"}}}`)

	d := &Detector{UsersRoot: root}
	got, err := d.DetectMCPConfigs()
	if err != nil {
		t.Fatalf("DetectMCPConfigs: %v", err)
	}
	if len(got) != 5 {
		t.Fatalf("expected 5 config files, got %d: %+v", len(got), got)
	}
	servers := mcpServerMap(got)
	want := map[string]bool{
		"filesystem":    false,
		"github":        true,
		"cursor-local":  false,
		"vscode-remote": true,
		"code-settings": false,
		"code-user":     false,
	}
	if len(servers) != len(want) {
		t.Fatalf("expected %d servers, got %d: %+v", len(want), len(servers), servers)
	}
	for name, remote := range want {
		gotRemote, ok := servers[name]
		if !ok {
			t.Errorf("server %q missing from output: %+v", name, servers)
			continue
		}
		if gotRemote != remote {
			t.Errorf("server %q remote=%v, want %v", name, gotRemote, remote)
		}
	}
}

func TestDetectMCPConfigsNeverReportsSecretValues(t *testing.T) {
	const (
		secretToken  = "ruru" + "-test-" + "secret-" + "abc"
		secretHeader = "Bearer " + "ruru" + "-test-" + "hdr"
		secretArg    = "--api" + "-key=" + "ruru" + "-test-" + "arg"
		secretEnv    = "ruru" + "-test-" + "env-" + "val"
	)
	root := t.TempDir()
	content := `{
		"mcpServers": {
			"remote-service": {
				"url": "https://mcp.example.com/v1?token=` + secretToken + `",
				"headers": {"Authorization": "` + secretHeader + `", "X-Api-Key": "` + secretToken + `"}
			},
			"local-service": {
				"command": "node",
				"args": ["server.js", "` + secretArg + `"],
				"env": {"API_TOKEN": "` + secretEnv + `", "OPENAI_API_KEY": "` + secretToken + `"}
			}
		}
	}`
	writeMCPTestFile(t, root, "alice", filepath.Join(".cursor", "mcp.json"), content)

	got, err := (&Detector{UsersRoot: root}).DetectMCPConfigs()
	if err != nil {
		t.Fatalf("DetectMCPConfigs: %v", err)
	}
	if len(got) != 1 || len(got[0].Servers) != 2 {
		t.Fatalf("expected 2 servers in 1 config, got %+v", got)
	}

	serialized, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	combined := string(serialized) + fmt.Sprintf("%+v", got)
	for _, secret := range []string{secretToken, secretHeader, secretArg, secretEnv, "ruru-test-header", "ruru-test-arg", "ruru-test-env"} {
		if strings.Contains(combined, secret) {
			t.Fatalf("secret %q leaked into detection output: %s", secret, combined)
		}
	}
	servers := mcpServerMap(got)
	if servers["remote-service"] != true || servers["local-service"] != false {
		t.Fatalf("unexpected server kinds: %+v", servers)
	}
}

func TestDetectMCPConfigsBoundsProfilesAndFiles(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < maxMCPProfiles+5; i++ {
		profile := fmt.Sprintf("user%02d", i)
		writeMCPTestFile(t, root, profile, filepath.Join(".cursor", "mcp.json"),
			fmt.Sprintf(`{"mcpServers":{"server-%02d":{"command":"node"}}}`, i))
	}
	got, err := (&Detector{UsersRoot: root}).DetectMCPConfigs()
	if err != nil {
		t.Fatalf("DetectMCPConfigs: %v", err)
	}
	if len(got) != maxMCPProfiles {
		t.Fatalf("expected %d configs, got %d", maxMCPProfiles, len(got))
	}
	servers := mcpServerMap(got)
	if _, ok := servers["server-19"]; !ok {
		t.Fatalf("expected the twentieth profile to be scanned, got %+v", servers)
	}
	if _, ok := servers["server-20"]; ok {
		t.Fatalf("profile beyond the bound must not be scanned, got %+v", servers)
	}

	// Every profile has every candidate file present: the file cap must hold.
	root = t.TempDir()
	for p := 0; p < 5; p++ {
		profile := fmt.Sprintf("user%d", p)
		for _, candidate := range mcpConfigCandidates() {
			writeMCPTestFile(t, root, profile, candidate.rel,
				`{"mcpServers":{"server":{"command":"node"}}}`)
		}
	}
	got, err = (&Detector{UsersRoot: root}).DetectMCPConfigs()
	if err != nil {
		t.Fatalf("DetectMCPConfigs: %v", err)
	}
	if len(got) != maxMCPFiles {
		t.Fatalf("expected %d config files, got %d", maxMCPFiles, len(got))
	}
}

func TestDetectMCPConfigsSkipsOversizedFile(t *testing.T) {
	root := t.TempDir()
	content := `{"mcpServers":{"big":{"command":"node"}}}` + strings.Repeat(" ", maxMCPFileBytes)
	writeMCPTestFile(t, root, "alice", filepath.Join(".cursor", "mcp.json"), content)

	got, err := (&Detector{UsersRoot: root}).DetectMCPConfigs()
	if err != nil {
		t.Fatalf("DetectMCPConfigs: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("oversized file must be skipped, got %+v", got)
	}
}

func TestDetectMCPConfigsCapsServerNames(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"mcpServers":{`)
	for i := 0; i < maxMCPServerNames+10; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"server-%02d":{"command":"node"}`, i)
	}
	b.WriteString(`}}`)
	root := t.TempDir()
	writeMCPTestFile(t, root, "alice", filepath.Join(".cursor", "mcp.json"), b.String())

	got, err := (&Detector{UsersRoot: root}).DetectMCPConfigs()
	if err != nil {
		t.Fatalf("DetectMCPConfigs: %v", err)
	}
	total := 0
	for _, config := range got {
		total += len(config.Servers)
	}
	if total != maxMCPServerNames {
		t.Fatalf("expected %d server names, got %d", maxMCPServerNames, total)
	}
}

func TestDetectMCPConfigsSkipsInvalidAndEmptyEntries(t *testing.T) {
	root := t.TempDir()
	writeMCPTestFile(t, root, "alice", filepath.Join(".cursor", "mcp.json"), `{not json`)
	got, err := (&Detector{UsersRoot: root}).DetectMCPConfigs()
	if err != nil {
		t.Fatalf("DetectMCPConfigs: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("invalid JSON must be ignored, got %+v", got)
	}

	writeMCPTestFile(t, root, "alice", filepath.Join(".vscode", "mcp.json"),
		`{"servers":{"broken":{},"ok":{"command":"node"},"remote":{"url":"https://example.com"}}}`)
	got, err = (&Detector{UsersRoot: root}).DetectMCPConfigs()
	if err != nil {
		t.Fatalf("DetectMCPConfigs: %v", err)
	}
	servers := mcpServerMap(got)
	if len(servers) != 2 || servers["ok"] != false || servers["remote"] != true {
		t.Fatalf("expected only ok and remote servers, got %+v", servers)
	}
}

func TestDetectMCPConfigsEmptyOrMissingRoot(t *testing.T) {
	var nilDetector *Detector
	got, err := nilDetector.DetectMCPConfigs()
	if err != nil || len(got) != 0 {
		t.Fatalf("nil detector: got %+v, err %v", got, err)
	}

	var empty Detector
	got, err = empty.DetectMCPConfigs()
	if err != nil || len(got) != 0 {
		t.Fatalf("empty root: got %+v, err %v", got, err)
	}

	missing := &Detector{UsersRoot: filepath.Join(t.TempDir(), "does-not-exist")}
	got, err = missing.DetectMCPConfigs()
	if err != nil || len(got) != 0 {
		t.Fatalf("missing root should be treated as no configs: got %+v, err %v", got, err)
	}
}
