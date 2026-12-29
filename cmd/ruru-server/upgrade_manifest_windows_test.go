//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func sha256HexFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// TestUpgradeLocalVerifiedManifestPS51 verifies B-044:
//   - scripts/ci.ps1 and packaging/windows/upgrade-local.ps1 parse cleanly in PS 5.1.
//   - Assert-RuruVerifiedBuildManifest accepts a manifest matching repo HEAD,
//     binary SHA-256s, and console file SHA-256s.
//   - It refuses missing manifest, wrong HEAD commit, stale/modified binary,
//     stale/modified console file, and extra unverified console files.
func TestUpgradeLocalVerifiedManifestPS51(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	ciScript := filepath.Join(repoRoot, "scripts", "ci.ps1")
	upgradeScript := filepath.Join(repoRoot, "packaging", "windows", "upgrade-local.ps1")

	headOut, err := exec.Command("git", "-C", repoRoot, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatalf("git rev-parse HEAD: %v", err)
	}
	headCommit := strings.TrimSpace(string(headOut))

	stage := t.TempDir()
	relDir := filepath.Join(stage, "release")
	conDir := filepath.Join(stage, "console")
	manifestPath := filepath.Join(stage, "ci-manifest.json")

	srvBin := filepath.Join(relDir, "windows-amd64", "ruru-server.exe")
	agtBin := filepath.Join(relDir, "windows-amd64", "ruru-agent.exe")
	idxHTML := filepath.Join(conDir, "index.html")
	appJS := filepath.Join(conDir, "assets", "app.js")

	for _, f := range []struct {
		path string
		data string
	}{
		{srvBin, "fake-server-binary"},
		{agtBin, "fake-agent-binary"},
		{idxHTML, "<html>ruru</html>"},
		{appJS, "console.log('ok');"},
	} {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.path, []byte(f.data), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeManifest := func(commit string) {
		t.Helper()
		m := map[string]any{
			"schema_version": 1,
			"overall":        "PASSED",
			"git_commit":     commit,
			"git_branch":     "stage-2-accounts-tokens-dashboard",
			"built_at_utc":   "2026-12-07T00:00:00Z",
			"binaries": map[string]string{
				"windows-amd64/ruru-server.exe": sha256HexFile(t, srvBin),
				"windows-amd64/ruru-agent.exe":  sha256HexFile(t, agtBin),
			},
			"console": map[string]string{
				"index.html":    sha256HexFile(t, idxHTML),
				"assets/app.js": sha256HexFile(t, appJS),
			},
		}
		raw, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(manifestPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	runAssert := func() (string, error) {
		ps := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$tokens = $null; $errs = $null
$null = [System.Management.Automation.Language.Parser]::ParseFile('%s', [ref]$tokens, [ref]$errs)
if ($errs.Count -gt 0) { throw "ci.ps1 parse errors: $($errs.Count)" }
$ast = [System.Management.Automation.Language.Parser]::ParseFile('%s', [ref]$tokens, [ref]$errs)
if ($errs.Count -gt 0) { throw "upgrade-local.ps1 parse errors: $($errs.Count)" }
$fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-RuruVerifiedBuildManifest' }, $true)
if ($null -eq $fn) { throw 'Assert-RuruVerifiedBuildManifest not found' }
Invoke-Expression $fn.Extent.Text
Assert-RuruVerifiedBuildManifest -RepoRoot '%s' -ManifestPath '%s' -ReleaseDir '%s' -ConsoleDir '%s'
`, ciScript, upgradeScript, repoRoot, manifestPath, relDir, conDir)
		out, err := exec.Command("powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps).CombinedOutput()
		return string(out), err
	}

	// 1. Missing manifest must fail.
	if out, err := runAssert(); err == nil {
		t.Fatalf("expected failure when manifest missing, got success:\n%s", out)
	}

	// 2. Valid manifest matching HEAD + hashes must pass.
	writeManifest(headCommit)
	if out, err := runAssert(); err != nil {
		t.Fatalf("expected valid manifest to pass, got err=%v:\n%s", err, out)
	}

	// 3. Stale commit must fail.
	writeManifest(strings.Repeat("0", 40))
	if out, err := runAssert(); err == nil || !strings.Contains(out, "does not match repo HEAD") {
		t.Fatalf("expected stale commit refusal, got err=%v out=%s", err, out)
	}

	// 4. Stale/modified binary must fail.
	writeManifest(headCommit)
	if err := os.WriteFile(srvBin, []byte("tampered-server-binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runAssert(); err == nil || !strings.Contains(out, "stale or modified binary") {
		t.Fatalf("expected stale binary refusal, got err=%v out=%s", err, out)
	}
	if err := os.WriteFile(srvBin, []byte("fake-server-binary"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 5. Stale/modified console asset must fail.
	writeManifest(headCommit)
	if err := os.WriteFile(appJS, []byte("console.log('stale');"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runAssert(); err == nil || !strings.Contains(out, "stale or modified console asset") {
		t.Fatalf("expected stale console refusal, got err=%v out=%s", err, out)
	}
	if err := os.WriteFile(appJS, []byte("console.log('ok');"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 6. Extra unverified file in console dir must fail.
	writeManifest(headCommit)
	extraFile := filepath.Join(conDir, "stale-old-chunk.js")
	if err := os.WriteFile(extraFile, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runAssert(); err == nil || !strings.Contains(out, "stale console build") {
		t.Fatalf("expected extra console file refusal, got err=%v out=%s", err, out)
	}

	// 7. B-047 4d6: upgrade-local.ps1, install-agent.ps1, and uninstall-agent.ps1 include RuruAgentUpdater.
	for _, rel := range []struct {
		file string
		want []string
	}{
		{filepath.Join("packaging", "windows", "upgrade-local.ps1"), []string{"RuruAgentUpdater", "ruru-agent-updater.exe", "Start-Service -Name RuruAgentUpdater"}},
		{filepath.Join("packaging", "windows", "install-agent.ps1"), []string{"RuruAgentUpdater", "ruru-agent-updater.exe", "Start-Service -Name 'RuruAgentUpdater'"}},
		{filepath.Join("packaging", "windows", "uninstall-agent.ps1"), []string{"RuruAgentUpdater", "sc.exe delete RuruAgentUpdater"}},
	} {
		raw, rerr := os.ReadFile(filepath.Join(repoRoot, rel.file))
		if rerr != nil {
			t.Fatalf("read %s: %v", rel.file, rerr)
		}
		text := string(raw)
		for _, w := range rel.want {
			if !strings.Contains(text, w) {
				t.Fatalf("%s missing %q for B-047 4d6 updater install plan", rel.file, w)
			}
		}
	}
}
