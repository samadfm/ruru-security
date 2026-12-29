// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestBuildLinuxInstallCommandUsesBundleCAAndSystemd verifies B-044:
//   - curl uses --cacert with the bundle CA PEM (never -k/--insecure).
//   - Binary is downloaded into a mktemp dir, verified by sha256sum, and installed to /usr/local/bin/ruru-agent.
//   - Writes /etc/systemd/system/ruru-agent.service with the exact ExecStart and enables+starts it.
//   - Output is a single copy-pasteable line.
func TestBuildLinuxInstallCommandUsesBundleCAAndSystemd(t *testing.T) {
	caPEM := "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n"
	wantCAB64 := base64.StdEncoding.EncodeToString([]byte(caPEM))
	sha := strings.Repeat("a", 64)
	bundleB64 := "eyJmb3JtYXQiOjJ9"

	cmd := buildLinuxInstallCommand("https://192.168.1.10:8443", bundleB64, sha, "exp=123&sig=abc", caPEM)

	if strings.Contains(cmd, "\n") || strings.Contains(cmd, "\r") {
		t.Fatalf("install command must be a single line: %q", cmd)
	}
	if !strings.HasPrefix(cmd, "(") || !strings.HasSuffix(cmd, ")") {
		t.Fatalf("install command must be wrapped in a subshell (...) so set -e does not close interactive SSH: %q", cmd)
	}
	for _, forbid := range []string{" -k ", "--insecure", "/tmp/ruru-agent"} {
		if strings.Contains(cmd, forbid) {
			t.Fatalf("install command must not contain %q: %s", forbid, cmd)
		}
	}
	for _, want := range []string{
		"mktemp -d",
		wantCAB64,
		`--cacert "$TMPD/ca.pem"`,
		"https://192.168.1.10:8443/agent/v1/download/linux/amd64?exp=123&sig=abc",
		"sha256sum -c -",
		"/usr/local/bin/ruru-agent",
		"/var/lib/ruru/agent/enrollment-bundle.json",
		"ExecStart=/usr/local/bin/ruru-agent run --data-dir /var/lib/ruru/agent",
		"/etc/systemd/system/ruru-agent.service",
		"systemctl daemon-reload",
		"systemctl enable --now ruru-agent.service",
	} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("install command missing %q:\n%s", want, cmd)
		}
	}
}

// TestLinuxSystemdUnitExecStart verifies B-044: packaging/linux/ruru-agent.service
// runs /usr/local/bin/ruru-agent run --data-dir /var/lib/ruru/agent.
func TestLinuxSystemdUnitExecStart(t *testing.T) {
	unitPath := filepath.Join("..", "..", "..", "packaging", "linux", "ruru-agent.service")
	raw, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatalf("read %s: %v", unitPath, err)
	}
	text := string(raw)
	if !strings.Contains(text, "ExecStart=/usr/local/bin/ruru-agent run --data-dir /var/lib/ruru/agent") {
		t.Fatalf("ruru-agent.service ExecStart is wrong:\n%s", text)
	}
	if strings.Contains(text, "ExecStart=/usr/bin/ruru-agent") {
		t.Fatalf("ruru-agent.service still contains old /usr/bin/ruru-agent ExecStart:\n%s", text)
	}
}
