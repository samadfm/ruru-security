// SPDX-License-Identifier: AGPL-3.0-only
package linuxpackaging_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxServerServiceHardening(t *testing.T) {
	raw, err := os.ReadFile("ruru-server.service")
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if strings.Contains(s, "\r\n") {
		t.Fatal("ruru-server.service must use LF line endings, not CRLF")
	}
	for _, want := range []string{
		"User=ruru",
		"Group=ruru",
		"EnvironmentFile=/etc/ruru/server.env",
		"ExecStart=/usr/bin/ruru-server run",
		"NoNewPrivileges=yes",
		"ProtectSystem=strict",
		"ProtectHome=yes",
		"PrivateTmp=yes",
		"ReadWritePaths=/var/lib/ruru/server",
		"CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
		"RestrictNamespaces=yes",
		"LockPersonality=yes",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("ruru-server.service missing %q", want)
		}
	}
	if strings.Contains(s, "User=root") {
		t.Error("ruru-server.service must never run as root")
	}
}

func TestLinuxServerScriptsInvariantsAndSyntax(t *testing.T) {
	scripts := []string{"install-server.sh", "upgrade-server.sh", "uninstall-server.sh"}
	contents := make(map[string]string, len(scripts))
	for _, name := range scripts {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		s := string(raw)
		if strings.Contains(s, "\r\n") {
			t.Errorf("%s must use LF line endings, not CRLF", name)
		}
		if !strings.HasPrefix(s, "#!/usr/bin/env bash\n") {
			t.Errorf("%s must start with #!/usr/bin/env bash", name)
		}
		if !strings.Contains(s, "set -euo pipefail") {
			t.Errorf("%s missing set -euo pipefail", name)
		}
		contents[name] = s
	}

	// install-server.sh invariants
	inst := contents["install-server.sh"]
	for _, want := range []string{
		"ubuntu:24.04|debian:12",
		"postgresql-16",
		"apt.postgresql.org",
		"--public-name",
		"RURU_TLS_HOSTS=",
		`CONSOLE_ADDR="127.0.0.1:9443"`,
		"/var/lib/ruru/server",
		"/etc/ruru/server.env",
		"chmod 0600",
		"ruru-server migrate",
		"systemctl enable --now ruru-server.service",
	} {
		if !strings.Contains(inst, want) {
			t.Errorf("install-server.sh missing %q", want)
		}
	}

	// upgrade-server.sh invariants (CI manifest verification + rollback)
	upg := contents["upgrade-server.sh"]
	for _, want := range []string{
		"ci-manifest.json",
		`m.get("overall") != "PASSED"`,
		"Refusing upgrade",
		"Refusing tampered binary",
		"Refusing tampered console asset",
		"Refusing unexpected console file",
		"/usr/bin/ruru-server.prev",
		"ruru-server migrate",
		"rolling back to previous binary",
	} {
		if !strings.Contains(upg, want) {
			t.Errorf("upgrade-server.sh missing %q", want)
		}
	}

	// uninstall-server.sh invariants
	uninst := contents["uninstall-server.sh"]
	for _, want := range []string{
		"systemctl stop ruru-server.service",
		"systemctl disable ruru-server.service",
		"/etc/systemd/system/ruru-server.service",
		"--purge",
	} {
		if !strings.Contains(uninst, want) {
			t.Errorf("uninstall-server.sh missing %q", want)
		}
	}

	// Run bash -n if a usable bash is installed (e.g. Git Bash or Linux bash).
	bashBin := ""
	for _, candidate := range []string{`C:\Program Files\Git\bin\bash.exe`, "/bin/bash", "/usr/bin/bash"} {
		if _, err := os.Stat(candidate); err == nil {
			bashBin = candidate
			break
		}
	}
	if bashBin != "" {
		for _, name := range scripts {
			abs, _ := filepath.Abs(name)
			out, err := exec.Command(bashBin, "-n", abs).CombinedOutput()
			if err != nil {
				t.Errorf("bash -n %s failed: %v\n%s", name, err, string(out))
			}
		}
	}

	// Run shellcheck if installed on PATH.
	if sc, err := exec.LookPath("shellcheck"); err == nil {
		for _, name := range scripts {
			out, err := exec.Command(sc, name).CombinedOutput()
			if err != nil {
				t.Errorf("shellcheck %s failed: %v\n%s", name, err, string(out))
			}
		}
	}
}
