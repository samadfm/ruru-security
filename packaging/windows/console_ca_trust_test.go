// SPDX-License-Identifier: AGPL-3.0-only
package winpackaging_test

import (
	"os"
	"strings"
	"testing"
)

func TestWindowsServerInstallersTrustConsoleCAAndFirefox(t *testing.T) {
	for _, script := range []string{"install-server.ps1", "upgrade-local.ps1"} {
		raw, err := os.ReadFile(script)
		if err != nil {
			t.Fatalf("read %s: %v", script, err)
		}
		s := string(raw)
		for _, want := range []string{
			`Cert:\LocalMachine\Root`,
			`certutil.exe -addstore Root $consoleCaPath`,
			`$firefoxInstalled`,
			`HKLM:\SOFTWARE\Policies\Mozilla\Firefox\Certificates`,
			`ImportEnterpriseRoots`,
			`Enabled Firefox enterprise root trust`,
			`/api/v1/ca/console.crt`,
		} {
			if !strings.Contains(s, want) {
				t.Errorf("%s missing %q", script, want)
			}
		}
		if strings.Contains(s, "ruru-console-ca.der") {
			t.Errorf("%s must not reference non-existent ruru-console-ca.der", script)
		}
	}
}
