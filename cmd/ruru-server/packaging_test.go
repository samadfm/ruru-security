// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPackagingEnforcesLeastPrivilegePostgresRoles verifies the T-057 / T-032
// requirement that both Docker Compose and the Windows installer create
// ruru_owner (schema owner) and ruru_app (NOSUPERUSER NOBYPASSRLS) and never
// connect ruru-server as a superuser or table owner.
func TestPackagingEnforcesLeastPrivilegePostgresRoles(t *testing.T) {
	t.Parallel()

	repoRoot := filepath.Join("..", "..")

	checks := []struct {
		rel  string
		want []string
	}{
		{
			rel: filepath.Join("deploy", "init", "00-init-ruru.sh"),
			want: []string{
				"CREATE ROLE ruru_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS",
				"CREATE ROLE ruru_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS",
				"--username ruru_owner --dbname ruru",
				"/ruru-migrations/*.sql",
			},
		},
		{
			rel: filepath.Join("deploy", "docker-compose.yml"),
			want: []string{
				"00-init-ruru.sh",
				"postgres://ruru_app:",
				"127.0.0.1}:9443:9443",
				"8443:8443",
			},
		},
		{
			rel: filepath.Join("packaging", "windows", "install-server.ps1"),
			want: []string{
				"CREATE ROLE ruru_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS",
				"CREATE ROLE ruru_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS",
				"-U ruru_owner -d ruru",
				"postgres://ruru_app:",
				"Get-RuruPrimaryLanInterface",
				"DestinationPrefix '0.0.0.0/0'",
				"$fwParams['InterfaceAlias']",
				"$fwParams['LocalAddress']",
			},
		},
		{
			rel: filepath.Join("packaging", "windows", "upgrade-local.ps1"),
			want: []string{
				"Get-RuruPrimaryLanInterface",
				"DestinationPrefix '0.0.0.0/0'",
				"$fwParams['InterfaceAlias']",
				"$fwParams['LocalAddress']",
			},
		},
	}

	for _, tc := range checks {
		data, err := os.ReadFile(filepath.Join(repoRoot, tc.rel)) // #nosec G304 -- static repo-relative test fixture paths.
		if err != nil {
			t.Fatalf("read %s: %v", tc.rel, err)
		}
		text := string(data)
		for _, sub := range tc.want {
			if !strings.Contains(text, sub) {
				t.Errorf("%s missing required security clause %q", tc.rel, sub)
			}
		}
	}
}
