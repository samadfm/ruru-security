// SPDX-License-Identifier: AGPL-3.0-only
package main

import "testing"

func TestResolveRequireSignedDownload(t *testing.T) {
	t.Setenv("RURU_REQUIRE_SIGNED_DOWNLOAD", "")

	cases := []struct {
		name  string
		hosts []string
		want  bool
	}{
		{"empty LAN default", nil, false},
		{"localhost and RFC1918", []string{"localhost", "127.0.0.1", "192.168.77.15", "ruru.local"}, false},
		{"public FQDN defaults on", []string{"192.168.77.15", "ruru.example.co.nz"}, true},
		{"public IPv4 defaults on", []string{"203.0.113.10"}, true},
		{"public IPv6 defaults on", []string{"2001:db8::1"}, true},
	}
	for _, tc := range cases {
		if got := resolveRequireSignedDownload(tc.hosts); got != tc.want {
			t.Errorf("%s (%v): got %v want %v", tc.name, tc.hosts, got, tc.want)
		}
	}

	t.Setenv("RURU_REQUIRE_SIGNED_DOWNLOAD", "true")
	if !resolveRequireSignedDownload([]string{"localhost"}) {
		t.Error("explicit true override did not enable signed downloads")
	}
	t.Setenv("RURU_REQUIRE_SIGNED_DOWNLOAD", "false")
	if resolveRequireSignedDownload([]string{"ruru.example.co.nz"}) {
		t.Error("explicit false override did not disable signed downloads")
	}
}

func TestA1LoadConfigTrustedProxies(t *testing.T) {
	t.Parallel()

	// Default empty RURU_TRUSTED_PROXIES -> nil (X-Forwarded-For ignored).
	cfg, err := LoadConfig(func(k string) string { return "" })
	if err != nil {
		t.Fatalf("LoadConfig default: %v", err)
	}
	if len(cfg.TrustedProxies) != 0 {
		t.Fatalf("default TrustedProxies = %v, want empty", cfg.TrustedProxies)
	}

	// Valid comma-separated IP + CIDR list parses cleanly.
	cfg2, err := LoadConfig(func(k string) string {
		if k == "RURU_TRUSTED_PROXIES" {
			return "127.0.0.1, 172.18.0.0/16, ::1/128"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("LoadConfig valid proxies: %v", err)
	}
	if len(cfg2.TrustedProxies) != 3 {
		t.Fatalf("TrustedProxies len = %d, want 3 (%v)", len(cfg2.TrustedProxies), cfg2.TrustedProxies)
	}

	// Malformed CIDR fails startup loudly.
	if _, err := LoadConfig(func(k string) string {
		if k == "RURU_TRUSTED_PROXIES" {
			return "127.0.0.1, not-a-cidr"
		}
		return ""
	}); err == nil {
		t.Fatalf("expected LoadConfig to reject invalid RURU_TRUSTED_PROXIES")
	}
}
