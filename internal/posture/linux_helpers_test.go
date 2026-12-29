// SPDX-License-Identifier: AGPL-3.0-only
package posture

import (
	"testing"
	"testing/fstest"
)

func TestLinuxProbeReaderWithFakeFS(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		files  map[string]string
		active []string
		probe  string
		want   any
	}{
		{name: "pending apt security update", files: map[string]string{
			"var/lib/dpkg/status": "Package: openssl\nVersion: 1.0-1\nStatus: install ok installed\n\n",
			"var/lib/apt/lists/mirror_dists_stable-security_main_binary-amd64_Packages": "Package: openssl\nVersion: 1.0-2\n\n",
		}, probe: "linux_pending_security_updates", want: 1},
		{name: "unattended updates enabled", files: map[string]string{"etc/apt/apt.conf.d/20auto-upgrades": "APT::Periodic::Unattended-Upgrade \"1\";\n"}, probe: "linux_unattended_upgrades", want: true},
		{name: "firewall active", active: []string{"inactive", "active", "inactive"}, probe: "linux_firewall_active", want: true},
		{name: "ssh configuration", files: map[string]string{"etc/ssh/sshd_config": "# PermitRootLogin yes\nPermitRootLogin no\nPasswordAuthentication no\n"}, probe: "linux_ssh_permit_root_login", want: "no"},
		{name: "ssh default", files: map[string]string{"etc/ssh/sshd_config": "# no overrides\n"}, probe: "linux_ssh_password_authentication", want: "yes"},
		{name: "reboot required", files: map[string]string{"run/reboot-required": ""}, probe: "linux_reboot_required", want: true},
		{name: "reboot not required", probe: "linux_reboot_required", want: false},
		{name: "sudo and wheel members", files: map[string]string{
			"etc/group":  "sudo:x:27:alice,bob\nwheel:x:10:bob,carol\n",
			"etc/passwd": "dave:x:1001:27::/home/dave:/bin/bash\n",
		}, probe: "linux_privileged_users", want: []string{"alice", "bob", "carol", "dave"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			files := make(fstest.MapFS, len(tc.files))
			for name, data := range tc.files {
				files[name] = &fstest.MapFile{Data: []byte(data)}
			}
			reader := linuxProbeReader{fsys: files, active: func() ([]string, error) { return tc.active, nil }}
			got, err := reader.Read(Probe{Type: ProbeBuiltin, Name: tc.probe})
			if err != nil {
				t.Fatalf("Read() error = %v", err)
			}
			if !equalProbeValue(got, tc.want) {
				t.Fatalf("Read() = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestDebianVersionNewer(t *testing.T) {
	t.Parallel()
	cases := []struct {
		candidate, installed string
		want                 bool
	}{
		{"1.2-2", "1.2-1", true},
		{"2:1.0", "1:9.9", true},
		{"1.0~rc1", "1.0", false},
		{"1.0", "1.0", false},
	}
	for _, tc := range cases {
		if got := debianVersionNewer(tc.candidate, tc.installed); got != tc.want {
			t.Errorf("debianVersionNewer(%q, %q) = %v, want %v", tc.candidate, tc.installed, got, tc.want)
		}
	}
}

func TestLinuxSSHValueIncludes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{
			name: "cloud init password setting",
			files: map[string]string{
				"test-ssh/sshd_config":                      "Include sshd_config.d/*.conf\n",
				"test-ssh/sshd_config.d/50-cloud-init.conf": "PasswordAuthentication yes\n",
			},
			want: "yes",
		},
		{
			name: "main setting precedes include",
			files: map[string]string{
				"test-ssh/sshd_config":                      "PasswordAuthentication no\nInclude sshd_config.d/*.conf\n",
				"test-ssh/sshd_config.d/50-cloud-init.conf": "PasswordAuthentication yes\n",
			},
			want: "no",
		},
		{
			name: "include loop stops at depth cap",
			files: map[string]string{
				"test-ssh/sshd_config": "Include level1.conf\n",
				"test-ssh/level1.conf": "Include level2.conf\n",
				"test-ssh/level2.conf": "Include level3.conf\n",
				"test-ssh/level3.conf": "Include level4.conf\n",
				"test-ssh/level4.conf": "Include level5.conf\n",
				"test-ssh/level5.conf": "PasswordAuthentication yes\n",
			},
			want: "no",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := make(fstest.MapFS, len(tc.files))
			for name, data := range tc.files {
				files[name] = &fstest.MapFile{Data: []byte(data)}
			}
			got, err := linuxSSHValueAt(files, "test-ssh", "PasswordAuthentication", "no")
			if err != nil {
				t.Fatalf("linuxSSHValueAt() error = %v", err)
			}
			if got != tc.want {
				t.Fatalf("linuxSSHValueAt() = %q, want %q", got, tc.want)
			}
		})
	}
}

func equalProbeValue(got, want any) bool {
	switch expected := want.(type) {
	case []string:
		actual, ok := got.([]string)
		if !ok || len(actual) != len(expected) {
			return false
		}
		for i := range actual {
			if actual[i] != expected[i] {
				return false
			}
		}
		return true
	default:
		return got == want
	}
}
