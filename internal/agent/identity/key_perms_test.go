// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package identity

import (
	"os"
	"path/filepath"
	"testing"
)

// TestOpenOrCreateWritesKeyOwnerOnly proves the agent writes its key file
// with owner-only permissions on platforms that store the key as a file
// (Linux, macOS). Windows keeps the key in CNG and has no key file, so this
// test is excluded there. If the 0o600 mode in OpenOrCreate is weakened (for
// example to 0o644), this test fails.
func TestOpenOrCreateWritesKeyOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	k, err := OpenOrCreate(Options{
		KeyName:    "ruru-perms-test-key",
		KeyDir:     dir,
		MachineKey: false,
		PreferTPM:  false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = k.Delete() }()
	path := filepath.Join(dir, "ruru-perms-test-key.key")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	perm := info.Mode().Perm()
	if perm&0o077 != 0 {
		t.Fatalf("agent key file mode %o is not owner-only (want 0o600)", perm)
	}
}
