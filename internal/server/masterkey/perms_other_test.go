// SPDX-License-Identifier: AGPL-3.0-only
//go:build !windows

package masterkey

import (
	"os"
	"testing"
)

func makeWorldReadableForTest(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}
}
