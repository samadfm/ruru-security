//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package setup

import (
	"os"
	"path/filepath"
)

func writeBootstrapFile(path, content string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}
