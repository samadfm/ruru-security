// SPDX-License-Identifier: AGPL-3.0-only
//go:build !windows

package masterkey

import (
	"fmt"
	"os"
	"path/filepath"
)

func dpapiProtect(_ []byte) ([]byte, error)   { return nil, ErrDPAPIUnsupported }
func dpapiUnprotect(_ []byte) ([]byte, error) { return nil, ErrDPAPIUnsupported }

// checkKeyFilePermissions refuses group- or world-accessible key files on Unix.
func checkKeyFilePermissions(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return ErrInvalidKey
	}
	if info.Mode().Perm()&0o077 != 0 {
		return ErrUnsafeKeyPerms
	}
	return nil
}

func writeKeyFileRestricted(path string, content []byte) error {
	cleaned := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(cleaned))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	f, err := root.OpenFile(filepath.Base(cleaned), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(cleaned, 0o600); err != nil {
		return fmt.Errorf("masterkey: chmod 0600: %w", err)
	}
	return nil
}
