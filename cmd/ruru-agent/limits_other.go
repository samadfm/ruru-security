//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
)

func trimWorkingSet() {
	debug.FreeOSMemory()
}

func applyOSResourceLimits(_ uintptr) (func(), error) {
	return func() {}, nil
}

func ensureSecureLogDir(dir string) error {
	cleanDir := filepath.Clean(dir)
	if err := os.MkdirAll(cleanDir, 0o700); err != nil {
		return fmt.Errorf("create log directory %s: %w", cleanDir, err)
	}
	return nil
}
