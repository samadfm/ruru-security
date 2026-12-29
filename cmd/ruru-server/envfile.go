// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// parseEnvReader extracts RURU_* KEY=VALUE pairs from r, stripping UTF-8 BOMs,
// comments, and whitespace without overwriting existing keys.
func parseEnvReader(r io.Reader) map[string]string {
	out := make(map[string]string)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		if key == "" || !strings.HasPrefix(key, "RURU_") {
			continue
		}
		out[key] = val
	}
	return out
}

// loadEnvFileIfPresent reads KEY=VALUE pairs from path (for example
// C:\ProgramData\Ruru\Server\server.env when running as a Windows service)
// into process environment variables without overwriting explicitly set env vars.
func loadEnvFileIfPresent(path string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	cleaned := filepath.Clean(path)
	dir := filepath.Dir(cleaned)
	base := filepath.Base(cleaned)
	if base == "" || base == "." || base == string(filepath.Separator) {
		return
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(base)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()

	for key, val := range parseEnvReader(f) {
		if _, exists := os.LookupEnv(key); !exists {
			_ = os.Setenv(key, val)
		}
	}
}
