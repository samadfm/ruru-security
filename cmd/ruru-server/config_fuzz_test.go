// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"testing"
)

// FuzzLoadConfig fuzzes ruru-server environment configuration parsing.
// Invariants:
//  1. Never panics on any environment input.
//  2. Deterministic: the same environment always yields the same config or
//     the same validation error.
//  3. Invalid addresses, modes and proxies are rejected as errors, never as
//     panics, and defaults are applied when values are absent.
func FuzzLoadConfig(f *testing.F) {
	seed := map[string]string{
		"RURU_AGENT_ADDR":      ":8443",
		"RURU_CONSOLE_ADDR":    "127.0.0.1:9443",
		"RURU_CONSOLE_MODE":    "localhost",
		"RURU_DATA_DIR":        "C:\\Ruru\\data",
		"RURU_DATABASE_URL":    "postgres://ruru:password@localhost:55432/ruru?sslmode=disable",
		"RURU_MASTER_KEY_FILE": "C:\\Ruru\\keys\\master.key",
		"RURU_TLS_HOSTS":       "localhost,127.0.0.1",
		"RURU_TRUSTED_PROXIES": "127.0.0.1/32",
	}
	seedBytes, _ := json.Marshal(seed)
	f.Add(seedBytes)
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))

	f.Fuzz(func(t *testing.T, data []byte) {
		var env map[string]string
		if err := json.Unmarshal(data, &env); err != nil {
			return
		}
		getenv := func(key string) string {
			return env[key]
		}

		cfg1, err1 := LoadConfig(getenv)
		cfg2, err2 := LoadConfig(getenv)
		if (err1 == nil) != (err2 == nil) {
			t.Errorf("LoadConfig is not deterministic: err1=%v err2=%v", err1, err2)
		}
		if err1 == nil {
			if cfg2.AgentAddr != cfg1.AgentAddr || cfg2.ConsoleAddr != cfg1.ConsoleAddr {
				t.Errorf("LoadConfig config is not deterministic")
			}
			// Defaults must always be applied on success.
			if cfg1.AgentAddr == "" || cfg1.ConsoleAddr == "" {
				t.Errorf("LoadConfig applied empty listen address")
			}
		}
	})
}
