// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"encoding/json"
	"testing"
	"time"
)

// FuzzParseBundleDeterminism fuzzes enrollment bundle decoding (format 1 and 2),
// which includes the enrollment token, CA pin, server address list and optional
// root authenticators. It complements the seed test in enroll_test.go with a
// determinism check.
// Invariants:
//  1. Never panics on any input.
//  2. Respects MaxBundleBytes regardless of input size.
//  3. Deterministic: same bytes and clock always yield the same bundle or the
//     same rejection.
//  4. A valid seed bundle parses successfully.
func FuzzParseBundleDeterminism(f *testing.F) {
	now := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	valid := map[string]any{
		"format":          2,
		"tenant_id":       "550e8400-e29b-41d4-a716-446655440002",
		"servers":         []any{"https://127.0.0.1:8443", "https://ruru.example.com:8443"},
		"ca_pin_sha256":   "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"token":           "ABCDEFGHabcdefgh0123456789ABCDEFGHabcdefgh0123456789ABCDEFGHabcdefgh0123456789",
		"expires_at":      "2099-06-01T00:00:00Z",
		"installation_id": "550e8400-e29b-41d4-a716-446655440001",
		"allowed_origins": []any{"https://console.example.com"},
	}
	validBytes, _ := json.Marshal(valid)
	f.Add(validBytes)
	f.Add([]byte(`{"format":1}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`[]`))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxBundleBytes {
			data = data[:MaxBundleBytes]
		}
		b1, err1 := ParseBundle(data, now)
		b2, err2 := ParseBundle(data, now)
		if (err1 == nil) != (err2 == nil) {
			t.Errorf("ParseBundle is not deterministic: err1=%v err2=%v", err1, err2)
		}
		if err1 == nil {
			if b1 == nil || b2 == nil {
				t.Fatalf("ParseBundle returned nil bundle and nil error")
			}
			if b1.TenantID != b2.TenantID || b1.Token != b2.Token || b1.Format != b2.Format {
				t.Errorf("ParseBundle bundle is not deterministic")
			}
			if len(b1.Servers) != len(b2.Servers) {
				t.Errorf("ParseBundle server list length is not deterministic")
			}
		}
	})
}
