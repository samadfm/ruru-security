// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"bytes"
	"encoding/json"
	"testing"
)

// FuzzCanonicalizeJSON tests the JCS canonicalizer with arbitrary input.
// Invariants:
// 1. No panic on any input
// 2. canonicalize(canonicalize(x)) == canonicalize(x) (idempotence)
// 3. Valid JSON input produces valid JSON output
// 4. Output is deterministic for the same input
func FuzzCanonicalizeJSON(f *testing.F) {
	// Seed corpus with common JSON structures
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"a":1,"b":2}`))
	f.Add([]byte(`{"b":2,"a":1}`))
	f.Add([]byte(`[1,2,3]`))
	f.Add([]byte(`{"nested":{"a":1}}`))
	f.Add([]byte(`{"a":null,"b":true,"c":false}`))
	f.Add([]byte(`{"num":123.456}`))
	f.Add([]byte(`{"str":"hello world"}`))
	f.Add([]byte(`{"unicode":"\u00e9\u00f1"}`))
	f.Add([]byte(`{"empty":{}}`))
	f.Add([]byte(`{"arr":[]}`))
	f.Add([]byte(`{"a":1,"b":{"c":2}}`))
	f.Add([]byte(`{"a":[{"b":1},{"c":2}]}`))
	f.Add([]byte(`{"\u0000":1}`)) // edge case
	f.Add([]byte(`{"key with spaces": "value"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		// Test 1: No panic on any input
		canonical1, err := CanonicalizeJSON(data)
		if err != nil {
			// Invalid JSON is expected to error, that's fine
			return
		}

		// Test 2: Idempotence - canonicalize(canonicalize(x)) == canonicalize(x)
		canonical2, err := CanonicalizeJSON(canonical1)
		if err != nil {
			t.Errorf("canonical output failed to canonicalize: %v", err)
			return
		}
		if !bytes.Equal(canonical1, canonical2) {
			t.Errorf("canonicalize is not idempotent: %s != %s", canonical1, canonical2)
			return
		}

		// Test 3: Output is valid JSON
		var v any
		if err := json.Unmarshal(canonical1, &v); err != nil {
			t.Errorf("canonical output is not valid JSON: %v", err)
			return
		}

		// Test 4: Deterministic output for same input
		canonical3, err := CanonicalizeJSON(data)
		if err != nil {
			t.Errorf("second canonicalize failed: %v", err)
			return
		}
		if !bytes.Equal(canonical1, canonical3) {
			t.Errorf("canonicalize is not deterministic: %s != %s", canonical1, canonical3)
			return
		}

		// Test 5: Round-trip decode then encode preserves semantic equality
		var original any
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if err := dec.Decode(&original); err == nil && !dec.More() {
			reencoded, err := CanonicalizeValue(original)
			if err != nil {
				t.Errorf("re-encode failed: %v", err)
				return
			}
			if !bytes.Equal(canonical1, reencoded) {
				t.Errorf("decode-encode round-trip differs: %s != %s", canonical1, reencoded)
			}
		}
	})
}

// FuzzCanonicalizeValue tests CanonicalizeValue with arbitrary JSON input.
func FuzzCanonicalizeValue(f *testing.F) {
	seed1, _ := json.Marshal(map[string]any{"a": 1})
	seed2, _ := json.Marshal(map[string]any{"b": 2, "a": 1})
	seed3, _ := json.Marshal([]any{1, 2, 3})
	seed4, _ := json.Marshal(map[string]any{"nested": map[string]any{"a": 1}})
	seed5, _ := json.Marshal(map[string]any{"num": json.Number("123.456")})
	seed6, _ := json.Marshal(map[string]any{"str": "hello"})
	f.Add(seed1)
	f.Add(seed2)
	f.Add(seed3)
	f.Add(seed4)
	f.Add(seed5)
	f.Add(seed6)
	f.Fuzz(func(t *testing.T, data []byte) {
		var v any
		if err := json.Unmarshal(data, &v); err != nil {
			return
		}
		canonical1, err := CanonicalizeValue(v)
		if err != nil {
			return
		}
		canonical2, err := CanonicalizeValue(v)
		if err != nil {
			t.Errorf("second canonicalize failed: %v", err)
			return
		}
		if !bytes.Equal(canonical1, canonical2) {
			t.Errorf("CanonicalizeValue is not deterministic")
		}
	})
}
