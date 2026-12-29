// SPDX-License-Identifier: AGPL-3.0-only

package signedcmd

import (
	"encoding/json"
	"strings"
	"testing"
)

// FuzzScriptRunParams fuzzes script.run parameter decoding and validation
// (the canonical script params surface, including the 64 KiB params cap).
// Invariants:
// 1. Never panics on any input.
// 2. Validate is deterministic for the same input.
// 3. params JSON over maxScriptParamBytes is rejected.
// 4. Valid params round-trip through encode/decode unchanged.
func FuzzScriptRunParams(f *testing.F) {
	valid := map[string]any{
		"script_id": "550e8400-e29b-41d4-a716-446655440000",
		"version":   1,
		"params":    map[string]any{"key": "value"},
	}
	validBytes, _ := json.Marshal(valid)
	f.Add(validBytes)
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`"not an object"`))

	f.Fuzz(func(t *testing.T, data []byte) {
		var p ScriptRunParams
		if err := json.Unmarshal(data, &p); err != nil {
			return
		}

		err1 := p.Validate()
		err2 := p.Validate()
		if (err1 == nil) != (err2 == nil) {
			t.Errorf("ScriptRunParams.Validate is not deterministic: err1=%v err2=%v", err1, err2)
		}

		if err1 == nil {
			if strings.TrimSpace(p.ScriptID) == "" {
				t.Errorf("Validate accepted empty script_id")
			}
			if p.Version < 1 {
				t.Errorf("Validate accepted version < 1")
			}
			if len(p.ScriptID) > maxScriptIDLen {
				t.Errorf("Validate accepted over-long script_id")
			}
			paramsJSON, marshalErr := json.Marshal(p.Params)
			if marshalErr != nil {
				t.Errorf("valid params failed to marshal: %v", marshalErr)
			}
			if len(paramsJSON) > maxScriptParamBytes {
				t.Errorf("Validate accepted params over %d KiB", maxScriptParamBytes/1024)
			}

			// Round-trip stability.
			reencoded, err := json.Marshal(p)
			if err != nil {
				t.Errorf("re-marshal failed: %v", err)
				return
			}
			var again ScriptRunParams
			if err := json.Unmarshal(reencoded, &again); err != nil {
				t.Errorf("re-decode failed: %v", err)
				return
			}
			againJSON, _ := json.Marshal(again)
			origJSON, _ := json.Marshal(p)
			if string(againJSON) != string(origJSON) {
				t.Errorf("script run params not round-trip stable")
			}
		}
	})
}
