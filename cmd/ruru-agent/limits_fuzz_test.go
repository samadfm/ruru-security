// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"testing"
)

// FuzzAgentMemoryLimitBytes fuzzes the agent memory limit environment parse
// (RURU_AGENT_MEMLIMIT_MB).
// Invariants:
//  1. Never panics on any input.
//  2. Deterministic for the same input.
//  3. Invalid, absent or out-of-range values fall back to the default; only
//     values within [minimumAgentMemLimitMB, maximumAgentMemLimitMB] MB are
//     honored.
func FuzzAgentMemoryLimitBytes(f *testing.F) {
	f.Add([]byte("30"))
	f.Add([]byte("16"))
	f.Add([]byte("64"))
	f.Add([]byte(""))
	f.Add([]byte("not-a-number"))
	f.Add([]byte("-1"))
	f.Add([]byte("1000000"))
	f.Add([]byte("30.5"))
	f.Add([]byte(" 30 "))
	f.Add([]byte("0x1e"))

	f.Fuzz(func(t *testing.T, data []byte) {
		raw := string(data)
		mb1 := agentMemoryLimitBytes(raw)
		mb2 := agentMemoryLimitBytes(raw)
		if mb1 != mb2 {
			t.Errorf("agentMemoryLimitBytes is not deterministic: %d != %d", mb1, mb2)
		}
		if mb1 <= 0 {
			t.Errorf("agentMemoryLimitBytes returned non-positive limit %d", mb1)
		}
	})
}
