// SPDX-License-Identifier: AGPL-3.0-only
package main

import "testing"

func TestAgentMemoryLimitBytes(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  int64
	}{
		{name: "empty uses default", value: "", want: DefaultGoMemLimitBytes},
		{name: "minimum", value: "16", want: 16 << 20},
		{name: "middle", value: "40", want: 40 << 20},
		{name: "maximum", value: "64", want: 64 << 20},
		{name: "below range uses default", value: "15", want: DefaultGoMemLimitBytes},
		{name: "above range uses default", value: "65", want: DefaultGoMemLimitBytes},
		{name: "invalid uses default", value: "invalid", want: DefaultGoMemLimitBytes},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := agentMemoryLimitBytes(test.value); got != test.want {
				t.Fatalf("agentMemoryLimitBytes(%q) = %d, want %d", test.value, got, test.want)
			}
		})
	}
}
