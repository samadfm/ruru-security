// SPDX-License-Identifier: AGPL-3.0-only
package version

import (
	"testing"
)

func TestCompare(t *testing.T) {
	tests := []struct {
		name     string
		v1       string
		v2       string
		expected int
	}{
		{"equal simple", "1.0.0", "1.0.0", 0},
		{"equal with v prefix", "v1.0.0", "1.0.0", 0},
		{"equal with V prefix", "V1.0.0", "1.0.0", 0},
		{"v1 less than v2", "1.0.0", "2.0.0", -1},
		{"v1 greater than v2", "2.0.0", "1.0.0", 1},
		{"major version", "1.0.0", "1.1.0", -1},
		{"minor version", "1.1.0", "1.0.0", 1},
		{"patch version", "1.0.1", "1.0.0", 1},
		{"different length", "1.0", "1.0.0", 0},
		{"different length 2", "1.0.0", "1.0", 0},
		{"pre-release stripped", "1.0.0-alpha", "1.0.0", 0},
		{"pre-release stripped 2", "1.0.0-beta", "1.0.0-rc1", 0},
		{"complex versions", "10.20.30", "10.20.30", 0},
		{"complex versions 2", "10.20.30", "10.20.31", -1},
		{"complex versions 3", "10.20.31", "10.20.30", 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := Compare(tt.v1, tt.v2)
			if result != tt.expected {
				t.Errorf("Compare(%q, %q) = %d, want %d", tt.v1, tt.v2, result, tt.expected)
			}
		})
	}
}

func TestNormalize(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"simple", "1.0.0", "1.0.0"},
		{"v prefix", "v1.0.0", "1.0.0"},
		{"V prefix", "V1.0.0", "1.0.0"},
		{"pre-release", "1.0.0-alpha", "1.0.0"},
		{"pre-release 2", "1.0.0-beta.1", "1.0.0"},
		{"build metadata", "1.0.0+build.1", "1.0.0"},
		{"mixed", "v1.0.0-alpha+build", "1.0.0"},
		{"only numbers", "123", "123"},
		{"empty", "", ""},
		{"only letters", "abc", ""},
		{"numbers then letters", "1.2.3abc", "1.2.3"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := Normalize(tt.input)
			if result != tt.expected {
				t.Errorf("Normalize(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

func TestEqual(t *testing.T) {
	tests := []struct {
		name     string
		v1       string
		v2       string
		expected bool
	}{
		{"equal", "1.0.0", "1.0.0", true},
		{"equal with prefix", "v1.0.0", "1.0.0", true},
		{"not equal", "1.0.0", "2.0.0", false},
		{"pre-release equal", "1.0.0-alpha", "1.0.0-beta", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := Equal(tt.v1, tt.v2)
			if result != tt.expected {
				t.Errorf("Equal(%q, %q) = %v, want %v", tt.v1, tt.v2, result, tt.expected)
			}
		})
	}
}
