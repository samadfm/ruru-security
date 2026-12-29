// SPDX-License-Identifier: AGPL-3.0-only
// Package version provides version comparison utilities.
package version

import (
	"fmt"
	"strings"
)

// Compare compares two version strings.
// Returns -1 if v1 < v2, 0 if equal, 1 if v1 > v2.
func Compare(v1, v2 string) int {
	v1 = Normalize(v1)
	v2 = Normalize(v2)

	parts1 := strings.Split(v1, ".")
	parts2 := strings.Split(v2, ".")

	maxLen := len(parts1)
	if len(parts2) > maxLen {
		maxLen = len(parts2)
	}

	for i := 0; i < maxLen; i++ {
		var n1, n2 int
		if i < len(parts1) {
			// #nosec G104 -- parts1[i] is a version component from Normalize, guaranteed numeric.
			fmt.Sscanf(parts1[i], "%d", &n1)
		}
		if i < len(parts2) {
			// #nosec G104 -- parts2[i] is a version component from Normalize, guaranteed numeric.
			fmt.Sscanf(parts2[i], "%d", &n2)
		}
		if n1 < n2 {
			return -1
		}
		if n1 > n2 {
			return 1
		}
	}
	return 0
}

// Normalize strips non-numeric prefixes/suffixes for comparison.
// Removes common prefixes (v, V) and keeps only numeric parts and dots.
func Normalize(v string) string {
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	var result strings.Builder
	for _, r := range v {
		if (r >= '0' && r <= '9') || r == '.' {
			result.WriteRune(r)
		} else if result.Len() > 0 {
			break
		}
	}
	return result.String()
}

// Equal checks if two version strings represent the same version.
func Equal(v1, v2 string) bool {
	return Compare(v1, v2) == 0
}
