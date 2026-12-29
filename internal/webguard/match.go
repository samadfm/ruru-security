// SPDX-License-Identifier: AGPL-3.0-only

package webguard

import (
	"fmt"
	"strings"
)

// Set is an immutable collection of normalized domain names.
type Set struct {
	names map[string]struct{}
}

// NewSet builds a set from domain names, normalizing each name once.
func NewSet(names []string) (*Set, error) {
	set := &Set{names: make(map[string]struct{}, len(names))}
	for _, name := range names {
		normalized, err := Normalize(name)
		if err != nil {
			return nil, err
		}
		if strings.Count(normalized, ".") < 1 {
			return nil, fmt.Errorf("list entry %q must have at least two labels", normalized)
		}
		set.names[normalized] = struct{}{}
	}
	return set, nil
}

// Match reports whether name exactly matches a stored name or is its subdomain.
func (s *Set) Match(name string) (bool, error) {
	normalized, err := Normalize(name)
	if err != nil {
		return false, err
	}
	return s.matchNormalized(normalized), nil
}

func (s *Set) matchNormalized(normalized string) bool {
	for candidate := normalized; ; {
		if _, ok := s.names[candidate]; ok {
			return true
		}
		dot := strings.IndexByte(candidate, '.')
		if dot < 0 {
			break
		}
		candidate = candidate[dot+1:]
	}
	return false
}

// validSuffix extracts the longest valid ASCII domain suffix (with at least 2
// labels) from a name that failed full Normalize.
func validSuffix(name string) string {
	trimmed := strings.TrimSuffix(name, ".")
	if trimmed == "" {
		return ""
	}
	start := 0
	if len(trimmed) > 254 {
		start = len(trimmed) - 254
	}
	tail := trimmed[start:]
	for i := 0; i < len(tail); i++ {
		if tail[i] != '.' {
			continue
		}
		candidate := tail[i+1:]
		if !strings.ContainsRune(candidate, '.') {
			break
		}
		if normalized, err := Normalize(candidate); err == nil {
			return normalized
		}
	}
	return ""
}

// ShouldBlock applies the web protection lookup rule: any allow match wins over
// all block matches. It reports true when a name is blocked. If Normalize
// rejects the full name, ShouldBlock still matches any valid multi-label suffix
// against the block sets so malformed wire labels under a blocklisted domain
// fail closed. Unlisted invalid names return false with the
// normalization error.
func ShouldBlock(name string, allows, blocks []*Set) (bool, error) {
	normalized, err := Normalize(name)
	if err != nil {
		if suffix := validSuffix(name); suffix != "" {
			for _, set := range blocks {
				if set.matchNormalized(suffix) {
					return true, nil
				}
			}
		}
		return false, err
	}
	for _, set := range allows {
		if set.matchNormalized(normalized) {
			return false, nil
		}
	}
	for _, set := range blocks {
		if set.matchNormalized(normalized) {
			return true, nil
		}
	}
	return false, nil
}
