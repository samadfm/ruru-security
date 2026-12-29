// SPDX-License-Identifier: AGPL-3.0-only

// Package sanitize provides the single shared server-side sanitizer for all
// untrusted strings arriving from endpoint agents (hostname, OS strings,
// software names, publishers, network adapters, posture checks, and alerts, B-006).
package sanitize

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Clean normalizes s to Unicode NFC, strips invalid UTF-8, C0/C1 control
// characters, Trojan Source bidirectional overrides and isolates (U+202A..U+202E,
// U+2066..U+2069, and all Unicode Cf format controls), and zero-width characters
// (U+200B..U+200D, U+2060, U+FEFF, U+180E), then trims whitespace and caps the
// output to maxBytes on a valid UTF-8 rune boundary.
func Clean(s string, maxBytes int) string {
	if s == "" || maxBytes <= 0 {
		return ""
	}
	valid := strings.ToValidUTF8(s, "")

	// Strip forbidden control/bidi/zero-width runes FIRST so an attacker cannot
	// hide decomposed combining sequences behind stripped characters, then NFC
	// normalize and strip once more in case normalization exposed any Cf rune.
	stripped := stripForbidden(valid)
	normalized := stripForbidden(norm.NFC.String(stripped))
	cleaned := strings.TrimSpace(normalized)
	return strings.TrimSpace(truncateUTF8(cleaned, maxBytes))
}

func stripForbidden(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isForbiddenRune(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isForbiddenRune(r rune) bool {
	if r == utf8.RuneError {
		return true
	}
	// C0 (0x00-0x1F, 0x7F) and C1 (0x80-0x9F) control characters.
	if r <= 0x1F || (r >= 0x7F && r <= 0x9F) || unicode.IsControl(r) {
		return true
	}
	// Trojan Source bidi overrides/isolates & directional marks.
	if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) ||
		r == 0x200E || r == 0x200F || r == 0x061C {
		return true
	}
	// Zero-width characters & BOM.
	if r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xFEFF || r == 0x180E {
		return true
	}
	// Any remaining Unicode format (Cf) characters.
	return unicode.Is(unicode.Cf, r)
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) == 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
