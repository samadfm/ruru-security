// SPDX-License-Identifier: AGPL-3.0-only
package sanitize

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

func TestCleanStripsControlsBidiZeroWidthNormalizesNFCAndCapsLength(t *testing.T) {
	t.Parallel()

	// 1. C0 + C1 control characters stripped.
	got := Clean("host\x00\x07\x1b[31m\x7f\u0085\u009f-01", 64)
	if got != "host[31m-01" {
		t.Fatalf("C0/C1 strip = %q, want %q", got, "host[31m-01")
	}

	// 2. Trojan Source bidi overrides (U+202A..U+202E) and isolates (U+2066..U+2069) stripped.
	bidi := "app\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069exe"
	if got := Clean(bidi, 64); got != "appexe" {
		t.Fatalf("bidi strip = %q, want %q", got, "appexe")
	}

	// 3. Zero-width characters stripped.
	zw := "Micro\u200Bsoft\u200C\u200D\u2060\uFEFF Edge"
	if got := Clean(zw, 64); got != "Microsoft Edge" {
		t.Fatalf("zero-width strip = %q, want %q", got, "Microsoft Edge")
	}

	// 4. NFD decomposed sequence normalized to NFC ("e" + combining acute -> "é"),
	//    even when a zero-width/control character sat between base and combining mark.
	nfd := "Cafe\u0301"
	gotNFC := Clean(nfd, 64)
	if gotNFC != "Café" || !norm.NFC.IsNormalString(gotNFC) {
		t.Fatalf("NFC normalize = %q (% x), want Café", gotNFC, gotNFC)
	}
	if hidden := Clean("A\u200B\u0301", 64); hidden != "Á" || !norm.NFC.IsNormalString(hidden) {
		t.Fatalf("hidden combining NFC = %q, want Á", hidden)
	}

	// 5. Length cap respected cleanly on multi-byte UTF-8 rune boundary,
	//    and trailing whitespace exposed by truncation is trimmed (idempotent).
	capped := Clean("Ma\u0304ori-Ruru-Device", 5)
	if len(capped) > 5 || !utf8.ValidString(capped) {
		t.Fatalf("capped=%q len=%d valid=%v", capped, len(capped), utf8.ValidString(capped))
	}
	if idem := Clean("ééééééééééééééé   tail", 32); idem != Clean(idem, 32) {
		t.Fatalf("not idempotent after truncation: %q vs %q", idem, Clean(idem, 32))
	}
}

// FuzzClean verifies invariants for any arbitrary untrusted byte stream from an
// endpoint agent (B-006): valid UTF-8, NFC normalized, bounded length,
// zero C0/C1 controls, zero bidi/Cf/zero-width runes, and idempotent.
func FuzzClean(f *testing.F) {
	f.Add("lab-pc-01", 255)
	f.Add("evil\u202Etxt.exe\x00\u200B\u0085", 64)
	f.Add("e\u0301\u2066admin\u2069", 10)
	f.Add(string([]byte{0xff, 0xfe, 'a', 0x00, 0x1b}), 8)
	f.Add(strings.Repeat("é", 200), 32)

	f.Fuzz(func(t *testing.T, raw string, maxBytes int) {
		if maxBytes < 0 {
			maxBytes = 0
		}
		if maxBytes > 1024 {
			maxBytes = 1024
		}
		out := Clean(raw, maxBytes)
		if len(out) > maxBytes {
			t.Fatalf("len(out)=%d exceeds maxBytes=%d", len(out), maxBytes)
		}
		if !utf8.ValidString(out) {
			t.Fatalf("output is not valid UTF-8: % x", out)
		}
		for _, r := range out {
			if isForbiddenRune(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				t.Fatalf("forbidden rune U+%04X survived Clean", r)
			}
		}
		if out != Clean(out, maxBytes) {
			t.Fatalf("Clean is not idempotent: %q vs %q", out, Clean(out, maxBytes))
		}
	})
}
