// SPDX-License-Identifier: AGPL-3.0-only

package ipc

import (
	"strings"
	"testing"
)

// FuzzValidatePathSyntax tests path validation with arbitrary strings.
func FuzzValidatePathSyntax(f *testing.F) {
	f.Add([]byte(`C:\Users\Admin\file.txt`))
	f.Add([]byte(`C:\`))
	f.Add([]byte(`D:\`))
	f.Add([]byte(`../etc/passwd`))
	f.Add([]byte(`\\?\C:\Windows`))
	f.Add([]byte(`\\.\PHYSICALDRIVE0`))
	f.Add([]byte(`C:\Windows\System32\drivers\etc\hosts:`))
	f.Add([]byte(`con`))
	f.Add([]byte(`COM1`))
	f.Add([]byte(`C:\path with trailing space `))
	f.Add([]byte(`C:\path with trailing dot.`))

	f.Fuzz(func(t *testing.T, data []byte) {
		p := string(data)
		_ = ValidatePathSyntax(p)
		_ = ValidateScanPathSyntax(p)
		_ = strings.ToLower(p)
	})
}

// FuzzParseBlockableIP tests IP parsing for firewall block rules.
func FuzzParseBlockableIP(f *testing.F) {
	f.Add([]byte("127.0.0.1"))
	f.Add([]byte("192.168.1.1"))
	f.Add([]byte("::1"))
	f.Add([]byte("255.255.255.255"))
	f.Add([]byte("0.0.0.0"))
	f.Add([]byte("not an ip"))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, data []byte) {
		s := string(data)
		if len(s) > 45 {
			s = s[:45]
		}
		_, _ = ParseBlockableIP(s)
	})
}

// FuzzTextValidators tests the low-level text validators with arbitrary input.
func FuzzTextValidators(f *testing.F) {
	f.Add([]byte("550e8400-e29b-41d4-a716-446655440000"))
	f.Add([]byte("550E8400-E29B-41D4-A716-446655440000")) // upper case must fail
	f.Add([]byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"))
	f.Add([]byte("clean text for notes"))
	f.Add([]byte("text with \u202e bidi override"))
	f.Add([]byte("text with control \x07 char"))
	f.Add([]byte("invalid utf-8 \xff\xfe"))

	f.Fuzz(func(t *testing.T, data []byte) {
		s := string(data)
		_ = IsUUID(s)
		_ = IsSHA256(s)
		_ = IsCursor(s)
		_ = IsCleanText(s, 0, 4096)
		_, _ = ParseTime(s)
	})
}
