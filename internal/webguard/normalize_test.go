// SPDX-License-Identifier: AGPL-3.0-only

package webguard

import "testing"

func TestNormalize(t *testing.T) {
	tests := []struct {
		name string
		want string
		bad  bool
	}{
		{name: "Example.COM.", want: "example.com"},
		{name: "a", want: "a"},
		{name: "xn--bcher-kva.example", want: "xn--bcher-kva.example"},
		{name: "_ldap._tcp.dc._msdcs.example.org", want: "_ldap._tcp.dc._msdcs.example.org"},
		{name: "", bad: true},
		{name: ".", bad: true},
		{name: "example..com", bad: true},
		{name: "-bad.example", bad: true},
		{name: "bad-.example", bad: true},
		{name: "b\u00fccher.example", bad: true},
		{name: "127.0.0.1", bad: true},
		{name: "2001:db8::1", bad: true},
		{name: "a..", bad: true},
		{name: string(make([]byte, 64)), bad: true},
		{name: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com", want: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Normalize(tt.name)
			if tt.bad {
				if err == nil {
					t.Fatalf("Normalize(%q) succeeded with %q", tt.name, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Normalize(%q): %v", tt.name, err)
			}
			if got != tt.want {
				t.Fatalf("Normalize(%q) = %q, want %q", tt.name, got, tt.want)
			}
		})
	}
	tooLong := ""
	for i := 0; i < 4; i++ {
		if i > 0 {
			tooLong += "."
		}
		tooLong += "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	}
	tooLong += ".aa"
	if _, err := Normalize(tooLong); err == nil {
		t.Fatal("expected name over 253 bytes to fail")
	}
}

func FuzzNormalize(f *testing.F) {
	for _, seed := range []string{"example.com", "Example.COM.", "xn--bcher-kva.example", "", "b\u00fccher.example", "a..b", "127.0.0.1"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		got, err := Normalize(input)
		if err == nil {
			again, err := Normalize(got)
			if err != nil || again != got {
				t.Fatalf("normalization is not stable: %q -> %q -> %q (%v)", input, got, again, err)
			}
		}
	})
}
