// SPDX-License-Identifier: AGPL-3.0-only
package main

import "testing"

func TestRoleFromProductType(t *testing.T) {
	cases := []struct {
		in             string
		server, critic bool
	}{
		{"WinNT", false, false},
		{"winnt ", false, false},
		{"ServerNT", true, false},
		{"LanmanNT", true, true},
		{"", true, false},
		{"something else", true, false},
	}
	for _, c := range cases {
		s, k := roleFromProductType(c.in)
		if s != c.server || k != c.critic {
			t.Errorf("%q: got %v %v, want %v %v", c.in, s, k, c.server, c.critic)
		}
	}
}
