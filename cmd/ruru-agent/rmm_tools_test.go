// SPDX-License-Identifier: AGPL-3.0-only
package main

import "testing"

func TestEscapePowerShellArgumentDoublesAllQuoteForms(t *testing.T) {
	in := "a'b\u2018c\u2019d\u201ae\u201bf"
	want := "a''b\u2018\u2018c\u2019\u2019d\u201a\u201ae\u201b\u201bf"
	if got := escapePowerShellArgument(in); got != want {
		t.Fatalf("escape = %q, want %q", got, want)
	}
}

func TestValidateRMMNameRejectsInjection(t *testing.T) {
	for _, bad := range []string{"x'; calc; '", "x\u2019;calc", "a;b", "a`b", "a|b", "$(calc)x"} {
		if err := validateRMMName("service_name", bad); err == nil {
			t.Fatalf("name %q was accepted", bad)
		}
	}
	for _, good := range []string{"Spooler", "WinDefend", "Windows Update", "Microsoft-Windows-PowerShell/Operational", "svc*", ""} {
		if err := validateRMMName("service_name", good); err != nil {
			t.Fatalf("name %q rejected: %v", good, err)
		}
	}
}
