// SPDX-License-Identifier: AGPL-3.0-only
//go:build windows

package actions

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestFirewallExecutorUsesAbsoluteNetshFixedArgsOnly(t *testing.T) {
	type call struct {
		exe  string
		args []string
	}
	var calls []call
	exec := FirewallExecutor{
		Run: func(_ context.Context, exe string, args ...string) ([]byte, error) {
			calls = append(calls, call{exe: exe, args: append([]string(nil), args...)})
			if len(calls) == 1 {
				return []byte("State OFF\nState OFF\nState ON\n"), nil
			}
			if len(calls) == 2 {
				return []byte("Ok.\n"), nil
			}
			return []byte("State ON\nState ON\nState ON\n"), nil
		},
	}

	summary, err := exec.EnableFirewall(context.Background())
	if err != nil {
		t.Fatalf("EnableFirewall failed: %v", err)
	}
	if len(calls) != 3 {
		t.Fatalf("got %d calls, want 3", len(calls))
	}
	for i, c := range calls {
		// Compare case-insensitively on Windows since GetSystemDirectory may return different casing.
		if !strings.EqualFold(c.exe, `C:\Windows\System32\netsh.exe`) {
			t.Fatalf("call %d exe = %q, want absolute netsh.exe", i, c.exe)
		}
	}
	wantSet := []string{"advfirewall", "set", "allprofiles", "state", "on"}
	if !reflect.DeepEqual(calls[1].args, wantSet) {
		t.Fatalf("set args = %v, want %v", calls[1].args, wantSet)
	}
	if !strings.Contains(summary, "before=1, after=3") {
		t.Fatalf("unexpected summary: %q", summary)
	}

	// Failure propagates cleanly.
	failExec := FirewallExecutor{
		Run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			if len(args) > 1 && args[1] == "set" {
				return []byte("Access is denied."), errors.New("exit status 1")
			}
			return nil, nil
		},
	}
	if _, err := failExec.EnableFirewall(context.Background()); err == nil {
		t.Fatal("expected error when netsh set fails")
	}
}
