// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"strings"
	"testing"
)

type fakeBitLockerDisableOps struct {
	vol         bitlockerVolume
	disabledMnt string
}

func (f *fakeBitLockerDisableOps) Status(_ context.Context, _ string) (bitlockerVolume, error) {
	return f.vol, nil
}

func (f *fakeBitLockerDisableOps) Enable(_ context.Context, _, _ string, _ bitlockerVolume, _ bool) (string, string, error) {
	return "", "", nil
}

func (f *fakeBitLockerDisableOps) Disable(_ context.Context, mount string) error {
	f.disabledMnt = mount
	return nil
}

func TestRunBitLockerDisableValidatesMountAndDisables(t *testing.T) {
	ops := &fakeBitLockerDisableOps{
		vol: bitlockerVolume{FullyDecrypted: false, ProtectionOn: true, IsOSVolume: false},
	}

	// Rejects malformed mount point.
	if _, err := runBitLockerDisable(context.Background(), ops, BitLockerDisableParams{Mount: "D:\\foo"}); err == nil {
		t.Fatal("expected error for invalid mount")
	}

	// Valid mount disables BitLocker.
	msg, err := runBitLockerDisable(context.Background(), ops, BitLockerDisableParams{Mount: "d:"})
	if err != nil {
		t.Fatalf("runBitLockerDisable: %v", err)
	}
	if ops.disabledMnt != "D:" {
		t.Fatalf("disabled mount = %q, want D:", ops.disabledMnt)
	}
	if !strings.Contains(msg, "D:") {
		t.Fatalf("msg = %q, want mention of D:", msg)
	}
}
