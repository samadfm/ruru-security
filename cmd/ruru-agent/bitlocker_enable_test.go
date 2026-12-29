// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

const testRecoveryPassword = "111111-222222-333333-444444-555555-666666-777777-888888"

type fakeBitLockerOps struct {
	vol         bitlockerVolume
	statusErr   error
	enableErr   error
	disableErr  error
	enableCalls int
	disabled    int
	method      string
	tpmRequired bool
}

func (f *fakeBitLockerOps) Status(context.Context, string) (bitlockerVolume, error) {
	return f.vol, f.statusErr
}

func (f *fakeBitLockerOps) Enable(_ context.Context, _ string, method string, _ bitlockerVolume, tpmRequired bool) (string, string, error) {
	f.enableCalls++
	f.method = method
	f.tpmRequired = tpmRequired
	if f.enableErr != nil {
		return "", "", f.enableErr
	}
	return "{3F2504E0-4F89-41D3-9A0C-0305E82C3301}", testRecoveryPassword, nil
}

func (f *fakeBitLockerOps) Disable(context.Context, string) error {
	f.disabled++
	return f.disableErr
}

func fastBitLockerRetries(t *testing.T) {
	t.Helper()
	oldWait, oldAttempts := bitlockerUploadRetryWait, bitlockerUploadAttempts
	bitlockerUploadRetryWait = time.Millisecond
	bitlockerUploadAttempts = 3
	t.Cleanup(func() { bitlockerUploadRetryWait, bitlockerUploadAttempts = oldWait, oldAttempts })
}

func TestBitLockerEnableStoresKeyBeforeReportingSuccess(t *testing.T) {
	fastBitLockerRetries(t)
	ops := &fakeBitLockerOps{vol: bitlockerVolume{FullyDecrypted: true}}
	var gotMount, gotKeyID, gotPassword string
	upload := func(_ context.Context, mount, keyID, pw string) error {
		gotMount, gotKeyID, gotPassword = mount, keyID, pw
		return nil
	}
	detail, err := runBitLockerEnable(context.Background(), ops, upload, BitLockerEnableParams{Mount: "d:"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotMount != "D:" || gotKeyID == "" || gotPassword != testRecoveryPassword {
		t.Fatalf("key was not stored with the expected values")
	}
	if ops.method != "XTS_AES_256" {
		t.Fatalf("default method = %q, want XTS_AES_256", ops.method)
	}
	if ops.disabled != 0 {
		t.Fatalf("BitLocker must stay on after a stored key")
	}
	if strings.Contains(detail, testRecoveryPassword) {
		t.Fatalf("result text must never contain the recovery password")
	}
}

func TestBitLockerEnableTurnsOffAgainWhenKeyCannotBeStored(t *testing.T) {
	fastBitLockerRetries(t)
	ops := &fakeBitLockerOps{vol: bitlockerVolume{FullyDecrypted: true}}
	calls := 0
	upload := func(context.Context, string, string, string) error {
		calls++
		return errors.New("server said no " + testRecoveryPassword)
	}
	_, err := runBitLockerEnable(context.Background(), ops, upload, BitLockerEnableParams{Mount: "C:"})
	if err == nil {
		t.Fatalf("expected an error when the key cannot be stored")
	}
	if calls != 3 {
		t.Fatalf("upload attempts = %d, want 3", calls)
	}
	if ops.disabled != 1 {
		t.Fatalf("BitLocker must be turned off again, disable calls = %d", ops.disabled)
	}
	if strings.Contains(err.Error(), testRecoveryPassword) {
		t.Fatalf("error text must never contain the recovery password")
	}
}

func TestBitLockerEnableRetriesUploadThenSucceeds(t *testing.T) {
	fastBitLockerRetries(t)
	ops := &fakeBitLockerOps{vol: bitlockerVolume{FullyDecrypted: true}}
	calls := 0
	upload := func(context.Context, string, string, string) error {
		calls++
		if calls < 3 {
			return errors.New("temporary")
		}
		return nil
	}
	if _, err := runBitLockerEnable(context.Background(), ops, upload, BitLockerEnableParams{Mount: "C:"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ops.disabled != 0 || calls != 3 {
		t.Fatalf("calls = %d, disabled = %d", calls, ops.disabled)
	}
}

func TestBitLockerEnableLeavesProtectedDrivesAlone(t *testing.T) {
	fastBitLockerRetries(t)
	for name, vol := range map[string]bitlockerVolume{
		"protection on": {FullyDecrypted: true, ProtectionOn: true},
		"not decrypted": {FullyDecrypted: false},
	} {
		ops := &fakeBitLockerOps{vol: vol}
		upload := func(context.Context, string, string, string) error {
			t.Fatalf("%s: nothing should be uploaded", name)
			return nil
		}
		if _, err := runBitLockerEnable(context.Background(), ops, upload, BitLockerEnableParams{Mount: "C:"}); err != nil {
			t.Fatalf("%s: unexpected error: %v", name, err)
		}
		if ops.enableCalls != 0 {
			t.Fatalf("%s: Enable must not run", name)
		}
	}
}

func TestBitLockerEnableRejectsBadInput(t *testing.T) {
	fastBitLockerRetries(t)
	ok := func(context.Context, string, string, string) error { return nil }
	ops := &fakeBitLockerOps{vol: bitlockerVolume{FullyDecrypted: true}}
	if _, err := runBitLockerEnable(context.Background(), ops, ok, BitLockerEnableParams{Mount: `C:\Windows`}); err == nil {
		t.Fatalf("a path as mount must be rejected")
	}
	if _, err := runBitLockerEnable(context.Background(), nil, ok, BitLockerEnableParams{Mount: "C:"}); err == nil {
		t.Fatalf("a missing platform implementation must be an error")
	}
	if _, err := runBitLockerEnable(context.Background(), ops, nil, BitLockerEnableParams{Mount: "C:"}); err == nil {
		t.Fatalf("a missing uploader must be an error")
	}
	if ops.enableCalls != 0 {
		t.Fatalf("Enable must not run for bad input")
	}
	failing := &fakeBitLockerOps{vol: bitlockerVolume{FullyDecrypted: true}, enableErr: errors.New("boom " + testRecoveryPassword)}
	_, err := runBitLockerEnable(context.Background(), failing, ok, BitLockerEnableParams{Mount: "C:"})
	if err == nil || strings.Contains(err.Error(), testRecoveryPassword) {
		t.Fatalf("enable error must be reported without the password, got %v", err)
	}
}
