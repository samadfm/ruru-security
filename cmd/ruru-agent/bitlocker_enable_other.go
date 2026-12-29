// SPDX-License-Identifier: AGPL-3.0-only
//go:build !windows

package main

// newBitLockerOps returns nil: BitLocker only exists on Windows.
func newBitLockerOps() bitlockerOps { return nil }
