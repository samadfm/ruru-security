//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package guard

import (
	"context"
	"time"
)

// DefenderManager interface for checking and enforcing Defender protection.
type DefenderManager interface {
	IsRealTimeProtectionEnabled(ctx context.Context) (bool, error)
	EnableRealTimeProtection(ctx context.Context) error
	IsTamperProtectionEnabled(ctx context.Context) (bool, error)
}

// ProtectionWatchdog monitors critical protection features and ensures they
// remain active (fail-safe: keeps protection on instead of failing open).
// Stub implementation for non-Windows platforms.
type ProtectionWatchdog struct{}

// NewProtectionWatchdog creates a watchdog that periodically checks protection state.
// Returns a no-op stub on non-Windows platforms.
func NewProtectionWatchdog(isolator *Isolator, defenderMgr DefenderManager, checkInterval time.Duration) *ProtectionWatchdog {
	return &ProtectionWatchdog{}
}

// Start begins the watchdog monitoring loop (no-op on non-Windows).
func (w *ProtectionWatchdog) Start(ctx context.Context) {}

// Stop signals the watchdog to stop and waits for it to finish (no-op on non-Windows).
func (w *ProtectionWatchdog) Stop() {}

// MemoryWatchdog monitors process memory and triggers GC/cleanup if approaching limits.
// Stub implementation for non-Windows platforms.
type MemoryWatchdog struct{}

// NewMemoryWatchdog creates a memory watchdog.
// Returns a no-op stub on non-Windows platforms.
func NewMemoryWatchdog(limitBytes uint64, warningThreshold float64, checkInterval time.Duration) *MemoryWatchdog {
	return &MemoryWatchdog{}
}

// SetPressureCallback sets a callback to invoke when memory pressure is detected (no-op on non-Windows).
func (w *MemoryWatchdog) SetPressureCallback(cb func()) {}

// Start begins the memory monitoring loop (no-op on non-Windows).
func (w *MemoryWatchdog) Start(ctx context.Context) {}

// Stop signals the watchdog to stop and waits for it to finish (no-op on non-Windows).
func (w *MemoryWatchdog) Stop() {}
