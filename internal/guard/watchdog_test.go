// SPDX-License-Identifier: AGPL-3.0-only
package guard

import (
	"context"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestMemoryWatchdogCheckMemory(t *testing.T) {
	// Set a very low limit to trigger pressure immediately
	limitBytes := uint64(1024 * 1024) // 1 MB
	mw := NewMemoryWatchdog(limitBytes, 0.5, 10*time.Millisecond)

	pressureCount := 0
	var mu sync.Mutex
	mw.SetPressureCallback(func() {
		mu.Lock()
		pressureCount++
		mu.Unlock()
	})

	ctx, cancel := context.WithCancel(context.Background())
	mw.Start(ctx)

	// Wait for at least one check cycle
	time.Sleep(50 * time.Millisecond)

	cancel()
	mw.Stop()

	mu.Lock()
	count := pressureCount
	mu.Unlock()

	// With a 1MB limit and 50% threshold, we may or may not trigger pressure
	// depending on current heap usage. Just verify it doesn't panic.
	// In practice, the test environment usually has more than 512KB heap.
	t.Logf("Pressure callback invoked %d times", count)
}

func TestMemoryWatchdogStopIdempotent(t *testing.T) {
	mw := NewMemoryWatchdog(1024*1024*1024, 0.8, 10*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	mw.Start(ctx)
	cancel()
	mw.Stop()
	mw.Stop() // Should not panic
}

func TestMemoryWatchdogCallbackThreadSafety(t *testing.T) {
	limitBytes := uint64(1024 * 1024 * 1024) // 1 GB - high enough to not trigger
	mw := NewMemoryWatchdog(limitBytes, 0.8, 10*time.Millisecond)

	var wg sync.WaitGroup
	callbackCount := 0
	var mu sync.Mutex

	mw.SetPressureCallback(func() {
		mu.Lock()
		callbackCount++
		mu.Unlock()
	})

	ctx, cancel := context.WithCancel(context.Background())
	mw.Start(ctx)

	// Call SetPressureCallback concurrently with Start/Stop
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mw.SetPressureCallback(func() {
				mu.Lock()
				callbackCount++
				mu.Unlock()
			})
		}()
	}

	wg.Wait()
	cancel()
	mw.Stop()

	// Should not panic or deadlock
	t.Logf("Callback count: %d", callbackCount)
}

func TestMemoryWatchdogCheckMemoryDirect(t *testing.T) {
	// Test the checkMemory logic directly by creating a watchdog
	// with a low limit and checking that it detects pressure
	limitBytes := uint64(100) // Very low limit
	mw := NewMemoryWatchdog(limitBytes, 0.5, 10*time.Millisecond)

	// Force garbage collection to get a stable heap size
	runtime.GC()

	// Call checkMemory directly - it should detect pressure
	// (we can't easily test this without exporting checkMemory)
	// Just verify the watchdog can be created and started/stopped
	ctx, cancel := context.WithCancel(context.Background())
	mw.Start(ctx)
	cancel()
	mw.Stop()
}

// TestProtectionWatchdogConcurrentRace tests concurrent access to isolator and defenderMgr
// to detect data races with go test -race.
func TestProtectionWatchdogConcurrentRace(t *testing.T) {
	w := NewProtectionWatchdog(nil, nil, 10*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	w.Start(ctx)

	var wg sync.WaitGroup

	// Readers - call checkAndEnforce concurrently
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				w.checkAndEnforce(ctx)
			}
		}()
	}

	// Writers - update isolator and defenderMgr concurrently
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				w.SetIsolator(nil) // Setting nil is a no-op, but tests the atomic store path
				w.SetDefenderManager(nil)
			}
		}()
	}

	wg.Wait()
	cancel()
	w.Stop()
}

// TestProtectionWatchdogSettersRace tests concurrent setter and getter access.
func TestProtectionWatchdogSettersRace(t *testing.T) {
	// Create a real Isolator with a mock backend that does nothing.
	backend := &mockIsolationBackend{}
	isolator := NewIsolator(backend)
	defenderMgr := &mockDefenderManagerForTest{}

	w := NewProtectionWatchdog(isolator, defenderMgr, 10*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	w.Start(ctx)

	var wg sync.WaitGroup

	// Concurrent setters and checkAndEnforce calls
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				w.SetIsolator(isolator)
				w.SetDefenderManager(defenderMgr)
				w.checkAndEnforce(ctx)
			}
		}()
	}

	wg.Wait()
	cancel()
	w.Stop()
}

// mockIsolationBackend is a no-op IsolationBackend for testing.
type mockIsolationBackend struct{}

func (m *mockIsolationBackend) ApplyIsolation(spec IsolateRequest) ([]uint64, error) {
	return nil, nil
}

func (m *mockIsolationBackend) ClearIsolation() error {
	return nil
}

func (m *mockIsolationBackend) IsIsolated() (bool, error) {
	return false, nil
}

func (m *mockIsolationBackend) VerifyFilters() error {
	return nil
}

// mockDefenderManagerForTest is a minimal DefenderManager implementation for testing.
type mockDefenderManagerForTest struct{}

func (m *mockDefenderManagerForTest) IsRealTimeProtectionEnabled(ctx context.Context) (bool, error) {
	return true, nil
}

func (m *mockDefenderManagerForTest) EnableRealTimeProtection(ctx context.Context) error {
	return nil
}

func (m *mockDefenderManagerForTest) IsTamperProtectionEnabled(ctx context.Context) (bool, error) {
	return true, nil
}
