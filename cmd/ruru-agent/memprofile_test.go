// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/agent/inventory"
	"github.com/ruru-security/ruru/internal/agent/logrotate"
	"github.com/ruru-security/ruru/internal/posture"
	"github.com/ruru-security/ruru/internal/shield"
)

// TestMemoryBudget verifies that the agent's heap stays within the 30 MiB working set budget
// during normal operation. This test runs a simulated workload and checks memory usage.
func TestMemoryBudget(t *testing.T) {
	// Force GC before measuring
	runtime.GC()
	time.Sleep(100 * time.Millisecond)

	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	initialHeap := m.HeapAlloc

	// Simulate a typical agent workload: collect posture, inventory, health
	provider := inventory.NewOSProvider()

	// Run multiple collection cycles
	for i := 0; i < 10; i++ {
		// Collect health (lightweight, runs every 5 min)
		health, err := provider.CollectHealth()
		if err != nil {
			t.Logf("CollectHealth error (expected on non-Windows): %v", err)
		} else {
			t.Logf("Cycle %d: HeapAlloc=%d KB, WithinWorkingSetBudget=%v",
				i, health.AgentHeapBytes/1024, health.WithinWorkingSetBudget)
		}

		// Small allocation to simulate report building
		data := make([]byte, 1024*1024) // 1 MB
		_ = data

		// Force GC periodically
		if i%3 == 0 {
			runtime.GC()
		}
	}

	// Final GC and measurement
	runtime.GC()
	time.Sleep(100 * time.Millisecond)
	runtime.ReadMemStats(&m)

	finalHeap := m.HeapAlloc
	heapGrowth := finalHeap - initialHeap

	const workingSetBudget = 30 << 20 // 30 MiB

	t.Logf("Initial heap: %d KB", initialHeap/1024)
	t.Logf("Final heap: %d KB", finalHeap/1024)
	t.Logf("Heap growth: %d KB", heapGrowth/1024)
	t.Logf("Working set budget: %d KB", workingSetBudget/1024)
	t.Logf("Within budget: %v", finalHeap < workingSetBudget)

	// The test passes if we stay within budget
	// Note: This is a best-effort check; the actual limit is enforced by GOMEMLIMIT
	if finalHeap >= workingSetBudget {
		t.Errorf("Agent heap (%d MB) exceeds 30 MB working set budget", finalHeap/(1024*1024))
	}
}

// TestMemoryBudgetWithCollector tests memory usage with the full collector using fake readers.
func TestMemoryBudgetWithCollector(t *testing.T) {
	runtime.GC()
	time.Sleep(100 * time.Millisecond)

	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	initialHeap := m.HeapAlloc

	// Create a collector with fake readers (like other tests)
	logDir := t.TempDir()
	rotator, err := logrotate.NewRotator(logDir, "agent-status", ".jsonl", logrotate.DefaultMaxFileSize, logrotate.DefaultMaxFiles)
	if err != nil {
		t.Fatalf("NewRotator: %v", err)
	}

	checks, err := posture.LoadEmbeddedChecks()
	if err != nil {
		t.Fatalf("LoadEmbeddedChecks: %v", err)
	}

	col := &Collector{
		Checks:         checks,
		PostureReader:  fakePostureReader{},
		DefenderReader: &fakeDefenderReader{status: shield.DefenderStatus{AMServiceEnabled: true}},
		LogDir:         logDir,
		LogRotator:     rotator,
		Now:            time.Now,
		EnsureDir:      func(dir string) error { return os.MkdirAll(dir, 0o700) },
		HostnameFn:     func() (string, error) { return "TEST-HOST", nil },
	}

	// Run multiple collection cycles
	for i := 0; i < 20; i++ {
		_, err := col.RunOnce(context.Background(), nil)
		if err != nil {
			t.Logf("RunOnce error: %v", err)
		}

		if i%5 == 0 {
			runtime.GC()
		}
	}

	runtime.GC()
	time.Sleep(100 * time.Millisecond)
	runtime.ReadMemStats(&m)

	finalHeap := m.HeapAlloc
	heapGrowth := finalHeap - initialHeap

	const workingSetBudget = 30 << 20 // 30 MiB

	t.Logf("With Collector - Initial heap: %d KB", initialHeap/1024)
	t.Logf("With Collector - Final heap: %d KB", finalHeap/1024)
	t.Logf("With Collector - Heap growth: %d KB", heapGrowth/1024)
	t.Logf("Within budget: %v", finalHeap < workingSetBudget)

	if finalHeap >= workingSetBudget {
		t.Errorf("Agent heap with collector (%d MB) exceeds 30 MB working set budget", finalHeap/(1024*1024))
	}
	_ = rotator.Close()
}

// BenchmarkMemoryUsage benchmarks the agent's memory usage during report collection.
func BenchmarkMemoryUsage(b *testing.B) {
	runtime.GC()
	time.Sleep(100 * time.Millisecond)

	logDir := b.TempDir()
	col, err := NewDefaultCollector(logDir)
	if err != nil {
		b.Fatalf("NewDefaultCollector: %v", err)
	}
	defer col.Close()

	var m runtime.MemStats
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := col.RunOnce(context.Background(), nil)
		if err != nil {
			b.Logf("RunOnce error: %v", err)
		}

		if i%10 == 0 {
			runtime.GC()
			runtime.ReadMemStats(&m)
			b.Logf("Iter %d: HeapAlloc=%d KB", i, m.HeapAlloc/1024)
		}
	}
	runtime.ReadMemStats(&m)
	b.ReportMetric(float64(m.HeapAlloc)/1024/1024, "final_heap_mb")
}

// BenchmarkMemoryAllocation benchmarks memory allocations during typical operations.
func BenchmarkMemoryAllocation(b *testing.B) {
	provider := inventory.NewOSProvider()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = provider.CollectHealth()
	}
}
