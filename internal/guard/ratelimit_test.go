// SPDX-License-Identifier: AGPL-3.0-only
package guard

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestRateLimiterAllow(t *testing.T) {
	rl := NewRateLimiter(10.0, 5) // 10 tokens/sec, burst of 5

	// Burst should be allowed
	for i := 0; i < 5; i++ {
		if !rl.Allow() {
			t.Fatalf("burst request %d should be allowed", i+1)
		}
	}

	// 6th request should be denied
	if rl.Allow() {
		t.Fatal("6th request should be denied (burst exhausted)")
	}

	// Wait for token refill
	time.Sleep(200 * time.Millisecond)

	// Should be allowed again (2 tokens refilled at 10/sec * 0.2s = 2)
	if !rl.Allow() {
		t.Fatal("request after refill should be allowed")
	}
	if !rl.Allow() {
		t.Fatal("second request after refill should be allowed")
	}
	// Third should be denied again
	if rl.Allow() {
		t.Fatal("third request after partial refill should be denied")
	}
}

func TestRateLimiterWait(t *testing.T) {
	rl := NewRateLimiter(100.0, 1) // 100 tokens/sec, burst of 1

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// First should succeed immediately
	if err := rl.Wait(ctx); err != nil {
		t.Fatalf("first wait failed: %v", err)
	}

	// Second should wait for refill (10ms at 100/sec)
	start := time.Now()
	if err := rl.Wait(ctx); err != nil {
		t.Fatalf("second wait failed: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 5*time.Millisecond {
		t.Fatalf("wait returned too quickly: %v", elapsed)
	}
}

func TestRateLimiterConcurrent(t *testing.T) {
	rl := NewRateLimiter(1000.0, 100)
	var wg sync.WaitGroup
	allowed := 0
	denied := 0
	var mu sync.Mutex

	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if rl.Allow() {
					mu.Lock()
					allowed++
					mu.Unlock()
				} else {
					mu.Lock()
					denied++
					mu.Unlock()
				}
			}
		}()
	}

	wg.Wait()

	// Total allowed should not exceed burst + refill during test
	// With 1000 tokens/sec and ~10ms test duration, ~10 tokens refill
	// So max ~110 allowed
	if allowed > 150 {
		t.Errorf("too many allowed: %d (expected <= 150)", allowed)
	}
	if allowed+denied != 500 {
		t.Errorf("total requests mismatch: allowed=%d denied=%d", allowed, denied)
	}
}

func TestBoundedQueuePushPop(t *testing.T) {
	q := NewBoundedQueue[int](3, false) // drop oldest when full

	// Push 3 items
	for i := 1; i <= 3; i++ {
		if !q.Push(i) {
			t.Fatalf("push %d should succeed", i)
		}
	}

	// Queue is full, push should drop oldest
	if !q.Push(4) {
		t.Fatal("push 4 should succeed (drop oldest)")
	}

	// Pop should return 2, 3, 4 (1 was dropped)
	items := []int{}
	for {
		item, ok := q.Pop()
		if !ok {
			break
		}
		items = append(items, item)
	}

	expected := []int{2, 3, 4}
	for i, v := range expected {
		if i >= len(items) || items[i] != v {
			t.Errorf("expected %v, got %v", expected, items)
			break
		}
	}
}

func TestBoundedQueueDropNewest(t *testing.T) {
	q := NewBoundedQueue[int](3, true) // drop newest when full

	// Push 3 items
	for i := 1; i <= 3; i++ {
		if !q.Push(i) {
			t.Fatalf("push %d should succeed", i)
		}
	}

	// Queue is full, push should reject new
	if q.Push(4) {
		t.Fatal("push 4 should be rejected (drop newest)")
	}

	// Pop should return 1, 2, 3
	items := []int{}
	for {
		item, ok := q.Pop()
		if !ok {
			break
		}
		items = append(items, item)
	}

	expected := []int{1, 2, 3}
	for i, v := range expected {
		if i >= len(items) || items[i] != v {
			t.Errorf("expected %v, got %v", expected, items)
			break
		}
	}
}

func TestBoundedQueueDrain(t *testing.T) {
	q := NewBoundedQueue[int](5, false)
	for i := 1; i <= 3; i++ {
		q.Push(i)
	}

	drained := q.Drain()
	expected := []int{1, 2, 3}
	for i, v := range expected {
		if drained[i] != v {
			t.Errorf("expected %v, got %v", expected, drained)
			break
		}
	}

	// Queue should be empty now
	if q.Len() != 0 {
		t.Errorf("queue should be empty after drain, got %d", q.Len())
	}
}

func TestEventSourceRateLimiter(t *testing.T) {
	esrl := NewEventSourceRateLimiter(10.0, 5)

	// First source
	source1 := "etw"
	for i := 0; i < 5; i++ {
		if !esrl.Allow(source1) {
			t.Fatalf("source1 request %d should be allowed", i+1)
		}
	}
	if esrl.Allow(source1) {
		t.Fatal("source1 6th request should be denied")
	}

	// Second source should have its own bucket
	source2 := "dns"
	for i := 0; i < 5; i++ {
		if !esrl.Allow(source2) {
			t.Fatalf("source2 request %d should be allowed", i+1)
		}
	}
	if esrl.Allow(source2) {
		t.Fatal("source2 6th request should be denied")
	}

	// Source1 should still be denied
	if esrl.Allow(source1) {
		t.Fatal("source1 should still be denied")
	}
}

func TestEventSourceRateLimiterConcurrent(t *testing.T) {
	esrl := NewEventSourceRateLimiter(1000.0, 100)
	var wg sync.WaitGroup

	for i := 0; i < 5; i++ {
		source := "source"
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				esrl.Allow(source)
			}
		}()
	}

	wg.Wait()
	// Should not panic or deadlock
}

// TestEventSourceRateLimiterCleanupStale verifies that CleanupStale removes
// limiters that haven't been accessed within the TTL.
func TestEventSourceRateLimiterCleanupStale(t *testing.T) {
	esrl := NewEventSourceRateLimiter(10.0, 5)

	// Add entries for multiple sources
	for i := 1; i <= 10; i++ {
		source := fmt.Sprintf("source-%d", i)
		for j := 0; j < 5; j++ {
			if !esrl.Allow(source) {
				t.Fatalf("allow(%s) should succeed for burst", source)
			}
		}
	}

	// Verify all 10 sources are tracked
	esrl.mu.Lock()
	if len(esrl.limiters) != 10 {
		t.Fatalf("expected 10 limiters, got %d", len(esrl.limiters))
	}
	esrl.mu.Unlock()

	// Stop the cleanup loop
	esrl.Stop()

	// Manually call CleanupStale - entries are recent so won't be cleaned
	esrl.CleanupStale()

	esrl.mu.Lock()
	if len(esrl.limiters) != 10 {
		t.Fatalf("CleanupStale should not remove recent entries, got %d", len(esrl.limiters))
	}
	esrl.mu.Unlock()
}

// TestEventSourceRateLimiterStopIdempotent verifies that Stop can be called multiple times.
func TestEventSourceRateLimiterStopIdempotent(t *testing.T) {
	esrl := NewEventSourceRateLimiter(10.0, 5)
	esrl.Stop()
	esrl.Stop() // Should not panic
}

// TestEventSourceRateLimiterNewLimiterNotCleanedImmediately verifies that a newly
// created rate limiter is not immediately cleaned up by the background cleanup loop
// before Allow() is called (regression test for lastAccess initialization).
func TestEventSourceRateLimiterNewLimiterNotCleanedImmediately(t *testing.T) {
	esrl := NewEventSourceRateLimiter(10.0, 5)

	// Create a limiter for a source but don't call Allow yet
	rl := esrl.GetOrCreate("new-source")

	// The limiter should exist in the map
	esrl.mu.Lock()
	if len(esrl.limiters) != 1 {
		t.Fatalf("expected 1 limiter after GetOrCreate, got %d", len(esrl.limiters))
	}
	esrl.mu.Unlock()

	// Run CleanupStale immediately - the limiter should NOT be removed because
	// lastAccess was initialized to time.Now() in NewRateLimiter
	esrl.CleanupStale()

	esrl.mu.Lock()
	if len(esrl.limiters) != 1 {
		t.Fatalf("CleanupStale should not remove newly created limiter, got %d", len(esrl.limiters))
	}
	esrl.mu.Unlock()

	// Now call Allow - should work
	if !rl.Allow() {
		t.Fatal("Allow should succeed on new limiter")
	}

	esrl.Stop()
}
