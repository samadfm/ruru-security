// SPDX-License-Identifier: AGPL-3.0-only
package guard

import (
	"context"
	"sync"
	"time"
)

// RateLimiter implements a token bucket rate limiter with a maximum burst.
type RateLimiter struct {
	mu         sync.Mutex
	rate       float64 // tokens per second
	burst      int     // maximum bucket size
	tokens     float64
	lastRefill time.Time
	lastAccess time.Time
}

// NewRateLimiter creates a rate limiter with the given rate (events per second)
// and burst capacity.
func NewRateLimiter(rate float64, burst int) *RateLimiter {
	now := time.Now()
	return &RateLimiter{
		rate:       rate,
		burst:      burst,
		tokens:     float64(burst),
		lastRefill: now,
		lastAccess: now,
	}
}

// Allow consumes one token from the bucket. Returns true if allowed, false if rate limited.
func (rl *RateLimiter) Allow() bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(rl.lastRefill).Seconds()
	rl.tokens += elapsed * rl.rate
	if rl.tokens > float64(rl.burst) {
		rl.tokens = float64(rl.burst)
	}
	rl.lastRefill = now
	rl.lastAccess = now

	if rl.tokens >= 1.0 {
		rl.tokens--
		return true
	}
	return false
}

// Wait blocks until a token is available or the context is cancelled.
func (rl *RateLimiter) Wait(ctx context.Context) error {
	for {
		if rl.Allow() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// BoundedQueue is a fixed-size ring buffer that drops oldest items when full
// (backpressure) or rejects new items (drop-newest), preventing unbounded memory growth.
type BoundedQueue[T any] struct {
	mu         sync.Mutex
	buf        []T
	head       int
	tail       int
	count      int
	capacity   int
	dropNewest bool // if true, reject new items when full; if false, drop oldest
}

// NewBoundedQueue creates a bounded queue with the given capacity.
// If dropNewest is true, new items are rejected when full (returns false).
// If dropNewest is false, oldest items are dropped to make room (returns true).
func NewBoundedQueue[T any](capacity int, dropNewest bool) *BoundedQueue[T] {
	if capacity <= 0 {
		capacity = 1
	}
	return &BoundedQueue[T]{
		buf:        make([]T, capacity),
		capacity:   capacity,
		dropNewest: dropNewest,
	}
}

// Push adds an item to the queue. Returns true if added, false if rejected (when dropNewest=true and full).
func (q *BoundedQueue[T]) Push(item T) bool {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.count == q.capacity {
		if q.dropNewest {
			return false
		}
		// Drop oldest
		q.head = (q.head + 1) % q.capacity
		q.count--
	}

	q.buf[q.tail] = item
	q.tail = (q.tail + 1) % q.capacity
	q.count++
	return true
}

// Pop removes and returns the oldest item. Returns zero value and false if empty.
func (q *BoundedQueue[T]) Pop() (T, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.count == 0 {
		var zero T
		return zero, false
	}

	item := q.buf[q.head]
	q.head = (q.head + 1) % q.capacity
	q.count--
	return item, true
}

// Len returns the current number of items in the queue.
func (q *BoundedQueue[T]) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.count
}

// Cap returns the queue capacity.
func (q *BoundedQueue[T]) Cap() int {
	return q.capacity
}

// Drain removes and returns all items in FIFO order.
func (q *BoundedQueue[T]) Drain() []T {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.count == 0 {
		return nil
	}

	result := make([]T, q.count)
	for i := 0; i < q.count; i++ {
		result[i] = q.buf[(q.head+i)%q.capacity]
	}
	q.head = 0
	q.tail = 0
	q.count = 0
	return result
}

// EventSourceRateLimiter manages rate limits for multiple event sources.
type EventSourceRateLimiter struct {
	mu           sync.Mutex
	limiters     map[string]*RateLimiter
	defaultRate  float64
	defaultBurst int
	cleanupTTL   time.Duration
	stopCh       chan struct{}
	wg           sync.WaitGroup
}

// NewEventSourceRateLimiter creates a rate limiter manager for event sources.
// It starts a background cleanup goroutine that removes stale limiters.
// Call Stop() on shutdown to stop the cleanup goroutine and avoid leaking it.
func NewEventSourceRateLimiter(defaultRate float64, defaultBurst int) *EventSourceRateLimiter {
	esrl := &EventSourceRateLimiter{
		limiters:     make(map[string]*RateLimiter),
		defaultRate:  defaultRate,
		defaultBurst: defaultBurst,
		cleanupTTL:   5 * time.Minute,
		stopCh:       make(chan struct{}),
	}
	esrl.wg.Add(1)
	go esrl.cleanupLoop()
	return esrl
}

// GetOrCreate returns the rate limiter for the given source, creating it if needed.
func (esrl *EventSourceRateLimiter) GetOrCreate(source string) *RateLimiter {
	esrl.mu.Lock()
	defer esrl.mu.Unlock()

	rl, ok := esrl.limiters[source]
	if !ok {
		rl = NewRateLimiter(esrl.defaultRate, esrl.defaultBurst)
		esrl.limiters[source] = rl
	}
	return rl
}

// Allow checks if an event from the given source is allowed.
func (esrl *EventSourceRateLimiter) Allow(source string) bool {
	return esrl.GetOrCreate(source).Allow()
}

// CleanupStale removes limiters that haven't been accessed within the TTL.
func (esrl *EventSourceRateLimiter) CleanupStale() {
	esrl.mu.Lock()
	defer esrl.mu.Unlock()

	now := time.Now()
	for source, rl := range esrl.limiters {
		rl.mu.Lock()
		lastAccess := rl.lastAccess
		rl.mu.Unlock()
		if now.Sub(lastAccess) > esrl.cleanupTTL {
			delete(esrl.limiters, source)
		}
	}
}

func (esrl *EventSourceRateLimiter) cleanupLoop() {
	defer esrl.wg.Done()
	ticker := time.NewTicker(esrl.cleanupTTL)
	defer ticker.Stop()

	for {
		select {
		case <-esrl.stopCh:
			return
		case <-ticker.C:
			esrl.CleanupStale()
		}
	}
}

// Stop stops the background cleanup goroutine.
func (esrl *EventSourceRateLimiter) Stop() {
	select {
	case <-esrl.stopCh:
		// Already stopped
	default:
		close(esrl.stopCh)
	}
	esrl.wg.Wait()
}
