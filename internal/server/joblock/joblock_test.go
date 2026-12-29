// SPDX-License-Identifier: AGPL-3.0-only

package joblock

import (
	"context"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func setupTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("RURU_TEST_API_DSN")
	if dsn == "" {
		t.Skip("RURU_TEST_API_DSN not set")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// TestAdvisoryLockPreventsConcurrentRun verifies that two runners
// on the same database cannot run the same job concurrently.
func TestAdvisoryLockPreventsConcurrentRun(t *testing.T) {
	pool := setupTestPool(t)

	var runCount atomic.Int32
	var mu sync.Mutex
	runOrder := make([]int, 0)

	job := func(ctx context.Context) error {
		mu.Lock()
		runOrder = append(runOrder, int(runCount.Add(1)))
		mu.Unlock()
		// Hold the lock for a bit to allow the other runner to try
		time.Sleep(100 * time.Millisecond)
		return nil
	}

	cfg := LockConfig{
		Name: "test-job",
		Key:  HashName("test-job"),
		Pool: pool,
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Start two runners concurrently
	go func() {
		defer wg.Done()
		_ = RunWithLock(context.Background(), cfg, job)
	}()
	go func() {
		defer wg.Done()
		_ = RunWithLock(context.Background(), cfg, job)
	}()

	wg.Wait()

	// Only one should have run
	if runCount.Load() != 1 {
		t.Errorf("expected job to run exactly once, got %d runs", runCount.Load())
	}
	if len(runOrder) != 1 {
		t.Errorf("expected runOrder length 1, got %d", len(runOrder))
	}
}

// TestPeriodicRunnerAdvisoryLock verifies that two PeriodicRunner
// instances on the same database don't run the same job concurrently.
func TestPeriodicRunnerAdvisoryLock(t *testing.T) {
	pool := setupTestPool(t)

	var runCount atomic.Int32

	job := func(ctx context.Context) error {
		runCount.Add(1)
		time.Sleep(50 * time.Millisecond)
		return nil
	}

	cfg := LockConfig{
		Name: "test-periodic-job",
		Key:  HashName("test-periodic-job"),
		Pool: pool,
	}

	runner1 := NewPeriodicRunner(cfg, 10*time.Millisecond, job)
	runner2 := NewPeriodicRunner(cfg, 10*time.Millisecond, job)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	runner1.Start(ctx)
	runner2.Start(ctx)

	<-ctx.Done()

	runner1.Stop()
	runner2.Stop()

	// With two runners and 500ms runtime at 10ms interval,
	// without locking we'd expect ~50 runs per runner = 100 total
	// With locking, only one runner should execute at a time
	// Since each run takes 50ms and interval is 10ms, the lock holder
	// will run ~10 times (500ms / 50ms), the other runner will be blocked
	if runCount.Load() > 15 {
		t.Errorf("expected at most ~10 runs with locking, got %d", runCount.Load())
	}
	if runCount.Load() == 0 {
		t.Error("expected at least some runs")
	}
}
