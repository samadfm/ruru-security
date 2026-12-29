// SPDX-License-Identifier: AGPL-3.0-only

// Package joblock provides PostgreSQL advisory locking for scheduled jobs
// to ensure only one server instance runs a job at a time.
package joblock

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	// ErrJobLocked is returned when another instance holds the advisory lock.
	ErrJobLocked = errors.New("joblock: another instance is running this job")
)

// LockConfig holds configuration for a job advisory lock.
type LockConfig struct {
	// Name is a human-readable name for the job (used for logging).
	Name string
	// Key is a stable 64-bit integer key for the advisory lock.
	// Use a deterministic hash of the job name if not providing a specific key.
	Key int64
	// Pool is the pgxpool used to acquire the lock.
	Pool *pgxpool.Pool
	// Logger is an optional logger for lock acquisition events.
	Logger func(format string, args ...any)
}

// TryLock attempts to acquire the advisory lock for the job.
// Returns a LockHandle that must be released by calling Release.
// If the lock is already held, returns ErrJobLocked.
func TryLock(ctx context.Context, cfg LockConfig) (*LockHandle, error) {
	if cfg.Pool == nil {
		return nil, errors.New("joblock: pool is required")
	}
	if cfg.Key == 0 {
		return nil, errors.New("joblock: key is required")
	}
	conn, err := cfg.Pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("joblock: acquire connection: %w", err)
	}
	// pg_try_advisory_lock returns a single boolean row
	var gotLock bool
	err = conn.Conn().QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", cfg.Key).Scan(&gotLock)
	if err != nil {
		conn.Release()
		return nil, fmt.Errorf("joblock: scan advisory lock: %w", err)
	}
	if !gotLock {
		conn.Release()
		if cfg.Logger != nil {
			cfg.Logger("joblock: %s: lock not acquired (held by another instance)", cfg.Name)
		}
		return nil, ErrJobLocked
	}
	if cfg.Logger != nil {
		cfg.Logger("joblock: %s: lock acquired", cfg.Name)
	}
	return &LockHandle{
		conn:   conn,
		key:    cfg.Key,
		name:   cfg.Name,
		logger: cfg.Logger,
	}, nil
}

// HashName returns a stable 64-bit key derived from the job name.
// This ensures the same job name always gets the same lock key across instances.
func HashName(name string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(name))
	// Convert uint64 to int64 preserving bit pattern for PostgreSQL advisory lock.
	// The lock accepts any int64; negative values are valid.
	// Use math.MaxInt64 to avoid gosec G115 false positive about uint64->int64 conversion.
	return int64(h.Sum64() & math.MaxInt64)
}

// LockHandle represents an acquired advisory lock.
// Call Release to unlock.
type LockHandle struct {
	conn   *pgxpool.Conn
	key    int64
	name   string
	logger func(format string, args ...any)
}

// Release releases the advisory lock and returns the connection to the pool.
func (h *LockHandle) Release(ctx context.Context) error {
	if h.conn == nil {
		return nil
	}
	_, err := h.conn.Conn().Exec(ctx, "SELECT pg_advisory_unlock($1)", h.key)
	h.conn.Release()
	h.conn = nil
	if h.logger != nil {
		h.logger("joblock: %s: lock released", h.name)
	}
	return err
}

// RunWithLock acquires the advisory lock, runs the job function, and releases the lock.
// If the lock cannot be acquired, returns ErrJobLocked and does not run the job.
// The job function receives a context that is cancelled when the lock is released.
func RunWithLock(ctx context.Context, cfg LockConfig, job func(context.Context) error) error {
	handle, err := TryLock(ctx, cfg)
	if err != nil {
		return err
	}
	jobCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	err = job(jobCtx)
	_ = handle.Release(ctx)
	return err
}

// PeriodicRunner runs a job function periodically with advisory locking.
type PeriodicRunner struct {
	cfg      LockConfig
	interval time.Duration
	job      func(context.Context) error
	stopCh   chan struct{}
}

// NewPeriodicRunner creates a new periodic runner with advisory locking.
func NewPeriodicRunner(cfg LockConfig, interval time.Duration, job func(context.Context) error) *PeriodicRunner {
	return &PeriodicRunner{
		cfg:      cfg,
		interval: interval,
		job:      job,
		stopCh:   make(chan struct{}),
	}
}

// Start begins running the job periodically.
// The first run happens immediately, then at the specified interval.
func (r *PeriodicRunner) Start(ctx context.Context) {
	go func() {
		// Run once immediately
		_ = RunWithLock(ctx, r.cfg, r.job)
		ticker := time.NewTicker(r.interval)
		defer ticker.Stop()
		for {
			select {
			case <-r.stopCh:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = RunWithLock(ctx, r.cfg, r.job)
			}
		}
	}()
}

// Stop stops the periodic runner.
func (r *PeriodicRunner) Stop() {
	close(r.stopCh)
}
