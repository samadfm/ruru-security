// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"log/slog"
	"time"
)

// DefaultMetricsRollupInterval is how often the server rolls up 30-second
// samples into 5-minute averages and prunes expired metrics.
const DefaultMetricsRollupInterval = 5 * time.Minute

// MetricsRollupJob aggregates raw 30-second device metrics into 5-minute
// averages (retained for 90 days) and prunes raw 30-second samples older than
// 7 days.
type MetricsRollupJob struct {
	store Store
	now   func() time.Time
}

// NewMetricsRollupJob creates a new MetricsRollupJob.
func NewMetricsRollupJob(store Store, now func() time.Time) *MetricsRollupJob {
	if now == nil {
		now = time.Now
	}
	return &MetricsRollupJob{store: store, now: now}
}

// RunOnce executes 1 rollup and prune pass.
func (j *MetricsRollupJob) RunOnce(ctx context.Context) (rolledUp, pruned30s, pruned5m int, err error) {
	return j.store.RollupAndPruneDeviceMetrics(ctx, j.now().UTC())
}

// Run executes the rollup and prune job periodically until ctx is cancelled.
func (j *MetricsRollupJob) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultMetricsRollupInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			rolled, p30, p5, err := j.RunOnce(ctx)
			if err != nil {
				slog.Error("device metrics rollup failed", "error", err)
			} else if rolled > 0 || p30 > 0 || p5 > 0 {
				slog.Info("device metrics rollup complete", "rolled_up_5m", rolled, "pruned_30s", p30, "pruned_5m", p5)
			}
		}
	}
}
