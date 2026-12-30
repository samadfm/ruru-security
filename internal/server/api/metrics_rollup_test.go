// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"testing"
	"time"
)

func TestMetricsRollupAndPruneJob(t *testing.T) {
	t.Parallel()
	store := NewMemStore()
	ctx := context.Background()
	tenantID := "11111111-1111-4111-8111-111111111111"
	deviceID := "22222222-2222-4222-8222-222222222222"

	now := time.Date(2026, 12, 30, 12, 10, 0, 0, time.UTC)

	// Insert:
	// 1) Two 30s samples in the 12:00-12:05 bucket (completed -> should roll up to 1 5m average)
	// 2) One 30s sample 8 days old (should be pruned after rollup)
	// 3) One 5m sample 95 days old (should be pruned)
	// 4) One 5m sample 30 days old (should be kept)
	// 5) One 30s sample in the current 12:10 bucket (not yet completed -> kept as 30s, not rolled up)
	samples := []DeviceMetricSample{
		{
			SampledAt:     now.Add(-95 * 24 * time.Hour),
			Resolution:    MetricResolution5m,
			CPUPct:        10,
			RAMUsedBytes:  1000,
			RAMTotalBytes: 4000,
		},
		{
			SampledAt:     now.Add(-30 * 24 * time.Hour),
			Resolution:    MetricResolution5m,
			CPUPct:        25,
			RAMUsedBytes:  2000,
			RAMTotalBytes: 4000,
		},
		{
			SampledAt:     now.Add(-8 * 24 * time.Hour),
			Resolution:    MetricResolution30s,
			CPUPct:        50,
			RAMUsedBytes:  2000,
			RAMTotalBytes: 4000,
		},
		{
			SampledAt:     time.Date(2026, 12, 30, 12, 1, 0, 0, time.UTC),
			Resolution:    MetricResolution30s,
			CPUPct:        20,
			RAMUsedBytes:  1000,
			RAMTotalBytes: 4000,
			DiskUsedPct:   40,
			DiskReadBPS:   100,
			DiskWriteBPS:  200,
			NetInBPS:      300,
			NetOutBPS:     400,
			UptimeSeconds: 500,
		},
		{
			SampledAt:     time.Date(2026, 12, 30, 12, 2, 0, 0, time.UTC),
			Resolution:    MetricResolution30s,
			CPUPct:        40,
			RAMUsedBytes:  3000,
			RAMTotalBytes: 4000,
			DiskUsedPct:   60,
			DiskReadBPS:   300,
			DiskWriteBPS:  400,
			NetInBPS:      500,
			NetOutBPS:     600,
			UptimeSeconds: 560,
		},
		{
			SampledAt:     time.Date(2026, 12, 30, 12, 10, 30, 0, time.UTC),
			Resolution:    MetricResolution30s,
			CPUPct:        80,
			RAMUsedBytes:  3500,
			RAMTotalBytes: 4000,
		},
	}

	if err := store.InsertDeviceMetrics(ctx, tenantID, deviceID, samples); err != nil {
		t.Fatalf("InsertDeviceMetrics: %v", err)
	}

	job := NewMetricsRollupJob(store, func() time.Time { return now })
	rolled, pruned30, pruned5, err := job.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if rolled != 2 { // 12:00 bucket + 8-day-old bucket
		t.Fatalf("rolled = %d, want 2", rolled)
	}
	if pruned30 != 1 {
		t.Fatalf("pruned30s = %d, want 1", pruned30)
	}
	if pruned5 != 1 {
		t.Fatalf("pruned5m = %d, want 1", pruned5)
	}

	// Verify 12:00 5m rollup average values.
	fiveMin, err := store.ListDeviceMetrics(ctx, tenantID, deviceID, MetricResolution5m, now.Add(-1*time.Hour), 100)
	if err != nil {
		t.Fatalf("ListDeviceMetrics 5m: %v", err)
	}
	if len(fiveMin) != 1 {
		t.Fatalf("5m samples in last hour = %d, want 1", len(fiveMin))
	}
	if fiveMin[0].CPUPct != 30 {
		t.Fatalf("avg CPU = %v, want 30", fiveMin[0].CPUPct)
	}
	if fiveMin[0].RAMUsedBytes != 2000 {
		t.Fatalf("avg RAM = %d, want 2000", fiveMin[0].RAMUsedBytes)
	}
	if fiveMin[0].DiskUsedPct != 50 {
		t.Fatalf("avg DiskUsedPct = %v, want 50", fiveMin[0].DiskUsedPct)
	}
	if fiveMin[0].UptimeSeconds != 560 {
		t.Fatalf("max UptimeSeconds = %d, want 560", fiveMin[0].UptimeSeconds)
	}

	// Verify idempotency: running again rolls up 0 and prunes 0.
	rolled2, pruned30_2, pruned5_2, err := job.RunOnce(ctx)
	if err != nil {
		t.Fatalf("second RunOnce: %v", err)
	}
	if rolled2 != 0 || pruned30_2 != 0 || pruned5_2 != 0 {
		t.Fatalf("second RunOnce = (%d,%d,%d), want (0,0,0)", rolled2, pruned30_2, pruned5_2)
	}
}
