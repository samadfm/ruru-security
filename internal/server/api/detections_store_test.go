// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestIsDetectionTimeInWindow(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name string
		at   time.Time
		want bool
	}{
		{"now", now, true},
		{"30m future", now.Add(30 * time.Minute), true},
		{"exact +1h boundary", now.Add(DetectionFutureSkew), true},
		{"future beyond +1h", now.Add(DetectionFutureSkew + time.Second), false},
		{"far future", now.Add(365 * 24 * time.Hour), false},
		{"exact retention boundary", now.Add(-DetectionRetention), true},
		{"older than retention", now.Add(-DetectionRetention - time.Second), false},
	}

	for _, tc := range cases {
		if got := IsDetectionTimeInWindow(tc.at, now); got != tc.want {
			t.Errorf("%s: IsDetectionTimeInWindow(%s, %s) = %v, want %v", tc.name, tc.at, now, got, tc.want)
		}
	}
}

type fakeDetectionRow struct {
	id         int64
	tenantID   string
	deviceID   string
	detectedAt time.Time
	threatName string
}

type fakeDetectionTx struct {
	nextID             int64
	rows               []fakeDetectionRow
	sawRetentionDelete bool
	sawCapDelete       bool
	capLimitArg        int
}

func (f *fakeDetectionTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	switch {
	case strings.HasPrefix(sql, "INSERT INTO device_detections"):
		f.nextID++
		f.rows = append(f.rows, fakeDetectionRow{
			id:         f.nextID,
			tenantID:   args[0].(string),
			deviceID:   args[1].(string),
			detectedAt: args[2].(time.Time).UTC(),
			threatName: args[3].(string),
		})
	case strings.Contains(sql, "detected_at < $2 OR detected_at > $3"):
		f.sawRetentionDelete = true
		tenantID := args[0].(string)
		minTime := args[1].(time.Time).UTC()
		maxTime := args[2].(time.Time).UTC()
		kept := f.rows[:0]
		for _, r := range f.rows {
			if r.tenantID == tenantID && (r.detectedAt.Before(minTime) || r.detectedAt.After(maxTime)) {
				continue
			}
			kept = append(kept, r)
		}
		f.rows = kept
	case strings.Contains(sql, "id NOT IN"):
		f.sawCapDelete = true
		tenantID := args[0].(string)
		deviceID := args[1].(string)
		limit := args[2].(int)
		f.capLimitArg = limit

		var devRows []fakeDetectionRow
		var otherRows []fakeDetectionRow
		for _, r := range f.rows {
			if r.tenantID == tenantID && r.deviceID == deviceID {
				devRows = append(devRows, r)
			} else {
				otherRows = append(otherRows, r)
			}
		}
		sort.Slice(devRows, func(i, j int) bool {
			if !devRows[i].detectedAt.Equal(devRows[j].detectedAt) {
				return devRows[i].detectedAt.After(devRows[j].detectedAt)
			}
			return devRows[i].id > devRows[j].id
		})
		if len(devRows) > limit {
			devRows = devRows[:limit]
		}
		f.rows = append(otherRows, devRows...)
	}
	return pgconn.CommandTag{}, nil
}

// TestRecordDetectionsTxBoundsAndPerDeviceCap verifies G3:
//   - Rows with detected_at > now+1h or < now-365d are dropped before insert.
//   - Retention prune DELETE runs for rows older than DetectionRetention.
//   - Per-device cap DELETE keeps only the newest MaxDetectionsPerDevice (1000)
//     rows for the reporting device without touching other devices.
func TestRecordDetectionsTxBoundsAndPerDeviceCap(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	tx := &fakeDetectionTx{}

	// Pre-populate 1005 existing rows for dev-1 and 2 rows for dev-2.
	for i := 0; i < 1005; i++ {
		tx.nextID++
		tx.rows = append(tx.rows, fakeDetectionRow{
			id:         tx.nextID,
			tenantID:   "tenant-1",
			deviceID:   "dev-1",
			detectedAt: now.Add(-time.Duration(1010-i) * time.Minute),
			threatName: "ExistingThreat",
		})
	}
	// Pre-seed a legacy future-dated row stored before G3; the prune step must delete it.
	tx.nextID++
	tx.rows = append(tx.rows, fakeDetectionRow{
		id:         tx.nextID,
		tenantID:   "tenant-1",
		deviceID:   "dev-1",
		detectedAt: now.Add(48 * time.Hour),
		threatName: "LegacyFutureRow",
	})
	for i := 0; i < 2; i++ {
		tx.nextID++
		tx.rows = append(tx.rows, fakeDetectionRow{
			id:         tx.nextID,
			tenantID:   "tenant-1",
			deviceID:   "dev-2",
			detectedAt: now.Add(-time.Hour),
			threatName: "OtherDeviceThreat",
		})
	}

	batch := []DetectionSummary{
		{DetectedAt: now.Add(2 * time.Hour).Format(time.RFC3339), ThreatName: "FutureDropped"},
		{DetectedAt: now.Add(-DetectionRetention - time.Hour).Format(time.RFC3339), ThreatName: "ExpiredDropped"},
		{DetectedAt: now.Add(30 * time.Minute).Format(time.RFC3339), ThreatName: "ValidSkewed"},
		{DetectedAt: now.Add(-5 * time.Minute).Format(time.RFC3339), ThreatName: "ValidRecent"},
	}

	recordDetectionsTx(context.Background(), tx, now, "tenant-1", "dev-1", batch)

	if !tx.sawRetentionDelete {
		t.Fatalf("expected retention prune DELETE to run")
	}
	if !tx.sawCapDelete || tx.capLimitArg != MaxDetectionsPerDevice {
		t.Fatalf("expected per-device cap DELETE with limit=%d, got saw=%v limit=%d",
			MaxDetectionsPerDevice, tx.sawCapDelete, tx.capLimitArg)
	}

	var dev1Count, dev2Count int
	var sawValidSkewed, sawValidRecent bool
	for _, r := range tx.rows {
		if r.threatName == "FutureDropped" || r.threatName == "ExpiredDropped" || r.threatName == "LegacyFutureRow" {
			t.Fatalf("out-of-window threat %q was retained", r.threatName)
		}
		if r.deviceID == "dev-1" {
			dev1Count++
			if r.threatName == "ValidSkewed" {
				sawValidSkewed = true
			}
			if r.threatName == "ValidRecent" {
				sawValidRecent = true
			}
		}
		if r.deviceID == "dev-2" {
			dev2Count++
		}
	}
	if dev1Count != MaxDetectionsPerDevice {
		t.Fatalf("dev-1 row count = %d, want %d", dev1Count, MaxDetectionsPerDevice)
	}
	if dev2Count != 2 {
		t.Fatalf("dev-2 row count = %d, want 2 (untouched)", dev2Count)
	}
	if !sawValidSkewed || !sawValidRecent {
		t.Fatalf("expected newest valid detections to be retained: skewed=%v recent=%v", sawValidSkewed, sawValidRecent)
	}
}
