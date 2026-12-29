// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// DetectionRetention is how long detection history is kept (B-031).
const DetectionRetention = 365 * 24 * time.Hour

// DetectionFutureSkew is the maximum future clock skew accepted on detected_at.
const DetectionFutureSkew = time.Hour

// MaxDetectionsPerDevice caps how many detection history rows are kept per device.
const MaxDetectionsPerDevice = 1000

// maxDetectionHistory caps 1 Client's detection list response.
const maxDetectionHistory = 500

// DeviceDetection is 1 stored detection history row (migration 0010).
type DeviceDetection struct {
	DeviceID     string
	DetectedAt   time.Time
	ThreatName   string
	ResourcePath string
	ActionTaken  string
	Severity     string
}

// IsDetectionTimeInWindow reports whether a detection timestamp falls within
// [now-DetectionRetention, now+DetectionFutureSkew].
func IsDetectionTimeInWindow(at, now time.Time) bool {
	utcAt := at.UTC()
	utcNow := now.UTC()
	if utcAt.After(utcNow.Add(DetectionFutureSkew)) {
		return false
	}
	if utcAt.Before(utcNow.Add(-DetectionRetention)) {
		return false
	}
	return true
}

func parseDetectionTime(s string) (time.Time, bool) {
	ts, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		ts, err = time.Parse(time.RFC3339, s)
		if err != nil {
			return time.Time{}, false
		}
	}
	return ts.UTC(), true
}

type detectionExecer interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

// recordDetections appends a report's detections to device_detections inside
// the reporting tenant's transaction, deduplicated by the table's unique key,
// drops rows outside [now-DetectionRetention, now+DetectionFutureSkew], prunes
// rows older than retention, and keeps at most MaxDetectionsPerDevice newest
// rows per device. A SAVEPOINT keeps device reporting working on a schema
// before migration 0010.
func (s *PgStore) recordDetections(ctx context.Context, tx pgx.Tx, tenantID, deviceID string, dets []DetectionSummary) {
	recordDetectionsTx(ctx, tx, s.now().UTC(), tenantID, deviceID, dets)
}

func recordDetectionsTx(ctx context.Context, tx detectionExecer, now time.Time, tenantID, deviceID string, dets []DetectionSummary) {
	if len(dets) == 0 {
		return
	}
	if _, err := tx.Exec(ctx, `SAVEPOINT ruru_detections`); err != nil {
		return
	}
	failed := false
	for _, det := range dets {
		at, ok := parseDetectionTime(det.DetectedAt)
		name := clip(det.ThreatName, 160)
		if !ok || name == "" || !IsDetectionTimeInWindow(at, now) {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_detections
			(tenant_id, device_id, detected_at, threat_name, resource_path, action_taken, severity)
			VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING`,
			tenantID, deviceID, at, name, clip(det.ResourcePath, 512), clip(det.ActionTaken, 96), clip(det.Severity, 32)); err != nil {
			failed = true
			break
		}
	}
	if !failed {
		if _, err := tx.Exec(ctx, `DELETE FROM device_detections WHERE tenant_id = $1 AND (detected_at < $2 OR detected_at > $3)`,
			tenantID, now.Add(-DetectionRetention), now.Add(DetectionFutureSkew)); err != nil {
			failed = true
		}
	}
	if !failed {
		if _, err := tx.Exec(ctx, `DELETE FROM device_detections
			WHERE tenant_id = $1 AND device_id = $2
			AND id NOT IN (
				SELECT id FROM device_detections
				WHERE tenant_id = $1 AND device_id = $2
				ORDER BY detected_at DESC, id DESC
				LIMIT $3
			)`,
			tenantID, deviceID, MaxDetectionsPerDevice); err != nil {
			failed = true
		}
	}
	if failed {
		_, _ = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT ruru_detections`)
	}
	_, _ = tx.Exec(ctx, `RELEASE SAVEPOINT ruru_detections`)
}

// ListDeviceDetections returns 1 Client's stored detection history, newest first.
func (s *PgStore) ListDeviceDetections(ctx context.Context, clientID string, limit int) ([]DeviceDetection, error) {
	if limit <= 0 || limit > maxDetectionHistory {
		limit = maxDetectionHistory
	}
	out := []DeviceDetection{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT device_id::text, detected_at, threat_name, resource_path, action_taken, severity
			FROM device_detections WHERE tenant_id = $1 ORDER BY detected_at DESC LIMIT $2`, clientID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d DeviceDetection
			if err := rows.Scan(&d.DeviceID, &d.DetectedAt, &d.ThreatName, &d.ResourcePath, &d.ActionTaken, &d.Severity); err != nil {
				return err
			}
			d.DetectedAt = d.DetectedAt.UTC()
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// ListDeviceDetections on the in memory store has no history table; the
// handler falls back to device snapshots.
func (m *MemStore) ListDeviceDetections(_ context.Context, _ string, _ int) ([]DeviceDetection, error) {
	return []DeviceDetection{}, nil
}
