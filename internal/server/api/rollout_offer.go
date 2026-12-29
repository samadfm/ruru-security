// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// CanarySoakDuration is how long a new automatic release stays in the canary
// cohort before expanding to the full Client fleet (B-047 section 4).
const CanarySoakDuration = 24 * time.Hour

// OfferedRelease is returned by the server on agent check-in when an update is
// eligible for the device under its Client's rollout policy and canary stage.
type OfferedRelease struct {
	ReleaseID      string    `json:"release_id"`
	KeyID          string    `json:"key_id"`
	ReleaseCounter uint64    `json:"release_counter"`
	Version        string    `json:"version"`
	ManifestPath   string    `json:"manifest_path"`
	SigPath        string    `json:"sig_path"`
	FilePathPrefix string    `json:"file_path_prefix"`
	ServerTime     time.Time `json:"server_time"`
}

// SelectCanaryCohort deterministically picks 10% of deviceIDs (at least 1 when
// non-empty) as the Client's canary cohort.
func SelectCanaryCohort(deviceIDs []string) map[string]bool {
	if len(deviceIDs) == 0 {
		return nil
	}
	sorted := append([]string(nil), deviceIDs...)
	sort.Strings(sorted)
	count := len(sorted) / 10
	if count < 1 {
		count = 1
	}
	out := make(map[string]bool, count)
	for i := 0; i < count; i++ {
		out[sorted[i]] = true
	}
	return out
}

// SelectOfferedRelease evaluates a Client's rollout policy (automatic, pinned,
// paused), release expiry/pause state, and the 24-hour canary soak window to
// decide which release (if any) to offer to deviceID (B-047 item 4c).
func SelectOfferedRelease(
	now time.Time,
	policy ClientRolloutPolicy,
	releases []AgentRelease,
	deviceID string,
	tenantDeviceIDs []string,
	currentVersion string,
) *OfferedRelease {
	utcNow := now.UTC()
	if policy.Mode == RolloutModePaused || len(releases) == 0 {
		return nil
	}

	var chosen *AgentRelease
	switch policy.Mode {
	case RolloutModePinned:
		for i := range releases {
			r := releases[i]
			if r.ID == policy.PinnedReleaseID && !r.Paused && r.ExpiresAt.After(utcNow) {
				cp := r
				chosen = &cp
				break
			}
		}
	default: // RolloutModeAutomatic
		for i := range releases {
			r := releases[i]
			if r.Paused || !r.ExpiresAt.After(utcNow) {
				continue
			}
			if chosen == nil || r.UploadedAt.After(chosen.UploadedAt) {
				cp := r
				chosen = &cp
			}
		}
		if chosen != nil && utcNow.Sub(chosen.UploadedAt) < CanarySoakDuration {
			canaries := SelectCanaryCohort(tenantDeviceIDs)
			if !canaries[deviceID] {
				return nil
			}
		}
	}

	if chosen == nil || chosen.Version == currentVersion {
		return nil
	}
	return &OfferedRelease{
		ReleaseID:      chosen.ID,
		KeyID:          chosen.KeyID,
		ReleaseCounter: chosen.ReleaseCounter,
		Version:        chosen.Version,
		ManifestPath:   fmt.Sprintf("/agent/v1/releases/%s/manifest.json", chosen.ID),
		SigPath:        fmt.Sprintf("/agent/v1/releases/%s/manifest.sig", chosen.ID),
		FilePathPrefix: fmt.Sprintf("/agent/v1/releases/%s/files", chosen.ID),
		ServerTime:     utcNow,
	}
}

// RollbackTracker evaluates the B-047 R2.6 installation pause rule:
// a post-swap rollback pauses a release installation-wide when >= 2 distinct
// devices fail OR when every canary device in a cohort fails (so a 1-canary
// SMB pauses immediately on a real failure).
type RollbackTracker struct {
	mu             sync.Mutex
	failedDevices  map[string]map[string]bool // releaseID -> deviceID -> true
	failedCanaries map[string]map[string]bool // releaseID -> canary deviceID -> true
}

// NewRollbackTracker creates a new R2.6 rollback tracker.
func NewRollbackTracker() *RollbackTracker {
	return &RollbackTracker{
		failedDevices:  make(map[string]map[string]bool),
		failedCanaries: make(map[string]map[string]bool),
	}
}

// RecordPostSwapRollback records a verified post-swap rollback from deviceID
// and reports whether the R2.6 pause threshold has been reached.
func (t *RollbackTracker) RecordPostSwapRollback(releaseID, deviceID string, isCanary bool, totalCanaries int) (shouldPause bool, distinctFailures int) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.failedDevices[releaseID] == nil {
		t.failedDevices[releaseID] = make(map[string]bool)
	}
	t.failedDevices[releaseID][deviceID] = true
	distinctFailures = len(t.failedDevices[releaseID])

	if isCanary {
		if t.failedCanaries[releaseID] == nil {
			t.failedCanaries[releaseID] = make(map[string]bool)
		}
		t.failedCanaries[releaseID][deviceID] = true
	}

	if distinctFailures >= 2 {
		return true, distinctFailures
	}
	if isCanary && totalCanaries > 0 && len(t.failedCanaries[releaseID]) >= totalCanaries {
		return true, distinctFailures
	}
	return false, distinctFailures
}

// PauseAgentRelease marks a release paused installation-wide on MemStore.
func (m *MemStore) PauseAgentRelease(_ context.Context, releaseID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.releasesByID[releaseID]
	if !ok {
		return ErrNotFound
	}
	r.Paused = true
	m.releasesByID[releaseID] = r
	return nil
}

// PauseAgentRelease marks a release paused installation-wide on PgStore.
func (s *PgStore) PauseAgentRelease(ctx context.Context, releaseID string) error {
	return s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE agent_releases SET paused = true WHERE id = $1`, releaseID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}
