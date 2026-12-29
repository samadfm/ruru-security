// SPDX-License-Identifier: AGPL-3.0-only
package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// UpdaterHeartbeatTimeout is how long the agent waits for a newly swapped
// ruru-agent-updater to answer IPC before restoring ruru-agent-updater.prev
// (B-047 R2 open question 4).
const UpdaterHeartbeatTimeout = 10 * time.Minute

// UpdaterHeartbeat is written atomically by ruru-agent-updater to prove liveness
// over the protected local data directory.
type UpdaterHeartbeat struct {
	Version string    `json:"version"`
	At      time.Time `json:"at"`
}

// UpdaterSwapRecord tracks an in-flight ruru-agent-updater self-update swap.
type UpdaterSwapRecord struct {
	Component       StagedComponent `json:"component"`
	ExpectedVersion string          `json:"expected_version"`
	SwappedAt       time.Time       `json:"swapped_at"`
}

// UpdaterServiceControl abstracts stopping and starting the updater service.
type UpdaterServiceControl interface {
	StopUpdater(ctx context.Context, timeout time.Duration) error
	StartUpdater(ctx context.Context) error
}

// WriteUpdaterHeartbeat records a fresh liveness heartbeat from ruru-agent-updater.
func WriteUpdaterHeartbeat(dataDir, version string, now time.Time) error {
	raw, err := json.Marshal(UpdaterHeartbeat{Version: version, At: now.UTC()})
	if err != nil {
		return err
	}
	return writeFileAtomicFsync(filepath.Join(dataDir, "updater-heartbeat.json"), append(raw, '\n'), 0o600)
}

// ReadUpdaterHeartbeat reads the latest updater heartbeat (nil, nil if absent).
func ReadUpdaterHeartbeat(dataDir string) (*UpdaterHeartbeat, error) {
	// #nosec G304 -- fixed filename inside protected DataDir.
	raw, err := os.ReadFile(filepath.Join(dataDir, "updater-heartbeat.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var hb UpdaterHeartbeat
	if err := json.Unmarshal(raw, &hb); err != nil {
		return nil, err
	}
	return &hb, nil
}

// UpdaterWatchdog is run by ruru-agent to apply staged updater self-updates in
// their own cycle (keeping ruru-agent-updater.prev) and restore .prev if the
// new updater does not answer within 10 minutes.
type UpdaterWatchdog struct {
	DataDir    string
	Controller UpdaterServiceControl
	Timeout    time.Duration
}

func (w *UpdaterWatchdog) swapRecordPath() string {
	return filepath.Join(w.DataDir, "updater_swap_state.json")
}

func (w *UpdaterWatchdog) timeout() time.Duration {
	if w.Timeout > 0 {
		return w.Timeout
	}
	return UpdaterHeartbeatTimeout
}

// ApplyUpdaterSelfUpdate stops ruru-agent-updater, renames the current binary
// to ruru-agent-updater.prev, moves the verified staged binary in, records
// updater_swap_state.json, and restarts the updater service.
func (w *UpdaterWatchdog) ApplyUpdaterSelfUpdate(ctx context.Context, comp StagedComponent, expectedVersion string, now time.Time) error {
	if w.Controller == nil {
		return errors.New("updater: UpdaterServiceControl is required")
	}
	if err := w.Controller.StopUpdater(ctx, DefaultStopTimeout); err != nil {
		return fmt.Errorf("updater: stop updater for self-update: %w", err)
	}
	if err := swapOneComponent(comp); err != nil {
		_ = w.Controller.StartUpdater(ctx)
		return fmt.Errorf("updater: swap updater binary: %w", err)
	}
	rec := UpdaterSwapRecord{
		Component:       comp,
		ExpectedVersion: expectedVersion,
		SwappedAt:       now.UTC(),
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomicFsync(w.swapRecordPath(), append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return w.Controller.StartUpdater(ctx)
}

// WatchdogOutcome reports the result of CheckAndRecoverUpdater.
type WatchdogOutcome struct {
	Pending   bool
	Healthy   bool
	Recovered bool
}

// CheckAndRecoverUpdater checks whether an in-flight updater self-update has
// answered IPC within 10 minutes; if not, it restores ruru-agent-updater.prev
// and restarts the updater service.
func (w *UpdaterWatchdog) CheckAndRecoverUpdater(ctx context.Context, now time.Time) (WatchdogOutcome, error) {
	// #nosec G304 -- fixed filename inside protected DataDir.
	raw, err := os.ReadFile(w.swapRecordPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return WatchdogOutcome{}, nil
		}
		return WatchdogOutcome{}, err
	}
	var rec UpdaterSwapRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return WatchdogOutcome{}, err
	}

	hb, _ := ReadUpdaterHeartbeat(w.DataDir)
	if hb != nil && hb.Version == rec.ExpectedVersion && !hb.At.Before(rec.SwappedAt) {
		_ = os.Remove(w.swapRecordPath())
		return WatchdogOutcome{Healthy: true}, nil
	}

	if now.UTC().Sub(rec.SwappedAt) < w.timeout() {
		return WatchdogOutcome{Pending: true}, nil
	}

	// 10 minutes elapsed with no IPC answer from the new updater: restore .prev and restart.
	_ = w.Controller.StopUpdater(ctx, DefaultStopTimeout)
	if err := restoreOneComponent(rec.Component); err != nil {
		return WatchdogOutcome{}, fmt.Errorf("updater: restore ruru-agent-updater.prev: %w", err)
	}
	_ = w.Controller.StartUpdater(ctx)
	_ = os.Remove(w.swapRecordPath())
	return WatchdogOutcome{Recovered: true}, nil
}
