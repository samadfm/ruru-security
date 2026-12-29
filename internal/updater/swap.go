// SPDX-License-Identifier: AGPL-3.0-only
package updater

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ruru-security/ruru/internal/release"
)

const (
	DefaultStopTimeout   = 30 * time.Second
	DefaultHealthTimeout = 60 * time.Second // 60 seconds for 3 health checks at ~20s intervals
	HealthCheckInterval  = 20 * time.Second // Interval between health checks
	HealthCheckFailures  = 3                // Number of consecutive failures before rollback
)

// ServiceController abstracts OS service stop/start, tray shutdown, and
// post-swap health verification (B-047 R2.4).
type ServiceController interface {
	StopAgent(ctx context.Context, timeout time.Duration) error
	RequestTrayExit(ctx context.Context) error
	StartAgent(ctx context.Context) error
	WaitHealthy(ctx context.Context, expectedVersion string, timeout time.Duration) error
}

// RollbackReport is sent to the server when a post-swap health check fails so
// the server can apply the R2.6 pause rule and alert admins.
type RollbackReport struct {
	ReleaseID      string `json:"release_id"`
	KeyID          string `json:"key_id"`
	ReleaseCounter uint64 `json:"release_counter"`
	Version        string `json:"version"`
	Reason         string `json:"reason"`
}

// SwapResult summarises the outcome of ApplyAndVerify.
type SwapResult struct {
	RolledBack     bool
	RollbackReason string
}

// Swapper performs atomic .prev binary swaps, health checks with retries,
// automatic rollbacks, counter quarantine, and R2.5 power-loss journal recovery.
type Swapper struct {
	DataDir                 string
	Controller              ServiceController
	StopTimeout             time.Duration
	HealthTimeout           time.Duration
	HealthCheckInterval     time.Duration // interval between health checks (default 20s)
	HealthCheckFailures     int           // consecutive failures before rollback (default 3)
	HealthCheckTotalTimeout time.Duration // total time for all health checks (default 60s)
	ReportRollback          func(ctx context.Context, rep RollbackReport) error
}

func (s *Swapper) statePath() string   { return filepath.Join(s.DataDir, "updater-state.json") }
func (s *Swapper) journalPath() string { return filepath.Join(s.DataDir, "swap_state.json") }

func (s *Swapper) stopTimeout() time.Duration {
	if s.StopTimeout > 0 {
		return s.StopTimeout
	}
	return DefaultStopTimeout
}

// ApplyAndVerify executes the B-047 R2.4/R2.5 swap sequence for a staged journal.
func (s *Swapper) ApplyAndVerify(ctx context.Context, journal SwapJournal, nextVerState release.VerifierState) (SwapResult, error) {
	if s.Controller == nil {
		return SwapResult{}, errors.New("updater: ServiceController is required")
	}

	// 1. Ask tray to exit cleanly and wait for agent service to stop (30s).
	_ = s.Controller.RequestTrayExit(ctx)
	if err := s.Controller.StopAgent(ctx, s.stopTimeout()); err != nil {
		return SwapResult{}, fmt.Errorf("updater: stop agent before swap: %w", err)
	}

	// 2. Rename current -> .prev and staged -> current (same volume, R2.5).
	swappedIdx := -1
	for i, comp := range journal.Components {
		if err := swapOneComponent(comp); err != nil {
			// Roll back any components already swapped in this loop.
			for j := swappedIdx; j >= 0; j-- {
				_ = restoreOneComponent(journal.Components[j])
			}
			_ = s.Controller.StartAgent(ctx)
			return SwapResult{}, fmt.Errorf("updater: swap %s: %w", comp.Component, err)
		}
		swappedIdx = i
	}

	// 3. Persist PhaseSwapped in swap_state.json before starting the new agent.
	journal.Phase = PhaseSwapped
	if err := WriteSwapJournal(s.journalPath(), journal); err != nil {
		return SwapResult{}, fmt.Errorf("updater: update swap_state.json: %w", err)
	}

	// 4. Start new agent and wait for post-swap health check (3 checks within 60s).
	if err := s.Controller.StartAgent(ctx); err != nil {
		reason := fmt.Sprintf("start new agent failed: %v", err)
		return s.rollbackAndQuarantine(ctx, journal, reason)
	}
	if err := s.waitHealthyWithRetries(ctx, journal.Version); err != nil {
		reason := fmt.Sprintf("health check failed after %d consecutive failures: %v", HealthCheckFailures, err)
		return s.rollbackAndQuarantine(ctx, journal, reason)
	}

	// 5. Healthy: persist updated VerifierState and clear swap journal.
	// .prev files are intentionally kept until next boot (R2.4).
	st, err := LoadState(s.statePath())
	if err != nil {
		return SwapResult{}, err
	}
	st.Verifier = nextVerState
	if err := SaveState(s.statePath(), st); err != nil {
		return SwapResult{}, fmt.Errorf("updater: save verifier state: %w", err)
	}
	_ = ClearSwapJournal(s.journalPath())
	return SwapResult{RolledBack: false}, nil
}

// waitHealthyWithRetries performs up to HealthCheckFailures health checks at
// HealthCheckInterval intervals. If all checks fail, returns an error.
// If any check passes, returns nil (agent is healthy).
func (s *Swapper) waitHealthyWithRetries(ctx context.Context, expectedVersion string) error {
	if s.Controller == nil {
		return nil
	}

	interval := s.HealthCheckInterval
	if interval <= 0 {
		interval = HealthCheckInterval
	}
	failures := s.HealthCheckFailures
	if failures <= 0 {
		failures = HealthCheckFailures
	}
	totalTimeout := s.HealthCheckTotalTimeout
	if totalTimeout <= 0 {
		// Fall back to HealthTimeout for backward compatibility
		totalTimeout = s.HealthTimeout
	}
	if totalTimeout <= 0 {
		totalTimeout = DefaultHealthTimeout
	}

	deadline := time.Now().Add(totalTimeout)
	consecutiveFailures := 0

	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		// Perform a single health check with short timeout
		err := s.Controller.WaitHealthy(ctx, expectedVersion, interval)
		if err == nil {
			return nil // Health check passed
		}

		consecutiveFailures++
		if consecutiveFailures >= failures {
			return fmt.Errorf("agent failed %d consecutive health checks within %s: %w", failures, totalTimeout, err)
		}

		// Wait for next check interval (unless we're about to exceed deadline)
		nextCheck := time.Now().Add(interval)
		if nextCheck.After(deadline) {
			// Last check would exceed deadline, just wait remaining time
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Until(deadline)):
			}
		} else {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(interval):
			}
		}
	}

	return fmt.Errorf("health check timeout after %s", totalTimeout)
}

// RecoverOnStartup reconciles swap_state.json after a crash or power loss (R2.5).
func (s *Swapper) RecoverOnStartup(ctx context.Context) (*SwapResult, error) {
	j, err := ReadSwapJournal(s.journalPath())
	if err != nil || j == nil {
		return nil, err
	}
	switch j.Phase {
	case PhaseSwapped:
		failures := s.HealthCheckFailures
		if failures <= 0 {
			failures = HealthCheckFailures
		}
		if err := s.waitHealthyWithRetries(ctx, j.Version); err != nil {
			res, rerr := s.rollbackAndQuarantine(ctx, *j, fmt.Sprintf("post-crash health check failed after %d consecutive failures: %v", failures, err))
			return &res, rerr
		}
		_ = ClearSwapJournal(s.journalPath())
		return &SwapResult{RolledBack: false}, nil
	default:
		// Incomplete staging before stop: safe to clear journal.
		_ = ClearSwapJournal(s.journalPath())
		return nil, nil
	}
}

func (s *Swapper) rollbackAndQuarantine(ctx context.Context, journal SwapJournal, reason string) (SwapResult, error) {
	_ = s.Controller.StopAgent(ctx, s.stopTimeout())
	for i := len(journal.Components) - 1; i >= 0; i-- {
		_ = restoreOneComponent(journal.Components[i])
	}
	_ = s.Controller.StartAgent(ctx)

	st, err := LoadState(s.statePath())
	if err == nil {
		st.Quarantine(journal.KeyID, journal.ReleaseCounter, reason)
		_ = SaveState(s.statePath(), st)
	}
	if s.ReportRollback != nil {
		_ = s.ReportRollback(ctx, RollbackReport{
			ReleaseID:      journal.ReleaseID,
			KeyID:          journal.KeyID,
			ReleaseCounter: journal.ReleaseCounter,
			Version:        journal.Version,
			Reason:         reason,
		})
	}
	_ = ClearSwapJournal(s.journalPath())
	return SwapResult{RolledBack: true, RollbackReason: reason}, nil
}

func swapOneComponent(c StagedComponent) error {
	_ = os.Remove(c.PrevPath)
	if _, err := os.Stat(c.TargetPath); err == nil {
		if err := os.Rename(c.TargetPath, c.PrevPath); err != nil {
			return fmt.Errorf("rename current to .prev: %w", err)
		}
	}
	if err := os.Rename(c.StagedPath, c.TargetPath); err != nil {
		// Restore .prev if moving staged file in failed.
		_ = os.Rename(c.PrevPath, c.TargetPath)
		return fmt.Errorf("rename staged to target: %w", err)
	}
	return nil
}

func restoreOneComponent(c StagedComponent) error {
	if _, err := os.Stat(c.PrevPath); err != nil {
		return err
	}
	failedPath := c.TargetPath + ".failed"
	_ = os.Remove(failedPath)
	_ = os.Rename(c.TargetPath, failedPath)
	err := os.Rename(c.PrevPath, c.TargetPath)
	_ = os.Remove(failedPath)
	return err
}
