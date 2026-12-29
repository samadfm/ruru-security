// SPDX-License-Identifier: AGPL-3.0-only

// Package updater implements the B-047 agent-side automatic update stager,
// power-loss-safe swap journal (R2.5), atomic swap with .prev rollback, and
// counter quarantine (R2.4, R2.6).
package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ruru-security/ruru/internal/release"
)

// SwapPhase tracks the exact state of an in-flight binary swap across crashes
// or power loss (B-047 R2.5).
type SwapPhase string

const (
	PhaseStaged     SwapPhase = "staged"
	PhaseSwapped    SwapPhase = "swapped"
	PhaseCompleted  SwapPhase = "completed"
	PhaseRolledBack SwapPhase = "rolled_back"
)

// StateFile persists the updater's anti-rollback VerifierState and quarantined
// release counters in its protected data directory.
type StateFile struct {
	Verifier            release.VerifierState        `json:"verifier"`
	QuarantinedCounters map[string]map[uint64]string `json:"quarantined_counters,omitempty"`
}

// IsQuarantined reports whether (keyID, counter) previously failed health check
// on this device and must not be retried (B-047 R2.6).
func (s StateFile) IsQuarantined(keyID string, counter uint64) (string, bool) {
	if s.QuarantinedCounters == nil {
		return "", false
	}
	byKey := s.QuarantinedCounters[keyID]
	if byKey == nil {
		return "", false
	}
	reason, ok := byKey[counter]
	return reason, ok
}

// Quarantine records a failed (keyID, counter) so this device will only attempt
// a strictly higher counter in the future.
func (s *StateFile) Quarantine(keyID string, counter uint64, reason string) {
	if s.QuarantinedCounters == nil {
		s.QuarantinedCounters = make(map[string]map[uint64]string)
	}
	if s.QuarantinedCounters[keyID] == nil {
		s.QuarantinedCounters[keyID] = make(map[uint64]string)
	}
	s.QuarantinedCounters[keyID][counter] = reason
}

// StagedComponent records one verified binary staged on the same volume as
// InstallDir for atomic rename swap (R2.5).
type StagedComponent struct {
	Component  string `json:"component"`
	StagedPath string `json:"staged_path"`
	TargetPath string `json:"target_path"`
	PrevPath   string `json:"prev_path"`
	SHA256     string `json:"sha256"`
}

// SwapJournal is persisted atomically (write temp, fsync, rename) to
// swap_state.json before stopping ruru-agent so crash recovery can finish or
// roll back cleanly (B-047 R2.5).
type SwapJournal struct {
	Phase          SwapPhase         `json:"phase"`
	ReleaseID      string            `json:"release_id"`
	KeyID          string            `json:"key_id"`
	ReleaseCounter uint64            `json:"release_counter"`
	Version        string            `json:"version"`
	Components     []StagedComponent `json:"components"`
	StartedAt      time.Time         `json:"started_at"`
}

// LoadState reads updater-state.json, returning an empty StateFile if absent.
func LoadState(path string) (StateFile, error) {
	// #nosec G304 -- path is the updater's protected state file path.
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return StateFile{}, nil
		}
		return StateFile{}, err
	}
	var st StateFile
	if err := json.Unmarshal(raw, &st); err != nil {
		return StateFile{}, fmt.Errorf("updater: decode state %s: %w", path, err)
	}
	return st, nil
}

// SaveState atomically persists updater-state.json (write temp, fsync, rename).
func SaveState(path string, st StateFile) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeFileAtomicFsync(path, raw, 0o600)
}

// ReadSwapJournal loads swap_state.json if present (returns nil, nil if absent).
func ReadSwapJournal(path string) (*SwapJournal, error) {
	// #nosec G304 -- path is the updater's protected swap journal path.
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var j SwapJournal
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, fmt.Errorf("updater: decode swap journal: %w", err)
	}
	return &j, nil
}

// WriteSwapJournal atomically persists swap_state.json with fsync (R2.5).
func WriteSwapJournal(path string, j SwapJournal) error {
	raw, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeFileAtomicFsync(path, raw, 0o600)
}

// ClearSwapJournal removes swap_state.json once a swap or rollback finishes.
func ClearSwapJournal(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func writeFileAtomicFsync(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	// #nosec G304 -- tmp is adjacent to the controlled updater state/journal path.
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
