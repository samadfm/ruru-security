// SPDX-License-Identifier: AGPL-3.0-only

// Package storagecap provides a total size cap for the agent data directory
// with oldest-first removal. It protects specific critical files from removal.
package storagecap

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxTotalSize is 100 MB total for all agent data.
	DefaultMaxTotalSize = 100 << 20 // 100 MB
)

// CriticalFilePattern defines patterns for files that must never be removed.
var CriticalFilePatterns = []string{
	"agent-identity.json",
	"enrollment-bundle.json",
	"signedcmd-state.json",
	"updater-state.json",
	"updater-heartbeat.json",
	"updater_swap_state.json",
	"swap_state.json",
	"console-url.txt",
	"pending-offer.json",
}

// StorageCap manages the total size of a directory tree with oldest-first removal.
type StorageCap struct {
	mu            sync.Mutex
	rootDir       string
	maxTotalSize  int64
	criticalFiles map[string]bool
	lastCapHit    time.Time
	capHitCount   int64
}

// NewStorageCap creates a new storage cap manager for the given root directory.
func NewStorageCap(rootDir string, maxTotalSize int64) (*StorageCap, error) {
	if maxTotalSize <= 0 {
		maxTotalSize = DefaultMaxTotalSize
	}
	rootDir = filepath.Clean(rootDir)
	if err := os.MkdirAll(rootDir, 0o700); err != nil {
		return nil, fmt.Errorf("create root directory: %w", err)
	}

	critical := make(map[string]bool)
	for _, pattern := range CriticalFilePatterns {
		critical[pattern] = true
	}

	return &StorageCap{
		rootDir:       rootDir,
		maxTotalSize:  maxTotalSize,
		criticalFiles: critical,
	}, nil
}

// CheckAndEnforce checks the total size and removes oldest non-critical files if over the limit.
// Returns the number of bytes freed and whether the cap was hit.
func (s *StorageCap) CheckAndEnforce() (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	totalSize, err := s.calculateTotalSizeLocked()
	if err != nil {
		return 0, false, err
	}

	if totalSize <= s.maxTotalSize {
		return 0, false, nil
	}

	s.lastCapHit = time.Now().UTC()
	s.capHitCount++

	bytesFreed, err := s.enforceCapLocked(totalSize)
	if err != nil {
		return 0, true, err
	}

	return bytesFreed, true, nil
}

// GetCapHitInfo returns the last time the cap was hit and the total hit count.
func (s *StorageCap) GetCapHitInfo() (time.Time, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastCapHit, s.capHitCount
}

// SetMaxTotalSize updates the maximum total size (thread-safe).
func (s *StorageCap) SetMaxTotalSize(size int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if size > 0 {
		s.maxTotalSize = size
	}
}

// calculateTotalSizeLocked calculates the total size of all files in the root directory.
// It skips symlinks to avoid following them outside the data directory.
func (s *StorageCap) calculateTotalSizeLocked() (int64, error) {
	var total int64
	err := filepath.WalkDir(s.rootDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			// Skip files we can't read
			return nil
		}
		if d.IsDir() {
			return nil
		}
		// Skip symlinks
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		total += info.Size()
		return nil
	})
	return total, err
}

// enforceCapLocked removes oldest non-critical files until under the limit.
// It skips symlinks and protects scripts/, installers/, and .key/.pem/.crt files.
func (s *StorageCap) enforceCapLocked(currentSize int64) (int64, error) {
	type fileInfo struct {
		path    string
		size    int64
		modTime time.Time
	}

	var files []fileInfo
	err := filepath.WalkDir(s.rootDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		// Skip symlinks
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return nil
		}

		// Check if this is a critical file
		relPath, _ := filepath.Rel(s.rootDir, path)
		baseName := filepath.Base(path)
		if s.criticalFiles[baseName] {
			return nil
		}
		// Also protect files in critical subdirectories
		if strings.HasPrefix(relPath, "quarantine"+string(filepath.Separator)) {
			return nil
		}
		// Protect scripts/ and installers/ directories
		if strings.HasPrefix(relPath, "scripts"+string(filepath.Separator)) ||
			strings.HasPrefix(relPath, "installers"+string(filepath.Separator)) {
			return nil
		}
		// Protect key/certificate files
		ext := strings.ToLower(filepath.Ext(baseName))
		if ext == ".key" || ext == ".pem" || ext == ".crt" {
			return nil
		}

		files = append(files, fileInfo{
			path:    path,
			size:    info.Size(),
			modTime: info.ModTime(),
		})
		return nil
	})
	if err != nil {
		return 0, err
	}

	// Sort by modification time (oldest first)
	sort.Slice(files, func(i, j int) bool {
		return files[i].modTime.Before(files[j].modTime)
	})

	var freed int64
	for _, f := range files {
		if currentSize-freed <= s.maxTotalSize {
			break
		}
		if err := os.Remove(f.path); err != nil {
			// Log error but continue with other files
			continue
		}
		freed += f.size
	}

	return freed, nil
}

// ErrCapNotConfigured is returned when storage cap is not configured.
var ErrCapNotConfigured = errors.New("storage cap not configured")

// NoOpStorageCap is a no-op implementation for when storage cap is disabled.
type NoOpStorageCap struct{}

func (NoOpStorageCap) CheckAndEnforce() (int64, bool, error) {
	return 0, false, ErrCapNotConfigured
}
func (NoOpStorageCap) GetCapHitInfo() (time.Time, int64) {
	return time.Time{}, 0
}
func (NoOpStorageCap) SetMaxTotalSize(int64) {}
