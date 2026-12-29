// SPDX-License-Identifier: AGPL-3.0-only

// Package logrotate provides size-based log rotation with a maximum file count.
// It creates files with a numeric suffix (e.g., agent-status.0.jsonl, agent-status.1.jsonl)
// where .0 is the current active file. When the active file exceeds maxSizeBytes,
// it is rotated: .0 becomes .1, .1 becomes .2, etc., up to maxFiles-1.
// The oldest file (maxFiles-1) is deleted.
package logrotate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

const (
	// DefaultMaxFileSize is 10 MB per log file.
	DefaultMaxFileSize = 10 << 20 // 10 MB
	// DefaultMaxFiles keeps 5 rotated files plus the active file (6 total).
	DefaultMaxFiles = 5
)

// Rotator handles size-based log rotation for a single log stream.
type Rotator struct {
	mu           sync.Mutex
	dir          string
	baseName     string // e.g., "agent-status"
	extension    string // e.g., ".jsonl"
	maxFileSize  int64
	maxFiles     int
	currentFile  *os.File
	currentSize  int64
	currentIndex int // 0 = active file
}

// NewRotator creates a new log rotator for the given directory and base name.
// The rotator will manage files named {baseName}.{index}{extension} where index 0 is the active file.
func NewRotator(dir, baseName, extension string, maxFileSize int64, maxFiles int) (*Rotator, error) {
	if maxFileSize <= 0 {
		maxFileSize = DefaultMaxFileSize
	}
	if maxFiles <= 0 {
		maxFiles = DefaultMaxFiles
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create log directory: %w", err)
	}
	r := &Rotator{
		dir:         dir,
		baseName:    baseName,
		extension:   extension,
		maxFileSize: maxFileSize,
		maxFiles:    maxFiles,
	}
	if err := r.openCurrent(); err != nil {
		return nil, err
	}
	return r, nil
}

// openCurrent opens the current active log file (index 0).
func (r *Rotator) openCurrent() error {
	path := r.filePath(0)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 - path generated internally
	if err != nil {
		return fmt.Errorf("open log file %s: %w", path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("stat log file %s: %w", path, err)
	}
	r.currentFile = f
	r.currentSize = info.Size()
	r.currentIndex = 0
	return nil
}

// filePath returns the full path for the given index.
func (r *Rotator) filePath(index int) string {
	return filepath.Join(r.dir, fmt.Sprintf("%s.%d%s", r.baseName, index, r.extension))
}

// Write writes data to the current log file, rotating if necessary.
func (r *Rotator) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Check if rotation is needed before writing
	if r.currentSize+int64(len(p)) > r.maxFileSize {
		if err := r.rotateLocked(); err != nil {
			return 0, err
		}
	}

	n, err := r.currentFile.Write(p)
	r.currentSize += int64(n)
	return n, err
}

// rotateLocked rotates the log files: closes current, renames .0 -> .1, .1 -> .2, etc.
// The oldest file (maxFiles-1) is deleted. Then opens a new .0.
func (r *Rotator) rotateLocked() error {
	if r.currentFile != nil {
		if err := r.currentFile.Close(); err != nil {
			return fmt.Errorf("close current log file: %w", err)
		}
		r.currentFile = nil
	}

	// Delete the oldest file if it exists
	oldestPath := r.filePath(r.maxFiles)
	if _, err := os.Stat(oldestPath); err == nil {
		if err := os.Remove(oldestPath); err != nil {
			return fmt.Errorf("remove oldest log file %s: %w", oldestPath, err)
		}
	}

	// Rename existing files: .{maxFiles-1} -> .{maxFiles}, ..., .0 -> .1
	for i := r.maxFiles - 1; i >= 0; i-- {
		src := r.filePath(i)
		dst := r.filePath(i + 1)
		if _, err := os.Stat(src); err == nil {
			if err := os.Rename(src, dst); err != nil {
				return fmt.Errorf("rotate log file %s -> %s: %w", src, dst, err)
			}
		}
	}

	// Open new current file (.0)
	return r.openCurrent()
}

// Close closes the current log file.
func (r *Rotator) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.currentFile != nil {
		err := r.currentFile.Close()
		r.currentFile = nil
		return err
	}
	return nil
}

// Sync flushes the current log file to disk.
func (r *Rotator) Sync() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.currentFile != nil {
		return r.currentFile.Sync()
	}
	return nil
}

// ListFiles returns all managed log files sorted by index (oldest first).
func (r *Rotator) ListFiles() ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	entries, err := os.ReadDir(r.dir)
	if err != nil {
		return nil, err
	}
	var files []string
	prefix := r.baseName + "."
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, r.extension) {
			files = append(files, filepath.Join(r.dir, name))
		}
	}
	sort.Strings(files)
	return files, nil
}

// TotalSize returns the total size of all managed log files in bytes.
func (r *Rotator) TotalSize() (int64, error) {
	files, err := r.ListFiles()
	if err != nil {
		return 0, err
	}
	var total int64
	for _, f := range files {
		info, err := os.Stat(f)
		if err != nil {
			continue
		}
		total += info.Size()
	}
	return total, nil
}

// SetMaxFileSize updates the maximum file size (thread-safe).
func (r *Rotator) SetMaxFileSize(size int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if size > 0 {
		r.maxFileSize = size
	}
}

// SetMaxFiles updates the maximum number of rotated files (thread-safe).
func (r *Rotator) SetMaxFiles(n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n > 0 {
		r.maxFiles = n
	}
}

// ErrRotationDisabled is returned when rotation is not enabled.
var ErrRotationDisabled = errors.New("log rotation is disabled")

// NoOpRotator is a write-only sink that discards all data (for testing or disabled logging).
type NoOpRotator struct{}

func (NoOpRotator) Write(p []byte) (int, error)  { return len(p), nil }
func (NoOpRotator) Close() error                 { return nil }
func (NoOpRotator) Sync() error                  { return nil }
func (NoOpRotator) ListFiles() ([]string, error) { return nil, ErrRotationDisabled }
func (NoOpRotator) TotalSize() (int64, error)    { return 0, ErrRotationDisabled }
