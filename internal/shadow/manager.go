// SPDX-License-Identifier: AGPL-3.0-only
package shadow

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Manager coordinates shadow copy schedules and restore operations.
type Manager struct {
	backend       VSSBackend
	now           func() time.Time
	retentionDays int // Shadow copy retention in days
}

// DefaultRetentionDays is the default number of days to retain shadow copies.
const DefaultRetentionDays = 7

// NewManager creates a new shadow copy manager.
func NewManager(backend VSSBackend) *Manager {
	if backend == nil {
		backend = NewVSSBackend()
	}
	return &Manager{
		backend:       backend,
		now:           time.Now,
		retentionDays: DefaultRetentionDays,
	}
}

// NewManagerWithRetention creates a new shadow copy manager with custom retention.
func NewManagerWithRetention(backend VSSBackend, retentionDays int) *Manager {
	if backend == nil {
		backend = NewVSSBackend()
	}
	if retentionDays <= 0 {
		retentionDays = DefaultRetentionDays
	}
	return &Manager{
		backend:       backend,
		now:           time.Now,
		retentionDays: retentionDays,
	}
}

// CreateSchedule creates a new shadow copy schedule.
func (m *Manager) CreateSchedule(ctx context.Context, tenantID, deviceID, volumePath, scheduleCron string, maxStoragePct int) (*ShadowCopySchedule, error) {
	// Validate inputs
	volumePath = filepath.Clean(strings.TrimSpace(volumePath))
	if !filepath.IsAbs(volumePath) {
		return nil, fmt.Errorf("%w: volume path must be absolute", ErrInvalidSchedule)
	}

	scheduleCron = strings.TrimSpace(scheduleCron)
	if len(scheduleCron) < 5 || len(scheduleCron) > MaxScheduleCronLen {
		return nil, fmt.Errorf("%w: cron expression length must be between 5 and %d", ErrInvalidSchedule, MaxScheduleCronLen)
	}

	// Basic cron validation (5 fields, minute and hour are valid numbers)
	if err := validateCron(scheduleCron); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSchedule, err)
	}

	if maxStoragePct <= 0 {
		maxStoragePct = DefaultMaxStoragePct
	}
	if maxStoragePct < MinStoragePct || maxStoragePct > MaxStoragePct {
		return nil, fmt.Errorf("%w: max storage must be between %d and %d", ErrMaxStorageExceeded, MinStoragePct, MaxStoragePct)
	}

	// Check volume support
	supported, err := m.backend.QueryVolumeSupport(volumePath)
	if err != nil {
		return nil, err
	}
	if !supported {
		return nil, ErrVolumeNotFound
	}

	// Create the VSS schedule
	if err := m.backend.SetSchedule(volumePath, scheduleCron, maxStoragePct); err != nil {
		return nil, err
	}

	now := m.now().UTC()
	id, err := newID()
	if err != nil {
		return nil, err
	}

	return &ShadowCopySchedule{
		ID:            id,
		TenantID:      tenantID,
		DeviceID:      deviceID,
		VolumePath:    volumePath,
		ScheduleCron:  scheduleCron,
		Enabled:       true,
		MaxStoragePct: maxStoragePct,
		CreatedAt:     now,
		UpdatedAt:     now,
	}, nil
}

// RemoveSchedule removes a shadow copy schedule.
func (m *Manager) RemoveSchedule(ctx context.Context, volumePath string) error {
	volumePath = filepath.Clean(strings.TrimSpace(volumePath))
	return m.backend.RemoveSchedule(volumePath)
}

// RecordShadowCopy records a newly created shadow copy.
func (m *Manager) RecordShadowCopy(ctx context.Context, tenantID, deviceID, scheduleID, volumePath, vssSnapshotID string, sizeBytes int64) (*ShadowCopy, error) {
	volumePath = filepath.Clean(strings.TrimSpace(volumePath))
	vssSnapshotID = strings.TrimSpace(vssSnapshotID)

	if vssSnapshotID == "" {
		return nil, fmt.Errorf("%w: empty snapshot ID", ErrVSSOperationFailed)
	}

	now := m.now().UTC()
	// Shadow copies expire after the configured retention period
	expiresAt := now.Add(time.Duration(m.retentionDays) * 24 * time.Hour)

	id, err := newID()
	if err != nil {
		return nil, err
	}

	return &ShadowCopy{
		ID:            id,
		TenantID:      tenantID,
		DeviceID:      deviceID,
		ScheduleID:    scheduleID,
		VolumePath:    volumePath,
		VSSSnapshotID: vssSnapshotID,
		CreatedAt:     now,
		ExpiresAt:     expiresAt,
		SizeBytes:     sizeBytes,
	}, nil
}

// ListShadowCopies lists shadow copies for a device and volume.
func (m *Manager) ListShadowCopies(ctx context.Context, deviceID, volumePath string) ([]ShadowCopyInfo, error) {
	volumePath = filepath.Clean(strings.TrimSpace(volumePath))
	return m.backend.ListShadowCopies(volumePath)
}

// GetShadowCopyPath gets the exposed path for a shadow copy.
func (m *Manager) GetShadowCopyPath(ctx context.Context, snapshotID string) (string, error) {
	snapshotID = strings.TrimSpace(snapshotID)
	if snapshotID == "" {
		return "", fmt.Errorf("%w: empty snapshot ID", ErrVSSOperationFailed)
	}
	return m.backend.GetShadowCopyPath(snapshotID)
}

// RestoreFiles restores files from a shadow copy on a best effort basis.
// This is NOT a full rollback - only files that exist in the shadow copy can be restored.
// If destRoot is non-empty, files are restored under destRoot instead of their original paths
// (useful for testing).
func (m *Manager) RestoreFiles(ctx context.Context, request *RansomwareRestoreRequest, shadowCopyPath, destRoot string) ([]RansomwareRestoreResult, error) {
	if request == nil {
		return nil, errors.New("restore request is nil")
	}
	if len(request.FilesToRestore) == 0 {
		return nil, errors.New("no files to restore")
	}

	shadowCopyPath = filepath.Clean(strings.TrimSpace(shadowCopyPath))
	if !filepath.IsAbs(shadowCopyPath) {
		return nil, errors.New("shadow copy path must be absolute")
	}

	results := make([]RansomwareRestoreResult, 0, len(request.FilesToRestore))
	now := m.now().UTC()

	for _, file := range request.FilesToRestore {
		result := RansomwareRestoreResult{
			RequestID:    request.ID,
			TenantID:     request.TenantID,
			FilePath:     file.Path,
			OriginalSize: file.Size,
			CompletedAt:  &now,
		}

		// Construct source path in shadow copy
		srcPath, err := m.constructShadowPath(shadowCopyPath, file.Path)
		if err != nil {
			result.Status = FileRestoreStatusFailed
			result.ErrorDetail = err.Error()
			results = append(results, result)
			continue
		}

		// Check if file exists in shadow copy
		info, err := os.Stat(srcPath)
		if err != nil {
			if os.IsNotExist(err) {
				result.Status = FileRestoreStatusNotInShadow
				result.ErrorDetail = "file not found in shadow copy"
			} else {
				result.Status = FileRestoreStatusFailed
				result.ErrorDetail = fmt.Sprintf("stat failed: %v", err)
			}
			results = append(results, result)
			continue
		}

		// Check if it's a regular file
		if !info.Mode().IsRegular() {
			result.Status = FileRestoreStatusSkipped
			result.ErrorDetail = "not a regular file"
			results = append(results, result)
			continue
		}

		result.OriginalSize = info.Size()

		// Determine destination path
		dstPath := file.Path
		if destRoot != "" {
			// Get relative path from volume root with traversal check
			vol := filepath.VolumeName(file.Path)
			if vol == "" {
				result.Status = FileRestoreStatusFailed
				result.ErrorDetail = "invalid file path: missing volume"
				results = append(results, result)
				continue
			}
			volRoot := vol + `\`
			rel, err := filepath.Rel(volRoot, file.Path)
			if err != nil {
				result.Status = FileRestoreStatusFailed
				result.ErrorDetail = fmt.Sprintf("path error: %v", err)
				results = append(results, result)
				continue
			}
			if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) || strings.Contains(rel, `..`) {
				result.Status = FileRestoreStatusFailed
				result.ErrorDetail = "path traversal detected in file path"
				results = append(results, result)
				continue
			}
			dstPath = filepath.Join(destRoot, rel)
			// Ensure destination stays within destRoot using cleaned paths
			cleanDestRoot := filepath.Clean(destRoot)
			cleanDstPath := filepath.Clean(dstPath)
			if !strings.HasPrefix(cleanDstPath, cleanDestRoot+string(os.PathSeparator)) && cleanDstPath != cleanDestRoot {
				result.Status = FileRestoreStatusFailed
				result.ErrorDetail = "path traversal detected: destination escapes restore root"
				results = append(results, result)
				continue
			}
		}

		// Restore the file
		restoredSize, err := m.restoreFile(srcPath, dstPath)
		if err != nil {
			result.Status = FileRestoreStatusFailed
			result.ErrorDetail = err.Error()
			results = append(results, result)
			continue
		}

		result.RestoredSize = restoredSize
		result.Status = FileRestoreStatusRestored
		results = append(results, result)
	}

	return results, nil
}

func (m *Manager) constructShadowPath(shadowCopyPath, filePath string) (string, error) {
	// filePath is like "C:\Users\John\Documents\file.txt"
	// shadowCopyPath is like "\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy123\"
	// We need to extract the relative path from the volume root

	// Get the volume root from filePath (e.g., "C:\")
	vol := filepath.VolumeName(filePath)
	if vol == "" {
		return "", errors.New("invalid file path: missing volume")
	}
	// VolumeName returns "C:" but we need "C:\" for Rel to work
	volRoot := vol + `\`

	// Get relative path from volume root
	rel, err := filepath.Rel(volRoot, filePath)
	if err != nil {
		return "", err
	}

	// Prevent path traversal: ensure relative path doesn't contain .. or start with \
	if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", errors.New("path traversal detected in file path")
	}

	// Additional check: reject any path containing .. segments
	if strings.Contains(rel, `..`) {
		return "", errors.New("path traversal detected: relative path contains parent directory references")
	}

	// Join with shadow copy path
	full := filepath.Join(shadowCopyPath, rel)

	// Ensure result is under shadowCopyPath using cleaned paths for comparison
	cleanShadowPath := filepath.Clean(shadowCopyPath)
	cleanFull := filepath.Clean(full)
	if !strings.HasPrefix(cleanFull, cleanShadowPath) {
		return "", errors.New("path traversal detected: result escapes shadow copy root")
	}

	return full, nil
}

func (m *Manager) restoreFile(srcPath, dstPath string) (int64, error) {
	// Open source file
	// #nosec G304 -- srcPath is constructed from validated shadow copy path and relative path.
	srcFile, err := os.Open(srcPath)
	if err != nil {
		return 0, fmt.Errorf("open source: %w", err)
	}
	defer srcFile.Close()

	// Ensure destination directory exists
	dstDir := filepath.Dir(dstPath)
	// #nosec G301 -- dstDir is created with 0750 permissions for security.
	if err := os.MkdirAll(dstDir, 0o750); err != nil {
		return 0, fmt.Errorf("create dest dir: %w", err)
	}

	// Create destination file (fail if exists)
	// #nosec G304 -- dstPath is constructed from validated destination root and relative path.
	// #nosec G302 -- file is created with 0600 permissions for security.
	dstFile, err := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, fmt.Errorf("create dest: %w", err)
	}
	defer dstFile.Close()

	// Copy with size limit (max 1GB per file)
	const maxFileSize = 1 << 30
	written, err := io.Copy(dstFile, io.LimitReader(srcFile, maxFileSize))
	if err != nil {
		_ = os.Remove(dstPath)
		return 0, fmt.Errorf("copy failed: %w", err)
	}

	if err := dstFile.Sync(); err != nil {
		_ = os.Remove(dstPath)
		return 0, fmt.Errorf("sync failed: %w", err)
	}

	return written, nil
}

func newID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func validateCron(cron string) error {
	fields := strings.Fields(cron)
	if len(fields) != 5 {
		return fmt.Errorf("cron must have 5 fields")
	}

	minute := fields[0]
	hour := fields[1]

	min, err := strconv.Atoi(minute)
	if err != nil || min < 0 || min > 59 {
		return fmt.Errorf("invalid minute: %s", minute)
	}
	hr, err := strconv.Atoi(hour)
	if err != nil || hr < 0 || hr > 23 {
		return fmt.Errorf("invalid hour: %s", hour)
	}

	return nil
}
