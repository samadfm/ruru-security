// SPDX-License-Identifier: AGPL-3.0-only
package shadow

import (
	"errors"
	"time"
)

const (
	// MaxScheduleCronLen is the maximum length for a cron expression.
	MaxScheduleCronLen = 128
	// MaxVolumePathLen is the maximum length for a volume path.
	MaxVolumePathLen = 260
	// MaxVSSSnapshotIDLen is the maximum length for a VSS snapshot ID.
	MaxVSSSnapshotIDLen = 256
	// MaxProcessGUIDLen is the maximum length for a process GUID.
	MaxProcessGUIDLen = 128
	// MaxProcessNameLen is the maximum length for a process name.
	MaxProcessNameLen = 256
	// MaxFilePathLen is the maximum length for a file path.
	MaxFilePathLen = 4096
	// MaxResultDetailLen is the maximum length for result detail.
	MaxResultDetailLen = 4000
	// MaxErrorDetailLen is the maximum length for error detail.
	MaxErrorDetailLen = 1000
	// DefaultMaxStoragePct is the default maximum storage percentage for shadow copies.
	DefaultMaxStoragePct = 10
	// MaxStoragePct is the maximum allowed storage percentage.
	MaxStoragePct = 50
	// MinStoragePct is the minimum allowed storage percentage.
	MinStoragePct = 1
)

// Sentinel errors for shadow copy operations.
var (
	ErrUnsupportedPlatform   = errors.New("shadow copy operations are only supported on Windows")
	ErrVolumeNotFound        = errors.New("volume not found or not a fixed drive")
	ErrNoShadowCopies        = errors.New("no shadow copies available for this volume")
	ErrShadowCopyExpired     = errors.New("shadow copy has expired")
	ErrRestoreNotInShadow    = errors.New("file not found in shadow copy")
	ErrRestoreFailed         = errors.New("failed to restore file from shadow copy")
	ErrInvalidSchedule       = errors.New("invalid shadow copy schedule")
	ErrScheduleExists        = errors.New("shadow copy schedule already exists for this volume")
	ErrMaxStorageExceeded    = errors.New("maximum shadow storage percentage exceeded")
	ErrVSSOperationFailed    = errors.New("VSS operation failed")
	ErrAdminApprovalRequired = errors.New("admin approval required for restore")
)

// ShadowCopySchedule represents a Ruru-managed shadow copy schedule.
type ShadowCopySchedule struct {
	ID            string    `json:"id"`
	TenantID      string    `json:"tenant_id"`
	DeviceID      string    `json:"device_id"`
	VolumePath    string    `json:"volume_path"`
	ScheduleCron  string    `json:"schedule_cron"`
	Enabled       bool      `json:"enabled"`
	MaxStoragePct int       `json:"max_storage_pct"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// ShadowCopy represents a VSS shadow copy snapshot.
type ShadowCopy struct {
	ID            string    `json:"id"`
	TenantID      string    `json:"tenant_id"`
	DeviceID      string    `json:"device_id"`
	ScheduleID    string    `json:"schedule_id"`
	VolumePath    string    `json:"volume_path"`
	VSSSnapshotID string    `json:"vss_snapshot_id"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	SizeBytes     int64     `json:"size_bytes"`
}

// FileToRestore represents a file that can be restored from a shadow copy.
type FileToRestore struct {
	Path       string    `json:"path"`
	Size       int64     `json:"size"`
	ModifiedAt time.Time `json:"modified_at"`
}

// RansomwareRestoreRequest represents a request to restore files after ransomware detection.
type RansomwareRestoreRequest struct {
	ID             string          `json:"id"`
	TenantID       string          `json:"tenant_id"`
	DeviceID       string          `json:"device_id"`
	AlertID        string          `json:"alert_id"`
	ShadowCopyID   string          `json:"shadow_copy_id"`
	ProcessGUID    string          `json:"process_guid"`
	ProcessName    string          `json:"process_name"`
	FilesToRestore []FileToRestore `json:"files_to_restore"`
	Status         string          `json:"status"`
	RequestedBy    string          `json:"requested_by,omitempty"`
	ApprovedBy     string          `json:"approved_by,omitempty"`
	ApprovedAt     *time.Time      `json:"approved_at,omitempty"`
	StartedAt      *time.Time      `json:"started_at,omitempty"`
	CompletedAt    *time.Time      `json:"completed_at,omitempty"`
	ResultDetail   string          `json:"result_detail,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
}

// RansomwareRestoreResult represents the result of restoring a single file.
type RansomwareRestoreResult struct {
	RequestID    string     `json:"request_id"`
	TenantID     string     `json:"tenant_id"`
	FilePath     string     `json:"file_path"`
	OriginalSize int64      `json:"original_size"`
	RestoredSize int64      `json:"restored_size"`
	Status       string     `json:"status"`
	ErrorDetail  string     `json:"error_detail,omitempty"`
	CompletedAt  *time.Time `json:"completed_at,omitempty"`
}

// RestoreStatus constants.
const (
	RestoreStatusPendingApproval = "pending_approval"
	RestoreStatusApproved        = "approved"
	RestoreStatusExecuting       = "executing"
	RestoreStatusCompleted       = "completed"
	RestoreStatusFailed          = "failed"
	RestoreStatusCancelled       = "cancelled"
)

// FileRestoreStatus constants.
const (
	FileRestoreStatusRestored    = "restored"
	FileRestoreStatusFailed      = "failed"
	FileRestoreStatusSkipped     = "skipped"
	FileRestoreStatusNotInShadow = "not_in_shadow"
)

// VSSBackend abstracts Windows VSS operations.
type VSSBackend interface {
	// CreateShadowCopy creates a shadow copy for the given volume.
	CreateShadowCopy(volumePath string, maxStoragePct int) (snapshotID string, err error)

	// ListShadowCopies returns all shadow copies for the given volume.
	ListShadowCopies(volumePath string) ([]ShadowCopyInfo, error)

	// DeleteShadowCopy deletes a specific shadow copy.
	DeleteShadowCopy(snapshotID string) error

	// GetShadowCopyPath returns the exposed path for a shadow copy snapshot.
	GetShadowCopyPath(snapshotID string) (string, error)

	// SetSchedule creates or updates a VSS schedule.
	SetSchedule(volumePath, scheduleCron string, maxStoragePct int) error

	// RemoveSchedule removes a VSS schedule.
	RemoveSchedule(volumePath string) error

	// QueryVolumeSupport checks if a volume supports shadow copies.
	QueryVolumeSupport(volumePath string) (supported bool, err error)
}

// ShadowCopyInfo represents information about a shadow copy from VSS.
type ShadowCopyInfo struct {
	SnapshotID string
	VolumePath string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	SizeBytes  int64
}
