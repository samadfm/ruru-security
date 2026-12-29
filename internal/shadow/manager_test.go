// SPDX-License-Identifier: AGPL-3.0-only
package shadow

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// mockVSSBackend is a mock VSS backend for testing.
type mockVSSBackend struct {
	schedules       map[string]scheduleInfo
	shadowCopies    map[string][]ShadowCopyInfo
	shadowCopyPaths map[string]string
	volumeSupport   map[string]bool
	err             error
}

type scheduleInfo struct {
	volumePath   string
	scheduleCron string
	maxStorage   int
}

func newMockVSSBackend() *mockVSSBackend {
	return &mockVSSBackend{
		schedules:       make(map[string]scheduleInfo),
		shadowCopies:    make(map[string][]ShadowCopyInfo),
		shadowCopyPaths: make(map[string]string),
		volumeSupport:   make(map[string]bool),
	}
}

func (m *mockVSSBackend) CreateShadowCopy(volumePath string, maxStoragePct int) (string, error) {
	if m.err != nil {
		return "", m.err
	}
	snapshotID := "{MOCK-" + volumePath + "-" + time.Now().Format("150405") + "}"
	m.shadowCopies[volumePath] = append(m.shadowCopies[volumePath], ShadowCopyInfo{
		SnapshotID: snapshotID,
		VolumePath: volumePath,
		CreatedAt:  time.Now(),
		ExpiresAt:  time.Now().Add(7 * 24 * time.Hour),
		SizeBytes:  1024 * 1024,
	})
	m.shadowCopyPaths[snapshotID] = `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\`
	return snapshotID, nil
}

func (m *mockVSSBackend) ListShadowCopies(volumePath string) ([]ShadowCopyInfo, error) {
	if m.err != nil {
		return nil, m.err
	}
	copies, ok := m.shadowCopies[volumePath]
	if !ok || len(copies) == 0 {
		return nil, ErrNoShadowCopies
	}
	return copies, nil
}

func (m *mockVSSBackend) DeleteShadowCopy(snapshotID string) error {
	if m.err != nil {
		return m.err
	}
	return nil
}

func (m *mockVSSBackend) GetShadowCopyPath(snapshotID string) (string, error) {
	if m.err != nil {
		return "", m.err
	}
	path, ok := m.shadowCopyPaths[snapshotID]
	if !ok {
		return "", ErrVSSOperationFailed
	}
	return path, nil
}

func (m *mockVSSBackend) SetSchedule(volumePath, scheduleCron string, maxStoragePct int) error {
	if m.err != nil {
		return m.err
	}
	m.schedules[volumePath] = scheduleInfo{
		volumePath:   volumePath,
		scheduleCron: scheduleCron,
		maxStorage:   maxStoragePct,
	}
	return nil
}

func (m *mockVSSBackend) RemoveSchedule(volumePath string) error {
	if m.err != nil {
		return m.err
	}
	delete(m.schedules, volumePath)
	return nil
}

func (m *mockVSSBackend) QueryVolumeSupport(volumePath string) (bool, error) {
	if m.err != nil {
		return false, m.err
	}
	if supported, ok := m.volumeSupport[volumePath]; ok {
		return supported, nil
	}
	return true, nil
}

func TestManager_CreateSchedule(t *testing.T) {
	mock := newMockVSSBackend()
	mock.volumeSupport["C:\\"] = true
	mgr := NewManager(mock)

	ctx := context.Background()
	schedule, err := mgr.CreateSchedule(ctx, "tenant-1", "device-1", "C:\\", "0 2 * * *", 10)
	if err != nil {
		t.Fatalf("CreateSchedule failed: %v", err)
	}

	if schedule.TenantID != "tenant-1" {
		t.Errorf("expected tenant-1, got %s", schedule.TenantID)
	}
	if schedule.DeviceID != "device-1" {
		t.Errorf("expected device-1, got %s", schedule.DeviceID)
	}
	if schedule.VolumePath != "C:\\" {
		t.Errorf("expected C:\\, got %s", schedule.VolumePath)
	}
	if schedule.ScheduleCron != "0 2 * * *" {
		t.Errorf("expected 0 2 * * *, got %s", schedule.ScheduleCron)
	}
	if schedule.MaxStoragePct != 10 {
		t.Errorf("expected 10, got %d", schedule.MaxStoragePct)
	}
	if !schedule.Enabled {
		t.Error("expected enabled to be true")
	}
}

func TestManager_CreateSchedule_InvalidVolume(t *testing.T) {
	mock := newMockVSSBackend()
	mock.volumeSupport["Z:\\"] = false
	mgr := NewManager(mock)

	ctx := context.Background()
	_, err := mgr.CreateSchedule(ctx, "tenant-1", "device-1", "Z:\\", "0 2 * * *", 10)
	if err == nil {
		t.Fatal("expected error for unsupported volume")
	}
	if !errors.Is(err, ErrVolumeNotFound) {
		t.Errorf("expected ErrVolumeNotFound, got %v", err)
	}
}

func TestManager_CreateSchedule_InvalidCron(t *testing.T) {
	mock := newMockVSSBackend()
	mock.volumeSupport["C:\\"] = true
	mgr := NewManager(mock)

	ctx := context.Background()
	_, err := mgr.CreateSchedule(ctx, "tenant-1", "device-1", "C:\\", "invalid", 10)
	if err == nil {
		t.Fatal("expected error for invalid cron")
	}
	if !errors.Is(err, ErrInvalidSchedule) {
		t.Errorf("expected ErrInvalidSchedule, got %v", err)
	}
}

func TestManager_RemoveSchedule(t *testing.T) {
	mock := newMockVSSBackend()
	mock.volumeSupport["C:\\"] = true
	mgr := NewManager(mock)

	ctx := context.Background()
	// Create first
	_, err := mgr.CreateSchedule(ctx, "tenant-1", "device-1", "C:\\", "0 2 * * *", 10)
	if err != nil {
		t.Fatalf("CreateSchedule failed: %v", err)
	}

	// Remove
	err = mgr.RemoveSchedule(ctx, "C:\\")
	if err != nil {
		t.Fatalf("RemoveSchedule failed: %v", err)
	}
}

func TestManager_RecordShadowCopy(t *testing.T) {
	mock := newMockVSSBackend()
	mock.volumeSupport["C:\\"] = true
	mgr := NewManager(mock)

	ctx := context.Background()
	sc, err := mgr.RecordShadowCopy(ctx, "tenant-1", "device-1", "sched-1", "C:\\", "{TEST-SNAPSHOT-ID}", 2048)
	if err != nil {
		t.Fatalf("RecordShadowCopy failed: %v", err)
	}

	if sc.TenantID != "tenant-1" {
		t.Errorf("expected tenant-1, got %s", sc.TenantID)
	}
	if sc.DeviceID != "device-1" {
		t.Errorf("expected device-1, got %s", sc.DeviceID)
	}
	if sc.ScheduleID != "sched-1" {
		t.Errorf("expected sched-1, got %s", sc.ScheduleID)
	}
	if sc.VSSSnapshotID != "{TEST-SNAPSHOT-ID}" {
		t.Errorf("expected {TEST-SNAPSHOT-ID}, got %s", sc.VSSSnapshotID)
	}
	if sc.SizeBytes != 2048 {
		t.Errorf("expected 2048, got %d", sc.SizeBytes)
	}
}

func TestManager_ListShadowCopies(t *testing.T) {
	mock := newMockVSSBackend()
	mock.volumeSupport["C:\\"] = true
	mgr := NewManager(mock)

	ctx := context.Background()
	// Add a mock shadow copy
	mock.shadowCopies["C:\\"] = []ShadowCopyInfo{
		{
			SnapshotID: "{TEST-1}",
			VolumePath: "C:\\",
			CreatedAt:  time.Now(),
			ExpiresAt:  time.Now().Add(24 * time.Hour),
			SizeBytes:  1024,
		},
	}

	copies, err := mgr.ListShadowCopies(ctx, "device-1", "C:\\")
	if err != nil {
		t.Fatalf("ListShadowCopies failed: %v", err)
	}

	if len(copies) != 1 {
		t.Fatalf("expected 1 copy, got %d", len(copies))
	}
	if copies[0].SnapshotID != "{TEST-1}" {
		t.Errorf("expected {TEST-1}, got %s", copies[0].SnapshotID)
	}
}

func TestManager_RestoreFiles(t *testing.T) {
	mock := newMockVSSBackend()
	mock.volumeSupport["C:\\"] = true
	mock.shadowCopyPaths["{SNAP-1}"] = `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\`
	mgr := NewManager(mock)

	// Create a temp directory structure for testing
	tmpDir := t.TempDir()
	shadowRoot := filepath.Join(tmpDir, "shadow")
	destRoot := filepath.Join(tmpDir, "restored")

	// Create test file in shadow copy
	testFile := filepath.Join(shadowRoot, "Users", "John", "Documents", "test.txt")
	if err := os.MkdirAll(filepath.Dir(testFile), 0o755); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	if err := os.WriteFile(testFile, []byte("test content"), 0o644); err != nil {
		t.Fatalf("write file failed: %v", err)
	}

	// Point mock to our test shadow root
	mock.shadowCopyPaths["{SNAP-1}"] = shadowRoot + `\`

	request := &RansomwareRestoreRequest{
		ID:           "req-1",
		TenantID:     "tenant-1",
		DeviceID:     "device-1",
		ShadowCopyID: "{SNAP-1}",
		ProcessGUID:  "proc-1",
		ProcessName:  "ransomware.exe",
		FilesToRestore: []FileToRestore{
			{Path: `C:\Users\John\Documents\test.txt`, Size: 12, ModifiedAt: time.Now()},
		},
	}

	results, err := mgr.RestoreFiles(context.Background(), request, mock.shadowCopyPaths["{SNAP-1}"], destRoot)
	if err != nil {
		t.Fatalf("RestoreFiles failed: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Status != FileRestoreStatusRestored {
		t.Errorf("expected restored, got %s: %s", results[0].Status, results[0].ErrorDetail)
	}
	if results[0].RestoredSize != 12 {
		t.Errorf("expected restored size 12, got %d", results[0].RestoredSize)
	}

	// Verify the file was actually restored
	restoredFile := filepath.Join(destRoot, "Users", "John", "Documents", "test.txt")
	content, err := os.ReadFile(restoredFile)
	if err != nil {
		t.Fatalf("restored file not found: %v", err)
	}
	if string(content) != "test content" {
		t.Errorf("restored content mismatch: %q", string(content))
	}
}

func TestManager_RestoreFiles_NotInShadow(t *testing.T) {
	mock := newMockVSSBackend()
	mock.volumeSupport["C:\\"] = true
	mock.shadowCopyPaths["{SNAP-1}"] = `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\`
	mgr := NewManager(mock)

	request := &RansomwareRestoreRequest{
		ID:           "req-1",
		TenantID:     "tenant-1",
		DeviceID:     "device-1",
		ShadowCopyID: "{SNAP-1}",
		ProcessGUID:  "proc-1",
		ProcessName:  "ransomware.exe",
		FilesToRestore: []FileToRestore{
			{Path: `C:\Users\John\Documents\nonexistent.txt`, Size: 100, ModifiedAt: time.Now()},
		},
	}

	results, err := mgr.RestoreFiles(context.Background(), request, mock.shadowCopyPaths["{SNAP-1}"], "")
	if err != nil {
		t.Fatalf("RestoreFiles failed: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Status != FileRestoreStatusNotInShadow {
		t.Errorf("expected not_in_shadow, got %s", results[0].Status)
	}
}
