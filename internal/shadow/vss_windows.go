// SPDX-License-Identifier: AGPL-3.0-only
//go:build windows
// +build windows

package shadow

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/agent"
	"golang.org/x/sys/windows"
)

var volumePathRegex = regexp.MustCompile(`^[A-Za-z]:\\$`)

func validateVolumePath(volumePath string) error {
	if !volumePathRegex.MatchString(volumePath) {
		return errors.New("volume path must be a Windows drive root (e.g., C:\\)")
	}
	return nil
}

// NewVSSBackend creates a new Windows VSS backend.
func NewVSSBackend() VSSBackend {
	return &vssBackend{}
}

type vssBackend struct{}

// CreateShadowCopy creates a shadow copy using vssadmin.
func (v *vssBackend) CreateShadowCopy(volumePath string, maxStoragePct int) (string, error) {
	if err := validateVolumePath(volumePath); err != nil {
		return "", fmt.Errorf("%w: %v", ErrVolumeNotFound, err)
	}

	// Check if volume supports shadow copies
	supported, err := v.QueryVolumeSupport(volumePath)
	if err != nil {
		return "", err
	}
	if !supported {
		return "", ErrVolumeNotFound
	}

	// Set max storage if provided
	if maxStoragePct > 0 {
		if err := v.setMaxStorage(volumePath, maxStoragePct); err != nil {
			return "", fmt.Errorf("set max storage: %w", err)
		}
	}

	// Create shadow copy using vssadmin
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	vssadminPath, err := agent.ResolveSystemBinary("vssadmin")
	if err != nil {
		return "", fmt.Errorf("resolve vssadmin path: %w", err)
	}
	// #nosec G204 -- vssadmin path resolved via systemBinary, volumePath is validated by caller.
	cmd := exec.CommandContext(ctx, vssadminPath, "create", "shadow", "/for="+volumePath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%w: vssadmin create shadow failed: %v\n%s", ErrVSSOperationFailed, err, string(output))
	}

	// Parse output to get snapshot ID
	snapshotID := v.parseSnapshotID(string(output))
	if snapshotID == "" {
		return "", fmt.Errorf("%w: could not parse snapshot ID from output", ErrVSSOperationFailed)
	}

	return snapshotID, nil
}

var snapshotIDRegex = regexp.MustCompile(`Shadow Copy ID:\s*(\{[0-9A-Fa-f-]+\})`)

func (v *vssBackend) parseSnapshotID(output string) string {
	matches := snapshotIDRegex.FindStringSubmatch(output)
	if len(matches) >= 2 {
		return matches[1]
	}
	return ""
}

// ListShadowCopies lists all shadow copies for a volume using vssadmin.
func (v *vssBackend) ListShadowCopies(volumePath string) ([]ShadowCopyInfo, error) {
	if err := validateVolumePath(volumePath); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrVolumeNotFound, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	vssadminPath, err := agent.ResolveSystemBinary("vssadmin")
	if err != nil {
		return nil, fmt.Errorf("resolve vssadmin path: %w", err)
	}
	// #nosec G204 -- vssadmin path resolved via systemBinary, volumePath is validated by validateVolumePath.
	cmd := exec.CommandContext(ctx, vssadminPath, "list", "shadows", "/for="+volumePath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		// vssadmin returns non-zero if no shadows exist
		outputStr := string(output)
		if strings.Contains(outputStr, "No shadow copies") || strings.Contains(outputStr, "No items found") {
			return nil, ErrNoShadowCopies
		}
		return nil, fmt.Errorf("%w: vssadmin list shadows failed: %v\n%s", ErrVSSOperationFailed, err, outputStr)
	}

	return v.parseShadowCopies(string(output), volumePath), nil
}

var shadowCopyBlockRegex = regexp.MustCompile(`(?s)Shadow Copy ID:\s*(\{[0-9A-Fa-f-]+\}).*?Original Volume:\s*\(([^)]+)\).*?Creation Time:\s*([^\r\n]+).*?Shadow Copy Volume:\s*([^\r\n]+)`)

func (v *vssBackend) parseShadowCopies(output, volumePath string) []ShadowCopyInfo {
	var copies []ShadowCopyInfo
	matches := shadowCopyBlockRegex.FindAllStringSubmatch(output, -1)
	for _, match := range matches {
		if len(match) < 5 {
			continue
		}
		snapshotID := strings.TrimSpace(match[1])
		origVolume := strings.TrimSpace(match[2])
		createdStr := strings.TrimSpace(match[3])
		shadowVolume := strings.TrimSpace(match[4])

		// Only include copies for our target volume
		if !strings.EqualFold(origVolume, volumePath) && !strings.HasPrefix(strings.ToUpper(origVolume), strings.ToUpper(volumePath)) {
			continue
		}

		createdAt, _ := time.Parse("1/2/2006 3:04:05 PM", createdStr)
		// Estimate expiry (typically shadow copies are kept for a while)
		expiresAt := createdAt.Add(7 * 24 * time.Hour)

		copies = append(copies, ShadowCopyInfo{
			SnapshotID: snapshotID,
			VolumePath: shadowVolume,
			CreatedAt:  createdAt,
			ExpiresAt:  expiresAt,
			SizeBytes:  0, // vssadmin doesn't easily provide size
		})
	}
	return copies
}

// DeleteShadowCopy deletes a specific shadow copy.
func (v *vssBackend) DeleteShadowCopy(snapshotID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	vssadminPath, err := agent.ResolveSystemBinary("vssadmin")
	if err != nil {
		return fmt.Errorf("resolve vssadmin path: %w", err)
	}
	// #nosec G204 -- vssadmin path resolved via systemBinary, snapshotID is from validated VSS output.
	cmd := exec.CommandContext(ctx, vssadminPath, "delete", "shadows", "/shadow="+snapshotID, "/quiet")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: vssadmin delete shadows failed: %v\n%s", ErrVSSOperationFailed, err, string(output))
	}
	return nil
}

// GetShadowCopyPath returns the exposed path for a shadow copy snapshot.
func (v *vssBackend) GetShadowCopyPath(snapshotID string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	vssadminPath, err := agent.ResolveSystemBinary("vssadmin")
	if err != nil {
		return "", fmt.Errorf("resolve vssadmin path: %w", err)
	}
	// #nosec G204 -- vssadmin path resolved via systemBinary, snapshotID is from validated VSS output.
	cmd := exec.CommandContext(ctx, vssadminPath, "list", "shadows", "/shadow="+snapshotID)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%w: vssadmin list shadow failed: %v\n%s", ErrVSSOperationFailed, err, string(output))
	}

	// Parse the shadow copy volume path
	outputStr := string(output)
	lines := strings.Split(outputStr, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Shadow Copy Volume:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				return strings.TrimSpace(parts[1]), nil
			}
		}
	}

	return "", fmt.Errorf("%w: could not find shadow copy volume path", ErrVSSOperationFailed)
}

// SetSchedule creates a scheduled task for shadow copies using vssadmin.
func (v *vssBackend) SetSchedule(volumePath, scheduleCron string, maxStoragePct int) error {
	if err := validateVolumePath(volumePath); err != nil {
		return fmt.Errorf("%w: %v", ErrVolumeNotFound, err)
	}

	// First set the max storage
	if maxStoragePct > 0 {
		if err := v.setMaxStorage(volumePath, maxStoragePct); err != nil {
			return err
		}
	}

	// Convert cron to Windows Task Scheduler format
	// For simplicity, we use a daily schedule at a specific time
	// The cron format is expected to be like "0 2 * * *" (daily at 2 AM)
	scheduleTime, err := v.parseCronForTime(scheduleCron)
	if err != nil {
		return fmt.Errorf("%w: invalid cron format: %v", ErrInvalidSchedule, err)
	}

	taskName := "RuruShadowCopy_" + strings.ReplaceAll(strings.ReplaceAll(volumePath, ":", ""), "\\", "_")

	// Create XML for the scheduled task
	taskXML := v.generateTaskXML(taskName, volumePath, scheduleTime)

	// Write XML to temp file
	tmpFile, err := os.CreateTemp("", "ruru-shadow-*.xml")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.WriteString(taskXML); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write task XML: %w", err)
	}
	_ = tmpFile.Close()
	defer os.Remove(tmpPath)

	// Register the task
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	schtasksPath, err := agent.ResolveSystemBinary("schtasks")
	if err != nil {
		return fmt.Errorf("resolve schtasks path: %w", err)
	}
	// #nosec G204 -- schtasks path resolved via systemBinary, taskName and tmpPath are validated/generated.
	cmd := exec.CommandContext(ctx, schtasksPath, "/create", "/tn", taskName, "/xml", tmpPath, "/f")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: schtasks create failed: %v\n%s", ErrVSSOperationFailed, err, string(output))
	}

	return nil
}

// RemoveSchedule removes the scheduled task for shadow copies.
func (v *vssBackend) RemoveSchedule(volumePath string) error {
	if err := validateVolumePath(volumePath); err != nil {
		return fmt.Errorf("%w: %v", ErrVolumeNotFound, err)
	}

	taskName := "RuruShadowCopy_" + strings.ReplaceAll(strings.ReplaceAll(volumePath, ":", ""), "\\", "_")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	schtasksPath, err := agent.ResolveSystemBinary("schtasks")
	if err != nil {
		return fmt.Errorf("resolve schtasks path: %w", err)
	}
	// #nosec G204 -- schtasks path resolved via systemBinary, taskName is generated from validated volumePath.
	cmd := exec.CommandContext(ctx, schtasksPath, "/delete", "/tn", taskName, "/f")
	output, err := cmd.CombinedOutput()
	if err != nil {
		outputStr := string(output)
		if !strings.Contains(outputStr, "ERROR: The system cannot find the file specified") {
			return fmt.Errorf("%w: schtasks delete failed: %v\n%s", ErrVSSOperationFailed, err, outputStr)
		}
	}
	return nil
}

// QueryVolumeSupport checks if a volume supports shadow copies.
func (v *vssBackend) QueryVolumeSupport(volumePath string) (bool, error) {
	// Check if it's a fixed drive
	vol := strings.TrimSuffix(volumePath, "\\")
	vol = strings.TrimSuffix(vol, "/")

	driveType := windows.GetDriveType(windows.StringToUTF16Ptr(vol))
	if driveType != windows.DRIVE_FIXED {
		return false, nil
	}

	// Check if volume has enough free space (at least 1GB)
	var freeBytes, totalBytes, totalFreeBytes uint64
	err := windows.GetDiskFreeSpaceEx(windows.StringToUTF16Ptr(vol), &freeBytes, &totalBytes, &totalFreeBytes)
	if err != nil {
		return false, nil
	}

	// Require at least 1GB free
	if freeBytes < 1<<30 {
		return false, nil
	}

	return true, nil
}

func (v *vssBackend) setMaxStorage(volumePath string, maxStoragePct int) error {
	if err := validateVolumePath(volumePath); err != nil {
		return fmt.Errorf("%w: %v", ErrVolumeNotFound, err)
	}

	if maxStoragePct < MinStoragePct || maxStoragePct > MaxStoragePct {
		return fmt.Errorf("%w: must be between %d and %d", ErrMaxStorageExceeded, MinStoragePct, MaxStoragePct)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	vssadminPath, err := agent.ResolveSystemBinary("vssadmin")
	if err != nil {
		return fmt.Errorf("resolve vssadmin path: %w", err)
	}
	// #nosec G204 -- vssadmin path resolved via systemBinary, volumePath is validated, maxStoragePct is bounded.
	cmd := exec.CommandContext(ctx, vssadminPath, "resize", "shadowstorage", "/for="+volumePath, "/on="+volumePath, "/maxsize="+strconv.Itoa(maxStoragePct)+"%")
	output, err := cmd.CombinedOutput()
	if err != nil {
		outputStr := string(output)
		// Ignore "already exists" errors
		if !strings.Contains(outputStr, "already exists") && !strings.Contains(outputStr, "specified volume") {
			return fmt.Errorf("%w: vssadmin resize shadowstorage failed: %v\n%s", ErrVSSOperationFailed, err, outputStr)
		}
	}
	return nil
}

func (v *vssBackend) parseCronForTime(cron string) (string, error) {
	// Parse basic cron format: minute hour day month weekday
	// For now, support only daily schedules at a specific time
	fields := strings.Fields(cron)
	if len(fields) != 5 {
		return "", fmt.Errorf("cron must have 5 fields")
	}

	minute := fields[0]
	hour := fields[1]

	// Validate minute and hour
	min, err := strconv.Atoi(minute)
	if err != nil || min < 0 || min > 59 {
		return "", fmt.Errorf("invalid minute: %s", minute)
	}
	hr, err := strconv.Atoi(hour)
	if err != nil || hr < 0 || hr > 23 {
		return "", fmt.Errorf("invalid hour: %s", hour)
	}

	return fmt.Sprintf("%02d:%02d", hr, min), nil
}

func (v *vssBackend) generateTaskXML(taskName, volumePath, scheduleTime string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Ruru managed shadow copy for %s</Description>
    <Author>Ruru Security</Author>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>2024-01-01T%s:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay>
        <DaysInterval>1</DaysInterval>
      </ScheduleByDay>
    </CalendarTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>SYSTEM</UserId>
      <LogonType>ServiceAccount</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>true</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>vssadmin</Command>
      <Arguments>create shadow /for=%s</Arguments>
      <WorkingDirectory>C:\Windows\System32</WorkingDirectory>
    </Exec>
  </Actions>
</Task>`, volumePath, scheduleTime, volumePath)
}
