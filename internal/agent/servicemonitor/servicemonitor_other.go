//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package servicemonitor

import (
	"context"
	"errors"
	"time"
)

// ServiceMonitorConfig holds configuration for the service monitor.
type ServiceMonitorConfig struct {
	DataDir       string
	Controller    interface{} // unused on non-Windows
	CheckInterval time.Duration
	Now           func() time.Time
	OnRepair      func(repairType string, detail string)
	OnError       func(error)
}

// RepairRecord represents a single service repair event.
type RepairRecord struct {
	Timestamp  time.Time `json:"timestamp"`
	RepairType string    `json:"repair_type"`
	Detail     string    `json:"detail"`
}

// NoOpServiceMonitor is a no-op implementation for non-Windows platforms.
type NoOpServiceMonitor struct{}

func NewServiceMonitor(cfg ServiceMonitorConfig) (*NoOpServiceMonitor, error) {
	return &NoOpServiceMonitor{}, nil
}

func (NoOpServiceMonitor) Start(ctx context.Context) error { return nil }
func (NoOpServiceMonitor) Stop()                           {}
func (NoOpServiceMonitor) GetLastRepair() *RepairRecord    { return nil }
func (NoOpServiceMonitor) GetRepairCount() int64           { return 0 }
func (NoOpServiceMonitor) GetLastCheck() time.Time         { return time.Time{} }

// ErrNotOnWindows is returned when service monitor is used on non-Windows.
var ErrNotOnWindows = errors.New("service monitor only runs on Windows")
