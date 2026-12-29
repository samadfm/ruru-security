//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only

// Package servicemonitor monitors the Ruru agent Windows service and repairs it
// if a Windows update or another product changed its configuration.
// It checks every 5 minutes that the service exists, is set to automatic start,
// and is running. Each repair is recorded and reported to the server.
package servicemonitor

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/ruru-security/ruru/internal/updater"
)

const (
	// DefaultCheckInterval is 5 minutes between service health checks.
	DefaultCheckInterval = 5 * time.Minute
	// AgentServiceName is the Windows service name for the Ruru agent.
	AgentServiceName = "RuruAgent"
)

// ServiceMonitorConfig holds configuration for the service monitor.
type ServiceMonitorConfig struct {
	// DataDir is the agent data directory for storing state.
	DataDir string
	// Controller is the service controller (WindowsServiceController, etc.).
	Controller updater.ServiceController
	// CheckInterval is how often to check the service (default 5 minutes).
	CheckInterval time.Duration
	// Now is a time function for testing.
	Now func() time.Time
	// OnRepair is called when a repair is performed.
	OnRepair func(repairType string, detail string)
	// OnError is called for non-fatal errors.
	OnError func(error)
}

// RepairRecord represents a single service repair event.
type RepairRecord struct {
	Timestamp  time.Time `json:"timestamp"`
	RepairType string    `json:"repair_type"` // "missing", "start_type_fixed", "started"
	Detail     string    `json:"detail"`
}

// ServiceMonitor monitors and repairs the agent service.
type ServiceMonitor struct {
	mu          sync.Mutex
	cfg         ServiceMonitorConfig
	stopCh      chan struct{}
	lastCheck   time.Time
	repairCount int64
	lastRepair  *RepairRecord
	running     bool
}

// NewServiceMonitor creates a new service monitor.
func NewServiceMonitor(cfg ServiceMonitorConfig) (*ServiceMonitor, error) {
	if cfg.DataDir == "" {
		return nil, errors.New("dataDir is required")
	}
	if cfg.Controller == nil {
		return nil, errors.New("controller is required")
	}
	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = DefaultCheckInterval
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	return &ServiceMonitor{
		cfg:    cfg,
		stopCh: make(chan struct{}),
	}, nil
}

// Start begins the periodic service monitoring.
func (m *ServiceMonitor) Start(ctx context.Context) error {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return nil
	}
	m.running = true
	m.mu.Unlock()

	go m.run(ctx)
	return nil
}

// Stop stops the service monitor.
func (m *ServiceMonitor) Stop() {
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return
	}
	m.running = false
	close(m.stopCh)
	m.mu.Unlock()
}

// run executes the monitoring loop.
func (m *ServiceMonitor) run(ctx context.Context) {
	ticker := time.NewTicker(m.cfg.CheckInterval)
	defer ticker.Stop()

	// Run initial check
	m.checkAndRepair(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.checkAndRepair(ctx)
		}
	}
}

// checkAndRepair checks the service status and repairs if needed.
func (m *ServiceMonitor) checkAndRepair(ctx context.Context) {
	m.mu.Lock()
	m.lastCheck = m.cfg.Now().UTC()
	m.mu.Unlock()

	// Skip repair if an update swap is in progress (swap_state.json with non-terminal phase).
	if m.isSwapInProgress() {
		if m.cfg.OnError != nil {
			m.cfg.OnError(fmt.Errorf("service monitor: skipping repair, update swap in progress"))
		}
		return
	}

	svcName := AgentServiceName
	ctrl := m.cfg.Controller

	// Connect to SCM and check service
	mgrConn, err := mgr.Connect()
	if err != nil {
		if m.cfg.OnError != nil {
			m.cfg.OnError(fmt.Errorf("connect to SCM: %w", err))
		}
		return
	}
	defer mgrConn.Disconnect()

	s, err := mgrConn.OpenService(svcName)
	if err != nil {
		// Service doesn't exist - report it
		m.repairServiceMissing(ctx, ctrl)
		return
	}
	defer s.Close()

	// Check start type
	config, err := s.Config()
	if err != nil {
		if m.cfg.OnError != nil {
			m.cfg.OnError(fmt.Errorf("query service config: %w", err))
		}
		return
	}

	// Check if start type is automatic
	if config.StartType != mgr.StartAutomatic {
		m.repairStartType(ctx, ctrl, s)
		return
	}

	// Check if service is running
	status, err := s.Query()
	if err != nil {
		if m.cfg.OnError != nil {
			m.cfg.OnError(fmt.Errorf("query service status: %w", err))
		}
		return
	}

	if status.State != svc.Running {
		m.repairStartService(ctx, ctrl)
		return
	}
}

// isSwapInProgress checks if an update swap is in progress by reading swap_state.json.
// Returns true if the journal exists and its phase is not a terminal state (completed or rolled_back).
func (m *ServiceMonitor) isSwapInProgress() bool {
	journalPath := filepath.Join(m.cfg.DataDir, "swap_state.json")
	j, err := updater.ReadSwapJournal(journalPath)
	if err != nil || j == nil {
		return false
	}
	// Non-terminal phases: staged (staging complete, swap not started) or swapped (binary swapped, health checks in progress).
	return j.Phase == updater.PhaseStaged || j.Phase == updater.PhaseSwapped
}

// repairServiceMissing handles the case where the service doesn't exist.
func (m *ServiceMonitor) repairServiceMissing(ctx context.Context, ctrl updater.ServiceController) {
	// The service doesn't exist. We can't create it without elevation.
	// Report the issue so it can be monitored.
	detail := "Agent service RuruAgent not found in SCM; service may have been removed by Windows update or another product"
	if m.cfg.OnRepair != nil {
		m.cfg.OnRepair("missing", detail)
	}
	if m.cfg.OnError != nil {
		m.cfg.OnError(fmt.Errorf("service monitor: %s", detail))
	}

	m.recordRepair("missing", detail)
}

// repairStartType handles the case where the service start type is not automatic.
func (m *ServiceMonitor) repairStartType(ctx context.Context, ctrl updater.ServiceController, s *mgr.Service) {
	// Change start type to automatic
	err := s.UpdateConfig(mgr.Config{
		StartType: mgr.StartAutomatic,
	})
	if err != nil {
		detail := fmt.Sprintf("Failed to set service start type to automatic: %v", err)
		if m.cfg.OnError != nil {
			m.cfg.OnError(fmt.Errorf("service monitor: %s", detail))
		}
		return
	}

	detail := "Agent service start type was not automatic; changed to automatic"
	if m.cfg.OnRepair != nil {
		m.cfg.OnRepair("start_type_fixed", detail)
	}
	if m.cfg.OnError != nil {
		m.cfg.OnError(fmt.Errorf("service monitor: %s", detail))
	}

	m.recordRepair("start_type_fixed", detail)
}

// repairStartService handles the case where the service is not running.
func (m *ServiceMonitor) repairStartService(ctx context.Context, ctrl updater.ServiceController) {
	err := ctrl.StartAgent(ctx)
	if err != nil {
		detail := fmt.Sprintf("Agent service was not running; failed to start: %v", err)
		if m.cfg.OnError != nil {
			m.cfg.OnError(fmt.Errorf("service monitor: %s", detail))
		}
		return
	}

	detail := "Agent service was not running; started successfully"
	if m.cfg.OnRepair != nil {
		m.cfg.OnRepair("started", detail)
	}
	if m.cfg.OnError != nil {
		m.cfg.OnError(fmt.Errorf("service monitor: %s", detail))
	}

	m.recordRepair("started", detail)
}

// recordRepair records a repair event.
func (m *ServiceMonitor) recordRepair(repairType, detail string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.cfg.Now().UTC()
	m.repairCount++
	m.lastRepair = &RepairRecord{
		Timestamp:  now,
		RepairType: repairType,
		Detail:     detail,
	}
}

// GetLastRepair returns the last repair record.
func (m *ServiceMonitor) GetLastRepair() *RepairRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lastRepair == nil {
		return nil
	}
	r := *m.lastRepair
	return &r
}

// GetRepairCount returns the total number of repairs.
func (m *ServiceMonitor) GetRepairCount() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.repairCount
}

// GetLastCheck returns the last check time.
func (m *ServiceMonitor) GetLastCheck() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastCheck
}
