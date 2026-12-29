// SPDX-License-Identifier: AGPL-3.0-only

// Package servicemonitor monitors the Ruru agent Windows service and repairs it
// if a Windows update or another product changed its configuration.
package servicemonitor

import (
	"context"
	"time"
)

// ServiceMonitorInterface defines the interface for service monitoring.
// Both Windows and no-op implementations satisfy this interface.
type ServiceMonitorInterface interface {
	Start(ctx context.Context) error
	Stop()
	GetLastRepair() *RepairRecord
	GetRepairCount() int64
	GetLastCheck() time.Time
}
