// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"runtime"
	"runtime/debug"
	"strconv"
	"time"
)

const (
	// ServiceName is the Windows Service Control Manager name for the Ruru agent.
	ServiceName = "RuruAgent"

	// ServiceDisplayName is shown in Windows Services (services.msc).
	ServiceDisplayName = "Ruru Security Agent"

	// ServiceDescription explains the service in Windows Services.
	ServiceDescription = "Ruru endpoint security agent (local posture and protection monitoring)."

	// DefaultCheckInterval is the cadence for local posture and Defender checks.
	DefaultCheckInterval = 15 * time.Minute

	// DefaultGoMemLimitBytes configures Go's soft GC memory limit (30 MiB).
	// Keeps idle working set within the 30 MiB working set budget.
	DefaultGoMemLimitBytes int64 = 30 << 20
	minimumAgentMemLimitMB       = 16
	maximumAgentMemLimitMB       = 64

	// DefaultGoGCPercent sets an aggressive GC target (50%) so transient scan
	// buffers are reclaimed promptly rather than doubling committed heap spans.
	DefaultGoGCPercent = 50

	// DefaultJobMemoryCapBytes configures the OS Job Object hard memory cap (150 MiB, ADR-026).
	DefaultJobMemoryCapBytes uintptr = 150 << 20

	// DefaultMaxProcs caps Go scheduler OS threads at 2 (ADR-026).
	DefaultMaxProcs = 2

	// SecureLogSDDL grants Full Control exclusively to NT AUTHORITY\SYSTEM (SY)
	// and BUILTIN\Administrators (BA) with DACL inheritance disabled (D:P).
	SecureLogSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
)

// agentMemoryLimitBytes returns the configured soft limit, using the default
// when the environment value is absent, invalid, or outside the supported range.
func agentMemoryLimitBytes(raw string) int64 {
	mb, err := strconv.Atoi(raw)
	if err != nil || mb < minimumAgentMemLimitMB || mb > maximumAgentMemLimitMB {
		return DefaultGoMemLimitBytes
	}
	return int64(mb) << 20
}

// applyGoMemoryLimit sets the Go runtime soft memory target (GOMEMLIMIT) and
// returns the previous limit.
func applyGoMemoryLimit(limitBytes int64) int64 {
	if limitBytes <= 0 {
		return debug.SetMemoryLimit(-1)
	}
	return debug.SetMemoryLimit(limitBytes)
}

// applyGoGCPercent tunes Go's garbage collector target percentage (A5).
func applyGoGCPercent(pct int) int {
	if pct <= 0 {
		return debug.SetGCPercent(-1)
	}
	return debug.SetGCPercent(pct)
}

// applyGoMaxProcs caps GOMAXPROCS per ADR-026 and returns the previous value.
func applyGoMaxProcs(n int) int {
	if n <= 0 {
		return runtime.GOMAXPROCS(0)
	}
	return runtime.GOMAXPROCS(n)
}
