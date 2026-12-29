//go:build !windows && !linux && !darwin

// SPDX-License-Identifier: AGPL-3.0-only
package inventory

import (
	"os"
	"runtime"
	"time"

	"github.com/ruru-security/ruru/internal/netaddr"
)

type genericProvider struct{}

// NewOSProvider returns a lightweight cross-platform inventory provider.
func NewOSProvider() Provider {
	return genericProvider{}
}

func (genericProvider) CollectSnapshot() (Snapshot, error) {
	host, _ := os.Hostname()
	egressIP, physLANIPs, adapters := collectGenericNetworkState()
	return SanitizeSnapshot(Snapshot{
		CollectedAt: time.Now().UTC(),
		System: SystemInfo{
			Hostname: host,
			OSName:   runtime.GOOS,
			Arch:     runtime.GOARCH,
		},
		Hardware: HardwareInfo{
			CPUCores: runtime.NumCPU(),
		},
		PrimaryEgressIP: egressIP,
		PhysicalLANIPs:  physLANIPs,
		Network:         adapters,
	}), nil
}

func (genericProvider) CollectHealth() (HealthSummary, error) {
	host, _ := os.Hostname()
	var rtMem runtime.MemStats
	runtime.ReadMemStats(&rtMem)
	const workingSetBudgetBytes = 30 << 20 // 30 MiB working set budget
	return SanitizeHealth(HealthSummary{
		CollectedAt:            time.Now().UTC().Format(time.RFC3339),
		Hostname:               host,
		AgentHeapBytes:         rtMem.HeapAlloc,
		AgentSysBytes:          rtMem.Sys,
		AgentGoroutines:        runtime.NumGoroutine(),
		WithinBudget:           rtMem.HeapAlloc < adr026HardMemCapBytes,
		WithinWorkingSetBudget: rtMem.HeapAlloc < workingSetBudgetBytes,
	}), nil
}

func collectGenericNetworkState() (string, []string, []AdapterInfo) {
	res := netaddr.Discover()
	out := make([]AdapterInfo, 0, len(res.Adapters))
	for _, a := range res.Adapters {
		out = append(out, AdapterInfo{
			Name:      a.Name,
			MAC:       a.MAC,
			Up:        a.Up,
			Primary:   a.Primary,
			Virtual:   a.Virtual,
			PrimaryIP: a.PrimaryIP,
			Addresses: a.Addresses,
		})
	}
	return res.PrimaryEgressIP, res.PhysicalLANIPs, out
}
