//go:build linux

// SPDX-License-Identifier: AGPL-3.0-only
package inventory

import (
	"os"
	"runtime"
	"time"

	"github.com/ruru-security/ruru/internal/netaddr"
)

type linuxProvider struct{}

// NewOSProvider returns the native read only Linux inventory provider.
func NewOSProvider() Provider { return linuxProvider{} }

func (linuxProvider) CollectSnapshot() (Snapshot, error) {
	host, _ := os.Hostname()
	res := netaddr.Discover()
	adapters := make([]AdapterInfo, 0, len(res.Adapters))
	for _, a := range res.Adapters {
		adapters = append(adapters, AdapterInfo{Name: a.Name, MAC: a.MAC, Up: a.Up, Primary: a.Primary, Virtual: a.Virtual, PrimaryIP: a.PrimaryIP, Addresses: a.Addresses})
	}
	return SanitizeSnapshot(Snapshot{
		CollectedAt:     time.Now().UTC(),
		System:          SystemInfo{Hostname: host, OSName: "Linux", Arch: runtime.GOARCH},
		Hardware:        HardwareInfo{CPUCores: runtime.NumCPU()},
		PrimaryEgressIP: res.PrimaryEgressIP, PhysicalLANIPs: res.PhysicalLANIPs, Network: adapters,
		Software: collectLinuxSoftware(os.DirFS("/")),
	}), nil
}

func (linuxProvider) CollectHealth() (HealthSummary, error) {
	host, _ := os.Hostname()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	const workingSetBudgetBytes = 30 << 20 // 30 MiB working set budget
	return SanitizeHealth(HealthSummary{CollectedAt: time.Now().UTC().Format(time.RFC3339), Hostname: host,
		AgentHeapBytes: m.HeapAlloc, AgentSysBytes: m.Sys, AgentGoroutines: runtime.NumGoroutine(),
		WithinBudget:           m.HeapAlloc < adr026HardMemCapBytes,
		WithinWorkingSetBudget: m.HeapAlloc < workingSetBudgetBytes}), nil
}
