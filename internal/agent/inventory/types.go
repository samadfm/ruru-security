// SPDX-License-Identifier: AGPL-3.0-only
package inventory

import "time"

const adr026HardMemCapBytes = 150 << 20

// Module identifiers for registration with internal/agent/modules.Manager.
const (
	InventoryModuleName = "inventory"
	HealthModuleName    = "health"

	// MaxSoftwareItems caps software enumeration to stay inside ADR-026 memory bounds.
	// It must not exceed agentapi.MaxSoftware on the server, or every report is refused.
	MaxSoftwareItems        = 2048
	maxWindowsSoftwareItems = 2048
)

// SystemInfo captures OS identity and uptime metadata (DEVICE_MANAGEMENT.md section 4).
type SystemInfo struct {
	Hostname      string `json:"hostname"`
	OSName        string `json:"os_name"`
	OSVersion     string `json:"os_version"`
	OSBuild       string `json:"os_build"`
	Edition       string `json:"edition"`
	Arch          string `json:"arch"`
	InstallDate   string `json:"install_date,omitempty"`
	UptimeSeconds uint64 `json:"uptime_seconds"`
	DomainOrGroup string `json:"domain_or_workgroup,omitempty"`
}

// HardwareInfo captures physical/virtual machine properties.
type HardwareInfo struct {
	Manufacturer string `json:"manufacturer,omitempty"`
	Model        string `json:"model,omitempty"`
	Serial       string `json:"serial,omitempty"`
	CPUModel     string `json:"cpu_model,omitempty"`
	CPUCores     int    `json:"cpu_cores"`
	TotalRAMMB   uint64 `json:"total_ram_mb"`
	SecureBoot   *bool  `json:"secure_boot,omitempty"`
}

// DiskInfo captures a single fixed drive volume.
type DiskInfo struct {
	Mount               string   `json:"mount"`
	FileSystem          string   `json:"file_system,omitempty"`
	SizeBytes           uint64   `json:"size_bytes"`
	FreeBytes           uint64   `json:"free_bytes"`
	FreePercent         int      `json:"free_percent"`
	BitLockerStatus     string   `json:"bitlocker_status,omitempty"` // on, off, encrypting, decrypting, suspended, locked, unknown
	BitLockerType       string   `json:"bitlocker_type,omitempty"`   // fixed, removable, os
	BitLockerEncMethod  string   `json:"bitlocker_enc_method,omitempty"`
	BitLockerTPM        bool     `json:"bitlocker_tpm,omitempty"`
	BitLockerProtectors []string `json:"bitlocker_protectors,omitempty"`
}

// AdapterInfo captures an active network interface ordered with Primary first (B-004).
type AdapterInfo struct {
	Name      string   `json:"name"`
	MAC       string   `json:"mac,omitempty"`
	Up        bool     `json:"up"`
	Primary   bool     `json:"primary,omitempty"`
	Virtual   bool     `json:"virtual,omitempty"`
	PrimaryIP string   `json:"primary_ip,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
}

// SoftwareItem captures a single installed program (fast Uninstall registry read).
type SoftwareItem struct {
	Name            string `json:"name"`
	Version         string `json:"version,omitempty"`
	Architecture    string `json:"architecture,omitempty"`
	Publisher       string `json:"publisher,omitempty"`
	InstallDate     string `json:"install_date,omitempty"`
	RegistryKey     string `json:"registry_key,omitempty"`
	MSIProductCode  string `json:"msi_product_code,omitempty"`
	InstallSource   string `json:"install_source,omitempty"`
	SystemComponent bool   `json:"system_component,omitempty"`
}

// SoftwareDelta carries only added and removed programs after the first full report.
type SoftwareDelta struct {
	Added   []SoftwareItem `json:"added,omitempty"`
	Removed []SoftwareItem `json:"removed,omitempty"`
}

// PendingUpdate represents a missing OS patch reported by Windows Update Agent (WUA).
type PendingUpdate struct {
	KB          string `json:"kb"`
	Title       string `json:"title"`
	Severity    string `json:"severity"` // Critical, Important, Moderate, Low, Unspecified
	PublishedAt string `json:"published_at,omitempty"`
	AgeDays     int    `json:"age_days"`
}

// Snapshot holds a complete point-in-time inventory read from a Provider.
type Snapshot struct {
	CollectedAt     time.Time
	System          SystemInfo
	Hardware        HardwareInfo
	Disks           []DiskInfo
	PrimaryEgressIP string
	PhysicalLANIPs  []string
	Network         []AdapterInfo
	Software        []SoftwareItem
	PendingUpdates  []PendingUpdate
}

// Report is emitted on the bus and serialized to the Server: "full" on first
// report, "delta" on subsequent changes.
type Report struct {
	Mode        string         `json:"mode"` // "full" or "delta"
	Sequence    uint64         `json:"sequence"`
	CollectedAt string         `json:"collected_at"`
	System      *SystemInfo    `json:"system,omitempty"`
	Hardware    *HardwareInfo  `json:"hardware,omitempty"`
	Disks       []DiskInfo     `json:"disks,omitempty"`
	Network     []AdapterInfo  `json:"network,omitempty"`
	Software    []SoftwareItem `json:"software,omitempty"`
	SoftDelta   *SoftwareDelta `json:"software_delta,omitempty"`
}

// HealthSummary captures lightweight host and Ruru agent resource metrics
// reported every 5 minutes (DEVICE_MANAGEMENT.md section 4, ADR-026).
type HealthSummary struct {
	CollectedAt            string `json:"collected_at"`
	Hostname               string `json:"hostname"`
	MemoryLoadPct          uint32 `json:"memory_load_pct"`
	TotalRAMMB             uint64 `json:"total_ram_mb"`
	AvailRAMMB             uint64 `json:"avail_ram_mb"`
	UptimeSeconds          uint64 `json:"uptime_seconds"`
	AgentHeapBytes         uint64 `json:"agent_heap_bytes"`
	AgentSysBytes          uint64 `json:"agent_sys_bytes"`
	AgentGoroutines        int    `json:"agent_goroutines"`
	WithinBudget           bool   `json:"within_budget"`             // within 150 MiB hard cap (ADR-026)
	WithinWorkingSetBudget bool   `json:"within_working_set_budget"` // within 30 MiB working set budget
}

// Provider abstracts OS-specific read-only inventory and health collection.
type Provider interface {
	CollectSnapshot() (Snapshot, error)
	CollectHealth() (HealthSummary, error)
}
