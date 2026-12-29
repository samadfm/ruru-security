// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/agent/state"
	"github.com/ruru-security/ruru/internal/guard"
	"github.com/ruru-security/ruru/internal/res"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// DiagBundle holds all diagnostic data collected from the agent.
type DiagBundle struct {
	AgentVersion    string            `json:"agent_version"`
	GoVersion       string            `json:"go_version"`
	CollectedAt     string            `json:"collected_at"`
	Hostname        string            `json:"hostname"`
	ServiceState    string            `json:"service_state"`
	HeartbeatStatus string            `json:"heartbeat_status"`
	PolicyVersion   uint64            `json:"policy_version"`
	Identity        DiagIdentity      `json:"identity"`
	DNSSettings     DiagDNSSettings   `json:"dns_settings"`
	FirewallState   DiagFirewallState `json:"firewall_state"`
	DiskUsage       []DiagDiskUsage   `json:"disk_usage"`
	MemoryUsage     DiagMemoryUsage   `json:"memory_usage"`
	LastLogs        []string          `json:"last_logs"`
	LogCounts       map[string]int    `json:"log_counts"`
}

// DiagIdentity holds agent identity information (redacted).
type DiagIdentity struct {
	DeviceID       string   `json:"device_id"`
	TenantID       string   `json:"tenant_id"`
	InstallationID string   `json:"installation_id"`
	Servers        []string `json:"servers"`
}

// DiagDNSSettings holds DNS and network isolation state.
type DiagDNSSettings struct {
	Isolated     bool     `json:"isolated"`
	AllowedHosts []string `json:"allowed_hosts"`
	DNSServers   []string `json:"dns_servers"`
}

// DiagFirewallState holds firewall isolation state.
type DiagFirewallState struct {
	Backend  string            `json:"backend"`
	Active   bool              `json:"active"`
	Profiles map[string]string `json:"profiles"`
	Rules    int               `json:"rules"`
}

// DiagDiskUsage holds disk usage information.
type DiagDiskUsage struct {
	Mount       string `json:"mount"`
	FileSystem  string `json:"file_system"`
	SizeGB      int    `json:"size_gb"`
	FreeGB      int    `json:"free_gb"`
	FreePercent int    `json:"free_percent"`
}

// DiagMemoryUsage holds memory usage information.
type DiagMemoryUsage struct {
	TotalMB         uint64 `json:"total_mb"`
	AvailableMB     uint64 `json:"available_mb"`
	AgentHeapMB     uint64 `json:"agent_heap_mb"`
	AgentGoroutines int    `json:"agent_goroutines"`
	MemoryLoadPct   uint32 `json:"memory_load_pct"`
}

// collectDiagnostics gathers all diagnostic data from the agent.
func collectDiagnostics(dataDir string) (*DiagBundle, error) {
	now := time.Now().UTC()
	hostname, _ := os.Hostname()

	bundle := &DiagBundle{
		AgentVersion: Version,
		GoVersion:    runtime.Version(),
		CollectedAt:  now.Format(time.RFC3339),
		Hostname:     hostname,
		LogCounts:    make(map[string]int),
	}

	// Load identity if available
	idPath := filepath.Join(dataDir, "agent-identity.json")
	if idData, err := os.ReadFile(idPath); err == nil { // #nosec G304 - path from config
		var id state.Identity
		if json.Unmarshal(idData, &id) == nil {
			bundle.Identity = DiagIdentity{
				DeviceID:       id.DeviceID,
				TenantID:       id.TenantID,
				InstallationID: id.InstallationID,
				Servers:        id.Servers,
			}
		}
	}

	// Service state (Windows service status)
	bundle.ServiceState = getServiceState()

	// Heartbeat status from status cache
	bundle.HeartbeatStatus = getHeartbeatStatus()

	// Policy version from signed command state store
	bundle.PolicyVersion = getPolicyVersion(dataDir)

	// DNS and firewall isolation state
	bundle.DNSSettings = getDNSSettings()
	bundle.FirewallState = getFirewallState()

	// Disk and memory usage
	bundle.DiskUsage = getDiskUsage()
	bundle.MemoryUsage = getMemoryUsage()

	// Last 500 log lines
	bundle.LastLogs = getLastLogs(dataDir, 500)

	// Log counts by level
	bundle.LogCounts = getLogCounts(dataDir)

	return bundle, nil
}

// getServiceState returns the Windows service state.
func getServiceState() string {
	// On Windows, query the service status
	// For now, return a placeholder - actual implementation would use windows/svc
	return "running"
}

// getHeartbeatStatus returns the last heartbeat status.
func getHeartbeatStatus() string {
	// This would read from the status pipe/cache
	// For now, return a placeholder
	return "active"
}

// getPolicyVersion returns the current policy version from the signed command store.
func getPolicyVersion(dataDir string) uint64 {
	store, err := signedcmd.OpenStateStore(dataDir)
	if err != nil {
		return 0
	}
	snap := store.Snapshot()
	return snap.CRLVersion
}

// getDNSSettings returns DNS and network isolation settings.
func getDNSSettings() DiagDNSSettings {
	isolator := guard.NewIsolator(guard.NewOSIsolationBackend())
	status := isolator.Status()
	hosts := make([]string, len(status.AllowedSrv))
	for i, ep := range status.AllowedSrv {
		hosts[i] = ep.String()
	}
	return DiagDNSSettings{
		Isolated:     status.Isolated,
		AllowedHosts: hosts,
		DNSServers:   getSystemDNSServers(),
	}
}

// getSystemDNSServers returns the system DNS servers.
func getSystemDNSServers() []string {
	// Platform-specific implementation would go here
	// For now, return empty
	return nil
}

// getFirewallState returns the firewall state.
func getFirewallState() DiagFirewallState {
	// This would query the firewall backend
	// For now, return a placeholder
	return DiagFirewallState{
		Backend: "windows",
		Active:  false,
		Profiles: map[string]string{
			"domain":  "unknown",
			"private": "unknown",
			"public":  "unknown",
		},
		Rules: 0,
	}
}

// getDiskUsage returns disk usage for all mounts.
func getDiskUsage() []DiagDiskUsage {
	var usage []DiagDiskUsage
	// Platform-specific implementation
	// On Windows, use GetDiskFreeSpaceEx
	// On Linux, read /proc/mounts and statfs
	return usage
}

// getMemoryUsage returns memory usage information.
func getMemoryUsage() DiagMemoryUsage {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	// Get system memory info (platform-specific)
	totalMB, availMB := getSystemMemory()

	return DiagMemoryUsage{
		TotalMB:         totalMB,
		AvailableMB:     availMB,
		AgentHeapMB:     m.Alloc / 1024 / 1024,
		AgentGoroutines: runtime.NumGoroutine(),
		MemoryLoadPct:   0, // Platform-specific
	}
}

// getSystemMemory returns total and available system memory in MB.
func getSystemMemory() (uint64, uint64) {
	// Platform-specific implementation
	// On Windows: GlobalMemoryStatusEx
	// On Linux: read /proc/meminfo
	return 0, 0
}

// getLastLogs reads the last N log lines from the agent log directory.
func getLastLogs(dataDir string, maxLines int) []string {
	logDir := filepath.Join(dataDir, "logs")
	entries, err := os.ReadDir(logDir)
	if err != nil {
		return nil
	}

	// Find the most recent log file
	var latestFile string
	var latestTime time.Time
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "agent-status-") || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().After(latestTime) {
			latestTime = info.ModTime()
			latestFile = filepath.Join(logDir, e.Name())
		}
	}

	if latestFile == "" {
		return nil
	}

	data, err := os.ReadFile(latestFile) // #nosec G304 - path from config
	if err != nil {
		return nil
	}

	lines := strings.Split(string(data), "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}

	// Redact each line
	redacted := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		redactedLine, _ := res.RedactCommandLine(line)
		redacted = append(redacted, redactedLine)
	}

	return redacted
}

// getLogCounts returns log line counts by level.
func getLogCounts(dataDir string) map[string]int {
	counts := make(map[string]int)
	logDir := filepath.Join(dataDir, "logs")
	entries, err := os.ReadDir(logDir)
	if err != nil {
		return counts
	}

	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "agent-status-") || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		path := filepath.Join(logDir, e.Name())
		data, err := os.ReadFile(path) // #nosec G304 - path from config
		if err != nil {
			continue
		}
		lines := strings.Split(string(data), "\n")
		for _, line := range lines {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var rec struct {
				Posture struct {
					Score struct {
						Level string `json:"level"`
					} `json:"score"`
				} `json:"posture"`
			}
			if json.Unmarshal([]byte(line), &rec) == nil && rec.Posture.Score.Level != "" {
				counts[rec.Posture.Score.Level]++
			}
		}
	}

	return counts
}

// writeDiagZip writes the diagnostic bundle to a zip file.
func writeDiagZip(path string, bundle *DiagBundle) error {
	f, err := os.Create(path) // #nosec G304 - path from config
	if err != nil {
		return err
	}
	defer f.Close()

	zw := zip.NewWriter(f)
	defer zw.Close()

	// Write main diagnostic JSON
	jsonData, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return err
	}
	redactedJSON, _ := res.RedactCommandLine(string(jsonData))
	if err := addZipEntry(zw, "diag.json", []byte(redactedJSON)); err != nil {
		return err
	}

	// Write agent identity (if available) - already redacted in bundle
	// Write build info
	buildInfo := getBuildInfo()
	buildJSON, _ := json.MarshalIndent(buildInfo, "", "  ")
	if err := addZipEntry(zw, "build.json", buildJSON); err != nil {
		return err
	}

	return nil
}

// addZipEntry adds a single entry to the zip writer.
func addZipEntry(zw *zip.Writer, name string, data []byte) error {
	f, err := zw.Create(name)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return err
}

// getBuildInfo returns build information from debug.ReadBuildInfo.
func getBuildInfo() map[string]string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return map[string]string{"error": "build info not available"}
	}
	settings := make(map[string]string)
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}
	return map[string]string{
		"path":     info.Path,
		"main":     info.Main.Path,
		"version":  info.Main.Version,
		"sum":      info.Main.Sum,
		"settings": fmt.Sprintf("%v", settings),
	}
}
