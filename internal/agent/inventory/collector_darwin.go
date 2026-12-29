//go:build darwin

// SPDX-License-Identifier: AGPL-3.0-only
package inventory

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/agent"
	"github.com/ruru-security/ruru/internal/netaddr"
)

type darwinProvider struct{}

// NewOSProvider returns the native read only macOS inventory provider.
func NewOSProvider() Provider { return darwinProvider{} }

func (darwinProvider) CollectSnapshot() (Snapshot, error) {
	res := netaddr.Discover()
	adapters := make([]AdapterInfo, 0, len(res.Adapters))
	for _, a := range res.Adapters {
		adapters = append(adapters, AdapterInfo{Name: a.Name, MAC: a.MAC, Up: a.Up, Primary: a.Primary, Virtual: a.Virtual, PrimaryIP: a.PrimaryIP, Addresses: a.Addresses})
	}
	return SanitizeSnapshot(Snapshot{
		CollectedAt:     time.Now().UTC(),
		System:          collectDarwinSystem(),
		Hardware:        collectDarwinHardware(),
		Disks:           collectDarwinDisks(),
		PrimaryEgressIP: res.PrimaryEgressIP,
		PhysicalLANIPs:  res.PhysicalLANIPs,
		Network:         adapters,
		Software:        collectDarwinSoftware(),
		PendingUpdates:  collectDarwinPendingUpdates(),
	}), nil
}

func (darwinProvider) CollectHealth() (HealthSummary, error) {
	hostname, _ := os.Hostname()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	const workingSetBudgetBytes = 30 << 20 // 30 MiB working set budget
	return SanitizeHealth(HealthSummary{
		CollectedAt:            time.Now().UTC().Format(time.RFC3339),
		Hostname:               hostname,
		AgentHeapBytes:         m.HeapAlloc,
		AgentSysBytes:          m.Sys,
		AgentGoroutines:        runtime.NumGoroutine(),
		WithinBudget:           m.HeapAlloc < adr026HardMemCapBytes,
		WithinWorkingSetBudget: m.HeapAlloc < workingSetBudgetBytes,
	}), nil
}

func collectDarwinSystem() SystemInfo {
	hostname, _ := os.Hostname()
	info := SystemInfo{
		Hostname:      hostname,
		OSName:        "macOS",
		Arch:          runtime.GOARCH,
		UptimeSeconds: queryDarwinUptimeSeconds(),
	}

	// Get macOS version from sw_vers
	swVersPath, err := agent.ResolveSystemBinary("sw_vers")
	if err != nil {
		return info
	}
	if out, err := exec.Command(swVersPath).Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "ProductName:") {
				info.OSName = strings.TrimSpace(strings.TrimPrefix(line, "ProductName:"))
			} else if strings.HasPrefix(line, "ProductVersion:") {
				info.OSVersion = strings.TrimSpace(strings.TrimPrefix(line, "ProductVersion:"))
			} else if strings.HasPrefix(line, "BuildVersion:") {
				info.OSBuild = strings.TrimSpace(strings.TrimPrefix(line, "BuildVersion:"))
			}
		}
	}

	// Get system info from system_profiler
	sysProfilerPath, err := agent.ResolveSystemBinary("system_profiler")
	if err != nil {
		return info
	}
	if out, err := exec.Command(sysProfilerPath, "SPSoftwareDataType", "-json").Output(); err == nil {
		var data map[string]any
		if json.Unmarshal(out, &data) == nil {
			if arr, ok := data["SPSoftwareDataType"].([]any); ok && len(arr) > 0 {
				if sw, ok := arr[0].(map[string]any); ok {
					if info.OSVersion == "" {
						if v, ok := sw["os_version"].(string); ok {
							info.OSVersion = v
						}
					}
					if info.OSBuild == "" {
						if v, ok := sw["os_build_version"].(string); ok {
							info.OSBuild = v
						}
					}
					if v, ok := sw["kernel_version"].(string); ok {
						info.OSBuild = v + " (" + info.OSBuild + ")"
					}
				}
			}
		}
	}

	return info
}

func collectDarwinHardware() HardwareInfo {
	hw := HardwareInfo{
		CPUCores: runtime.NumCPU(),
	}

	// Get hardware info from system_profiler
	sysProfilerPath, err := agent.ResolveSystemBinary("system_profiler")
	if err != nil {
		return hw
	}
	if out, err := exec.Command(sysProfilerPath, "SPHardwareDataType", "-json").Output(); err == nil {
		var data map[string]any
		if json.Unmarshal(out, &data) == nil {
			if arr, ok := data["SPHardwareDataType"].([]any); ok && len(arr) > 0 {
				if hwData, ok := arr[0].(map[string]any); ok {
					if v, ok := hwData["machine_model"].(string); ok {
						hw.Model = v
					}
					if v, ok := hwData["machine_name"].(string); ok {
						hw.Manufacturer = "Apple"
						hw.Model = v
					}
					if v, ok := hwData["physical_memory"].(string); ok {
						// Format: "16 GB"
						if strings.HasSuffix(v, " GB") {
							memStr := strings.TrimSuffix(v, " GB")
							var memMB float64
							n, _ := fmt.Sscanf(memStr, "%f", &memMB)
							if n == 1 {
								hw.TotalRAMMB = uint64(memMB * 1024)
							}
						}
					}
					if v, ok := hwData["number_processors"].(string); ok {
						var cpus int
						n, _ := fmt.Sscanf(v, "%d", &cpus)
						if n == 1 {
							hw.CPUCores = cpus
						}
					}
					if v, ok := hwData["cpu_type"].(string); ok {
						hw.CPUModel = v
					}
					if v, ok := hwData["serial_number"].(string); ok {
						hw.Serial = v
					}
				}
			}
		}
	}

	return hw
}

func collectDarwinDisks() []DiskInfo {
	var disks []DiskInfo

	// Use df to get disk info
	dfPath, err := agent.ResolveSystemBinary("df")
	if err != nil {
		return disks
	}
	out, err := exec.Command(dfPath, "-H", "/").Output()
	if err != nil {
		return disks
	}
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) >= 6 && fields[0] != "Filesystem" && fields[5] == "/" {
			// Format: Filesystem Size Used Avail Capacity iused ifree %iused Mounted on
			total := parseSize(fields[1])
			free := parseSize(fields[3])
			if total > 0 {
				freePct := int((float64(free) / float64(total)) * 100)
				disks = append(disks, DiskInfo{
					Mount:       "/",
					FileSystem:  "apfs",
					SizeBytes:   total,
					FreeBytes:   free,
					FreePercent: freePct,
				})
			}
			break
		}
	}

	// Get FileVault status for the system volume
	if status := getFileVaultStatus("/"); status != "" {
		if len(disks) > 0 {
			disks[0].BitLockerStatus = status // Reuse field for FileVault
		}
	}

	return disks
}

func parseSize(s string) uint64 {
	s = strings.TrimSpace(s)
	multiplier := uint64(1)
	if strings.HasSuffix(s, "G") || strings.HasSuffix(s, "Gi") {
		multiplier = 1024 * 1024 * 1024
		s = strings.TrimSuffix(s, "G")
		s = strings.TrimSuffix(s, "i")
	} else if strings.HasSuffix(s, "M") || strings.HasSuffix(s, "Mi") {
		multiplier = 1024 * 1024
		s = strings.TrimSuffix(s, "M")
		s = strings.TrimSuffix(s, "i")
	} else if strings.HasSuffix(s, "K") || strings.HasSuffix(s, "Ki") {
		multiplier = 1024
		s = strings.TrimSuffix(s, "K")
		s = strings.TrimSuffix(s, "i")
	} else if strings.HasSuffix(s, "T") || strings.HasSuffix(s, "Ti") {
		multiplier = 1024 * 1024 * 1024 * 1024
		s = strings.TrimSuffix(s, "T")
		s = strings.TrimSuffix(s, "i")
	}
	var val float64
	n, _ := fmt.Sscanf(s, "%f", &val)
	if n == 1 {
		return uint64(val * float64(multiplier))
	}
	return 0
}

func getFileVaultStatus(mount string) string {
	// Use fdesetup to check FileVault status
	fdesetupPath, err := agent.ResolveSystemBinary("fdesetup")
	if err != nil {
		return "unknown"
	}
	out, err := exec.Command(fdesetupPath, "status").Output()
	if err != nil {
		return "unknown"
	}
	status := strings.TrimSpace(string(out))
	if strings.Contains(status, "FileVault is On") {
		return "filevault_on"
	}
	if strings.Contains(status, "FileVault is Off") {
		return "off"
	}
	return "unknown"
}

func collectDarwinSoftware() []SoftwareItem {
	var items []SoftwareItem

	// Get apps from /Applications and /System/Applications
	appDirs := []string{"/Applications", "/System/Applications"}
	seen := make(map[string]struct{})

	for _, dir := range appDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			name := entry.Name()
			// Remove .app suffix
			if strings.HasSuffix(name, ".app") {
				name = strings.TrimSuffix(name, ".app")
			}
			appPath := filepath.Join(dir, entry.Name(), "Contents", "Info.plist")
			ver, pub := readPlist(appPath)
			item := SoftwareItem{
				Name:      name,
				Version:   ver,
				Publisher: pub,
			}
			key := name + "|" + ver
			if _, dup := seen[key]; !dup {
				seen[key] = struct{}{}
				items = append(items, item)
			}
		}
	}

	// Also get installed packages from pkgutil
	pkgutilPath, err := agent.ResolveSystemBinary("pkgutil")
	if err != nil {
		return items
	}
	if out, err := exec.Command(pkgutilPath, "--pkgs").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			// Get package info
			if infoOut, err := exec.Command(pkgutilPath, "--pkg-info", line).Output(); err == nil {
				name := line
				ver := ""
				pub := ""
				for _, infoLine := range strings.Split(string(infoOut), "\n") {
					if strings.HasPrefix(infoLine, "version:") {
						ver = strings.TrimSpace(strings.TrimPrefix(infoLine, "version:"))
					} else if strings.HasPrefix(infoLine, "install-time:") {
						// Could parse install time
					}
				}
				item := SoftwareItem{
					Name:      name,
					Version:   ver,
					Publisher: pub,
				}
				key := name + "|" + ver
				if _, dup := seen[key]; !dup {
					seen[key] = struct{}{}
					items = append(items, item)
				}
			}
		}
	}

	sortSoftware(items)
	if len(items) > MaxSoftwareItems {
		items = items[:MaxSoftwareItems]
	}
	return items
}

func readPlist(path string) (version, publisher string) {
	// Use plutil to convert plist to JSON
	plutilPath, err := agent.ResolveSystemBinary("plutil")
	if err != nil {
		return "", ""
	}
	out, err := exec.Command(plutilPath, "-convert", "json", "-o", "-", path).Output()
	if err != nil {
		return "", ""
	}
	var data map[string]any
	if json.Unmarshal(out, &data) != nil {
		return "", ""
	}
	if v, ok := data["CFBundleShortVersionString"].(string); ok {
		version = v
	} else if v, ok := data["CFBundleVersion"].(string); ok {
		version = v
	}
	if v, ok := data["CFBundleIdentifier"].(string); ok {
		publisher = v
	}
	return version, publisher
}

func collectDarwinPendingUpdates() []PendingUpdate {
	var updates []PendingUpdate

	// Check for macOS updates via softwareupdate
	swUpdatePath, err := agent.ResolveSystemBinary("softwareupdate")
	if err != nil {
		return updates
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, swUpdatePath, "-l").Output()
	if err != nil {
		// softwareupdate returns exit code 1 when no updates available
		return updates
	}

	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	var currentTitle string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "*") {
			// New update entry
			if currentTitle != "" && len(updates) < MaxSoftwareItems {
				updates = append(updates, PendingUpdate{
					KB:       "",
					Title:    currentTitle,
					Severity: "Important",
					AgeDays:  0,
				})
			}
			currentTitle = strings.TrimSpace(strings.TrimPrefix(line, "*"))
		} else if strings.HasPrefix(line, "Version:") && currentTitle != "" {
			ver := strings.TrimSpace(strings.TrimPrefix(line, "Version:"))
			currentTitle += " " + ver
		}
	}
	if currentTitle != "" && len(updates) < MaxSoftwareItems {
		updates = append(updates, PendingUpdate{
			KB:       "",
			Title:    currentTitle,
			Severity: "Important",
			AgeDays:  0,
		})
	}

	return updates
}

func queryDarwinUptimeSeconds() uint64 {
	sysctlPath, err := agent.ResolveSystemBinary("sysctl")
	if err != nil {
		return 0
	}
	out, err := exec.Command(sysctlPath, "-n", "kern.boottime").Output()
	if err != nil {
		return 0
	}
	// Format: { sec = 1234567890, usec = 123456 } ...
	line := string(out)
	var sec int64
	n, _ := fmt.Sscanf(line, "{ sec = %d", &sec)
	if n == 1 && sec > 0 {
		now := time.Now().Unix()
		if now > sec {
			return uint64(now - sec)
		}
	}
	return 0
}
