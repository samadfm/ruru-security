// SPDX-License-Identifier: AGPL-3.0-only
package settings

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/agent"
)

// LinuxFirewallStatus represents the read-only status of Linux firewall (nftables or ufw).
type LinuxFirewallStatus struct {
	Backend string                 `json:"backend"` // "nftables", "ufw", "firewalld", "unknown"
	Active  bool                   `json:"active"`
	Tables  map[string]interface{} `json:"tables,omitempty"` // nftables tables
	Rules   []string               `json:"rules,omitempty"`  // ufw rules
	Zones   map[string]interface{} `json:"zones,omitempty"`  // firewalld zones
	Error   string                 `json:"error,omitempty"`
}

// GetLinuxFirewallStatus reads the current Linux firewall status (read-only).
// Supports nftables, ufw, and firewalld. Returns status for reporting only.
// On non-Linux platforms, returns unknown backend.
func GetLinuxFirewallStatus(ctx context.Context) LinuxFirewallStatus {
	if runtime.GOOS != "linux" {
		return LinuxFirewallStatus{
			Backend: "unknown",
			Error:   "Linux firewall status only available on Linux",
		}
	}

	// Apply a timeout to prevent hung firewall commands from blocking the agent.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	status := LinuxFirewallStatus{}

	// Try nftables first
	if out, err := runCommand(ctx, "nft", "list", "ruleset"); err == nil {
		status.Backend = "nftables"
		status.Active = true
		status.Tables = parseNftablesOutput(string(out))
		return status
	}

	// Try ufw
	if out, err := runCommand(ctx, "ufw", "status", "verbose"); err == nil {
		status.Backend = "ufw"
		status.Active = strings.Contains(string(out), "Status: active")
		status.Rules = parseUfwOutput(string(out))
		return status
	}

	// Try firewalld
	if out, err := runCommand(ctx, "firewall-cmd", "--list-all-zones"); err == nil {
		status.Backend = "firewalld"
		status.Active = true
		status.Zones = parseFirewalldOutput(string(out))
		return status
	}

	// Fallback: check iptables (legacy)
	if out, err := runCommand(ctx, "iptables", "-L", "-n", "-v"); err == nil {
		status.Backend = "iptables"
		status.Active = len(strings.TrimSpace(string(out))) > 0
		return status
	}

	status.Backend = "unknown"
	status.Error = "no supported firewall backend found (nftables, ufw, firewalld, iptables)"
	return status
}

func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	binPath, err := agent.ResolveSystemBinary(name)
	if err != nil {
		return nil, fmt.Errorf("resolve %s path: %w", name, err)
	}
	// #nosec G204 -- name and args are hardcoded firewall command names (nft, ufw, firewall-cmd, iptables).
	return exec.CommandContext(ctx, binPath, args...).CombinedOutput()
}

func parseNftablesOutput(output string) map[string]interface{} {
	tables := make(map[string]interface{})
	lines := strings.Split(output, "\n")
	var currentTable string
	var currentChain string
	var ruleCount int

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if strings.HasPrefix(line, "table ") {
			parts := strings.Fields(line)
			if len(parts) >= 3 {
				currentTable = parts[1] + " " + parts[2]
				tables[currentTable] = map[string]interface{}{
					"chains": make(map[string]interface{}),
				}
				currentChain = ""
			}
		} else if strings.HasPrefix(line, "chain ") && currentTable != "" {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				currentChain = parts[1]
				if tableData, ok := tables[currentTable].(map[string]interface{}); ok {
					if chains, ok := tableData["chains"].(map[string]interface{}); ok {
						chains[currentChain] = map[string]interface{}{
							"rules": 0,
						}
					}
				}
			}
		} else if strings.HasPrefix(line, "type ") && currentTable != "" && currentChain != "" {
			// Rule definition
			if tableData, ok := tables[currentTable].(map[string]interface{}); ok {
				if chains, ok := tableData["chains"].(map[string]interface{}); ok {
					if chainData, ok := chains[currentChain].(map[string]interface{}); ok {
						ruleCount++
						chainData["rules"] = ruleCount
					}
				}
			}
		}
	}

	return tables
}

func parseUfwOutput(output string) []string {
	var rules []string
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Status:") || strings.HasPrefix(line, "To") || strings.HasPrefix(line, "--") {
			continue
		}
		if strings.Contains(line, "ALLOW") || strings.Contains(line, "DENY") || strings.Contains(line, "REJECT") || strings.Contains(line, "LIMIT") {
			rules = append(rules, line)
		}
	}
	return rules
}

func parseFirewalldOutput(output string) map[string]interface{} {
	zones := make(map[string]interface{})
	lines := strings.Split(output, "\n")
	var currentZone string

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		if strings.HasSuffix(line, ":") && !strings.Contains(line, " ") {
			currentZone = strings.TrimSuffix(line, ":")
			zones[currentZone] = map[string]interface{}{
				"interfaces": []string{},
				"sources":    []string{},
				"services":   []string{},
				"ports":      []string{},
			}
			continue
		}

		if currentZone != "" {
			if zoneData, ok := zones[currentZone].(map[string]interface{}); ok {
				if strings.HasPrefix(line, "interfaces:") {
					val := strings.TrimSpace(strings.TrimPrefix(line, "interfaces:"))
					if val != "" {
						zoneData["interfaces"] = strings.Fields(val)
					}
				} else if strings.HasPrefix(line, "sources:") {
					val := strings.TrimSpace(strings.TrimPrefix(line, "sources:"))
					if val != "" {
						zoneData["sources"] = strings.Fields(val)
					}
				} else if strings.HasPrefix(line, "services:") {
					val := strings.TrimSpace(strings.TrimPrefix(line, "services:"))
					if val != "" {
						zoneData["services"] = strings.Fields(val)
					}
				} else if strings.HasPrefix(line, "ports:") {
					val := strings.TrimSpace(strings.TrimPrefix(line, "ports:"))
					if val != "" {
						zoneData["ports"] = strings.Fields(val)
					}
				}
			}
		}
	}

	return zones
}
