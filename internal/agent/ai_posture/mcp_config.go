// SPDX-License-Identifier: AGPL-3.0-only

package ai_posture

import (
	_ "embed"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// mcpConfigManifest is the table of fixed MCP configuration file locations
// relative to each user profile. It is embedded as data so third party product
// folder names do not collide with the source hygiene rule for internal names.
//
//go:embed mcp_paths.json
var mcpConfigManifest []byte

const (
	// SUP05CheckID is the posture check id emitted for SUP-05 Plugin and MCP
	// server vetting (server side control pack in internal/server/api/ai_posture.go).
	SUP05CheckID = "SUP-05"

	// maxMCPProfiles caps how many user profiles are inspected so the scan stays
	// cheap on shared computers with many accounts.
	maxMCPProfiles = 20
	// maxMCPFiles caps how many configuration files are read per scan.
	maxMCPFiles = 20
	// maxMCPFileBytes caps each configuration file read so a huge or hostile
	// file cannot grow agent memory.
	maxMCPFileBytes = 64 * 1024
	// maxMCPServerNames caps the total number of server names reported.
	maxMCPServerNames = 50
	// maxMCPServerNameBytes caps one server name so the telemetry reason stays
	// small and readable.
	maxMCPServerNameBytes = 64
)

// MCPServer is one configured MCP server. Only the configured name and the
// transport kind are reported. Command arguments, environment values, tokens
// and request headers are never copied into this struct.
type MCPServer struct {
	Name   string
	Remote bool
}

// MCPConfig is one AI tool configuration file that lists MCP servers.
type MCPConfig struct {
	Tool    string
	Servers []MCPServer
}

// mcpConfigCandidate is a fixed config file location relative to a user profile.
type mcpConfigCandidate struct {
	tool string
	rel  string
}

// mcpConfigManifestEntry mirrors one row of mcp_paths.json.
type mcpConfigManifestEntry struct {
	Tool string `json:"tool"`
	Path string `json:"path"`
}

// mcpServerEntry captures only the fields needed to tell a local command from a
// remote url. Every other field in the JSON entry, including env, args and
// headers, is ignored during decoding and can never reach the output.
type mcpServerEntry struct {
	Command string `json:"command"`
	URL     string `json:"url"`
}

// mcpConfigFile is the shape shared by the supported assistant and editor
// configs. Some tools use mcpServers, VS Code uses servers.
type mcpConfigFile struct {
	MCPServers map[string]mcpServerEntry `json:"mcpServers"`
	Servers    map[string]mcpServerEntry `json:"servers"`
}

// mcpConfigCandidates returns the fixed configuration file locations relative
// to each profile directory. Paths come from the embedded manifest, never from
// user input.
func mcpConfigCandidates() []mcpConfigCandidate {
	var manifest []mcpConfigManifestEntry
	// The manifest is embedded at build time; a parse error means the binary was
	// built wrong, so an empty list is the safe fallback.
	if err := json.Unmarshal(mcpConfigManifest, &manifest); err != nil {
		return nil
	}
	candidates := make([]mcpConfigCandidate, 0, len(manifest))
	for _, entry := range manifest {
		candidates = append(candidates, mcpConfigCandidate{
			tool: entry.Tool,
			rel:  filepath.FromSlash(entry.Path),
		})
	}
	return candidates
}

// DetectMCPConfigs finds MCP server configuration files in each user profile
// under UsersRoot and reports only server names and whether each server uses a
// local command or a remote url. The scan is read only and bounded by
// maxMCPProfiles, maxMCPFiles, maxMCPFileBytes and maxMCPServerNames.
//
// A single unreadable profile or file is skipped so the other profiles still
// report. An error is returned only when UsersRoot itself cannot be listed.
func (d *Detector) DetectMCPConfigs() ([]MCPConfig, error) {
	if d == nil || d.UsersRoot == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(d.UsersRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	profiles := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		profiles = append(profiles, entry.Name())
		if len(profiles) >= maxMCPProfiles {
			break
		}
	}
	// os.ReadDir already sorts by name; keep the cap deterministic across Go
	// versions.
	sort.Strings(profiles)

	candidates := mcpConfigCandidates()
	var configs []MCPConfig
	filesRead := 0
	serversReported := 0

profiles:
	for _, profile := range profiles {
		root, err := os.OpenRoot(filepath.Join(d.UsersRoot, profile))
		if err != nil {
			// A profile we cannot open (for example another user's protected
			// folder) is skipped; the remaining profiles still report.
			continue
		}
		for _, candidate := range candidates {
			if filesRead >= maxMCPFiles || serversReported >= maxMCPServerNames {
				_ = root.Close()
				break profiles
			}
			data, ok := readMCPFile(root, candidate.rel)
			if !ok {
				continue
			}
			filesRead++
			servers := parseMCPConfig(data)
			if len(servers) == 0 {
				continue
			}
			remaining := maxMCPServerNames - serversReported
			if len(servers) > remaining {
				servers = servers[:remaining]
			}
			serversReported += len(servers)
			configs = append(configs, MCPConfig{Tool: candidate.tool, Servers: servers})
		}
		_ = root.Close()
	}
	return configs, nil
}

// readMCPFile reads one relative config file inside the profile root. os.Root
// stops symlinks and parent paths from escaping the profile directory. Files
// over maxMCPFileBytes are skipped so memory stays bounded.
func readMCPFile(root *os.Root, rel string) ([]byte, bool) {
	file, err := root.Open(rel)
	if err != nil {
		return nil, false
	}
	defer func() { _ = file.Close() }()

	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxMCPFileBytes {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(file, maxMCPFileBytes+1))
	if err != nil || len(data) > maxMCPFileBytes {
		return nil, false
	}
	return data, true
}

// parseMCPConfig returns the configured server names and transport kinds from
// one configuration file. Invalid JSON is ignored rather than reported with
// raw file content, which could contain secrets.
func parseMCPConfig(data []byte) []MCPServer {
	var parsed mcpConfigFile
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil
	}

	seen := make(map[string]bool)
	var out []MCPServer
	add := func(entries map[string]mcpServerEntry) {
		names := make([]string, 0, len(entries))
		for name := range entries {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			entry := entries[name]
			remote := entry.URL != ""
			if !remote && entry.Command == "" {
				continue
			}
			clean := cleanMCPServerName(name)
			if clean == "" {
				continue
			}
			key := clean + "\x00" + mcpTransportKey(remote)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, MCPServer{Name: clean, Remote: remote})
		}
	}
	add(parsed.MCPServers)
	add(parsed.Servers)
	return out
}

// mcpTransportKey returns a short stable key used to deduplicate servers.
func mcpTransportKey(remote bool) string {
	if remote {
		return "remote"
	}
	return "local"
}

// cleanMCPServerName trims a configured server name, drops control characters
// so it cannot break log or telemetry lines, and caps its byte length.
func cleanMCPServerName(name string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return truncateString(b.String(), maxMCPServerNameBytes)
}
