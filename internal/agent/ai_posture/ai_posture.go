// SPDX-License-Identifier: AGPL-3.0-only

// Package ai_posture implements read-only detection of local AI runtimes
// (Ollama, LM Studio, llama.cpp), of model API listening ports exposed on
// non-loopback addresses, and of MCP server configuration files in user
// profiles. Detection is Windows only; on other platforms the detector reports
// nothing. Results are fed into the existing agent telemetry as posture checks
// GOV-01 (Local AI runtime inventory), SUP-05 (Plugin and MCP server vetting)
// and ACC-06 (Exposed AI services) by cmd/ruru-agent. Nothing here writes to
// disk or the registry, starts processes, or makes network calls.
package ai_posture

import (
	"net"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	// GOV01CheckID is the posture check id emitted for GOV-01 Local AI runtime
	// inventory (server side control pack in internal/server/api/ai_posture.go).
	GOV01CheckID = "GOV-01"
	// ACC06CheckID is the posture check id emitted for ACC-06 Exposed AI
	// services (server side control pack in internal/server/api/ai_posture.go).
	ACC06CheckID = "ACC-06"
	// AICheckWeight is the posture weight of each AI detection check.
	AICheckWeight = 3

	// maxRuntimes caps the number of runtimes reported in one detection so the
	// telemetry payload stays bounded even when many processes match.
	maxRuntimes = 16
	// maxListeners caps the number of AI-owned listeners reported.
	maxListeners = 64
	// maxExposed caps the number of non-loopback (exposed) listeners reported.
	maxExposed = 32
	// maxImageBytes caps process image and install path strings (res.MaxProcessNameLen).
	maxImageBytes = 260
)

// Known AI runtime process names, matched case insensitively without the .exe
// extension. llama-server is the llama.cpp server binary. lm studio is the LM
// Studio Windows binary (LM Studio.exe); lmstudio is kept so existing entries
// that match that exact spelling still resolve.
var aiProcessNames = []string{"ollama", "lmstudio", "lm studio", "llama-server"}

// Process is a minimal read-only view of one running process.
type Process struct {
	PID   int
	Name  string // executable name, e.g. "ollama.exe"
	Image string // full exe path, may be empty
}

// TCPListener is a read-only view of one listening TCP socket.
type TCPListener struct {
	LocalIP string
	Port    uint16
	PID     int
}

// Runtime is one detected AI runtime, installed on disk and/or running.
type Runtime struct {
	Name  string // ollama, lmstudio, or llama-server
	PID   int    // 0 when not running
	Image string // install path or running exe path, truncated to maxImageBytes
}

// ProcessLister enumerates running processes. Injected so the detection logic
// can be unit tested with fakes on any platform.
type ProcessLister interface {
	ListProcesses() ([]Process, error)
}

// InstallPaths reports known AI runtime install paths that exist on disk.
type InstallPaths interface {
	InstallPaths() ([]string, error)
}

// TCPListenerTable enumerates listening TCP sockets.
type TCPListenerTable interface {
	ListListeners() ([]TCPListener, error)
}

// Detector wires injectable OS backends together. The zero value is usable
// with injected func fields; NewDetector builds the live Windows backends.
type Detector struct {
	ListProcesses func() ([]Process, error)
	InstallPaths  func() ([]string, error)
	ListListeners func() ([]TCPListener, error)
	// UsersRoot is the directory that holds user profiles for the read-only MCP
	// config scan. An empty value disables the scan (the non-Windows default).
	UsersRoot string
}

// DetectRuntimes returns installed or running AI runtimes, deduplicated by
// name (a running instance takes precedence over an install-only entry),
// sorted by name, and capped at maxRuntimes.
func (d *Detector) DetectRuntimes() ([]Runtime, error) {
	procs, err := d.ListProcesses()
	if err != nil {
		return nil, err
	}
	installed, err := d.InstallPaths()
	if err != nil {
		return nil, err
	}

	byName := make(map[string]Runtime)
	add := func(rt Runtime) {
		if cur, ok := byName[rt.Name]; ok && cur.PID != 0 {
			// A running instance supersedes an install-only entry.
			return
		}
		byName[rt.Name] = rt
	}
	for _, p := range procs {
		if name := aiRuntimeName(p.Name); name != "" {
			add(Runtime{Name: name, PID: p.PID, Image: truncateString(p.Image, maxImageBytes)})
		}
	}
	for _, path := range installed {
		if name := runtimeNameFromPath(path); name != "" {
			add(Runtime{Name: name, PID: 0, Image: truncateString(path, maxImageBytes)})
		}
	}

	out := make([]Runtime, 0, len(byName))
	for _, rt := range byName {
		out = append(out, rt)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })

	if len(out) > maxRuntimes {
		out = out[:maxRuntimes]
	}
	return out, nil
}

// DetectListeners returns all listeners owned by AI processes and the subset
// bound to a non-loopback address. Both lists are capped; callers treat the
// returned error as a detection failure and report unknown rather than pass.
func (d *Detector) DetectListeners() ([]TCPListener, []TCPListener, error) {
	procs, err := d.ListProcesses()
	if err != nil {
		return nil, nil, err
	}
	listeners, err := d.ListListeners()
	if err != nil {
		return nil, nil, err
	}

	byPID := make(map[int]Process, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
	}

	var all, exposed []TCPListener
	add := func(dst []TCPListener, l TCPListener, cap int) ([]TCPListener, bool) {
		if len(dst) >= cap {
			return dst, true
		}
		return append(dst, l), false
	}
	for _, l := range listeners {
		p, ok := byPID[l.PID]
		if !ok || aiRuntimeName(p.Name) == "" {
			continue
		}
		all, _ = add(all, l, maxListeners)
		if !isLoopback(l.LocalIP) {
			exposed, _ = add(exposed, l, maxExposed)
		}
	}

	sort.Slice(all, func(i, j int) bool {
		if all[i].LocalIP != all[j].LocalIP {
			return all[i].LocalIP < all[j].LocalIP
		}
		return all[i].Port < all[j].Port
	})
	sort.Slice(exposed, func(i, j int) bool {
		if exposed[i].LocalIP != exposed[j].LocalIP {
			return exposed[i].LocalIP < exposed[j].LocalIP
		}
		return exposed[i].Port < exposed[j].Port
	})
	return all, exposed, nil
}

// aiRuntimeName returns the canonical runtime name for a process executable
// name, or "" when it is not a known local AI runtime.
func aiRuntimeName(name string) string {
	n := strings.TrimSuffix(strings.ToLower(name), ".exe")
	for _, known := range aiProcessNames {
		if n == known {
			return known
		}
	}
	return ""
}

// runtimeNameFromPath guesses the runtime name from a known install path.
func runtimeNameFromPath(path string) string {
	p := strings.ToLower(path)
	switch {
	case strings.Contains(p, "lm studio"):
		return "lmstudio"
	case strings.Contains(p, "ollama"):
		return "ollama"
	case strings.Contains(p, "llama"):
		return "llama-server"
	}
	return ""
}

// isLoopback reports whether ip is a loopback address (127/8 or ::1).
func isLoopback(ip string) bool {
	addr := net.ParseIP(ip)
	return addr != nil && addr.IsLoopback()
}

// truncateString returns s truncated to maxBytes UTF-8 bytes without splitting
// a rune.
func truncateString(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// listListenersAcrossFamilies enumerates listening sockets for each address
// family in order. When one family fails (for example IPv6 on a machine
// without IPv6) the listeners already collected from the other family are
// kept and no error is returned for the failed family, so a single address
// family can never wipe out the whole table. The listFamily argument is an
// injected backend so this stays a pure function with no Windows API calls.
func listListenersAcrossFamilies(families []uint32, listFamily func(uint32) ([]TCPListener, error)) ([]TCPListener, error) {
	var out []TCPListener
	for _, family := range families {
		rows, err := listFamily(family)
		if err != nil {
			// A failed address family is skipped; the other family still
			// reports its listeners and no error is returned for it.
			continue
		}
		out = append(out, rows...)
	}
	return out, nil
}
