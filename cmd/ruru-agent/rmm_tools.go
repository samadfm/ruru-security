// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/ruru-security/ruru/internal/signedcmd"
)

// RMM remote background tool params (shared across platforms).

type ProcessListParams struct {
	ProcessNameFilter string `json:"process_name_filter,omitempty"`
}

type ProcessKillParams struct {
	ProcessName string `json:"process_name"`
}

type ServiceListParams struct {
	ServiceNameFilter string `json:"service_name_filter,omitempty"`
}

type ServiceRestartParams struct {
	ServiceName string `json:"service_name"`
}

type EventLogReadParams struct {
	LogName    string `json:"log_name"`
	MaxEntries int    `json:"max_entries"`
}

type FileBrowseParams struct {
	Path string `json:"path"`
}

// Output caps for RMM tool results so a single command cannot exhaust agent
// memory or flood the command result channel.
const (
	maxRMMOutputBytes = 200 * 1024 // 200 KB total result text
	maxRMMListEntries = 2000       // max process/service entries returned
)

// capOutput truncates result text to maxRMMOutputBytes and marks it truncated.
func capOutput(text string) string {
	if len(text) <= maxRMMOutputBytes {
		return text
	}
	return text[:maxRMMOutputBytes] + "\n... output truncated ..."
}

// escapePowerShellArgument doubles single quotes so a value embedded in a
// PowerShell -Command string cannot break out of the quoting.
func escapePowerShellArgument(s string) string {
	// PowerShell also treats the typographic single quotes U+2018 to U+201B as quote characters.
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\'', '\u2018', '\u2019', '\u201a', '\u201b':
			b.WriteRune(r)
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// rmmNamePattern limits service names, filters and event log names to plain
// characters, so nothing else ever reaches a PowerShell command line.
var rmmNamePattern = regexp.MustCompile(`^[A-Za-z0-9 _.\-\$*?/]{0,256}$`)

// validateRMMName rejects names that contain anything outside rmmNamePattern.
func validateRMMName(label, s string) error {
	if !rmmNamePattern.MatchString(s) {
		return fmt.Errorf("%s contains characters that are not allowed", label)
	}
	return nil
}

// parseRMMParams decodes the envelope params into dst and returns an error on
// invalid JSON or unknown fields.
func parseRMMParams(env signedcmd.Envelope, dst any) error {
	if err := json.Unmarshal(env.Params, dst); err != nil {
		return fmt.Errorf("invalid params: %w", err)
	}
	return nil
}
