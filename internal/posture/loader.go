// SPDX-License-Identifier: AGPL-3.0-only
package posture

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"

	postureassets "github.com/ruru-security/ruru/posture"
	"go.yaml.in/yaml/v3"
)

// MaxYAMLBytes caps the size of any single posture check YAML file per ADR-018 / T-038 (64 KiB).
const MaxYAMLBytes = 64 * 1024

// LoadCheckYAML strictly decodes a single posture check YAML document with a
// 64 KiB size cap, KnownFields(true), trailing document rejection, and
// ValidateCheck enforcement.
func LoadCheckYAML(r io.Reader) (Check, error) {
	if r == nil {
		return Check{}, errors.New("posture: nil YAML reader")
	}

	raw, err := io.ReadAll(io.LimitReader(r, MaxYAMLBytes+1))
	if err != nil {
		return Check{}, fmt.Errorf("posture: read YAML: %w", err)
	}
	if len(raw) == 0 {
		return Check{}, errors.New("posture: empty YAML document")
	}
	if len(raw) > MaxYAMLBytes {
		return Check{}, fmt.Errorf("posture: YAML exceeds %d byte limit", MaxYAMLBytes)
	}

	var check Check
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&check); err != nil {
		return Check{}, fmt.Errorf("posture: decode YAML: %w", err)
	}

	// Reject multi document YAML files.
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return Check{}, errors.New("posture: multiple YAML documents are not allowed")
	}

	check.Reason = strings.TrimSpace(check.Reason)
	check.Notes = strings.TrimSpace(check.Notes)

	if err := ValidateCheck(check); err != nil {
		return Check{}, err
	}
	return check, nil
}

// LoadChecksFS loads and validates all *.yaml check files in dir inside fsys,
// sorted by filename, rejecting duplicate check IDs and empty catalogues.
func LoadChecksFS(fsys fs.FS, dir string) ([]Check, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("posture: read check directory %q: %w", dir, err)
	}

	var names []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if strings.HasSuffix(strings.ToLower(entry.Name()), ".yaml") {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return nil, fmt.Errorf("posture: no YAML check files found in %q", dir)
	}

	checks := make([]Check, 0, len(names))
	seenIDs := make(map[string]bool, len(names))
	for _, name := range names {
		full := path.Join(dir, name)
		f, err := fsys.Open(full)
		if err != nil {
			return nil, fmt.Errorf("posture: open %q: %w", full, err)
		}
		check, loadErr := LoadCheckYAML(f)
		_ = f.Close()
		if loadErr != nil {
			return nil, fmt.Errorf("posture: %s: %w", full, loadErr)
		}
		if seenIDs[check.ID] {
			return nil, fmt.Errorf("posture: duplicate check id %q in %s", check.ID, full)
		}
		seenIDs[check.ID] = true
		checks = append(checks, check)
	}
	return checks, nil
}

// LoadEmbeddedChecks loads and validates the embedded posture/checks/*.yaml
// catalogue, making the YAML files the single source of truth.
func LoadEmbeddedChecks() ([]Check, error) {
	return LoadChecksFS(postureassets.ChecksFS, "checks")
}
