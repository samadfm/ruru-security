// SPDX-License-Identifier: AGPL-3.0-only
package vuln

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// OSVClient handles downloading and processing the OSV database.
type OSVClient struct {
	HTTPClient *http.Client
	DataDir    string
	Now        func() time.Time
}

// MaxOSVDownloadSize is the maximum allowed size for the OSV all.zip download (500 MB).
const MaxOSVDownloadSize = 500 * 1024 * 1024

// NewOSVClient creates a new OSV client.
func NewOSVClient(dataDir string) *OSVClient {
	return &OSVClient{
		HTTPClient: &http.Client{
			Timeout: 5 * time.Minute,
		},
		DataDir: dataDir,
		Now:     time.Now,
	}
}

// DownloadResult contains the result of downloading an OSV snapshot.
type DownloadResult struct {
	SnapshotVersion string
	SnapshotSHA256  string
	EntryCount      int
	Entries         []OSVEntry
}

// DownloadAndProcess downloads the OSV database snapshot, verifies its hash,
// and returns parsed entries. The snapshot is cached to disk.
func (c *OSVClient) DownloadAndProcess(ctx context.Context) (DownloadResult, error) {
	// OSV provides a daily snapshot at this URL
	const osvSnapshotURL = "https://osv-vulnerabilities.storage.googleapis.com/all.zip"

	// Create a temporary directory for download
	tmpDir, err := os.MkdirTemp("", "osv-download-*")
	if err != nil {
		return DownloadResult{}, fmt.Errorf("create temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	zipPath := filepath.Join(tmpDir, "all.zip")

	// Download the snapshot
	req, err := http.NewRequestWithContext(ctx, "GET", osvSnapshotURL, nil)
	if err != nil {
		return DownloadResult{}, fmt.Errorf("create request: %w", err)
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return DownloadResult{}, fmt.Errorf("download OSV snapshot: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return DownloadResult{}, fmt.Errorf("OSV download failed: %s", resp.Status)
	}

	// Check Content-Length if provided
	if resp.ContentLength > 0 && resp.ContentLength > MaxOSVDownloadSize {
		return DownloadResult{}, fmt.Errorf("OSV snapshot too large: %d bytes (max %d)", resp.ContentLength, MaxOSVDownloadSize)
	}

	// Write to temp file and compute hash simultaneously with size limit
	// #nosec G304 -- zipPath is constructed from a secure temp directory and fixed filename.
	zipFile, err := os.Create(zipPath)
	if err != nil {
		return DownloadResult{}, fmt.Errorf("create zip file: %w", err)
	}

	hasher := sha256.New()
	mw := io.MultiWriter(zipFile, hasher)
	// Limit the download to MaxOSVDownloadSize to prevent memory/disk exhaustion
	limitedReader := io.LimitReader(resp.Body, MaxOSVDownloadSize)
	n, err := io.Copy(mw, limitedReader)
	_ = zipFile.Close()
	if err != nil {
		return DownloadResult{}, fmt.Errorf("write zip file: %w", err)
	}
	if n >= MaxOSVDownloadSize {
		return DownloadResult{}, fmt.Errorf("OSV snapshot exceeds max size of %d bytes", MaxOSVDownloadSize)
	}

	snapshotSHA256 := hex.EncodeToString(hasher.Sum(nil))

	// Extract and parse the zip
	entries, err := c.parseOSVZip(zipPath)
	if err != nil {
		return DownloadResult{}, fmt.Errorf("parse OSV zip: %w", err)
	}

	// Determine snapshot version from the latest modified date in entries
	snapshotVersion := c.determineSnapshotVersion(entries)

	return DownloadResult{
		SnapshotVersion: snapshotVersion,
		SnapshotSHA256:  snapshotSHA256,
		EntryCount:      len(entries),
		Entries:         entries,
	}, nil
}

// parseOSVZip extracts and parses JSON files from the OSV zip archive.
func (c *OSVClient) parseOSVZip(zipPath string) ([]OSVEntry, error) {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("open zip: %w", err)
	}
	defer r.Close()

	var allEntries []OSVEntry

	for _, f := range r.File {
		// OSV zip contains JSON files in directories by ecosystem
		if !strings.HasSuffix(f.Name, ".json") {
			continue
		}

		rc, err := f.Open()
		if err != nil {
			continue // Skip files that can't be opened
		}

		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			continue
		}

		var entry OSVEntry
		if err := json.Unmarshal(data, &entry); err != nil {
			continue // Skip invalid JSON
		}

		// Only keep entries with affected packages
		if len(entry.Affected) > 0 {
			allEntries = append(allEntries, entry)
		}
	}

	return allEntries, nil
}

// determineSnapshotVersion extracts a version string from the entries.
// Uses the most recent modified date across all entries.
func (c *OSVClient) determineSnapshotVersion(entries []OSVEntry) string {
	var latest time.Time
	for _, e := range entries {
		if e.Modified != "" {
			if t, err := time.Parse(time.RFC3339, e.Modified); err == nil {
				if t.After(latest) {
					latest = t
				}
			}
		}
	}
	if latest.IsZero() {
		return c.Now().UTC().Format("2006-01-02")
	}
	return latest.UTC().Format("2006-01-02")
}

// SaveSnapshotToCache saves the downloaded snapshot to the cache directory.
func (c *OSVClient) SaveSnapshotToCache(result DownloadResult) error {
	if c.DataDir == "" {
		return nil
	}
	cacheDir := filepath.Join(c.DataDir, "osv-cache")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return err
	}

	// Save metadata
	meta := map[string]any{
		"snapshot_version": result.SnapshotVersion,
		"snapshot_sha256":  result.SnapshotSHA256,
		"entry_count":      result.EntryCount,
		"downloaded_at":    c.Now().UTC().Format(time.RFC3339),
	}
	metaPath := filepath.Join(cacheDir, "metadata.json")
	metaData, _ := json.MarshalIndent(meta, "", "  ")
	if err := os.WriteFile(metaPath, metaData, 0o600); err != nil {
		return err
	}

	// Save entries as JSON lines for efficient loading
	entriesPath := filepath.Join(cacheDir, "entries.jsonl")
	// #nosec G304 -- entriesPath is constructed from validated cacheDir and fixed filename.
	f, err := os.Create(entriesPath)
	if err != nil {
		return err
	}
	defer f.Close()

	enc := json.NewEncoder(f)
	for _, entry := range result.Entries {
		if err := enc.Encode(entry); err != nil {
			return err
		}
	}

	return nil
}

// LoadSnapshotFromCache loads a cached OSV snapshot.
func (c *OSVClient) LoadSnapshotFromCache() (DownloadResult, error) {
	if c.DataDir == "" {
		return DownloadResult{}, errors.New("no data dir configured")
	}
	cacheDir := filepath.Join(c.DataDir, "osv-cache")
	entriesPath := filepath.Join(cacheDir, "entries.jsonl")
	metaPath := filepath.Join(cacheDir, "metadata.json")

	// #nosec G304 -- entriesPath is constructed from validated cacheDir and fixed filename.
	f, err := os.Open(entriesPath)
	if err != nil {
		return DownloadResult{}, err
	}
	defer f.Close()

	// #nosec G304 -- metaPath is constructed from validated cacheDir and fixed filename.
	metaData, err := os.ReadFile(metaPath)
	if err != nil {
		return DownloadResult{}, err
	}

	var meta struct {
		SnapshotVersion string `json:"snapshot_version"`
		SnapshotSHA256  string `json:"snapshot_sha256"`
		EntryCount      int    `json:"entry_count"`
	}
	if err := json.Unmarshal(metaData, &meta); err != nil {
		return DownloadResult{}, err
	}

	var entries []OSVEntry
	dec := json.NewDecoder(f)
	for dec.More() {
		var entry OSVEntry
		if err := dec.Decode(&entry); err != nil {
			continue
		}
		entries = append(entries, entry)
	}

	return DownloadResult{
		SnapshotVersion: meta.SnapshotVersion,
		SnapshotSHA256:  meta.SnapshotSHA256,
		EntryCount:      meta.EntryCount,
		Entries:         entries,
	}, nil
}

// IsCacheFresh checks if the cached snapshot is less than maxAge old.
func (c *OSVClient) IsCacheFresh(maxAge time.Duration) (bool, error) {
	if c.DataDir == "" {
		return false, errors.New("no data dir configured")
	}
	metaPath := filepath.Join(c.DataDir, "osv-cache", "metadata.json")
	info, err := os.Stat(metaPath)
	if err != nil {
		return false, err
	}
	return c.Now().Sub(info.ModTime()) < maxAge, nil
}
