// SPDX-License-Identifier: AGPL-3.0-only
package updater

import (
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
	"runtime"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/release"
)

// ErrCounterQuarantined is returned when an offered (key_id, release_counter)
// previously failed post-swap health check on this device.
var ErrCounterQuarantined = errors.New("updater: offered release counter is quarantined on this device")

// Offer is the release offer handed from ruru-agent to ruru-agent-updater over
// local protected IPC (B-047 section 3.1-3.2).
type Offer struct {
	ReleaseID      string    `json:"release_id"`
	KeyID          string    `json:"key_id"`
	ReleaseCounter uint64    `json:"release_counter"`
	Version        string    `json:"version"`
	ManifestPath   string    `json:"manifest_path"`
	SigPath        string    `json:"sig_path"`
	FilePathPrefix string    `json:"file_path_prefix"`
	ServerTime     time.Time `json:"server_time"`
}

// WriteOfferFile writes a pending update offer atomically into the protected
// data directory for ruru-agent-updater to pick up.
func WriteOfferFile(path string, offer Offer) error {
	raw, err := json.MarshalIndent(offer, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeFileAtomicFsync(path, raw, 0o600)
}

// ReadOfferFile reads a pending offer if present (returns nil, nil if absent).
func ReadOfferFile(path string) (*Offer, error) {
	// #nosec G304 -- path is the protected IPC offer file inside DataDir.
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var o Offer
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, err
	}
	return &o, nil
}

// Stager downloads signed release artifacts over the pinned CA HTTP client into
// <InstallDir>/.staging, verifies manifest + SHA-256 via internal/release, and
// writes the R2.5 swap_state.json journal.
type Stager struct {
	InstallDir      string
	DataDir         string
	Keys            release.KeySet
	HTTPClient      *http.Client
	ServerBaseURL   string
	GOOS            string
	GOARCH          string
	BinaryBuildTime time.Time
	Now             func() time.Time
}

func (s *Stager) statePath() string   { return filepath.Join(s.DataDir, "updater-state.json") }
func (s *Stager) journalPath() string { return filepath.Join(s.DataDir, "swap_state.json") }
func (s *Stager) stagingDir() string  { return filepath.Join(s.InstallDir, ".staging") }

func (s *Stager) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// StageOffer verifies an offered release, downloads matching (GOOS, GOARCH)
// components into <InstallDir>/.staging on the same volume, fsyncs every file,
// and writes swap_state.json (phase = staged).
func (s *Stager) StageOffer(ctx context.Context, offer Offer) (*SwapJournal, release.VerifierState, error) {
	if s.HTTPClient == nil {
		return nil, release.VerifierState{}, errors.New("updater: HTTPClient is required")
	}
	st, err := LoadState(s.statePath())
	if err != nil {
		return nil, release.VerifierState{}, err
	}
	if reason, q := st.IsQuarantined(offer.KeyID, offer.ReleaseCounter); q {
		return nil, release.VerifierState{}, fmt.Errorf("%w: %s", ErrCounterQuarantined, reason)
	}

	base := strings.TrimRight(s.ServerBaseURL, "/")
	mfBytes, err := s.fetchBounded(ctx, base+offer.ManifestPath, release.MaxManifestBytes)
	if err != nil {
		return nil, release.VerifierState{}, fmt.Errorf("updater: fetch manifest.json: %w", err)
	}
	sigBytes, err := s.fetchBounded(ctx, base+offer.SigPath, 1024)
	if err != nil {
		return nil, release.VerifierState{}, fmt.Errorf("updater: fetch manifest.sig: %w", err)
	}

	manifest, nextVerState, err := release.VerifyManifest(mfBytes, sigBytes, s.Keys, st.Verifier, release.VerifyOptions{
		ServerTime:      offer.ServerTime,
		BinaryBuildTime: s.BinaryBuildTime,
	})
	if err != nil {
		return nil, release.VerifierState{}, err
	}
	if reason, q := st.IsQuarantined(manifest.KeyID, manifest.ReleaseCounter); q {
		return nil, release.VerifierState{}, fmt.Errorf("%w: %s", ErrCounterQuarantined, reason)
	}

	goos := s.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := s.GOARCH
	if goarch == "" {
		goarch = runtime.GOARCH
	}

	// Select exact (os, arch, component) entries for this host (R2.7).
	agentArt, ok := manifest.FindArtifact(goos, goarch, "ruru-agent")
	if !ok {
		return nil, release.VerifierState{}, fmt.Errorf("updater: manifest has no ruru-agent artifact for %s/%s", goos, goarch)
	}
	selected := []release.Artifact{agentArt}
	if goos == "windows" {
		if trayArt, hasTray := manifest.FindArtifact(goos, goarch, "ruru-tray"); hasTray {
			selected = append(selected, trayArt)
		}
	}

	stageDir := s.stagingDir()
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		return nil, release.VerifierState{}, fmt.Errorf("updater: create staging dir: %w", err)
	}

	var staged []StagedComponent
	for _, art := range selected {
		targetName := componentExeName(art.Component, goos)
		stagedPath := filepath.Join(stageDir, targetName+".new")
		dlURL := base + strings.TrimRight(offer.FilePathPrefix, "/") + "/" + art.Filename
		if err := s.downloadVerifiedArtifact(ctx, dlURL, art, stagedPath); err != nil {
			_ = os.RemoveAll(stageDir)
			return nil, release.VerifierState{}, fmt.Errorf("updater: stage %s: %w", art.Component, err)
		}
		targetPath := filepath.Join(s.InstallDir, targetName)
		staged = append(staged, StagedComponent{
			Component:  art.Component,
			StagedPath: stagedPath,
			TargetPath: targetPath,
			PrevPath:   targetPath + ".prev",
			SHA256:     art.SHA256,
		})
	}

	journal := SwapJournal{
		Phase:          PhaseStaged,
		ReleaseID:      offer.ReleaseID,
		KeyID:          manifest.KeyID,
		ReleaseCounter: manifest.ReleaseCounter,
		Version:        manifest.Version,
		Components:     staged,
		StartedAt:      s.now(),
	}
	if err := WriteSwapJournal(s.journalPath(), journal); err != nil {
		return nil, release.VerifierState{}, fmt.Errorf("updater: write swap_state.json: %w", err)
	}
	return &journal, nextVerState, nil
}

func componentExeName(component, goos string) string {
	if goos == "windows" {
		return component + ".exe"
	}
	return component
}

func (s *Stager) fetchBounded(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response exceeds %d byte cap", maxBytes)
	}
	return data, nil
}

func (s *Stager) downloadVerifiedArtifact(ctx context.Context, rawURL string, art release.Artifact, destPath string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := s.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	// #nosec G304 -- destPath is a fixed component name inside <InstallDir>/.staging.
	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, art.Size+1))
	syncErr := f.Sync()
	closeErr := f.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(destPath)
		if copyErr != nil {
			return copyErr
		}
		if syncErr != nil {
			return syncErr
		}
		return closeErr
	}
	if n != art.Size {
		_ = os.Remove(destPath)
		return fmt.Errorf("size mismatch: got %d, want %d", n, art.Size)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != art.SHA256 {
		_ = os.Remove(destPath)
		return fmt.Errorf("sha256 mismatch: got %s, want %s", got, art.SHA256)
	}
	return nil
}
