// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	agentenroll "github.com/ruru-security/ruru/internal/agent/enroll"
)

const maxDownloadBytes = 64 << 20 // 64 MiB

// DownloadedInstall holds the verified enrollment bundle and binary paths in a
// temporary staging directory ready for installation.
type DownloadedInstall struct {
	BundleJSON  []byte
	AgentPath   string
	TrayPath    string
	UpdaterPath string
}

type installBundleResponse struct {
	EnrollmentBundle json.RawMessage              `json:"enrollment_bundle"`
	Downloads        map[string]map[string]string `json:"downloads"`
}

// RedeemAndDownload connects to the Ruru server over pinned TLS 1.3 (never
// trusting system roots), redeems cfg.Code for a single-use enrollment bundle
// and signed download URLs, downloads ruru-agent.exe (and ruru-tray.exe when
// available) into tempDir, and verifies exact SHA-256 digests before returning.
func RedeemAndDownload(ctx context.Context, cfg SetupConfig, tempDir string, nowFn func() time.Time) (*DownloadedInstall, error) {
	if nowFn == nil {
		nowFn = time.Now
	}
	hostOnly, _, err := net.SplitHostPort(cfg.ServerHostPort)
	if err != nil {
		hostOnly = cfg.ServerHostPort
	}
	tlsConf := agentenroll.PinnedTLSConfig(cfg.CAPin, hostOnly, nowFn)
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: tlsConf,
		},
		Timeout: 2 * time.Minute,
	}

	bundleURL := fmt.Sprintf("https://%s/agent/v1/install/%s/bundle", cfg.ServerHostPort, cfg.Code)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, bundleURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect to Ruru server (%s): %w", cfg.ServerHostPort, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("install code rejected (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var payload installBundleResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode install bundle response: %w", err)
	}
	if len(payload.EnrollmentBundle) == 0 {
		return nil, errors.New("server returned empty enrollment_bundle")
	}

	winAgent := payload.Downloads["windows/amd64"]
	if winAgent["url"] == "" || winAgent["sha256"] == "" {
		return nil, errors.New("server did not provide windows/amd64 agent download metadata")
	}

	agentPath := filepath.Join(tempDir, "ruru-agent.exe")
	if err := downloadAndVerifySHA256(ctx, client, winAgent["url"], winAgent["sha256"], agentPath); err != nil {
		return nil, fmt.Errorf("download ruru-agent.exe: %w", err)
	}

	out := &DownloadedInstall{
		BundleJSON: payload.EnrollmentBundle,
		AgentPath:  agentPath,
	}
	if winTray := payload.Downloads["windows/tray"]; winTray["url"] != "" && winTray["sha256"] != "" {
		trayPath := filepath.Join(tempDir, "ruru-tray.exe")
		if err := downloadAndVerifySHA256(ctx, client, winTray["url"], winTray["sha256"], trayPath); err != nil {
			return nil, fmt.Errorf("download ruru-tray.exe: %w", err)
		}
		out.TrayPath = trayPath
	}
	if winUpd := payload.Downloads["windows/updater"]; winUpd["url"] != "" && winUpd["sha256"] != "" {
		updPath := filepath.Join(tempDir, "ruru-agent-updater.exe")
		if err := downloadAndVerifySHA256(ctx, client, winUpd["url"], winUpd["sha256"], updPath); err != nil {
			return nil, fmt.Errorf("download ruru-agent-updater.exe: %w", err)
		}
		out.UpdaterPath = updPath
	}

	return out, nil
}

func downloadAndVerifySHA256(ctx context.Context, client *http.Client, rawURL, expectedSHA256, destPath string) error {
	want := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if len(want) != 64 {
		return errors.New("invalid expected SHA-256")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	// #nosec G304,G703 -- destPath is created via filepath.Join(tempDir, fixedName) under a secure ProgramData subdirectory, not user-controlled.
	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxDownloadBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		// #nosec G703 -- destPath is a fixed filename inside the bootstrapper's private temp directory.
		_ = os.Remove(destPath)
		return copyErr
	}
	if closeErr != nil {
		// #nosec G703 -- destPath is a fixed filename inside the bootstrapper's private temp directory.
		_ = os.Remove(destPath)
		return closeErr
	}
	if n > maxDownloadBytes {
		// #nosec G703 -- destPath is a fixed filename inside the bootstrapper's private temp directory.
		_ = os.Remove(destPath)
		return errors.New("downloaded binary exceeds 64 MiB limit")
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != want {
		// #nosec G703 -- destPath is a fixed filename inside the bootstrapper's private temp directory.
		_ = os.Remove(destPath)
		return fmt.Errorf("SHA-256 mismatch: expected %s, got %s", want, got)
	}
	return nil
}
