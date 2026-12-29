// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestKeygenUnlockAndSignBundle(t *testing.T) {
	pass := []byte("correct-horse-battery-staple-2026")
	kf, pub, err := GenerateEncryptedKey("ruru-prelaunch-2026-current", pass)
	if err != nil {
		t.Fatalf("GenerateEncryptedKey: %v", err)
	}

	// Wrong passphrase fails closed.
	if _, err := UnlockFileSigner(kf, []byte("wrong-passphrase-123")); err == nil {
		t.Fatal("expected wrong passphrase to fail")
	}

	signer, err := UnlockFileSigner(kf, pass)
	if err != nil {
		t.Fatalf("UnlockFileSigner: %v", err)
	}
	defer signer.Close()

	relDir := t.TempDir()
	winDir := filepath.Join(relDir, "windows-amd64")
	if err := os.MkdirAll(winDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(winDir, "ruru-agent.exe"), []byte("win-agent-v1"), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	zipBytes, mfBytes, sigBytes, err := BuildSignedBundle(signer, relDir, 1, "1.0.0", "", now)
	if err != nil {
		t.Fatalf("BuildSignedBundle: %v", err)
	}
	if !ed25519.Verify(pub, mfBytes, sigBytes) {
		t.Fatal("Ed25519 signature over manifest.json failed verification")
	}

	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		t.Fatalf("open output zip: %v", err)
	}
	if len(zr.File) != 3 {
		t.Fatalf("zip entry count = %d, want 3 (manifest.json, manifest.sig, windows-amd64/ruru-agent.exe)", len(zr.File))
	}
}
