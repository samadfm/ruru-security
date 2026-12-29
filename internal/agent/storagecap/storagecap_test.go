// SPDX-License-Identifier: AGPL-3.0-only
package storagecap

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStorageCapBasic(t *testing.T) {
	tmpDir := t.TempDir()
	sc, err := NewStorageCap(tmpDir, 1000) // 1 KB limit
	if err != nil {
		t.Fatalf("NewStorageCap: %v", err)
	}

	// Write a small file
	testFile := filepath.Join(tmpDir, "test.txt")
	if err := os.WriteFile(testFile, []byte("hello world"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	freed, hit, err := sc.CheckAndEnforce()
	if err != nil {
		t.Fatalf("CheckAndEnforce: %v", err)
	}
	if hit {
		t.Fatalf("expected no cap hit, got hit")
	}
	if freed != 0 {
		t.Fatalf("expected 0 bytes freed, got %d", freed)
	}
}

func TestStorageCapEnforcement(t *testing.T) {
	tmpDir := t.TempDir()
	sc, err := NewStorageCap(tmpDir, 100) // 100 bytes limit
	if err != nil {
		t.Fatalf("NewStorageCap: %v", err)
	}

	// Write files that exceed the limit
	for i := 0; i < 5; i++ {
		testFile := filepath.Join(tmpDir, "test"+string(rune('0'+i))+".txt")
		data := []byte("this is a test file with some content to exceed the limit")
		if err := os.WriteFile(testFile, data, 0o600); err != nil {
			t.Fatalf("WriteFile %d: %v", i, err)
		}
		// Small delay to ensure different mod times
		time.Sleep(10 * time.Millisecond)
	}

	freed, hit, err := sc.CheckAndEnforce()
	if err != nil {
		t.Fatalf("CheckAndEnforce: %v", err)
	}
	if !hit {
		t.Fatalf("expected cap hit")
	}
	if freed == 0 {
		t.Fatalf("expected some bytes freed")
	}
	t.Logf("Freed %d bytes, cap hit=%v", freed, hit)
}

func TestStorageCapProtectsCriticalFiles(t *testing.T) {
	tmpDir := t.TempDir()
	sc, err := NewStorageCap(tmpDir, 100) // 100 bytes limit
	if err != nil {
		t.Fatalf("NewStorageCap: %v", err)
	}

	// Write a critical file
	criticalFile := filepath.Join(tmpDir, "agent-identity.json")
	if err := os.WriteFile(criticalFile, []byte("critical data that should not be deleted"), 0o600); err != nil {
		t.Fatalf("WriteFile critical: %v", err)
	}

	// Write non-critical files that exceed the limit
	for i := 0; i < 5; i++ {
		testFile := filepath.Join(tmpDir, "test"+string(rune('0'+i))+".txt")
		data := []byte("this is a test file with some content to exceed the limit")
		if err := os.WriteFile(testFile, data, 0o600); err != nil {
			t.Fatalf("WriteFile %d: %v", i, err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	freed, hit, err := sc.CheckAndEnforce()
	if err != nil {
		t.Fatalf("CheckAndEnforce: %v", err)
	}
	if !hit {
		t.Fatalf("expected cap hit")
	}

	// Critical file should still exist
	if _, err := os.Stat(criticalFile); err != nil {
		t.Fatalf("critical file was deleted: %v", err)
	}

	// Non-critical files should have been deleted
	remaining := 0
	entries, _ := os.ReadDir(tmpDir)
	for _, e := range entries {
		if !e.IsDir() {
			remaining++
		}
	}
	t.Logf("Remaining files: %d, freed: %d", remaining, freed)
}

func TestStorageCapCapHitInfo(t *testing.T) {
	tmpDir := t.TempDir()
	sc, err := NewStorageCap(tmpDir, 100)
	if err != nil {
		t.Fatalf("NewStorageCap: %v", err)
	}

	// Initially no cap hit
	lastHit, count := sc.GetCapHitInfo()
	if !lastHit.IsZero() || count != 0 {
		t.Fatalf("expected no cap hit initially, got %v count=%d", lastHit, count)
	}

	// Write files to trigger cap - each file is ~50 bytes, 3 files = 150 bytes > 100 limit
	for i := 0; i < 3; i++ {
		testFile := filepath.Join(tmpDir, "test"+string(rune('0'+i))+".txt")
		data := make([]byte, 60)
		for j := range data {
			data[j] = 'x'
		}
		if err := os.WriteFile(testFile, data, 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}

	_, hit, err := sc.CheckAndEnforce()
	if err != nil {
		t.Fatalf("CheckAndEnforce: %v", err)
	}
	if !hit {
		t.Fatalf("expected cap hit")
	}

	lastHit, count = sc.GetCapHitInfo()
	if lastHit.IsZero() {
		t.Fatalf("expected cap hit time to be set")
	}
	if count != 1 {
		t.Fatalf("expected cap hit count=1, got %d", count)
	}
}

func TestStorageCapNoOp(t *testing.T) {
	var sc NoOpStorageCap
	freed, hit, err := sc.CheckAndEnforce()
	if err != ErrCapNotConfigured {
		t.Fatalf("expected ErrCapNotConfigured, got %v", err)
	}
	if freed != 0 || hit {
		t.Fatalf("expected no freed bytes and no hit")
	}
	lastHit, count := sc.GetCapHitInfo()
	if !lastHit.IsZero() || count != 0 {
		t.Fatalf("expected zero values")
	}
}

func TestStorageCapSubdirectories(t *testing.T) {
	tmpDir := t.TempDir()
	sc, err := NewStorageCap(tmpDir, 200)
	if err != nil {
		t.Fatalf("NewStorageCap: %v", err)
	}

	// Create quarantine subdirectory with files (should be protected)
	quarantineDir := filepath.Join(tmpDir, "quarantine")
	if err := os.MkdirAll(quarantineDir, 0o700); err != nil {
		t.Fatalf("MkdirAll quarantine: %v", err)
	}
	quarantineFile := filepath.Join(quarantineDir, "quarantined.txt")
	// Write 100 bytes to quarantine
	quarantineData := make([]byte, 100)
	for i := range quarantineData {
		quarantineData[i] = 'q'
	}
	if err := os.WriteFile(quarantineFile, quarantineData, 0o600); err != nil {
		t.Fatalf("WriteFile quarantine: %v", err)
	}

	// Write non-critical files in root (5 files x 50 bytes = 250 bytes > 200 limit)
	for i := 0; i < 5; i++ {
		testFile := filepath.Join(tmpDir, "test"+string(rune('0'+i))+".txt")
		data := make([]byte, 60)
		for j := range data {
			data[j] = 'x'
		}
		if err := os.WriteFile(testFile, data, 0o600); err != nil {
			t.Fatalf("WriteFile %d: %v", i, err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	freed, hit, err := sc.CheckAndEnforce()
	if err != nil {
		t.Fatalf("CheckAndEnforce: %v", err)
	}
	if !hit {
		t.Fatalf("expected cap hit")
	}

	// Quarantine file should still exist
	if _, err := os.Stat(quarantineFile); err != nil {
		t.Fatalf("quarantine file was deleted: %v", err)
	}
	t.Logf("Freed %d bytes, quarantine protected", freed)
}
