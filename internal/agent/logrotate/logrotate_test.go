// SPDX-License-Identifier: AGPL-3.0-only
package logrotate

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRotatorBasic(t *testing.T) {
	tmpDir := t.TempDir()
	r, err := NewRotator(tmpDir, "test", ".log", 100, 3)
	if err != nil {
		t.Fatalf("NewRotator: %v", err)
	}
	defer r.Close()

	// Write some data
	data := []byte("hello world\n")
	n, err := r.Write(data)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if n != len(data) {
		t.Fatalf("expected %d bytes written, got %d", len(data), n)
	}

	// Verify file exists
	files, err := r.ListFiles()
	if err != nil {
		t.Fatalf("ListFiles: %v", err)
	}
	if len(files) != 1 {
		t.Fatalf("expected 1 file, got %d: %v", len(files), files)
	}
	if filepath.Base(files[0]) != "test.0.log" {
		t.Fatalf("expected test.0.log, got %s", filepath.Base(files[0]))
	}
}

func TestRotatorRotation(t *testing.T) {
	tmpDir := t.TempDir()
	// Small max size to trigger rotation quickly
	r, err := NewRotator(tmpDir, "test", ".log", 50, 3)
	if err != nil {
		t.Fatalf("NewRotator: %v", err)
	}
	defer r.Close()

	// Write enough data to trigger rotation
	for i := 0; i < 10; i++ {
		data := []byte("hello world\n")
		if _, err := r.Write(data); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}

	files, err := r.ListFiles()
	if err != nil {
		t.Fatalf("ListFiles: %v", err)
	}
	// Should have rotated files
	if len(files) < 2 {
		t.Fatalf("expected at least 2 files after rotation, got %d: %v", len(files), files)
	}
	// Check that files are named correctly
	for i, f := range files {
		expected := filepath.Join(tmpDir, "test."+string(rune('0'+i))+".log")
		if f != expected {
			t.Fatalf("file %d: expected %s, got %s", i, expected, f)
		}
	}
}

func TestRotatorMaxFiles(t *testing.T) {
	tmpDir := t.TempDir()
	r, err := NewRotator(tmpDir, "test", ".log", 30, 2) // max 2 rotated files + active = 3 total
	if err != nil {
		t.Fatalf("NewRotator: %v", err)
	}
	defer r.Close()

	// Write enough to create multiple rotations
	for i := 0; i < 20; i++ {
		data := []byte("hello world\n")
		if _, err := r.Write(data); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}

	files, err := r.ListFiles()
	if err != nil {
		t.Fatalf("ListFiles: %v", err)
	}
	// Should have at most maxFiles+1 files (active + rotated)
	if len(files) > 3 {
		t.Fatalf("expected at most 3 files, got %d: %v", len(files), files)
	}
}

func TestRotatorSync(t *testing.T) {
	tmpDir := t.TempDir()
	r, err := NewRotator(tmpDir, "test", ".log", 100, 3)
	if err != nil {
		t.Fatalf("NewRotator: %v", err)
	}
	defer r.Close()

	if _, err := r.Write([]byte("test\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := r.Sync(); err != nil {
		t.Fatalf("Sync: %v", err)
	}
}

func TestRotatorTotalSize(t *testing.T) {
	tmpDir := t.TempDir()
	r, err := NewRotator(tmpDir, "test", ".log", 100, 3)
	if err != nil {
		t.Fatalf("NewRotator: %v", err)
	}
	defer r.Close()

	if _, err := r.Write([]byte("hello\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := r.Write([]byte("world\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}

	size, err := r.TotalSize()
	if err != nil {
		t.Fatalf("TotalSize: %v", err)
	}
	if size < 12 { // "hello\nworld\n" = 12 bytes
		t.Fatalf("expected size >= 12, got %d", size)
	}
}

func TestRotatorConcurrentWrites(t *testing.T) {
	tmpDir := t.TempDir()
	r, err := NewRotator(tmpDir, "test", ".log", 1000, 5)
	if err != nil {
		t.Fatalf("NewRotator: %v", err)
	}
	defer r.Close()

	done := make(chan struct{})
	for i := 0; i < 10; i++ {
		go func(id int) {
			for j := 0; j < 100; j++ {
				data := []byte("concurrent write test\n")
				if _, err := r.Write(data); err != nil {
					t.Errorf("Write from goroutine %d: %v", id, err)
					return
				}
			}
			done <- struct{}{}
		}(i)
	}

	for i := 0; i < 10; i++ {
		<-done
	}

	files, err := r.ListFiles()
	if err != nil {
		t.Fatalf("ListFiles: %v", err)
	}
	t.Logf("Created %d files", len(files))
}

func TestRotatorDefaultValues(t *testing.T) {
	tmpDir := t.TempDir()
	r, err := NewRotator(tmpDir, "test", ".log", 0, 0)
	if err != nil {
		t.Fatalf("NewRotator: %v", err)
	}
	defer r.Close()

	// Should use defaults
	if r.maxFileSize != DefaultMaxFileSize {
		t.Errorf("expected maxFileSize=%d, got %d", DefaultMaxFileSize, r.maxFileSize)
	}
	if r.maxFiles != DefaultMaxFiles {
		t.Errorf("expected maxFiles=%d, got %d", DefaultMaxFiles, r.maxFiles)
	}
}

func TestNoOpRotator(t *testing.T) {
	var r NoOpRotator
	n, err := r.Write([]byte("test"))
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if n != 4 {
		t.Fatalf("expected 4 bytes written, got %d", n)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := r.Sync(); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	_, err = r.ListFiles()
	if err != ErrRotationDisabled {
		t.Fatalf("expected ErrRotationDisabled, got %v", err)
	}
	_, err = r.TotalSize()
	if err != ErrRotationDisabled {
		t.Fatalf("expected ErrRotationDisabled, got %v", err)
	}
}

func TestRotatorSetters(t *testing.T) {
	tmpDir := t.TempDir()
	r, err := NewRotator(tmpDir, "test", ".log", 100, 3)
	if err != nil {
		t.Fatalf("NewRotator: %v", err)
	}
	defer r.Close()

	r.SetMaxFileSize(200)
	if r.maxFileSize != 200 {
		t.Errorf("SetMaxFileSize failed")
	}
	r.SetMaxFiles(5)
	if r.maxFiles != 5 {
		t.Errorf("SetMaxFiles failed")
	}
}

func TestRotatorPersistsAcrossReopen(t *testing.T) {
	tmpDir := t.TempDir()
	// Create rotator and write data
	{
		r, err := NewRotator(tmpDir, "test", ".log", 100, 3)
		if err != nil {
			t.Fatalf("NewRotator: %v", err)
		}
		for i := 0; i < 5; i++ {
			if _, err := r.Write([]byte("persist test\n")); err != nil {
				t.Fatalf("Write: %v", err)
			}
		}
		if err := r.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}
	// Reopen and verify files exist
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected files to persist")
	}
	t.Logf("Persisted files: %d", len(entries))
}

func TestRotatorTimeInFilename(t *testing.T) {
	// This test verifies that the rotator uses numeric suffixes, not timestamps
	tmpDir := t.TempDir()
	r, err := NewRotator(tmpDir, "agent-status", ".jsonl", 100, 5)
	if err != nil {
		t.Fatalf("NewRotator: %v", err)
	}
	defer r.Close()

	for i := 0; i < 3; i++ {
		if _, err := r.Write([]byte(`{"test":true}` + "\n")); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}

	files, err := r.ListFiles()
	if err != nil {
		t.Fatalf("ListFiles: %v", err)
	}
	for _, f := range files {
		base := filepath.Base(f)
		// Should be agent-status.0.jsonl, agent-status.1.jsonl, etc.
		if !isNumericSuffix(base, "agent-status", ".jsonl") {
			t.Errorf("unexpected filename format: %s", base)
		}
	}
}

func isNumericSuffix(name, prefix, suffix string) bool {
	if len(name) <= len(prefix)+len(suffix)+1 {
		return false
	}
	if !hasPrefix(name, prefix) || !hasSuffix(name, suffix) {
		return false
	}
	middle := name[len(prefix) : len(name)-len(suffix)]
	if len(middle) < 2 || middle[0] != '.' {
		return false
	}
	for _, c := range middle[1:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func hasPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}

func hasSuffix(s, suffix string) bool {
	return len(s) >= len(suffix) && s[len(s)-len(suffix):] == suffix
}

// BenchmarkRotatorWrite benchmarks log rotation write performance.
func BenchmarkRotatorWrite(b *testing.B) {
	tmpDir := b.TempDir()
	r, err := NewRotator(tmpDir, "bench", ".log", 1<<20, 10)
	if err != nil {
		b.Fatalf("NewRotator: %v", err)
	}
	defer r.Close()

	data := []byte("benchmark test line with some data to write\n")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := r.Write(data); err != nil {
			b.Fatalf("Write: %v", err)
		}
	}
}

// BenchmarkRotatorWriteWithRotation benchmarks log rotation with frequent rotations.
func BenchmarkRotatorWriteWithRotation(b *testing.B) {
	tmpDir := b.TempDir()
	r, err := NewRotator(tmpDir, "bench", ".log", 1024, 5)
	if err != nil {
		b.Fatalf("NewRotator: %v", err)
	}
	defer r.Close()

	data := []byte("benchmark test line with some data to write\n")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := r.Write(data); err != nil {
			b.Fatalf("Write: %v", err)
		}
	}
}
