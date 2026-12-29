// SPDX-License-Identifier: AGPL-3.0-only
package masterkey

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSealAndOpenAuthenticatesAADAndCiphertext(t *testing.T) {
	t.Parallel()

	k, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	defer k.Zero()

	aad := []byte("ruru-smtp-v1")
	plain := []byte("super-secret-smtp-password")
	sealed, err := k.Seal(aad, plain)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if bytes.Contains(sealed, plain) {
		t.Fatal("sealed output contains plaintext")
	}

	got, err := k.Open(aad, sealed)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("Open roundtrip failed: got=%q err=%v", got, err)
	}

	// Wrong AAD must fail (cross-purpose replay protection).
	if _, err := k.Open([]byte("ruru-installation-ca-v1"), sealed); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for wrong AAD, got %v", err)
	}

	// Tampered ciphertext must fail.
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := k.Open(aad, tampered); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for tampered blob, got %v", err)
	}
}

func TestRefusesKeyInsideDataDir(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	badPath := filepath.Join(dataDir, "master.key")
	if _, err := GenerateAndSave(badPath, dataDir, false); !errors.Is(err, ErrKeyInsideDataDir) {
		t.Fatalf("expected ErrKeyInsideDataDir for direct child, got %v", err)
	}
	nestedBad := filepath.Join(dataDir, "sub", "master.key")
	if _, err := GenerateAndSave(nestedBad, dataDir, false); !errors.Is(err, ErrKeyInsideDataDir) {
		t.Fatalf("expected ErrKeyInsideDataDir for nested path, got %v", err)
	}
	if _, err := Load(LoadConfig{KeyFilePath: badPath, DataDir: dataDir}); !errors.Is(err, ErrKeyInsideDataDir) {
		t.Fatalf("Load must refuse key inside DataDir, got %v", err)
	}
}

func TestGenerateLoadAndDPAPIRoundTrip(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	keyDir := t.TempDir()
	hexPath := filepath.Join(keyDir, "ruru.key")

	k1, err := GenerateAndSave(hexPath, dataDir, false)
	if err != nil {
		t.Fatalf("GenerateAndSave hex: %v", err)
	}
	k2, err := Load(LoadConfig{KeyFilePath: hexPath, DataDir: dataDir})
	if err != nil {
		t.Fatalf("Load hex: %v", err)
	}
	sealed, err := k1.Seal([]byte("test-aad"), []byte("hello"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if out, err := k2.Open([]byte("test-aad"), sealed); err != nil || string(out) != "hello" {
		t.Fatalf("loaded key could not open sealed blob: %q %v", out, err)
	}

	// Test systemd CREDENTIALS_DIRECTORY discovery.
	credDir := t.TempDir()
	credPath := filepath.Join(credDir, "ruru-master-key")
	if _, err := GenerateAndSave(credPath, dataDir, false); err != nil {
		t.Fatalf("GenerateAndSave cred: %v", err)
	}
	if _, err := Load(LoadConfig{
		DataDir: dataDir,
		Getenv: func(k string) string {
			if k == "CREDENTIALS_DIRECTORY" {
				return credDir
			}
			return ""
		},
	}); err != nil {
		t.Fatalf("Load via CREDENTIALS_DIRECTORY failed: %v", err)
	}

	if runtime.GOOS == "windows" {
		dpapiPath := filepath.Join(keyDir, "ruru.dpapi")
		kd1, err := GenerateAndSave(dpapiPath, dataDir, true)
		if err != nil {
			t.Fatalf("GenerateAndSave DPAPI: %v", err)
		}
		kd2, err := Load(LoadConfig{KeyFilePath: dpapiPath, DataDir: dataDir})
		if err != nil {
			t.Fatalf("Load DPAPI: %v", err)
		}
		blob, _ := kd1.Seal([]byte("dpapi-aad"), []byte("secret-dpapi"))
		if out, err := kd2.Open([]byte("dpapi-aad"), blob); err != nil || string(out) != "secret-dpapi" {
			t.Fatalf("DPAPI key roundtrip failed: %q %v", out, err)
		}
	}
}

func TestRefusesUnsafeWorldReadablePermissions(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	keyDir := t.TempDir()
	// Default-created file in TempDir inherits Users/group read permissions.
	unsafePath := filepath.Join(keyDir, "unsafe.key")
	if err := os.WriteFile(unsafePath, []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatalf("write unsafe key: %v", err)
	}
	makeWorldReadableForTest(t, unsafePath)
	if _, err := Load(LoadConfig{KeyFilePath: unsafePath, DataDir: dataDir}); !errors.Is(err, ErrUnsafeKeyPerms) {
		t.Fatalf("expected ErrUnsafeKeyPerms for world/users-readable file, got %v", err)
	}
}
