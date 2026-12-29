// SPDX-License-Identifier: AGPL-3.0-only
package release

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func genTestKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func signManifestJSON(t *testing.T, m Manifest, priv ed25519.PrivateKey) ([]byte, []byte) {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, raw)
	return raw, sig
}

func makeArtifact(osName, arch, comp, filename string, content []byte) Artifact {
	sum := sha256.Sum256(content)
	return Artifact{
		OS:        osName,
		Arch:      arch,
		Component: comp,
		Filename:  filename,
		Size:      int64(len(content)),
		SHA256:    hex.EncodeToString(sum[:]),
	}
}

func buildZip(t *testing.T, entries []struct {
	name string
	mode fs.FileMode
	data []byte
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		mode := e.mode
		if mode == 0 {
			mode = 0o644
		}
		hdr.SetMode(mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestVerifyManifestStolenKey999999999AndRotation verifies B-047 R2.1:
// a thief who signs counter 999999999 with the old key cannot block legitimate
// releases once the next key signs a rotation manifest with retire_key_id.
func TestVerifyManifestStolenKey999999999AndRotation(t *testing.T) {
	pubOld, privOld := genTestKey(t)
	pubNext, privNext := genTestKey(t)
	keys, err := NewKeySet(
		PinnedKey{KeyID: "key-2026-cur", PublicKey: pubOld, IsNext: false},
		PinnedKey{KeyID: "key-2026-next", PublicKey: pubNext, IsNext: true},
	)
	if err != nil {
		t.Fatal(err)
	}

	baseTime := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	art := makeArtifact("windows", "amd64", "ruru-agent", "windows-amd64/ruru-agent.exe", []byte("bin-v1"))

	// 1. Thief signs counter 999999999 with stolen old key.
	stolen := Manifest{
		Format:         1,
		ReleaseCounter: 999999999,
		Version:        "1.0.99",
		CreatedAt:      baseTime.Format(time.RFC3339),
		ExpiresAt:      baseTime.Add(180 * 24 * time.Hour).Format(time.RFC3339),
		KeyID:          "key-2026-cur",
		Artifacts:      []Artifact{art},
	}
	rawStolen, sigStolen := signManifestJSON(t, stolen, privOld)
	_, st1, err := VerifyManifest(rawStolen, sigStolen, keys, VerifierState{}, VerifyOptions{ServerTime: baseTime})
	if err != nil {
		t.Fatalf("initial stolen manifest verify failed: %v", err)
	}

	// Old key counter 100 is now rejected as rollback.
	oldLower := stolen
	oldLower.ReleaseCounter = 100
	rawLow, sigLow := signManifestJSON(t, oldLower, privOld)
	if _, _, err := VerifyManifest(rawLow, sigLow, keys, st1, VerifyOptions{ServerTime: baseTime}); !errors.Is(err, ErrRollback) {
		t.Fatalf("expected ErrRollback for lower old-key counter, got %v", err)
	}

	// 1b. Stolen current key tries to retire the next key -> MUST be refused.
	retireNext := stolen
	retireNext.ReleaseCounter = 1000000001
	retireNext.RetireKeyID = "key-2026-next"
	rawRetNext, sigRetNext := signManifestJSON(t, retireNext, privOld)
	if _, _, err := VerifyManifest(rawRetNext, sigRetNext, keys, st1, VerifyOptions{ServerTime: baseTime}); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("expected ErrInvalidManifest when current key tries to retire next key, got %v", err)
	}

	// 2. Real maintainer signs rotation manifest counter=1 with next key + retire_key_id="key-2026-cur".
	rot := Manifest{
		Format:         1,
		ReleaseCounter: 1,
		Version:        "1.1.0",
		CreatedAt:      baseTime.Add(time.Hour).Format(time.RFC3339),
		ExpiresAt:      baseTime.Add(180 * 24 * time.Hour).Format(time.RFC3339),
		KeyID:          "key-2026-next",
		RetireKeyID:    "key-2026-cur",
		Artifacts:      []Artifact{art},
	}
	rawRot, sigRot := signManifestJSON(t, rot, privNext)
	_, st2, err := VerifyManifest(rawRot, sigRot, keys, st1, VerifyOptions{ServerTime: baseTime.Add(time.Hour)})
	if err != nil {
		t.Fatalf("rotation manifest with fresh counter=1 failed: %v", err)
	}

	// 3. Old key is now permanently retired even with counter 1000000000.
	stolenAfter := stolen
	stolenAfter.ReleaseCounter = 1000000000
	rawAfter, sigAfter := signManifestJSON(t, stolenAfter, privOld)
	if _, _, err := VerifyManifest(rawAfter, sigAfter, keys, st2, VerifyOptions{ServerTime: baseTime.Add(2 * time.Hour)}); !errors.Is(err, ErrRetiredKey) {
		t.Fatalf("expected ErrRetiredKey for retired old key, got %v", err)
	}

	// 4. DefaultPinnedKeys has no made-up keys and refuses every manifest (ErrUnknownKey).
	if _, _, err := VerifyManifest(rawRot, sigRot, DefaultPinnedKeys(), VerifierState{}, VerifyOptions{ServerTime: baseTime}); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("expected ErrUnknownKey from empty DefaultPinnedKeys, got %v", err)
	}
}

// TestVerifyManifestClockFloorAndTupleBinding verifies B-047 R2.2 and R2.7.
func TestVerifyManifestClockFloorAndTupleBinding(t *testing.T) {
	pub, priv := genTestKey(t)
	keys, _ := NewKeySet(PinnedKey{KeyID: "k1", PublicKey: pub})

	t0 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	m := Manifest{
		Format:         1,
		ReleaseCounter: 5,
		Version:        "1.2.0",
		CreatedAt:      t0.Format(time.RFC3339),
		ExpiresAt:      t0.Add(90 * 24 * time.Hour).Format(time.RFC3339),
		KeyID:          "k1",
		Artifacts: []Artifact{
			makeArtifact("windows", "amd64", "ruru-agent", "windows-amd64/ruru-agent.exe", []byte("win")),
			makeArtifact("linux", "arm64", "ruru-agent", "linux-arm64/ruru-agent", []byte("lin")),
		},
	}
	raw, sig := signManifestJSON(t, m, priv)

	// Device/server clock rolled back to 2026-06-02, but binary build time is 2026-10-01 (> expires_at).
	_, _, err := VerifyManifest(raw, sig, keys, VerifierState{}, VerifyOptions{
		ServerTime:      t0.Add(24 * time.Hour),
		BinaryBuildTime: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC),
	})
	if !errors.Is(err, ErrManifestExpired) {
		t.Fatalf("expected ErrManifestExpired from BinaryBuildTime floor, got %v", err)
	}

	// Valid time succeeds and FindArtifact enforces exact (os, arch, component) tuple.
	gotM, _, err := VerifyManifest(raw, sig, keys, VerifierState{}, VerifyOptions{ServerTime: t0.Add(24 * time.Hour)})
	if err != nil {
		t.Fatalf("expected valid manifest: %v", err)
	}
	if art, ok := gotM.FindArtifact("linux", "arm64", "ruru-agent"); !ok || art.Filename != "linux-arm64/ruru-agent" {
		t.Fatalf("FindArtifact(linux/arm64/ruru-agent) = (%+v, %v)", art, ok)
	}
	if _, ok := gotM.FindArtifact("linux", "amd64", "ruru-agent"); ok {
		t.Fatal("FindArtifact matched wrong arch")
	}
}

// TestParseAndVerifyBundleZipStrictR23 verifies B-047 R2.3 in-memory zip rules.
func TestParseAndVerifyBundleZipStrictR23(t *testing.T) {
	pub, priv := genTestKey(t)
	keys, _ := NewKeySet(PinnedKey{KeyID: "k1", PublicKey: pub})
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	binData := []byte("ruru-agent-binary-bytes")
	m := Manifest{
		Format:         1,
		ReleaseCounter: 1,
		Version:        "1.0.0",
		CreatedAt:      now.Format(time.RFC3339),
		ExpiresAt:      now.Add(180 * 24 * time.Hour).Format(time.RFC3339),
		KeyID:          "k1",
		Artifacts:      []Artifact{makeArtifact("linux", "amd64", "ruru-agent", "linux-amd64/ruru-agent", binData)},
	}
	rawMF, sig := signManifestJSON(t, m, priv)

	// 1. Valid bundle succeeds.
	validZip := buildZip(t, []struct {
		name string
		mode fs.FileMode
		data []byte
	}{
		{"manifest.json", 0o644, rawMF},
		{"manifest.sig", 0o644, sig},
		{"linux-amd64/ruru-agent", 0o755, binData},
	})
	bundle, _, err := ParseAndVerifyBundleZip(validZip, keys, VerifierState{}, VerifyOptions{ServerTime: now})
	if err != nil || len(bundle.Files) != 1 {
		t.Fatalf("valid bundle failed: %v", err)
	}

	// 2. Path traversal entry refused.
	badPathZip := buildZip(t, []struct {
		name string
		mode fs.FileMode
		data []byte
	}{
		{"manifest.json", 0o644, rawMF},
		{"manifest.sig", 0o644, sig},
		{"../evil.sh", 0o644, []byte("x")},
	})
	if _, _, err := ParseAndVerifyBundleZip(badPathZip, keys, VerifierState{}, VerifyOptions{ServerTime: now}); !errors.Is(err, ErrInvalidBundleZip) {
		t.Fatalf("expected ErrInvalidBundleZip for path traversal, got %v", err)
	}

	// 3. Symlink entry refused.
	symlinkZip := buildZip(t, []struct {
		name string
		mode fs.FileMode
		data []byte
	}{
		{"manifest.json", 0o644, rawMF},
		{"manifest.sig", 0o644, sig},
		{"linux-amd64/ruru-agent", fs.ModeSymlink | 0o777, []byte("/etc/passwd")},
	})
	if _, _, err := ParseAndVerifyBundleZip(symlinkZip, keys, VerifierState{}, VerifyOptions{ServerTime: now}); !errors.Is(err, ErrInvalidBundleZip) {
		t.Fatalf("expected ErrInvalidBundleZip for symlink, got %v", err)
	}

	// 4. Extra unlisted file refused.
	extraZip := buildZip(t, []struct {
		name string
		mode fs.FileMode
		data []byte
	}{
		{"manifest.json", 0o644, rawMF},
		{"manifest.sig", 0o644, sig},
		{"linux-amd64/ruru-agent", 0o755, binData},
		{"unlisted.txt", 0o644, []byte("sneaky")},
	})
	if _, _, err := ParseAndVerifyBundleZip(extraZip, keys, VerifierState{}, VerifyOptions{ServerTime: now}); !errors.Is(err, ErrInvalidBundleZip) {
		t.Fatalf("expected ErrInvalidBundleZip for extra file, got %v", err)
	}
}

// TestParsePinnedKeysJSON verifies loading current and next keys from pinned_keys.json.
func TestParsePinnedKeysJSON(t *testing.T) {
	pubCur, _ := genTestKey(t)
	pubNext, _ := genTestKey(t)
	raw := []byte(`{"keys":[` +
		`{"key_id":"cur","public_key_hex":"` + hex.EncodeToString(pubCur) + `","is_next":false},` +
		`{"key_id":"nxt","public_key_hex":"` + hex.EncodeToString(pubNext) + `","is_next":true}` +
		`]}`)
	ks, err := ParsePinnedKeysJSON(raw)
	if err != nil {
		t.Fatalf("ParsePinnedKeysJSON: %v", err)
	}
	if !ks.CanRetire("nxt", "cur") || ks.CanRetire("cur", "nxt") {
		t.Fatalf("unexpected CanRetire direction on parsed KeySet")
	}
}

// TestNoEncryptedReleaseKeyCommittedInRepo fails CI if any encrypted release
// private key file produced by tools/release-signer is ever committed.
func TestNoEncryptedReleaseKeyCommittedInRepo(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	err = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "dist" || name == ".vite" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(strings.ToLower(d.Name()), ".json") {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		text := string(data)
		if strings.Contains(text, `"pbkdf2-sha256"`) && strings.Contains(text, `"ciphertext_b64"`) {
			t.Errorf("encrypted release signing key file must NEVER be committed: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestSoftwareManifestValidateRejectsHTTPScheme(t *testing.T) {
	now := time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)

	// HTTP scheme should be rejected
	_, err := ParseSoftwareManifest([]byte(`{"format":1,"release_counter":1,"created_at":"` + now.Format(time.RFC3339) + `","expires_at":"` + now.Add(30*24*time.Hour).Format(time.RFC3339) + `","key_id":"test-key","packages":[{"package_id":"Test.Package","version":"1.0.0","download_url":"http://example.com/installer.msi","download_host":"example.com","installer_sha256":` + `"` + strings.Repeat("a", 64) + `"` + `,"os":"windows","arch":"amd64"}]}`))
	if err == nil {
		t.Fatal("ParseSoftwareManifest should reject http scheme")
	}
	if !strings.Contains(err.Error(), "https scheme") {
		t.Errorf("error: got %q, want https scheme error", err.Error())
	}

	// HTTPS scheme should be accepted (structure-wise, ignoring signature)
	_, err = ParseSoftwareManifest([]byte(`{"format":1,"release_counter":1,"created_at":"` + now.Format(time.RFC3339) + `","expires_at":"` + now.Add(30*24*time.Hour).Format(time.RFC3339) + `","key_id":"test-key","packages":[{"package_id":"Test.Package","version":"1.0.0","download_url":"https://example.com/installer.msi","download_host":"example.com","installer_sha256":` + `"` + strings.Repeat("a", 64) + `"` + `,"os":"windows","arch":"amd64"}]}`))
	if err != nil {
		t.Errorf("ParseSoftwareManifest should accept https scheme: %v", err)
	}
}
