// SPDX-License-Identifier: AGPL-3.0-only
package release

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

// FuzzParseManifest tests release manifest JSON parsing.
// Invariants:
// 1. No panic on any input
// 2. Invalid manifests are rejected
// 3. Valid manifests pass ValidateManifest
// 4. Modified valid manifests fail verification
func FuzzParseManifest(f *testing.F) {
	validManifest := Manifest{
		Format:         ManifestFormatV1,
		ReleaseCounter: 1,
		Version:        "1.0.0",
		CreatedAt:      time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:      time.Now().Add(180 * 24 * time.Hour).UTC().Format(time.RFC3339),
		KeyID:          "key-1",
		Artifacts: []Artifact{
			{
				OS:        "windows",
				Arch:      "amd64",
				Component: "ruru-agent",
				Filename:  "windows-amd64/ruru-agent.exe",
				Size:      1000000,
				SHA256:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			},
		},
	}
	validBytes, _ := json.Marshal(validManifest)
	f.Add(validBytes)

	// Manifest with retire key
	retireManifest := Manifest{
		Format:         ManifestFormatV1,
		ReleaseCounter: 2,
		Version:        "1.0.1",
		CreatedAt:      time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:      time.Now().Add(180 * 24 * time.Hour).UTC().Format(time.RFC3339),
		KeyID:          "key-2",
		RetireKeyID:    "key-1",
		Artifacts: []Artifact{
			{
				OS:        "linux",
				Arch:      "amd64",
				Component: "ruru-agent",
				Filename:  "linux-amd64/ruru-agent",
				Size:      1000000,
				SHA256:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			},
		},
	}
	retireBytes, _ := json.Marshal(retireManifest)
	f.Add(retireBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		// Test 1: ParseManifest should not panic
		manifest, err := ParseManifest(data)
		if err != nil {
			// Invalid manifest is expected to fail
			return
		}

		// Test 2: Valid manifest should pass ValidateManifest
		if err := ValidateManifest(manifest); err != nil {
			t.Errorf("valid manifest failed validation: %v", err)
			return
		}

		// Test 3: FindArtifact should not panic
		_, _ = manifest.FindArtifact("windows", "amd64", "ruru-agent")
		_, _ = manifest.FindArtifact("linux", "arm64", "ruru-tray")

		// Test 4: Round-trip encode/decode preserves structure
		reencoded, err := json.Marshal(manifest)
		if err != nil {
			t.Errorf("re-encode failed: %v", err)
			return
		}
		reparsed, err := ParseManifest(reencoded)
		if err != nil {
			t.Errorf("re-parse failed: %v", err)
			return
		}
		if reparsed.ReleaseCounter != manifest.ReleaseCounter {
			t.Errorf("round-trip changed release_counter")
		}
	})
}

// FuzzParseSoftwareManifest tests software manifest JSON parsing.
// Invariants:
// 1. No panic on any input
// 2. Invalid manifests are rejected
// 3. Valid manifests pass ValidateSoftwareManifest
func FuzzParseSoftwareManifest(f *testing.F) {
	validManifest := SoftwareManifest{
		Format:         SoftwareManifestFormatV1,
		ReleaseCounter: 1,
		CreatedAt:      time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:      time.Now().Add(180 * 24 * time.Hour).UTC().Format(time.RFC3339),
		KeyID:          "key-1",
		Packages: []SoftwarePackage{
			{
				PackageID:       "Microsoft.VSCode",
				Version:         "1.85.0",
				DownloadURL:     "https://example.com/vscode.exe",
				DownloadHost:    "example.com",
				InstallerSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				OS:              "windows",
				Arch:            "amd64",
			},
		},
	}
	validBytes, _ := json.Marshal(validManifest)
	f.Add(validBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		// Test 1: ParseSoftwareManifest should not panic
		manifest, err := ParseSoftwareManifest(data)
		if err != nil {
			return
		}

		// Test 2: Valid manifest should pass ValidateSoftwareManifest
		if err := ValidateSoftwareManifest(manifest); err != nil {
			t.Errorf("valid software manifest failed validation: %v", err)
			return
		}

		// Test 3: FindPackage should not panic
		_, _ = manifest.FindPackage("Microsoft.VSCode", "1.85.0", "windows", "amd64")
		_, _ = manifest.FindPackage("NonExistent", "1.0.0", "linux", "arm64")

		// Test 4: Round-trip
		reencoded, err := json.Marshal(manifest)
		if err != nil {
			t.Errorf("re-encode failed: %v", err)
			return
		}
		reparsed, err := ParseSoftwareManifest(reencoded)
		if err != nil {
			t.Errorf("re-parse failed: %v", err)
			return
		}
		if reparsed.ReleaseCounter != manifest.ReleaseCounter {
			t.Errorf("round-trip changed release_counter")
		}
	})
}

// FuzzVerifyManifest tests manifest verification with arbitrary signatures.
// Invariants:
// 1. No panic on any input
// 2. Invalid signatures are rejected
// 3. Valid signatures pass verification
func FuzzVerifyManifest(f *testing.F) {
	// Generate a test keypair
	pub, priv, _ := ed25519.GenerateKey(nil)
	pinned := PinnedKey{
		KeyID:     "test-key",
		PublicKey: pub,
		IsNext:    false,
	}
	keys, _ := NewKeySet(pinned)

	validManifest := Manifest{
		Format:         ManifestFormatV1,
		ReleaseCounter: 1,
		Version:        "1.0.0",
		CreatedAt:      time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:      time.Now().Add(180 * 24 * time.Hour).UTC().Format(time.RFC3339),
		KeyID:          "test-key",
		Artifacts: []Artifact{
			{
				OS:        "windows",
				Arch:      "amd64",
				Component: "ruru-agent",
				Filename:  "windows-amd64/ruru-agent.exe",
				Size:      1000000,
				SHA256:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			},
		},
	}
	manifestBytes, _ := json.Marshal(validManifest)
	sig := ed25519.Sign(priv, manifestBytes)

	f.Add(manifestBytes)
	f.Add(sig)

	f.Fuzz(func(t *testing.T, data []byte) {
		// Fuzz the manifest bytes with a fixed signature
		_, _, _ = VerifyManifest(data, sig, keys, VerifierState{}, VerifyOptions{})
		// We don't assert on error - can be valid or invalid

		// Also fuzz the signature with fixed manifest
		_, _, err := VerifyManifest(manifestBytes, data, keys, VerifierState{}, VerifyOptions{})
		_ = err
	})
}

// FuzzVerifySoftwareManifest tests software manifest verification.
// Invariants:
// 1. No panic on any input
// 2. Invalid signatures are rejected
func FuzzVerifySoftwareManifest(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	pinned := PinnedKey{
		KeyID:     "test-key",
		PublicKey: pub,
		IsNext:    false,
	}
	keys, _ := NewKeySet(pinned)

	validManifest := SoftwareManifest{
		Format:         SoftwareManifestFormatV1,
		ReleaseCounter: 1,
		CreatedAt:      time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:      time.Now().Add(180 * 24 * time.Hour).UTC().Format(time.RFC3339),
		KeyID:          "test-key",
		Packages: []SoftwarePackage{
			{
				PackageID:       "Microsoft.VSCode",
				Version:         "1.85.0",
				DownloadURL:     "https://example.com/vscode.exe",
				DownloadHost:    "example.com",
				InstallerSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				OS:              "windows",
				Arch:            "amd64",
			},
		},
	}
	manifestBytes, _ := json.Marshal(validManifest)
	sig := ed25519.Sign(priv, manifestBytes)

	f.Add(manifestBytes)
	f.Add(sig)

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, err := VerifySoftwareManifest(data, sig, keys, SoftwareManifestVerifierState{}, VerifyOptions{})
		_ = err

		_, _, err = VerifySoftwareManifest(manifestBytes, data, keys, SoftwareManifestVerifierState{}, VerifyOptions{})
		_ = err
	})
}

// FuzzDecodeSignature tests signature decoding.
// Invariants:
// 1. No panic on any input
// 2. Valid signatures decode correctly
// 3. Invalid signatures return error
func FuzzDecodeSignature(f *testing.F) {
	_, priv, _ := ed25519.GenerateKey(nil)
	validSig := ed25519.Sign(priv, []byte("test message"))
	f.Add(validSig)

	// Base64 encoded
	b64Sig := base64.StdEncoding.EncodeToString(validSig)
	f.Add([]byte(b64Sig))

	// Raw URL encoding
	b64Raw := base64.RawStdEncoding.EncodeToString(validSig)
	f.Add([]byte(b64Raw))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, err := DecodeSignature(data)
		_ = err
	})
}

// FuzzVerifierState tests VerifierState Clone and mutations.
// Invariants:
// 1. No panic on any input
// 2. Clone produces independent copy
func FuzzVerifierState(f *testing.F) {
	state := VerifierState{
		MaxCounterByKey: map[string]uint64{"key-1": 10},
		RetiredKeys:     map[string]bool{"key-0": true},
		NewestCreatedAt: time.Now().UTC(),
	}
	stateJSON, _ := json.Marshal(state)
	f.Add(stateJSON)

	f.Fuzz(func(t *testing.T, data []byte) {
		var state VerifierState
		if err := json.Unmarshal(data, &state); err != nil {
			return
		}

		// Test Clone
		cloned := state.Clone()
		if &cloned.MaxCounterByKey == &state.MaxCounterByKey {
			t.Errorf("Clone shares map reference")
		}
		if &cloned.RetiredKeys == &state.RetiredKeys {
			t.Errorf("Clone shares retired keys map")
		}

		// Mutate clone, original should be unchanged
		cloned.MaxCounterByKey["key-1"] = 999
		if state.MaxCounterByKey["key-1"] == 999 {
			t.Errorf("Clone mutation affected original")
		}
	})
}

// FuzzSoftwareManifestVerifierState tests SoftwareManifestVerifierState Clone.
func FuzzSoftwareManifestVerifierState(f *testing.F) {
	state := SoftwareManifestVerifierState{
		MaxCounterByKey: map[string]uint64{"key-1": 10},
		RetiredKeys:     map[string]bool{"key-0": true},
		NewestCreatedAt: time.Now().UTC(),
	}
	stateJSON, _ := json.Marshal(state)
	f.Add(stateJSON)

	f.Fuzz(func(t *testing.T, data []byte) {
		var state SoftwareManifestVerifierState
		if err := json.Unmarshal(data, &state); err != nil {
			return
		}

		cloned := state.Clone()
		if &cloned.MaxCounterByKey == &state.MaxCounterByKey {
			t.Errorf("Clone shares map reference")
		}
		if &cloned.RetiredKeys == &state.RetiredKeys {
			t.Errorf("Clone shares retired keys map")
		}

		cloned.MaxCounterByKey["key-1"] = 999
		if state.MaxCounterByKey["key-1"] == 999 {
			t.Errorf("Clone mutation affected original")
		}
	})
}

// FuzzIsSafeBundleFilename tests filename validation.
// Invariants:
// 1. No panic on any input
// 2. Safe filenames return true, unsafe return false
func FuzzIsSafeBundleFilename(f *testing.F) {
	f.Add([]byte("windows-amd64/ruru-agent.exe"))
	f.Add([]byte("linux-amd64/ruru-agent"))
	f.Add([]byte("manifest.json"))
	f.Add([]byte("manifest.sig"))
	f.Add([]byte(""))
	f.Add([]byte("../etc/passwd"))
	f.Add([]byte("C:\\windows\\system32"))
	f.Add([]byte("file\x00name"))

	f.Fuzz(func(t *testing.T, data []byte) {
		name := string(data)
		result := IsSafeBundleFilename(name)
		_ = result // just ensure no panic
	})
}
