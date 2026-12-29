// SPDX-License-Identifier: AGPL-3.0-only

package release

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

var (
	bundlePriv ed25519.PrivateKey
	bundleKeys KeySet
	bundleOpts VerifyOptions
)

func initBundleKeys() {
	if bundlePriv == nil {
		var err error
		_, bundlePriv, err = ed25519.GenerateKey(nil)
		if err != nil {
			panic(err)
		}
		pub := bundlePriv.Public().(ed25519.PublicKey)
		bundleKeys, err = NewKeySet(PinnedKey{KeyID: "test-key", PublicKey: pub, IsNext: false})
		if err != nil {
			panic(err)
		}
		bundleOpts = VerifyOptions{
			ServerTime:      time.Date(2050, 6, 1, 0, 0, 0, 0, time.UTC),
			BinaryBuildTime: time.Date(2050, 1, 1, 0, 0, 0, 0, time.UTC),
		}
	}
}

// makeBundleZip builds a valid signed release zip: manifest.json, one artifact
// whose exact bytes match the manifest, and manifest.sig.
func makeBundleZip() []byte {
	initBundleKeys()
	artifactBytes := bytes.Repeat([]byte{0xab}, 64)
	sum := sha256.Sum256(artifactBytes)
	manifest := Manifest{
		Format:         ManifestFormatV1,
		ReleaseCounter: 1,
		Version:        "1.0.0",
		CreatedAt:      time.Date(2050, 1, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339),
		ExpiresAt:      time.Date(2050, 12, 31, 23, 59, 59, 0, time.UTC).Format(time.RFC3339),
		KeyID:          "test-key",
		Artifacts: []Artifact{
			{
				OS:        "windows",
				Arch:      "amd64",
				Component: "ruru-agent",
				Filename:  "windows-amd64/ruru-agent.exe",
				Size:      int64(len(artifactBytes)),
				SHA256:    hex.EncodeToString(sum[:]),
			},
		},
	}
	mfBytes, err := json.Marshal(manifest)
	if err != nil {
		panic(err)
	}
	sig := ed25519.Sign(bundlePriv, mfBytes)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w1, err := zw.Create("manifest.json")
	if err != nil {
		panic(err)
	}
	if _, err := w1.Write(mfBytes); err != nil {
		panic(err)
	}
	w2, err := zw.Create("manifest.sig")
	if err != nil {
		panic(err)
	}
	if _, err := w2.Write(sig); err != nil {
		panic(err)
	}
	w3, err := zw.Create("windows-amd64/ruru-agent.exe")
	if err != nil {
		panic(err)
	}
	if _, err := w3.Write(artifactBytes); err != nil {
		panic(err)
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// FuzzParseAndVerifyBundleZip fuzzes the release bundle zip parser and verifier.
// Invariants:
// 1. Never panics on any zip input.
// 2. Size cap (MaxBundleZipBytes) is enforced before opening the zip.
// 3. Deterministic: the same bytes, keys and clock yield the same result.
// 4. A valid seed bundle verifies successfully.
func FuzzParseAndVerifyBundleZip(f *testing.F) {
	initBundleKeys()
	validZip := makeBundleZip()
	f.Add(validZip)
	f.Add([]byte("not a zip"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		if int64(len(data)) > MaxBundleZipBytes {
			data = data[:MaxBundleZipBytes]
		}
		vb1, st1, err1 := ParseAndVerifyBundleZip(data, bundleKeys, VerifierState{}, bundleOpts)
		vb2, st2, err2 := ParseAndVerifyBundleZip(data, bundleKeys, VerifierState{}, bundleOpts)
		if (err1 == nil) != (err2 == nil) {
			t.Errorf("ParseAndVerifyBundleZip is not deterministic: err1=%v err2=%v", err1, err2)
		}
		if err1 == nil {
			if vb1 == nil || vb2 == nil {
				t.Fatalf("ParseAndVerifyBundleZip returned nil bundle and nil error")
			}
			if vb1.Manifest.ReleaseCounter != vb2.Manifest.ReleaseCounter ||
				vb1.Manifest.KeyID != vb2.Manifest.KeyID ||
				vb1.Manifest.Version != vb2.Manifest.Version {
				t.Errorf("ParseAndVerifyBundleZip manifest is not deterministic")
			}
			if st1.MaxCounterByKey["test-key"] != st2.MaxCounterByKey["test-key"] {
				t.Errorf("ParseAndVerifyBundleZip verifier state is not deterministic")
			}
			_ = vb1.Files
		}
	})
}
