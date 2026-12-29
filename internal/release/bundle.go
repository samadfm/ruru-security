// SPDX-License-Identifier: AGPL-3.0-only
package release

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
)

// MaxBundleZipBytes caps the total size of an uploaded release zip bundle.
const MaxBundleZipBytes = 300 << 20 // 300 MiB

// VerifiedBundle holds a fully verified release manifest, its raw bytes and
// signature, and the SHA-256 verified artifact payloads read in memory (R2.3).
type VerifiedBundle struct {
	Manifest      Manifest
	ManifestBytes []byte
	Signature     []byte
	Files         map[string][]byte // exact manifest filename -> verified bytes
}

// ParseAndVerifyBundleZip reads a release bundle zip strictly in memory from
// its central directory (B-047 R2.3):
//   - Refuses any entry with .., leading slash, backslash, drive letter, or
//     non-regular file mode (symlinks, directories with payloads, devices).
//   - Requires manifest.json and manifest.sig and verifies the Ed25519 signature,
//     per-key counter floor, retired keys, and clock floor.
//   - Accepts ONLY the exact filenames listed in manifest.json (refuses extra
//     unlisted files) and verifies every artifact's exact size and SHA-256.
func ParseAndVerifyBundleZip(zipBytes []byte, keys KeySet, state VerifierState, opts VerifyOptions) (*VerifiedBundle, VerifierState, error) {
	if len(zipBytes) == 0 || int64(len(zipBytes)) > MaxBundleZipBytes {
		return nil, VerifierState{}, fmt.Errorf("%w: zip size %d out of bounds", ErrInvalidBundleZip, len(zipBytes))
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, VerifierState{}, fmt.Errorf("%w: open central directory: %v", ErrInvalidBundleZip, err)
	}

	entries := make(map[string]*zip.File, len(zr.File))
	for _, f := range zr.File {
		if !IsSafeBundleFilename(f.Name) {
			return nil, VerifierState{}, fmt.Errorf("%w: unsafe entry path %q", ErrInvalidBundleZip, f.Name)
		}
		if !f.Mode().IsRegular() {
			return nil, VerifierState{}, fmt.Errorf("%w: entry %q is not a regular file (mode %v)", ErrInvalidBundleZip, f.Name, f.Mode())
		}
		if _, dup := entries[f.Name]; dup {
			return nil, VerifierState{}, fmt.Errorf("%w: duplicate entry %q", ErrInvalidBundleZip, f.Name)
		}
		entries[f.Name] = f
	}

	mfFile, ok := entries["manifest.json"]
	if !ok {
		return nil, VerifierState{}, fmt.Errorf("%w: missing manifest.json", ErrInvalidBundleZip)
	}
	sigFile, ok := entries["manifest.sig"]
	if !ok {
		return nil, VerifierState{}, fmt.Errorf("%w: missing manifest.sig", ErrInvalidBundleZip)
	}

	manifestBytes, err := readZipEntryBounded(mfFile, MaxManifestBytes)
	if err != nil {
		return nil, VerifierState{}, fmt.Errorf("%w: read manifest.json: %v", ErrInvalidBundleZip, err)
	}
	sigBytes, err := readZipEntryBounded(sigFile, 1024)
	if err != nil {
		return nil, VerifierState{}, fmt.Errorf("%w: read manifest.sig: %v", ErrInvalidBundleZip, err)
	}

	manifest, nextState, err := VerifyManifest(manifestBytes, sigBytes, keys, state, opts)
	if err != nil {
		return nil, VerifierState{}, err
	}

	// Refuse any unlisted entry in the zip (R2.3).
	expectedCount := len(manifest.Artifacts) + 2
	if len(entries) != expectedCount {
		return nil, VerifierState{}, fmt.Errorf("%w: zip has %d entries, manifest expects %d", ErrInvalidBundleZip, len(entries), expectedCount)
	}

	files := make(map[string][]byte, len(manifest.Artifacts))
	for _, art := range manifest.Artifacts {
		zf, ok := entries[art.Filename]
		if !ok {
			return nil, VerifierState{}, fmt.Errorf("%w: missing artifact %q", ErrInvalidBundleZip, art.Filename)
		}
		data, err := readZipEntryBounded(zf, art.Size)
		if err != nil {
			return nil, VerifierState{}, fmt.Errorf("%w: read artifact %q: %v", ErrInvalidBundleZip, art.Filename, err)
		}
		if int64(len(data)) != art.Size {
			return nil, VerifierState{}, fmt.Errorf("%w: artifact %q size %d != manifest %d", ErrInvalidBundleZip, art.Filename, len(data), art.Size)
		}
		sum := sha256.Sum256(data)
		gotHex := hex.EncodeToString(sum[:])
		if gotHex != art.SHA256 {
			return nil, VerifierState{}, fmt.Errorf("%w: artifact %q sha256 mismatch", ErrInvalidBundleZip, art.Filename)
		}
		files[art.Filename] = data
	}

	return &VerifiedBundle{
		Manifest:      manifest,
		ManifestBytes: manifestBytes,
		Signature:     sigBytes,
		Files:         files,
	}, nextState, nil
}

func readZipEntryBounded(f *zip.File, maxBytes int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(io.LimitReader(rc, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("entry exceeds limit of %d bytes", maxBytes)
	}
	return data, nil
}
