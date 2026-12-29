// SPDX-License-Identifier: AGPL-3.0-only

// Package release implements B-047 offline-signed release manifest and bundle
// verification using only the Go standard library (docs/design/B-047-auto-update.md).
package release

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// B-047 manifest limits and constants.
const (
	ManifestFormatV1    = 1
	MaxManifestBytes    = 256 << 10 // 256 KiB
	MaxArtifactBytes    = 100 << 20 // 100 MiB per file (B-047 section 3.3)
	MaxManifestValidity = 180 * 24 * time.Hour
	ExpiryWarningWindow = 30 * 24 * time.Hour // warn at 150 days (30 days before 180d expiry)
)

// Sentinel errors returned by manifest and bundle verification.
var (
	ErrInvalidManifest  = errors.New("release: invalid manifest")
	ErrUnknownKey       = errors.New("release: unknown signing key_id")
	ErrRetiredKey       = errors.New("release: signing key_id has been permanently retired")
	ErrBadSignature     = errors.New("release: invalid Ed25519 signature")
	ErrRollback         = errors.New("release: release_counter is not strictly greater than per-key floor")
	ErrManifestExpired  = errors.New("release: manifest expired before effective clock floor")
	ErrInvalidBundleZip = errors.New("release: invalid release bundle zip")
)

// Artifact binds one release file to its exact (os, arch, component, sha256)
// tuple (B-047 R2.7).
type Artifact struct {
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Component string `json:"component"`
	Filename  string `json:"filename"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
}

// Manifest is the offline-signed release metadata carried inside a release zip.
type Manifest struct {
	Format         int        `json:"format"`
	ReleaseCounter uint64     `json:"release_counter"`
	Version        string     `json:"version"`
	CreatedAt      string     `json:"created_at"`
	ExpiresAt      string     `json:"expires_at"`
	KeyID          string     `json:"key_id"`
	RetireKeyID    string     `json:"retire_key_id,omitempty"`
	Artifacts      []Artifact `json:"artifacts"`
}

// SoftwarePackage represents a single software package entry in a software manifest.
type SoftwarePackage struct {
	PackageID       string `json:"package_id"`       // e.g., "Microsoft.VSCode"
	Version         string `json:"version"`          // e.g., "1.85.0"
	DownloadURL     string `json:"download_url"`     // full URL to installer
	DownloadHost    string `json:"download_host"`    // host portion of URL (pinned for verification)
	InstallerSHA256 string `json:"installer_sha256"` // SHA-256 of installer
	OS              string `json:"os"`               // "windows" or "linux"
	Arch            string `json:"arch"`             // "amd64" or "arm64"
}

// SoftwareManifest is an offline-signed manifest listing approved software packages.
// It is verified using the same release signing keys as agent updates.
type SoftwareManifest struct {
	Format         int               `json:"format"`
	ReleaseCounter uint64            `json:"release_counter"`
	CreatedAt      string            `json:"created_at"`
	ExpiresAt      string            `json:"expires_at"`
	KeyID          string            `json:"key_id"`
	Packages       []SoftwarePackage `json:"packages"`
}

// SoftwareManifestVerifierState stores the anti-rollback floor per key_id for software manifests.
type SoftwareManifestVerifierState struct {
	MaxCounterByKey map[string]uint64 `json:"max_counter_by_key"`
	RetiredKeys     map[string]bool   `json:"retired_keys"`
	NewestCreatedAt time.Time         `json:"newest_created_at"`
}

// Clone returns a deep copy of SoftwareManifestVerifierState.
func (s SoftwareManifestVerifierState) Clone() SoftwareManifestVerifierState {
	out := SoftwareManifestVerifierState{
		MaxCounterByKey: make(map[string]uint64, len(s.MaxCounterByKey)),
		RetiredKeys:     make(map[string]bool, len(s.RetiredKeys)),
		NewestCreatedAt: s.NewestCreatedAt.UTC(),
	}
	for k, v := range s.MaxCounterByKey {
		out.MaxCounterByKey[k] = v
	}
	for k, v := range s.RetiredKeys {
		out.RetiredKeys[k] = v
	}
	return out
}

const (
	SoftwareManifestFormatV1    = 1
	MaxSoftwareManifestBytes    = 256 << 10 // 256 KiB
	MaxSoftwareManifestValidity = 180 * 24 * time.Hour
)

// ParseSoftwareManifest strictly decodes and validates software manifest bytes.
func ParseSoftwareManifest(raw []byte) (SoftwareManifest, error) {
	if len(raw) == 0 || len(raw) > MaxSoftwareManifestBytes {
		return SoftwareManifest{}, fmt.Errorf("%w: size %d out of bounds", ErrInvalidManifest, len(raw))
	}
	var m SoftwareManifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return SoftwareManifest{}, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	if dec.More() {
		return SoftwareManifest{}, fmt.Errorf("%w: trailing JSON data", ErrInvalidManifest)
	}
	if err := ValidateSoftwareManifest(m); err != nil {
		return SoftwareManifest{}, err
	}
	return m, nil
}

// ValidateSoftwareManifest checks all structural invariants on a decoded SoftwareManifest.
func ValidateSoftwareManifest(m SoftwareManifest) error {
	if m.Format != SoftwareManifestFormatV1 {
		return fmt.Errorf("%w: unsupported format %d", ErrInvalidManifest, m.Format)
	}
	if m.ReleaseCounter == 0 {
		return fmt.Errorf("%w: release_counter must be >= 1", ErrInvalidManifest)
	}
	if keyID := strings.TrimSpace(m.KeyID); keyID == "" || len(keyID) > 64 {
		return fmt.Errorf("%w: invalid key_id", ErrInvalidManifest)
	}

	createdAt, err := time.Parse(time.RFC3339, m.CreatedAt)
	if err != nil {
		return fmt.Errorf("%w: invalid created_at: %v", ErrInvalidManifest, err)
	}
	expiresAt, err := time.Parse(time.RFC3339, m.ExpiresAt)
	if err != nil {
		return fmt.Errorf("%w: invalid expires_at: %v", ErrInvalidManifest, err)
	}
	if !expiresAt.After(createdAt) {
		return fmt.Errorf("%w: expires_at must be after created_at", ErrInvalidManifest)
	}
	if expiresAt.Sub(createdAt) > MaxSoftwareManifestValidity+time.Minute {
		return fmt.Errorf("%w: validity exceeds 180 days", ErrInvalidManifest)
	}

	if len(m.Packages) == 0 {
		return fmt.Errorf("%w: manifest must list at least 1 package", ErrInvalidManifest)
	}

	seenPackages := make(map[string]struct{}, len(m.Packages))
	for i, p := range m.Packages {
		if strings.TrimSpace(p.PackageID) == "" {
			return fmt.Errorf("%w: package[%d] package_id is required", ErrInvalidManifest, i)
		}
		if strings.TrimSpace(p.Version) == "" {
			return fmt.Errorf("%w: package[%d] version is required", ErrInvalidManifest, i)
		}
		if strings.TrimSpace(p.DownloadURL) == "" {
			return fmt.Errorf("%w: package[%d] download_url is required", ErrInvalidManifest, i)
		}
		if strings.TrimSpace(p.DownloadHost) == "" {
			return fmt.Errorf("%w: package[%d] download_host is required", ErrInvalidManifest, i)
		}
		if len(p.InstallerSHA256) != 64 || strings.ToLower(p.InstallerSHA256) != p.InstallerSHA256 {
			return fmt.Errorf("%w: package[%d] installer_sha256 must be 64 lowercase hex chars", ErrInvalidManifest, i)
		}
		if _, err := hex.DecodeString(p.InstallerSHA256); err != nil {
			return fmt.Errorf("%w: package[%d] invalid installer_sha256 hex", ErrInvalidManifest, i)
		}
		if !isAllowedOS(p.OS) {
			return fmt.Errorf("%w: package[%d] invalid os %q", ErrInvalidManifest, i, p.OS)
		}
		if !isAllowedArch(p.Arch) {
			return fmt.Errorf("%w: package[%d] invalid arch %q", ErrInvalidManifest, i, p.Arch)
		}

		// Verify download_host matches download_url
		u, err := url.Parse(p.DownloadURL)
		if err != nil {
			return fmt.Errorf("%w: package[%d] invalid download_url: %v", ErrInvalidManifest, i, err)
		}
		if !strings.EqualFold(u.Host, p.DownloadHost) {
			return fmt.Errorf("%w: package[%d] download_host %q does not match download_url host %q", ErrInvalidManifest, i, p.DownloadHost, u.Host)
		}
		// Require HTTPS scheme
		if !strings.EqualFold(u.Scheme, "https") {
			return fmt.Errorf("%w: package[%d] download_url must use https scheme, got %q", ErrInvalidManifest, i, u.Scheme)
		}

		key := p.PackageID + "/" + p.Version + "/" + p.OS + "/" + p.Arch
		if _, dup := seenPackages[key]; dup {
			return fmt.Errorf("%w: duplicate package entry %s", ErrInvalidManifest, key)
		}
		seenPackages[key] = struct{}{}
	}
	return nil
}

// FindPackage looks up a package by package_id, version, os, and arch.
func (m SoftwareManifest) FindPackage(packageID, version, goos, goarch string) (SoftwarePackage, bool) {
	for _, p := range m.Packages {
		if p.PackageID == packageID && p.Version == version && p.OS == goos && p.Arch == goarch {
			return p, true
		}
	}
	return SoftwarePackage{}, false
}

// VerifySoftwareManifest strictly verifies manifestBytes + sigBytes against keys,
// enforcing retired keys, Ed25519 signature, per-key anti-rollback counter floor,
// and clock floor expiry. Returns an updated SoftwareManifestVerifierState copy on success.
func VerifySoftwareManifest(manifestBytes, sigBytes []byte, keys KeySet, state SoftwareManifestVerifierState, opts VerifyOptions) (SoftwareManifest, SoftwareManifestVerifierState, error) {
	m, err := ParseSoftwareManifest(manifestBytes)
	if err != nil {
		return SoftwareManifest{}, SoftwareManifestVerifierState{}, err
	}
	if state.RetiredKeys[m.KeyID] {
		return SoftwareManifest{}, SoftwareManifestVerifierState{}, fmt.Errorf("%w: %s", ErrRetiredKey, m.KeyID)
	}
	pub, ok := keys.Lookup(m.KeyID)
	if !ok {
		return SoftwareManifest{}, SoftwareManifestVerifierState{}, fmt.Errorf("%w: %s", ErrUnknownKey, m.KeyID)
	}
	sig, err := DecodeSignature(sigBytes)
	if err != nil {
		return SoftwareManifest{}, SoftwareManifestVerifierState{}, err
	}
	if !ed25519.Verify(pub, manifestBytes, sig) {
		return SoftwareManifest{}, SoftwareManifestVerifierState{}, ErrBadSignature
	}

	if floor := state.MaxCounterByKey[m.KeyID]; m.ReleaseCounter <= floor {
		return SoftwareManifest{}, SoftwareManifestVerifierState{}, fmt.Errorf("%w: key %s counter %d <= floor %d", ErrRollback, m.KeyID, m.ReleaseCounter, floor)
	}

	createdAt, _ := time.Parse(time.RFC3339, m.CreatedAt)
	expiresAt, _ := time.Parse(time.RFC3339, m.ExpiresAt)
	effNow := EffectiveNow(VerifierState(state), opts)
	if !effNow.IsZero() && !expiresAt.After(effNow) {
		return SoftwareManifest{}, SoftwareManifestVerifierState{}, fmt.Errorf("%w: expires_at %s <= effective_now %s", ErrManifestExpired, expiresAt.UTC().Format(time.RFC3339), effNow.UTC().Format(time.RFC3339))
	}

	next := state.Clone()
	next.MaxCounterByKey[m.KeyID] = m.ReleaseCounter
	if createdAt.UTC().After(next.NewestCreatedAt) {
		next.NewestCreatedAt = createdAt.UTC()
	}
	return m, next, nil
}

// VerifierState stores the anti-rollback floor per key_id, permanently retired
// key IDs (R2.1), and the newest accepted manifest created_at (R2.2).
type VerifierState struct {
	MaxCounterByKey map[string]uint64 `json:"max_counter_by_key"`
	RetiredKeys     map[string]bool   `json:"retired_keys"`
	NewestCreatedAt time.Time         `json:"newest_created_at"`
}

// Clone returns a deep copy of VerifierState so VerifyManifest stays pure.
func (s VerifierState) Clone() VerifierState {
	out := VerifierState{
		MaxCounterByKey: make(map[string]uint64, len(s.MaxCounterByKey)),
		RetiredKeys:     make(map[string]bool, len(s.RetiredKeys)),
		NewestCreatedAt: s.NewestCreatedAt.UTC(),
	}
	for k, v := range s.MaxCounterByKey {
		out.MaxCounterByKey[k] = v
	}
	for k, v := range s.RetiredKeys {
		out.RetiredKeys[k] = v
	}
	return out
}

// VerifyOptions supplies the external time anchors used to compute the R2.2
// monotonic clock floor: effectiveNow = max(ServerTime, BinaryBuildTime, state.NewestCreatedAt).
type VerifyOptions struct {
	ServerTime      time.Time
	BinaryBuildTime time.Time
}

// EffectiveNow computes the R2.2 clock floor.
func EffectiveNow(state VerifierState, opts VerifyOptions) time.Time {
	eff := state.NewestCreatedAt.UTC()
	if !opts.BinaryBuildTime.IsZero() && opts.BinaryBuildTime.UTC().After(eff) {
		eff = opts.BinaryBuildTime.UTC()
	}
	if !opts.ServerTime.IsZero() && opts.ServerTime.UTC().After(eff) {
		eff = opts.ServerTime.UTC()
	}
	return eff
}

// ParseManifest strictly decodes and validates manifest.json bytes.
func ParseManifest(raw []byte) (Manifest, error) {
	if len(raw) == 0 || len(raw) > MaxManifestBytes {
		return Manifest{}, fmt.Errorf("%w: size %d out of bounds", ErrInvalidManifest, len(raw))
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	if dec.More() {
		return Manifest{}, fmt.Errorf("%w: trailing JSON data", ErrInvalidManifest)
	}
	if err := ValidateManifest(m); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// ValidateManifest checks all structural invariants on a decoded Manifest.
func ValidateManifest(m Manifest) error {
	if m.Format != ManifestFormatV1 {
		return fmt.Errorf("%w: unsupported format %d", ErrInvalidManifest, m.Format)
	}
	if m.ReleaseCounter == 0 {
		return fmt.Errorf("%w: release_counter must be >= 1", ErrInvalidManifest)
	}
	if ver := strings.TrimSpace(m.Version); ver == "" || len(ver) > 64 {
		return fmt.Errorf("%w: invalid version", ErrInvalidManifest)
	}
	if keyID := strings.TrimSpace(m.KeyID); keyID == "" || len(keyID) > 64 {
		return fmt.Errorf("%w: invalid key_id", ErrInvalidManifest)
	}
	if m.RetireKeyID != "" {
		if len(m.RetireKeyID) > 64 || strings.TrimSpace(m.RetireKeyID) != m.RetireKeyID {
			return fmt.Errorf("%w: invalid retire_key_id", ErrInvalidManifest)
		}
		if m.RetireKeyID == m.KeyID {
			return fmt.Errorf("%w: key cannot retire itself", ErrInvalidManifest)
		}
	}

	createdAt, err := time.Parse(time.RFC3339, m.CreatedAt)
	if err != nil {
		return fmt.Errorf("%w: invalid created_at: %v", ErrInvalidManifest, err)
	}
	expiresAt, err := time.Parse(time.RFC3339, m.ExpiresAt)
	if err != nil {
		return fmt.Errorf("%w: invalid expires_at: %v", ErrInvalidManifest, err)
	}
	if !expiresAt.After(createdAt) {
		return fmt.Errorf("%w: expires_at must be after created_at", ErrInvalidManifest)
	}
	if expiresAt.Sub(createdAt) > MaxManifestValidity+time.Minute {
		return fmt.Errorf("%w: validity exceeds 180 days", ErrInvalidManifest)
	}

	if len(m.Artifacts) == 0 && m.RetireKeyID == "" {
		return fmt.Errorf("%w: manifest must list at least 1 artifact (or retire a key)", ErrInvalidManifest)
	}

	seenTuples := make(map[string]struct{}, len(m.Artifacts))
	seenFiles := make(map[string]struct{}, len(m.Artifacts))
	for i, a := range m.Artifacts {
		if !isAllowedOS(a.OS) || !isAllowedArch(a.Arch) || !isAllowedComponent(a.Component) {
			return fmt.Errorf("%w: artifact[%d] invalid tuple (%s/%s/%s)", ErrInvalidManifest, i, a.OS, a.Arch, a.Component)
		}
		if !IsSafeBundleFilename(a.Filename) || a.Filename == "manifest.json" || a.Filename == "manifest.sig" {
			return fmt.Errorf("%w: artifact[%d] unsafe filename %q", ErrInvalidManifest, i, a.Filename)
		}
		if a.Size <= 0 || a.Size > MaxArtifactBytes {
			return fmt.Errorf("%w: artifact[%d] size %d out of bounds", ErrInvalidManifest, i, a.Size)
		}
		if len(a.SHA256) != 64 || strings.ToLower(a.SHA256) != a.SHA256 {
			return fmt.Errorf("%w: artifact[%d] sha256 must be 64 lowercase hex chars", ErrInvalidManifest, i)
		}
		if _, err := hex.DecodeString(a.SHA256); err != nil {
			return fmt.Errorf("%w: artifact[%d] invalid sha256 hex", ErrInvalidManifest, i)
		}
		tupleKey := a.OS + "/" + a.Arch + "/" + a.Component
		if _, dup := seenTuples[tupleKey]; dup {
			return fmt.Errorf("%w: duplicate artifact tuple %s", ErrInvalidManifest, tupleKey)
		}
		seenTuples[tupleKey] = struct{}{}
		if _, dup := seenFiles[a.Filename]; dup {
			return fmt.Errorf("%w: duplicate artifact filename %q", ErrInvalidManifest, a.Filename)
		}
		seenFiles[a.Filename] = struct{}{}
	}
	return nil
}

// FindArtifact looks up the exact artifact matching (goos, goarch, component) (R2.7).
func (m Manifest) FindArtifact(goos, goarch, component string) (Artifact, bool) {
	for _, a := range m.Artifacts {
		if a.OS == goos && a.Arch == goarch && a.Component == component {
			return a, true
		}
	}
	return Artifact{}, false
}

// DecodeSignature accepts either raw 64-byte Ed25519 signatures or standard/raw
// base64-encoded 64-byte signatures.
func DecodeSignature(sigBytes []byte) ([]byte, error) {
	if len(sigBytes) == ed25519.SignatureSize {
		out := make([]byte, ed25519.SignatureSize)
		copy(out, sigBytes)
		return out, nil
	}
	trimmed := strings.TrimSpace(string(sigBytes))
	if trimmed == "" {
		return nil, ErrBadSignature
	}
	dec, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		dec, err = base64.RawStdEncoding.DecodeString(trimmed)
		if err != nil {
			return nil, ErrBadSignature
		}
	}
	if len(dec) != ed25519.SignatureSize {
		return nil, ErrBadSignature
	}
	return dec, nil
}

// VerifyManifest strictly verifies manifestBytes + sigBytes against keys,
// enforcing retired keys (R2.1), Ed25519 signature, per-key anti-rollback
// counter floor (R2.1), and clock floor expiry (R2.2). It is pure and returns
// an updated VerifierState copy on success.
func VerifyManifest(manifestBytes, sigBytes []byte, keys KeySet, state VerifierState, opts VerifyOptions) (Manifest, VerifierState, error) {
	m, err := ParseManifest(manifestBytes)
	if err != nil {
		return Manifest{}, VerifierState{}, err
	}
	if state.RetiredKeys[m.KeyID] {
		return Manifest{}, VerifierState{}, fmt.Errorf("%w: %s", ErrRetiredKey, m.KeyID)
	}
	pub, ok := keys.Lookup(m.KeyID)
	if !ok {
		return Manifest{}, VerifierState{}, fmt.Errorf("%w: %s", ErrUnknownKey, m.KeyID)
	}
	sig, err := DecodeSignature(sigBytes)
	if err != nil {
		return Manifest{}, VerifierState{}, err
	}
	if !ed25519.Verify(pub, manifestBytes, sig) {
		return Manifest{}, VerifierState{}, ErrBadSignature
	}
	if m.RetireKeyID != "" && !keys.CanRetire(m.KeyID, m.RetireKeyID) {
		return Manifest{}, VerifierState{}, fmt.Errorf("%w: key %s is not allowed to retire %s", ErrInvalidManifest, m.KeyID, m.RetireKeyID)
	}

	if floor := state.MaxCounterByKey[m.KeyID]; m.ReleaseCounter <= floor {
		return Manifest{}, VerifierState{}, fmt.Errorf("%w: key %s counter %d <= floor %d", ErrRollback, m.KeyID, m.ReleaseCounter, floor)
	}

	createdAt, _ := time.Parse(time.RFC3339, m.CreatedAt)
	expiresAt, _ := time.Parse(time.RFC3339, m.ExpiresAt)
	effNow := EffectiveNow(state, opts)
	if !effNow.IsZero() && !expiresAt.After(effNow) {
		return Manifest{}, VerifierState{}, fmt.Errorf("%w: expires_at %s <= effective_now %s", ErrManifestExpired, expiresAt.UTC().Format(time.RFC3339), effNow.UTC().Format(time.RFC3339))
	}

	next := state.Clone()
	next.MaxCounterByKey[m.KeyID] = m.ReleaseCounter
	if m.RetireKeyID != "" {
		next.RetiredKeys[m.RetireKeyID] = true
	}
	if createdAt.UTC().After(next.NewestCreatedAt) {
		next.NewestCreatedAt = createdAt.UTC()
	}
	return m, next, nil
}

// IsSafeBundleFilename enforces B-047 R2.3 filename rules: no .., no leading
// slash, no backslash, no drive letter, no empty segments, no control chars.
func IsSafeBundleFilename(name string) bool {
	if name == "" || len(name) > 160 {
		return false
	}
	if strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") {
		return false
	}
	if strings.ContainsAny(name, `\:`+"\x00") {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] == 0x7f {
			return false
		}
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func isAllowedOS(v string) bool {
	return v == "windows" || v == "linux"
}

func isAllowedArch(v string) bool {
	return v == "amd64" || v == "arm64"
}

func isAllowedComponent(v string) bool {
	return v == "ruru-agent" || v == "ruru-agent-updater" || v == "ruru-tray"
}
