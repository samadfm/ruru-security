// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	keyFileFormatV1      = 1
	pbkdf2Iterations     = 600000
	manifestValidityDays = 180
)

// Signer abstracts offline Ed25519 release signing so the pre-launch
// passphrase-encrypted key file can be replaced by a hardware key (such as
// YubiKey 5 PIV Ed25519) without changing the signing workflow.
type Signer interface {
	KeyID() string
	PublicKey() ed25519.PublicKey
	Sign(manifestBytes []byte) ([]byte, error)
}

// EncryptedKeyFile is the passphrase-encrypted offline pre-launch Ed25519 key
// format (PBKDF2-HMAC-SHA256 + AES-256-GCM with key_id as AAD).
type EncryptedKeyFile struct {
	Format        int    `json:"format"`
	KeyID         string `json:"key_id"`
	KDF           string `json:"kdf"`
	Iterations    int    `json:"iterations"`
	SaltB64       string `json:"salt_b64"`
	NonceB64      string `json:"nonce_b64"`
	CiphertextB64 string `json:"ciphertext_b64"`
	PublicKeyHex  string `json:"public_key_hex"`
}

// FileSigner signs manifests in memory from a decrypted Ed25519 private key.
type FileSigner struct {
	keyID string
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
}

func (s *FileSigner) KeyID() string                { return s.keyID }
func (s *FileSigner) PublicKey() ed25519.PublicKey { return append(ed25519.PublicKey(nil), s.pub...) }

func (s *FileSigner) Sign(manifestBytes []byte) ([]byte, error) {
	if len(s.priv) != ed25519.PrivateKeySize {
		return nil, errors.New("signer closed or uninitialized")
	}
	return ed25519.Sign(s.priv, manifestBytes), nil
}

// Close zeros the in-memory private key bytes.
func (s *FileSigner) Close() {
	for i := range s.priv {
		s.priv[i] = 0
	}
	s.priv = nil
}

// GenerateEncryptedKey creates a fresh Ed25519 keypair and encrypts its 32-byte
// seed under passphrase using PBKDF2-HMAC-SHA256 (600,000 rounds) + AES-256-GCM.
func GenerateEncryptedKey(keyID string, passphrase []byte) (*EncryptedKeyFile, ed25519.PublicKey, error) {
	keyID = strings.TrimSpace(keyID)
	if keyID == "" || len(keyID) > 64 {
		return nil, nil, errors.New("key_id must be 1..64 characters")
	}
	if len(passphrase) < 12 {
		return nil, nil, errors.New("passphrase must be at least 12 characters")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	seed := priv.Seed()
	defer func() {
		for i := range seed {
			seed[i] = 0
		}
		for i := range priv {
			priv[i] = 0
		}
	}()

	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	aesKey, err := pbkdf2.Key(sha256.New, string(passphrase), salt, pbkdf2Iterations, 32)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		for i := range aesKey {
			aesKey[i] = 0
		}
	}()

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	ct := gcm.Seal(nil, nonce, seed, []byte(keyID))

	return &EncryptedKeyFile{
		Format:        keyFileFormatV1,
		KeyID:         keyID,
		KDF:           "pbkdf2-sha256",
		Iterations:    pbkdf2Iterations,
		SaltB64:       base64.StdEncoding.EncodeToString(salt),
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ct),
		PublicKeyHex:  hex.EncodeToString(pub),
	}, pub, nil
}

// UnlockFileSigner decrypts kf with passphrase and returns an in-memory FileSigner.
func UnlockFileSigner(kf *EncryptedKeyFile, passphrase []byte) (*FileSigner, error) {
	if kf == nil || kf.Format != keyFileFormatV1 || kf.KDF != "pbkdf2-sha256" || kf.Iterations < 100000 {
		return nil, errors.New("unsupported encrypted key file format")
	}
	salt, err := base64.StdEncoding.DecodeString(kf.SaltB64)
	if err != nil || len(salt) < 16 {
		return nil, errors.New("invalid key file salt")
	}
	nonce, err := base64.StdEncoding.DecodeString(kf.NonceB64)
	if err != nil {
		return nil, errors.New("invalid key file nonce")
	}
	ct, err := base64.StdEncoding.DecodeString(kf.CiphertextB64)
	if err != nil {
		return nil, errors.New("invalid key file ciphertext")
	}

	aesKey, err := pbkdf2.Key(sha256.New, string(passphrase), salt, kf.Iterations, 32)
	if err != nil {
		return nil, err
	}
	defer func() {
		for i := range aesKey {
			aesKey[i] = 0
		}
	}()

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	seed, err := gcm.Open(nil, nonce, ct, []byte(kf.KeyID))
	if err != nil {
		return nil, errors.New("wrong passphrase or corrupted key file")
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("decrypted seed has invalid length")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	for i := range seed {
		seed[i] = 0
	}
	pub := priv.Public().(ed25519.PublicKey)
	if hex.EncodeToString(pub) != strings.ToLower(strings.TrimSpace(kf.PublicKeyHex)) {
		return nil, errors.New("decrypted public key does not match key file metadata")
	}
	return &FileSigner{keyID: kf.KeyID, priv: priv, pub: pub}, nil
}

type manifestArtifact struct {
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Component string `json:"component"`
	Filename  string `json:"filename"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
}

type releaseManifest struct {
	Format         int                `json:"format"`
	ReleaseCounter uint64             `json:"release_counter"`
	Version        string             `json:"version"`
	CreatedAt      string             `json:"created_at"`
	ExpiresAt      string             `json:"expires_at"`
	KeyID          string             `json:"key_id"`
	RetireKeyID    string             `json:"retire_key_id,omitempty"`
	Artifacts      []manifestArtifact `json:"artifacts"`
}

var releaseCatalog = []struct {
	osName    string
	arch      string
	component string
	relPath   string
}{
	{"windows", "amd64", "ruru-agent", "windows-amd64/ruru-agent.exe"},
	{"windows", "amd64", "ruru-agent-updater", "windows-amd64/ruru-agent-updater.exe"},
	{"windows", "amd64", "ruru-tray", "windows-amd64/ruru-tray.exe"},
	{"linux", "amd64", "ruru-agent", "linux-amd64/ruru-agent"},
	{"linux", "amd64", "ruru-agent-updater", "linux-amd64/ruru-agent-updater"},
	{"linux", "arm64", "ruru-agent", "linux-arm64/ruru-agent"},
	{"linux", "arm64", "ruru-agent-updater", "linux-arm64/ruru-agent-updater"},
}

// BuildSignedBundle collects all present release artifacts from releaseDir,
// builds manifest.json, signs it with signer, and packs manifest.json,
// manifest.sig, and the exact artifacts into a zip bundle.
func BuildSignedBundle(signer Signer, releaseDir string, counter uint64, version, retireKeyID string, now time.Time) ([]byte, []byte, []byte, error) {
	if signer == nil {
		return nil, nil, nil, errors.New("signer is required")
	}
	if counter == 0 {
		return nil, nil, nil, errors.New("counter must be >= 1")
	}
	version = strings.TrimSpace(version)
	if version == "" {
		return nil, nil, nil, errors.New("version is required")
	}

	type stagedFile struct {
		name string
		data []byte
	}
	var artifacts []manifestArtifact
	var staged []stagedFile

	for _, item := range releaseCatalog {
		full := filepath.Join(releaseDir, filepath.FromSlash(item.relPath))
		// #nosec G304 -- item.relPath is from the fixed releaseCatalog allowlist.
		data, err := os.ReadFile(full)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, nil, nil, err
		}
		sum := sha256.Sum256(data)
		artifacts = append(artifacts, manifestArtifact{
			OS:        item.osName,
			Arch:      item.arch,
			Component: item.component,
			Filename:  item.relPath,
			Size:      int64(len(data)),
			SHA256:    hex.EncodeToString(sum[:]),
		})
		staged = append(staged, stagedFile{name: item.relPath, data: data})
	}
	if len(artifacts) == 0 && retireKeyID == "" {
		return nil, nil, nil, fmt.Errorf("no release binaries found in %s", releaseDir)
	}

	created := now.UTC().Truncate(time.Second)
	expires := created.Add(manifestValidityDays * 24 * time.Hour)
	mf := releaseManifest{
		Format:         1,
		ReleaseCounter: counter,
		Version:        version,
		CreatedAt:      created.Format(time.RFC3339),
		ExpiresAt:      expires.Format(time.RFC3339),
		KeyID:          signer.KeyID(),
		RetireKeyID:    strings.TrimSpace(retireKeyID),
		Artifacts:      artifacts,
	}
	mfBytes, err := json.MarshalIndent(mf, "", "  ")
	if err != nil {
		return nil, nil, nil, err
	}
	mfBytes = append(mfBytes, '\n')

	sigBytes, err := signer.Sign(mfBytes)
	if err != nil {
		return nil, nil, nil, err
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	writeEntry := func(name string, mode os.FileMode, data []byte) error {
		hdr := &zip.FileHeader{
			Name:     name,
			Method:   zip.Deflate,
			Modified: created,
		}
		hdr.SetMode(mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	if err := writeEntry("manifest.json", 0o644, mfBytes); err != nil {
		return nil, nil, nil, err
	}
	if err := writeEntry("manifest.sig", 0o644, sigBytes); err != nil {
		return nil, nil, nil, err
	}
	for _, f := range staged {
		if err := writeEntry(f.name, 0o755, f.data); err != nil {
			return nil, nil, nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, nil, nil, err
	}
	return buf.Bytes(), mfBytes, sigBytes, nil
}
