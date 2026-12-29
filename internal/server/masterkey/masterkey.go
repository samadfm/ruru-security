// SPDX-License-Identifier: AGPL-3.0-only

// Package masterkey handles loading, validating, protecting, and using the
// 256-bit Server master key.
//
// Security invariants:
//   - Master key files MUST NEVER live inside the Server DataDir (so backups of
//     DataDir never include the key that decrypts sealed database/CA secrets).
//   - Master key files MUST NOT be group- or world-readable (0600 on Linux/macOS;
//     no Users/Authenticated Users/Everyone ACEs on Windows).
//   - Supports explicit key file path (RURU_MASTER_KEY_FILE), systemd
//     CREDENTIALS_DIRECTORY, Docker secrets (/run/secrets/ruru_master_key), and
//     Windows DPAPI machine-protected blobs.
//   - Seals secrets with AES-256-GCM using a fresh 96-bit random nonce and
//     caller-supplied associated data (AAD) so ciphertext from one purpose
//     (e.g. ruru-smtp-v1) can never be replayed as another (ruru-installation-ca-v1).
package masterkey

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	// KeySize is the required length of a Ruru master key (256 bits).
	KeySize = 32

	sealVersion1 = byte(1)
	nonceSize    = 12
	dpapiHeader  = "RURU-DPAPI-V1\n"
)

// Errors returned by masterkey operations.
var (
	ErrKeyNotFound      = errors.New("masterkey: no master key configured or found")
	ErrKeyInsideDataDir = errors.New("masterkey: master key file must not be inside Server data directory")
	ErrUnsafeKeyPerms   = errors.New("masterkey: master key file has unsafe group or world permissions")
	ErrInvalidKey       = errors.New("masterkey: master key must decode to exactly 32 bytes")
	ErrDecryptFailed    = errors.New("masterkey: ciphertext authentication failed")
	ErrDPAPIUnsupported = errors.New("masterkey: DPAPI is only supported on Windows")
)

// Key holds the 256-bit Server master key in memory.
type Key struct {
	raw [KeySize]byte
}

// LoadConfig configures how Load locates and validates the master key.
type LoadConfig struct {
	KeyFilePath string
	DataDir     string
	Getenv      func(string) string
}

// FromBytes creates a Key from exactly 32 raw bytes.
func FromBytes(raw []byte) (*Key, error) {
	if len(raw) != KeySize {
		return nil, ErrInvalidKey
	}
	k := &Key{}
	copy(k.raw[:], raw)
	return k, nil
}

// Generate creates a fresh cryptographically random 256-bit master key in memory.
func Generate() (*Key, error) {
	k := &Key{}
	if _, err := io.ReadFull(rand.Reader, k.raw[:]); err != nil {
		return nil, fmt.Errorf("masterkey: generate: %w", err)
	}
	return k, nil
}

// Zero overwrites the in-memory key bytes with zeroes.
func (k *Key) Zero() {
	if k == nil {
		return
	}
	for i := range k.raw {
		k.raw[i] = 0
	}
}

// DeriveSubkey derives a deterministic 256-bit domain-separated subkey from the
// master key using HMAC-SHA256 (used for server-side password and recovery-code
// peppers per docs/DELIVERY.md section 5). The master key never leaves the host.
func (k *Key) DeriveSubkey(purpose string) []byte {
	if k == nil || purpose == "" {
		return nil
	}
	mac := hmac.New(sha256.New, k.raw[:])
	_, _ = mac.Write([]byte("ruru-subkey-v1:"))
	_, _ = mac.Write([]byte(purpose))
	return mac.Sum(nil)
}

// Seal encrypts plaintext under AES-256-GCM bound to aad.
// Output format: [0x01][12-byte random nonce][ciphertext + 16-byte GCM tag].
func (k *Key) Seal(aad, plaintext []byte) ([]byte, error) {
	if k == nil {
		return nil, ErrInvalidKey
	}
	block, err := aes.NewCipher(k.raw[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("masterkey: nonce: %w", err)
	}
	out := make([]byte, 0, 1+nonceSize+len(plaintext)+gcm.Overhead())
	out = append(out, sealVersion1)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, plaintext, aad)
	return out, nil
}

// Open authenticates and decrypts a blob produced by Seal with the matching aad.
func (k *Key) Open(aad, sealed []byte) ([]byte, error) {
	if k == nil {
		return nil, ErrInvalidKey
	}
	if len(sealed) < 1+nonceSize+16 || sealed[0] != sealVersion1 {
		return nil, ErrDecryptFailed
	}
	block, err := aes.NewCipher(k.raw[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := sealed[1 : 1+nonceSize]
	ciphertext := sealed[1+nonceSize:]
	plain, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plain, nil
}

// Load discovers and loads the Server master key from explicit path, systemd
// CREDENTIALS_DIRECTORY, or Docker secrets, refusing keys located inside
// DataDir or with group/world permissions.
func Load(cfg LoadConfig) (*Key, error) {
	getenv := cfg.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	path := resolveKeyPath(cfg.KeyFilePath, getenv)
	if path == "" {
		return nil, ErrKeyNotFound
	}
	if err := ensureNotInsideDataDir(path, cfg.DataDir); err != nil {
		return nil, err
	}
	if err := checkKeyFilePermissions(path); err != nil {
		return nil, err
	}

	raw, err := readFileViaRoot(path)
	if err != nil {
		return nil, fmt.Errorf("masterkey: read %s: %w", path, err)
	}
	defer clearBytes(raw)

	if bytes.HasPrefix(raw, []byte(dpapiHeader)) {
		b64 := strings.TrimSpace(string(raw[len(dpapiHeader):]))
		blob, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, ErrInvalidKey
		}
		plain, err := dpapiUnprotect(blob)
		if err != nil {
			return nil, err
		}
		defer clearBytes(plain)
		return FromBytes(plain)
	}

	decoded, err := decodeKeyMaterial(raw)
	if err != nil {
		return nil, err
	}
	defer clearBytes(decoded)
	return FromBytes(decoded)
}

// GenerateAndSave creates a new 256-bit master key and saves it safely outside
// dataDir with strict owner/admin permissions. When useDPAPI is true on Windows,
// the key is protected with Windows DPAPI (LocalMachine scope).
func GenerateAndSave(path, dataDir string, useDPAPI bool) (*Key, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("masterkey: key file path is required")
	}
	if err := ensureNotInsideDataDir(path, dataDir); err != nil {
		return nil, err
	}
	k, err := Generate()
	if err != nil {
		return nil, err
	}

	var payload []byte
	if useDPAPI {
		blob, err := dpapiProtect(k.raw[:])
		if err != nil {
			k.Zero()
			return nil, err
		}
		payload = []byte(dpapiHeader + base64.StdEncoding.EncodeToString(blob) + "\n")
	} else {
		payload = []byte(hex.EncodeToString(k.raw[:]) + "\n")
	}
	defer clearBytes(payload)

	cleaned := filepath.Clean(path)
	dir := filepath.Dir(cleaned)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		k.Zero()
		return nil, fmt.Errorf("masterkey: create directory: %w", err)
	}
	if err := writeKeyFileRestricted(cleaned, payload); err != nil {
		k.Zero()
		return nil, err
	}
	return k, nil
}

func resolveKeyPath(explicit string, getenv func(string) string) string {
	if p := strings.TrimSpace(explicit); p != "" {
		return p
	}
	if p := strings.TrimSpace(getenv("RURU_MASTER_KEY_FILE")); p != "" {
		return p
	}
	if credDir := strings.TrimSpace(getenv("CREDENTIALS_DIRECTORY")); credDir != "" {
		candidate := filepath.Join(credDir, "ruru-master-key")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	if runtime.GOOS != "windows" {
		dockerSecretPath := filepath.Join(string(filepath.Separator), "run", "secrets", "ruru_master_key")
		if info, err := os.Stat(dockerSecretPath); err == nil && !info.IsDir() {
			return dockerSecretPath
		}
	}
	return ""
}

func ensureNotInsideDataDir(keyPath, dataDir string) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	absKey, err := canonicalPath(keyPath)
	if err != nil {
		return err
	}
	absData, err := canonicalPath(dataDir)
	if err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		absKey = strings.ToLower(absKey)
		absData = strings.ToLower(absData)
	}
	if absKey == absData {
		return ErrKeyInsideDataDir
	}
	prefix := absData
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	if strings.HasPrefix(absKey, prefix) {
		return ErrKeyInsideDataDir
	}
	return nil
}

func canonicalPath(p string) (string, error) {
	abs, err := filepath.Abs(filepath.Clean(p))
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved, nil
	}
	// Resolve existing parent if leaf file does not exist yet.
	if resolvedDir, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		return filepath.Join(resolvedDir, filepath.Base(abs)), nil
	}
	return abs, nil
}

func decodeKeyMaterial(raw []byte) ([]byte, error) {
	if len(raw) == KeySize {
		out := make([]byte, KeySize)
		copy(out, raw)
		return out, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == KeySize*2 {
		if b, err := hex.DecodeString(trimmed); err == nil && len(b) == KeySize {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(trimmed); err == nil && len(b) == KeySize {
			return b, nil
		}
	}
	return nil, ErrInvalidKey
}

func readFileViaRoot(path string) ([]byte, error) {
	cleaned := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(cleaned))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(filepath.Base(cleaned))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, 8<<10))
}

func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
