// SPDX-License-Identifier: AGPL-3.0-only
// Package passwordvault implements zero knowledge password vault cryptography.
// Master key derived by Argon2id from master password + device key.
// Items encrypted with XChaCha20-Poly1305.
package passwordvault

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// Constants for cryptographic parameters.
const (
	// Argon2id parameters (OWASP recommended minimum for 2024).
	Argon2Time    = 3
	Argon2Memory  = 64 * 1024 // 64 MiB
	Argon2Threads = 4
	Argon2KeyLen  = 32

	// XChaCha20-Poly1305 parameters.
	XChaChaNonceSize = 24
	XChaChaKeySize   = 32
	XChaChaOverhead  = 16 // Poly1305 tag

	// Device key size (stored in agent identity store).
	DeviceKeySize = 32

	// Recovery key size.
	RecoveryKeySize = 32

	// Salt sizes.
	MasterKeySaltSize = 32
	RecoverySaltSize  = 32
)

// Argon2Params stores Argon2id parameters for versioning.
type Argon2Params struct {
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory"`
	Threads uint8  `json:"threads"`
	KeyLen  uint32 `json:"keylen"`
}

// DefaultArgon2Params returns the current recommended parameters.
func DefaultArgon2Params() Argon2Params {
	return Argon2Params{
		Time:    Argon2Time,
		Memory:  Argon2Memory,
		Threads: Argon2Threads,
		KeyLen:  Argon2KeyLen,
	}
}

// Validate checks that the parameters match the expected values.
func (p Argon2Params) Validate() error {
	if p.Time != Argon2Time {
		return fmt.Errorf("argon2 time must be %d, got %d", Argon2Time, p.Time)
	}
	if p.Memory != Argon2Memory {
		return fmt.Errorf("argon2 memory must be %d, got %d", Argon2Memory, p.Memory)
	}
	if p.Threads != Argon2Threads {
		return fmt.Errorf("argon2 threads must be %d, got %d", Argon2Threads, p.Threads)
	}
	if p.KeyLen != Argon2KeyLen {
		return fmt.Errorf("argon2 keylen must be %d, got %d", Argon2KeyLen, p.KeyLen)
	}
	return nil
}

// DeriveMasterKey derives the master key from master password and device key using Argon2id.
// masterPassword is the user's master password.
// deviceKey is the per-device key from the agent identity store (32 bytes).
// salt is a random 32-byte salt stored in the vault header.
// params are the Argon2id parameters from the vault header.
func DeriveMasterKey(masterPassword string, deviceKey []byte, salt []byte, params Argon2Params) ([]byte, error) {
	if len(deviceKey) != DeviceKeySize {
		return nil, fmt.Errorf("device key must be %d bytes, got %d", DeviceKeySize, len(deviceKey))
	}
	if len(salt) != MasterKeySaltSize {
		return nil, fmt.Errorf("master key salt must be %d bytes, got %d", MasterKeySaltSize, len(salt))
	}
	if err := params.Validate(); err != nil {
		return nil, err
	}

	// Combine master password and device key as input to Argon2id.
	// This binds the vault to the device.
	input := make([]byte, len(masterPassword)+DeviceKeySize)
	copy(input, masterPassword)
	copy(input[len(masterPassword):], deviceKey)

	// nosemgrep: ruru-go-weak-kdf - params validated by params.Validate() to meet minimum requirements (memory >= 64MiB, time >= 3)
	key := argon2.IDKey(input, salt, params.Time, params.Memory, params.Threads, params.KeyLen)
	return key, nil
}

// DeriveRecoveryMasterKey derives the master key from recovery key and device key.
// Uses a fixed salt "ruru-recovery-v1" + device_key to ensure deterministic derivation.
func DeriveRecoveryMasterKey(recoveryKey []byte, deviceKey []byte, params Argon2Params) ([]byte, error) {
	if len(recoveryKey) != RecoveryKeySize {
		return nil, fmt.Errorf("recovery key must be %d bytes, got %d", RecoveryKeySize, len(recoveryKey))
	}
	if len(deviceKey) != DeviceKeySize {
		return nil, fmt.Errorf("device key must be %d bytes, got %d", DeviceKeySize, len(deviceKey))
	}
	if err := params.Validate(); err != nil {
		return nil, err
	}

	// Fixed salt for recovery: "ruru-recovery-v1" || device_key
	salt := make([]byte, RecoverySaltSize)
	copy(salt, []byte("ruru-recovery-v1"))
	copy(salt[len("ruru-recovery-v1"):], deviceKey)

	input := make([]byte, RecoveryKeySize+DeviceKeySize)
	copy(input, recoveryKey)
	copy(input[RecoveryKeySize:], deviceKey)

	// nosemgrep: ruru-go-weak-kdf - params validated by params.Validate() to meet minimum requirements (memory >= 64MiB, time >= 3)
	key := argon2.IDKey(input, salt, params.Time, params.Memory, params.Threads, params.KeyLen)
	return key, nil
}

// GenerateRandomBytes returns cryptographically random bytes of the given length.
func GenerateRandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// GenerateDeviceKey generates a new 32-byte device key.
func GenerateDeviceKey() ([]byte, error) {
	return GenerateRandomBytes(DeviceKeySize)
}

// GenerateRecoveryKey generates a new 32-byte recovery key.
func GenerateRecoveryKey() ([]byte, error) {
	return GenerateRandomBytes(RecoveryKeySize)
}

// GenerateMasterKeySalt generates a new 32-byte salt for master key derivation.
func GenerateMasterKeySalt() ([]byte, error) {
	return GenerateRandomBytes(MasterKeySaltSize)
}

// Encrypt encrypts plaintext with XChaCha20-Poly1305.
// key must be 32 bytes. nonce must be 24 bytes.
// Returns ciphertext (with authentication tag appended).
func Encrypt(key, nonce, plaintext []byte) ([]byte, error) {
	if len(key) != XChaChaKeySize {
		return nil, fmt.Errorf("key must be %d bytes, got %d", XChaChaKeySize, len(key))
	}
	if len(nonce) != XChaChaNonceSize {
		return nil, fmt.Errorf("nonce must be %d bytes, got %d", XChaChaNonceSize, len(nonce))
	}

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("create XChaCha20-Poly1305: %w", err)
	}

	ciphertext := aead.Seal(nil, nonce, plaintext, nil)
	return ciphertext, nil
}

// Decrypt decrypts ciphertext with XChaCha20-Poly1305.
// key must be 32 bytes. nonce must be 24 bytes.
// ciphertext includes the authentication tag.
func Decrypt(key, nonce, ciphertext []byte) ([]byte, error) {
	if len(key) != XChaChaKeySize {
		return nil, fmt.Errorf("key must be %d bytes, got %d", XChaChaKeySize, len(key))
	}
	if len(nonce) != XChaChaNonceSize {
		return nil, fmt.Errorf("nonce must be %d bytes, got %d", XChaChaNonceSize, len(nonce))
	}
	if len(ciphertext) < XChaChaOverhead {
		return nil, errors.New("ciphertext too short")
	}

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("create XChaCha20-Poly1305: %w", err)
	}

	plaintext, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, errors.New("decrypt failed: authentication tag mismatch")
	}
	return plaintext, nil
}

// WrapKey encrypts a key (VEK, CVK, or item key) with a wrapping key (master key or VEK).
// Returns nonce || ciphertext (with tag).
func WrapKey(wrappingKey, key []byte) ([]byte, error) {
	if len(wrappingKey) != XChaChaKeySize {
		return nil, fmt.Errorf("wrapping key must be %d bytes, got %d", XChaChaKeySize, len(wrappingKey))
	}
	if len(key) != XChaChaKeySize {
		return nil, fmt.Errorf("key to wrap must be %d bytes, got %d", XChaChaKeySize, len(key))
	}

	nonce, err := GenerateRandomBytes(XChaChaNonceSize)
	if err != nil {
		return nil, err
	}

	ciphertext, err := Encrypt(wrappingKey, nonce, key)
	if err != nil {
		return nil, err
	}

	// Prepend nonce to ciphertext for storage
	result := make([]byte, XChaChaNonceSize+len(ciphertext))
	copy(result, nonce)
	copy(result[XChaChaNonceSize:], ciphertext)
	return result, nil
}

// UnwrapKey decrypts a wrapped key.
// wrappedKey is nonce || ciphertext (with tag).
func UnwrapKey(wrappingKey, wrappedKey []byte) ([]byte, error) {
	if len(wrappingKey) != XChaChaKeySize {
		return nil, fmt.Errorf("wrapping key must be %d bytes, got %d", XChaChaKeySize, len(wrappingKey))
	}
	if len(wrappedKey) < XChaChaNonceSize+XChaChaOverhead {
		return nil, errors.New("wrapped key too short")
	}

	nonce := wrappedKey[:XChaChaNonceSize]
	ciphertext := wrappedKey[XChaChaNonceSize:]

	return Decrypt(wrappingKey, nonce, ciphertext)
}

// VaultHeader represents the encrypted vault header stored on server and device.
type VaultHeader struct {
	ID                 string
	Version            uint8
	UserID             string
	ClientID           string // empty for personal vault
	DeviceKeyID        string
	Argon2Params       Argon2Params
	MasterKeySalt      [MasterKeySaltSize]byte
	VEKNonce           [XChaChaNonceSize]byte
	WrappedVEK         []byte            // VEK wrapped with master key
	RecoveryWrappedVEK []byte            // VEK wrapped with recovery key (optional)
	WrappedCVKs        map[string][]byte // member UserID -> CVK wrapped with member VEK
	CreatedAt          int64             // Unix timestamp
	UpdatedAt          int64             // Unix timestamp
	SyncVersion        uint64
}

// ItemType represents the type of vault item.
type ItemType string

const (
	ItemTypePassword ItemType = "password"
	ItemTypeNote     ItemType = "note"
	ItemTypeCard     ItemType = "card"
	ItemTypeIdentity ItemType = "identity"
	ItemTypeTOTP     ItemType = "totp"
)

// VaultItem represents an encrypted vault item.
type VaultItem struct {
	ID            string
	VaultHeaderID string
	Type          ItemType
	Title         string
	Ciphertext    []byte
	Nonce         [XChaChaNonceSize]byte
	WrappedKey    []byte // item key wrapped with VEK (or CVK for shared)
	SyncVersion   uint64
	DeletedAt     *int64 // Unix timestamp, nil if not deleted
	CreatedAt     int64  // Unix timestamp
	UpdatedAt     int64  // Unix timestamp
}

// ItemData is the plaintext JSON structure for a vault item.
type ItemData struct {
	Username     string            `json:"username,omitempty"`
	Password     string            `json:"password,omitempty"` // #nosec G117 -- this is a password vault item, field name is intentional.
	URL          string            `json:"url,omitempty"`
	TOTPSecret   string            `json:"totp_secret,omitempty"`
	Notes        string            `json:"notes,omitempty"`
	Card         *CardData         `json:"card,omitempty"`
	Identity     *IdentityData     `json:"identity,omitempty"`
	CustomFields map[string]string `json:"custom_fields,omitempty"`
}

// CardData stores credit card information.
type CardData struct {
	Number string `json:"number"`
	Expiry string `json:"expiry"`
	CVV    string `json:"cvv"`
	Name   string `json:"name"`
}

// IdentityData stores personal identity information.
type IdentityData struct {
	Name    string `json:"name"`
	Email   string `json:"email"`
	Phone   string `json:"phone"`
	Address string `json:"address"`
}

// EncryptItem encrypts item data with a random item key, wraps the item key with VEK.
func EncryptItem(vek []byte, item ItemData) (ciphertext []byte, nonce [XChaChaNonceSize]byte, wrappedKey []byte, err error) {
	itemKey, err := GenerateRandomBytes(XChaChaKeySize)
	if err != nil {
		return nil, nonce, nil, err
	}

	nonceBytes, err := GenerateRandomBytes(XChaChaNonceSize)
	if err != nil {
		return nil, nonce, nil, err
	}
	copy(nonce[:], nonceBytes)

	// #nosec G117 -- ItemData.Password is a password vault item field, not a hardcoded secret.
	plaintext, err := json.Marshal(item)
	if err != nil {
		return nil, nonce, nil, err
	}

	ciphertext, err = Encrypt(itemKey, nonce[:], plaintext)
	if err != nil {
		return nil, nonce, nil, err
	}

	wrappedKey, err = WrapKey(vek, itemKey)
	if err != nil {
		return nil, nonce, nil, err
	}

	return ciphertext, nonce, wrappedKey, nil
}

// DecryptItem decrypts an item using the VEK.
func DecryptItem(vek []byte, ciphertext []byte, nonce [XChaChaNonceSize]byte, wrappedKey []byte) (ItemData, error) {
	itemKey, err := UnwrapKey(vek, wrappedKey)
	if err != nil {
		return ItemData{}, err
	}

	plaintext, err := Decrypt(itemKey, nonce[:], ciphertext)
	if err != nil {
		return ItemData{}, err
	}

	var item ItemData
	if err := json.Unmarshal(plaintext, &item); err != nil {
		return ItemData{}, err
	}
	return item, nil
}
