// SPDX-License-Identifier: AGPL-3.0-only
// Package passwordvault implements zero knowledge password vault cryptography.
// Master key derived by Argon2id from master password + device key.
// Items encrypted with XChaCha20-Poly1305.
package passwordvault

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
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

	// HKDF and AAD domain separation labels (docs/design/vault-key-hierarchy.md).
	HKDFDomainLabel       = "ruru-vault-key-derivation-v1"
	HKDFVEKWrapInfoPrefix = "ruru-vek-wrap-v1"
	VEKWrapAADPrefix      = "ruru-vault-vek-v1:"
	ExportAADLabel        = "ruru-vault-export-v1"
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

// ValidateMinimum checks that Argon2id parameters meet or exceed the OWASP minimum
// (memory >= 64 MiB in KiB, time >= 3, threads >= 1, keylen == 32).
func (p Argon2Params) ValidateMinimum() error {
	if p.Time < Argon2Time {
		return fmt.Errorf("argon2 time must be at least %d, got %d", Argon2Time, p.Time)
	}
	if p.Memory < Argon2Memory {
		return fmt.Errorf("argon2 memory must be at least %d KiB, got %d", Argon2Memory, p.Memory)
	}
	if p.Threads < 1 {
		return fmt.Errorf("argon2 threads must be at least 1, got %d", p.Threads)
	}
	if p.KeyLen != Argon2KeyLen {
		return fmt.Errorf("argon2 keylen must be %d, got %d", Argon2KeyLen, p.KeyLen)
	}
	return nil
}

// DeriveMasterKeyV2 derives a 32-byte master key from masterPassword and a 32-byte salt
// using Argon2id without prepending a device key (docs/design/vault-key-hierarchy.md 1.2.2).
func DeriveMasterKeyV2(masterPassword string, salt []byte, params Argon2Params) ([]byte, error) {
	if len(salt) != MasterKeySaltSize {
		return nil, fmt.Errorf("master key salt must be %d bytes, got %d", MasterKeySaltSize, len(salt))
	}
	if err := params.ValidateMinimum(); err != nil {
		return nil, err
	}
	input := []byte(masterPassword)
	defer func() {
		for i := range input {
			input[i] = 0
		}
	}()
	// nosemgrep: ruru-go-weak-kdf - params validated by ValidateMinimum() (memory >= 64MiB, time >= 3)
	return argon2.IDKey(input, salt, params.Time, params.Memory, params.Threads, params.KeyLen), nil
}

// DeriveRecoveryMasterKeyV2 derives a 32-byte recovery master key from a 32-byte recoveryKey
// and a 32-byte recoverySalt using Argon2id (docs/design/vault-key-hierarchy.md 1.2.7).
func DeriveRecoveryMasterKeyV2(recoveryKey, recoverySalt []byte, params Argon2Params) ([]byte, error) {
	if len(recoveryKey) != RecoveryKeySize {
		return nil, fmt.Errorf("recovery key must be %d bytes, got %d", RecoveryKeySize, len(recoveryKey))
	}
	if len(recoverySalt) != RecoverySaltSize {
		return nil, fmt.Errorf("recovery salt must be %d bytes, got %d", RecoverySaltSize, len(recoverySalt))
	}
	if err := params.ValidateMinimum(); err != nil {
		return nil, err
	}
	// nosemgrep: ruru-go-weak-kdf - params validated by ValidateMinimum() (memory >= 64MiB, time >= 3)
	return argon2.IDKey(recoveryKey, recoverySalt, params.Time, params.Memory, params.Threads, params.KeyLen), nil
}

// DeriveVEKWrapKey derives a 32-byte VEK wrapping key from masterKey via HKDF-SHA256
// (docs/design/vault-key-hierarchy.md 1.2.4).
func DeriveVEKWrapKey(masterKey []byte, vaultType, vaultID string) ([]byte, error) {
	if len(masterKey) != XChaChaKeySize {
		return nil, fmt.Errorf("master key must be %d bytes, got %d", XChaChaKeySize, len(masterKey))
	}
	info := []byte(HKDFVEKWrapInfoPrefix + vaultType + vaultID)
	r := hkdf.New(sha256.New, masterKey, []byte(HKDFDomainLabel), info)
	out := make([]byte, XChaChaKeySize)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, fmt.Errorf("hkdf derive VEK wrap key: %w", err)
	}
	return out, nil
}

// BuildVEKWrapAAD builds the AAD binding for VEK wrapping: "ruru-vault-vek-v1:<device_key_id>".
func BuildVEKWrapAAD(deviceKeyID string) []byte {
	return []byte(VEKWrapAADPrefix + deviceKeyID)
}

// BuildItemAAD builds the AAD binding for item encryption and IEK wrapping:
// "<tenant_id>:<client_id>:<item_id>:<field_name>".
func BuildItemAAD(tenantID, clientID, itemID, fieldName string) []byte {
	return []byte(tenantID + ":" + clientID + ":" + itemID + ":" + fieldName)
}

// EncryptAAD encrypts plaintext with XChaCha20-Poly1305 and explicit AAD.
func EncryptAAD(key, nonce, plaintext, aad []byte) ([]byte, error) {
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
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

// DecryptAAD decrypts ciphertext with XChaCha20-Poly1305 and explicit AAD.
func DecryptAAD(key, nonce, ciphertext, aad []byte) ([]byte, error) {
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
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("decrypt failed: authentication tag mismatch")
	}
	return plaintext, nil
}

// WrapKeyAAD wraps a 32-byte key with wrappingKey using XChaCha20-Poly1305 and AAD.
// Returns nonce (24 bytes) || ciphertext (32 + 16 bytes) = 72 bytes.
func WrapKeyAAD(wrappingKey, key, aad []byte) ([]byte, error) {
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
	ct, err := EncryptAAD(wrappingKey, nonce, key, aad)
	if err != nil {
		return nil, err
	}
	out := make([]byte, XChaChaNonceSize+len(ct))
	copy(out, nonce)
	copy(out[XChaChaNonceSize:], ct)
	return out, nil
}

// UnwrapKeyAAD unwraps a 72-byte wrapped key (nonce || ciphertext) with AAD verification.
func UnwrapKeyAAD(wrappingKey, wrappedKey, aad []byte) ([]byte, error) {
	if len(wrappingKey) != XChaChaKeySize {
		return nil, fmt.Errorf("wrapping key must be %d bytes, got %d", XChaChaKeySize, len(wrappingKey))
	}
	if len(wrappedKey) < XChaChaNonceSize+XChaChaOverhead {
		return nil, errors.New("wrapped key too short")
	}
	return DecryptAAD(wrappingKey, wrappedKey[:XChaChaNonceSize], wrappedKey[XChaChaNonceSize:], aad)
}

// EncryptItemAAD encrypts raw item JSON plaintext with a random 32-byte IEK and
// wraps the IEK with VEK/CVK, binding both operations to tenant_id:client_id:item_id:item.
func EncryptItemAAD(vek []byte, tenantID, clientID, itemID string, plaintext []byte) (ciphertext, nonce, wrappedKey []byte, err error) {
	iek, err := GenerateRandomBytes(XChaChaKeySize)
	if err != nil {
		return nil, nil, nil, err
	}
	defer func() {
		for i := range iek {
			iek[i] = 0
		}
	}()
	nonce, err = GenerateRandomBytes(XChaChaNonceSize)
	if err != nil {
		return nil, nil, nil, err
	}
	aad := BuildItemAAD(tenantID, clientID, itemID, "item")
	ciphertext, err = EncryptAAD(iek, nonce, plaintext, aad) // #nosec G407 -- nonce is 24 random bytes from GenerateRandomBytes above, not a constant.
	if err != nil {
		return nil, nil, nil, err
	}
	wrappedKey, err = WrapKeyAAD(vek, iek, aad)
	if err != nil {
		return nil, nil, nil, err
	}
	return ciphertext, nonce, wrappedKey, nil
}

// DecryptItemAAD unwraps the per-item key with VEK/CVK and decrypts item ciphertext
// verifying the tenant_id:client_id:item_id:item AAD binding.
func DecryptItemAAD(vek []byte, tenantID, clientID, itemID string, ciphertext, nonce, wrappedKey []byte) ([]byte, error) {
	aad := BuildItemAAD(tenantID, clientID, itemID, "item")
	iek, err := UnwrapKeyAAD(vek, wrappedKey, aad)
	if err != nil {
		return nil, err
	}
	defer func() {
		for i := range iek {
			iek[i] = 0
		}
	}()
	return DecryptAAD(iek, nonce, ciphertext, aad)
}
