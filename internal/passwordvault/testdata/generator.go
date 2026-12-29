// SPDX-License-Identifier: AGPL-3.0-only
// Package testdata generates shared test vectors for vault cryptography.
// This generator is run once to produce vault_vectors.json used by both Go and TypeScript tests.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	"github.com/ruru-security/ruru/internal/passwordvault"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

// VectorSet contains all test vectors for cross-language verification.
type VectorSet struct {
	Argon2Params struct {
		Time    uint32 `json:"time"`
		Memory  uint32 `json:"memory"`
		Threads uint8  `json:"threads"`
		KeyLen  uint32 `json:"keylen"`
	} `json:"argon2_params"`

	MasterKeyDerivation struct {
		MasterPassword string `json:"master_password"`
		DeviceKeyB64   string `json:"device_key_b64"`
		SaltB64        string `json:"salt_b64"`
		MasterKeyB64   string `json:"master_key_b64"`
	} `json:"master_key_derivation"`

	RecoveryKeyDerivation struct {
		RecoveryKeyB64  string `json:"recovery_key_b64"`
		DeviceKeyB64    string `json:"device_key_b64"`
		RecoverySaltB64 string `json:"recovery_salt_b64"`
		MasterKeyB64    string `json:"master_key_b64"`
	} `json:"recovery_key_derivation"`

	HKDFStretch struct {
		MasterKeyB64       string `json:"master_key_b64"`
		VaultType          string `json:"vault_type"`
		VaultID            string `json:"vault_id"`
		StretchedMasterB64 string `json:"stretched_master_b64"`
		VEKWrapKeyB64      string `json:"vek_wrap_key_b64"`
		X25519WrapKeyB64   string `json:"x25519_wrap_key_b64"`
	} `json:"hkdf_stretch"`

	VEKWrap struct {
		VEKWrapKeyB64 string `json:"vek_wrap_key_b64"`
		VEKB64        string `json:"vek_b64"`
		DeviceKeyID   string `json:"device_key_id"`
		NonceB64      string `json:"nonce_b64"`
		WrappedVEKB64 string `json:"wrapped_vek_b64"`
	} `json:"vek_wrap"`

	X25519Wrap struct {
		VEKWrapKeyB64       string `json:"vek_wrap_key_b64"`
		X25519PrivateKeyB64 string `json:"x25519_private_key_b64"`
		UserID              string `json:"user_id"`
		NonceB64            string `json:"nonce_b64"`
		WrappedKeyB64       string `json:"wrapped_key_b64"`
	} `json:"x25519_wrap"`

	CVKSealedBox struct {
		CVKB64                 string `json:"cvk_b64"`
		RecipientPublicKeyB64  string `json:"recipient_public_key_b64"`
		RecipientPrivateKeyB64 string `json:"recipient_private_key_b64"`
		SealedBoxB64           string `json:"sealed_box_b64"`
	} `json:"cvk_sealed_box"`

	ItemEncryption struct {
		VEKB64            string `json:"vek_b64"`
		TenantID          string `json:"tenant_id"`
		ClientID          string `json:"client_id"`
		ItemID            string `json:"item_id"`
		FieldName         string `json:"field_name"`
		ItemKeyB64        string `json:"item_key_b64"`
		NonceB64          string `json:"nonce_b64"`
		CiphertextB64     string `json:"ciphertext_b64"`
		WrappedItemKeyB64 string `json:"wrapped_item_key_b64"`
		PlaintextB64      string `json:"plaintext_b64"`
	} `json:"item_encryption"`

	RecoveryKeyRoundTrip struct {
		RecoveryKeyB64    string `json:"recovery_key_b64"`
		RecoveryKeyBase32 string `json:"recovery_key_base32"`
	} `json:"recovery_key_round_trip"`

	NegativeVectors struct {
		WrongKey struct {
			CiphertextB64 string `json:"ciphertext_b64"`
			NonceB64      string `json:"nonce_b64"`
			AADB64        string `json:"aad_b64"`
			WrongKeyB64   string `json:"wrong_key_b64"`
		} `json:"wrong_key"`
		WrongNonce struct {
			CiphertextB64   string `json:"ciphertext_b64"`
			CorrectNonceB64 string `json:"correct_nonce_b64"`
			WrongNonceB64   string `json:"wrong_nonce_b64"`
			AADB64          string `json:"aad_b64"`
			KeyB64          string `json:"key_b64"`
		} `json:"wrong_nonce"`
		WrongAAD struct {
			CiphertextB64 string `json:"ciphertext_b64"`
			NonceB64      string `json:"nonce_b64"`
			CorrectAADB64 string `json:"correct_aad_b64"`
			WrongAADB64   string `json:"wrong_aad_b64"`
			KeyB64        string `json:"key_b64"`
		} `json:"wrong_aad"`
		FlippedCiphertextBit struct {
			OriginalCiphertextB64 string `json:"original_ciphertext_b64"`
			FlippedCiphertextB64  string `json:"flipped_ciphertext_b64"`
			NonceB64              string `json:"nonce_b64"`
			AADB64                string `json:"aad_b64"`
			KeyB64                string `json:"key_b64"`
			BitIndex              int    `json:"bit_index"`
		} `json:"flipped_ciphertext_bit"`
		FlippedNonceBit struct {
			CiphertextB64    string `json:"ciphertext_b64"`
			OriginalNonceB64 string `json:"original_nonce_b64"`
			FlippedNonceB64  string `json:"flipped_nonce_b64"`
			AADB64           string `json:"aad_b64"`
			KeyB64           string `json:"key_b64"`
			BitIndex         int    `json:"bit_index"`
		} `json:"flipped_nonce_bit"`
		FlippedAADBit struct {
			CiphertextB64  string `json:"ciphertext_b64"`
			NonceB64       string `json:"nonce_b64"`
			OriginalAADB64 string `json:"original_aad_b64"`
			FlippedAADB64  string `json:"flipped_aad_b64"`
			KeyB64         string `json:"key_b64"`
			BitIndex       int    `json:"bit_index"`
		} `json:"flipped_aad_bit"`
	} `json:"negative_vectors"`
}

func main() {
	vectors := generateVectors()

	jsonBytes, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to marshal vectors: %v\n", err)
		os.Exit(1)
	}

	outputPath := "vault_vectors.json"
	if err := os.WriteFile(outputPath, jsonBytes, 0600); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to write vectors: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Generated %s\n", outputPath)
	printSummary(vectors)
}

func generateVectors() *VectorSet {
	v := &VectorSet{}

	// Argon2id parameters (matching the implementation)
	v.Argon2Params.Time = passwordvault.Argon2Time
	v.Argon2Params.Memory = passwordvault.Argon2Memory
	v.Argon2Params.Threads = passwordvault.Argon2Threads
	v.Argon2Params.KeyLen = passwordvault.Argon2KeyLen

	// Fixed test values for deterministic generation
	masterPassword := "correct-horse-battery-staple"
	deviceKey := make([]byte, passwordvault.DeviceKeySize)
	copy(deviceKey, []byte("0123456789abcdef0123456789abcdef")) // 32 bytes
	salt := make([]byte, passwordvault.MasterKeySaltSize)
	copy(salt, []byte("0123456789abcdef0123456789abcdef")) // 32 bytes

	params := passwordvault.DefaultArgon2Params()

	// Master key derivation
	masterKey, err := passwordvault.DeriveMasterKey(masterPassword, deviceKey, salt, params)
	if err != nil {
		panic(err)
	}

	v.MasterKeyDerivation.MasterPassword = masterPassword
	v.MasterKeyDerivation.DeviceKeyB64 = base64.StdEncoding.EncodeToString(deviceKey)
	v.MasterKeyDerivation.SaltB64 = base64.StdEncoding.EncodeToString(salt)
	v.MasterKeyDerivation.MasterKeyB64 = base64.StdEncoding.EncodeToString(masterKey)

	// Recovery key derivation
	recoveryKey := make([]byte, passwordvault.RecoveryKeySize)
	copy(recoveryKey, []byte("fedcba9876543210fedcba9876543210")) // 32 bytes
	recoverySalt := make([]byte, passwordvault.RecoverySaltSize)
	copy(recoverySalt, []byte("0123456789abcdeffedcba9876543210")) // 32 bytes

	recoveryMasterKey, err := passwordvault.DeriveRecoveryMasterKey(recoveryKey, deviceKey, params)
	if err != nil {
		panic(err)
	}

	v.RecoveryKeyDerivation.RecoveryKeyB64 = base64.StdEncoding.EncodeToString(recoveryKey)
	v.RecoveryKeyDerivation.DeviceKeyB64 = base64.StdEncoding.EncodeToString(deviceKey)
	v.RecoveryKeyDerivation.RecoverySaltB64 = base64.StdEncoding.EncodeToString(recoverySalt)
	v.RecoveryKeyDerivation.MasterKeyB64 = base64.StdEncoding.EncodeToString(recoveryMasterKey)

	// HKDF Stretch
	hkdfSalt := []byte("ruru-vault-key-derivation-v1")
	if len(hkdfSalt) != 32 {
		padded := make([]byte, 32)
		copy(padded, hkdfSalt)
		hkdfSalt = padded
	}

	// Stretched master key
	stretchedInfo := []byte("stretched-master-keypersonalvault-id-123")
	stretchedMaster := hkdfSHA256(masterKey, hkdfSalt, stretchedInfo, 32)

	// VEK wrap key
	vekWrapInfo := []byte("ruru-vek-wrap-v1personalvault-id-123")
	vekWrapKey := hkdfSHA256(masterKey, hkdfSalt, vekWrapInfo, 32)

	// X25519 wrap key
	x25519WrapInfo := []byte("ruru-x25519-wrap-v1personalvault-id-123")
	x25519WrapKey := hkdfSHA256(masterKey, hkdfSalt, x25519WrapInfo, 32)

	v.HKDFStretch.MasterKeyB64 = base64.StdEncoding.EncodeToString(masterKey)
	v.HKDFStretch.VaultType = "personal"
	v.HKDFStretch.VaultID = "vault-id-123"
	v.HKDFStretch.StretchedMasterB64 = base64.StdEncoding.EncodeToString(stretchedMaster)
	v.HKDFStretch.VEKWrapKeyB64 = base64.StdEncoding.EncodeToString(vekWrapKey)
	v.HKDFStretch.X25519WrapKeyB64 = base64.StdEncoding.EncodeToString(x25519WrapKey)

	// VEK Wrap
	vek := make([]byte, passwordvault.XChaChaKeySize)
	copy(vek, []byte("0123456789abcdef0123456789abcdef")) // 32 bytes
	vekNonce := make([]byte, passwordvault.XChaChaNonceSize)
	copy(vekNonce, []byte("0123456789abcdef01234567")) // 24 bytes
	deviceKeyID := "device-key-123"

	wrappedVEK := wrapXChaCha20Poly1305(vekWrapKey, vekNonce, vek, []byte("ruru-vault-vek-v1:"+deviceKeyID))

	v.VEKWrap.VEKWrapKeyB64 = base64.StdEncoding.EncodeToString(vekWrapKey)
	v.VEKWrap.VEKB64 = base64.StdEncoding.EncodeToString(vek)
	v.VEKWrap.DeviceKeyID = deviceKeyID
	v.VEKWrap.NonceB64 = base64.StdEncoding.EncodeToString(vekNonce)
	v.VEKWrap.WrappedVEKB64 = base64.StdEncoding.EncodeToString(wrappedVEK)

	// X25519 Wrap
	x25519PrivateKey := make([]byte, 32)
	copy(x25519PrivateKey, []byte("0123456789abcdef0123456789abcde")) // 32 bytes
	userID := "user-123"
	x25519Nonce := make([]byte, passwordvault.XChaChaNonceSize)
	copy(x25519Nonce, []byte("0123456789abcdef01234568")) // 24 bytes

	wrappedX25519 := wrapXChaCha20Poly1305(x25519WrapKey, x25519Nonce, x25519PrivateKey, []byte("ruru-x25519-wrap-v1:"+userID))

	v.X25519Wrap.VEKWrapKeyB64 = base64.StdEncoding.EncodeToString(x25519WrapKey)
	v.X25519Wrap.X25519PrivateKeyB64 = base64.StdEncoding.EncodeToString(x25519PrivateKey)
	v.X25519Wrap.UserID = userID
	v.X25519Wrap.NonceB64 = base64.StdEncoding.EncodeToString(x25519Nonce)
	v.X25519Wrap.WrappedKeyB64 = base64.StdEncoding.EncodeToString(wrappedX25519)

	// CVK Sealed Box
	cvk := make([]byte, passwordvault.XChaChaKeySize)
	copy(cvk, []byte("0123456789abcdef0123456789abcd")) // 32 bytes

	// Generate X25519 keypair for recipient
	recipientPrivateKey := make([]byte, 32)
	copy(recipientPrivateKey, []byte("fedcba9876543210fedcba9876543210")) // 32 bytes
	var recipientPublicKey [32]byte
	curve25519.ScalarBaseMult(&recipientPublicKey, (*[32]byte)(recipientPrivateKey))

	sealedBox := sealCVK(cvk, recipientPublicKey[:])

	v.CVKSealedBox.CVKB64 = base64.StdEncoding.EncodeToString(cvk)
	v.CVKSealedBox.RecipientPublicKeyB64 = base64.StdEncoding.EncodeToString(recipientPublicKey[:])
	v.CVKSealedBox.RecipientPrivateKeyB64 = base64.StdEncoding.EncodeToString(recipientPrivateKey)
	v.CVKSealedBox.SealedBoxB64 = base64.StdEncoding.EncodeToString(sealedBox)

	// Item Encryption
	tenantID := "tenant-123"
	clientID := "client-456"
	itemID := "item-789"
	fieldName := "password"
	itemKey := make([]byte, passwordvault.XChaChaKeySize)
	copy(itemKey, []byte("0123456789abcdef0123456789abce")) // 32 bytes
	itemNonce := make([]byte, passwordvault.XChaChaNonceSize)
	copy(itemNonce, []byte("0123456789abcdef01234569")) // 24 bytes

	aad := []byte(tenantID + ":" + clientID + ":" + itemID + ":" + fieldName)
	itemPlaintext := []byte(`{"username":"user@example.com","password":"secret","url":"https://example.com","notes":"test"}`)
	itemCiphertext := encryptXChaCha20Poly1305(itemKey, itemNonce, itemPlaintext, aad)
	wrappedItemKey := wrapXChaCha20Poly1305(vek, itemNonce, itemKey, aad)

	v.ItemEncryption.VEKB64 = base64.StdEncoding.EncodeToString(vek)
	v.ItemEncryption.TenantID = tenantID
	v.ItemEncryption.ClientID = clientID
	v.ItemEncryption.ItemID = itemID
	v.ItemEncryption.FieldName = fieldName
	v.ItemEncryption.ItemKeyB64 = base64.StdEncoding.EncodeToString(itemKey)
	v.ItemEncryption.NonceB64 = base64.StdEncoding.EncodeToString(itemNonce)
	v.ItemEncryption.CiphertextB64 = base64.StdEncoding.EncodeToString(itemCiphertext)
	v.ItemEncryption.WrappedItemKeyB64 = base64.StdEncoding.EncodeToString(wrappedItemKey)
	v.ItemEncryption.PlaintextB64 = base64.StdEncoding.EncodeToString(itemPlaintext)

	// Recovery key round trip (base32)
	v.RecoveryKeyRoundTrip.RecoveryKeyB64 = base64.StdEncoding.EncodeToString(recoveryKey)
	v.RecoveryKeyRoundTrip.RecoveryKeyBase32 = base32Encode(recoveryKey)

	// Negative vectors
	generateNegativeVectors(v, vek, itemKey, itemNonce, aad, itemCiphertext, wrappedItemKey)

	return v
}

func generateNegativeVectors(v *VectorSet, vek, itemKey, itemNonce, aad, itemCiphertext, wrappedItemKey []byte) {
	// Wrong key
	wrongKey := make([]byte, passwordvault.XChaChaKeySize)
	copy(wrongKey, []byte("fedcba9876543210fedcba9876543210"))
	v.NegativeVectors.WrongKey.CiphertextB64 = base64.StdEncoding.EncodeToString(itemCiphertext)
	v.NegativeVectors.WrongKey.NonceB64 = base64.StdEncoding.EncodeToString(itemNonce)
	v.NegativeVectors.WrongKey.AADB64 = base64.StdEncoding.EncodeToString(aad)
	v.NegativeVectors.WrongKey.WrongKeyB64 = base64.StdEncoding.EncodeToString(wrongKey)

	// Wrong nonce
	wrongNonce := make([]byte, passwordvault.XChaChaNonceSize)
	copy(wrongNonce, []byte("0123456789abcdef0123456a"))
	v.NegativeVectors.WrongNonce.CiphertextB64 = base64.StdEncoding.EncodeToString(itemCiphertext)
	v.NegativeVectors.WrongNonce.CorrectNonceB64 = base64.StdEncoding.EncodeToString(itemNonce)
	v.NegativeVectors.WrongNonce.WrongNonceB64 = base64.StdEncoding.EncodeToString(wrongNonce)
	v.NegativeVectors.WrongNonce.AADB64 = base64.StdEncoding.EncodeToString(aad)
	v.NegativeVectors.WrongNonce.KeyB64 = base64.StdEncoding.EncodeToString(itemKey)

	// Wrong AAD
	wrongAAD := []byte("tenant-123:client-456:item-789:username")
	v.NegativeVectors.WrongAAD.CiphertextB64 = base64.StdEncoding.EncodeToString(itemCiphertext)
	v.NegativeVectors.WrongAAD.NonceB64 = base64.StdEncoding.EncodeToString(itemNonce)
	v.NegativeVectors.WrongAAD.CorrectAADB64 = base64.StdEncoding.EncodeToString(aad)
	v.NegativeVectors.WrongAAD.WrongAADB64 = base64.StdEncoding.EncodeToString(wrongAAD)
	v.NegativeVectors.WrongAAD.KeyB64 = base64.StdEncoding.EncodeToString(itemKey)

	// Flipped ciphertext bit
	flippedCiphertext := make([]byte, len(itemCiphertext))
	copy(flippedCiphertext, itemCiphertext)
	flippedCiphertext[0] ^= 0x01 // flip first bit
	v.NegativeVectors.FlippedCiphertextBit.OriginalCiphertextB64 = base64.StdEncoding.EncodeToString(itemCiphertext)
	v.NegativeVectors.FlippedCiphertextBit.FlippedCiphertextB64 = base64.StdEncoding.EncodeToString(flippedCiphertext)
	v.NegativeVectors.FlippedCiphertextBit.NonceB64 = base64.StdEncoding.EncodeToString(itemNonce)
	v.NegativeVectors.FlippedCiphertextBit.AADB64 = base64.StdEncoding.EncodeToString(aad)
	v.NegativeVectors.FlippedCiphertextBit.KeyB64 = base64.StdEncoding.EncodeToString(itemKey)
	v.NegativeVectors.FlippedCiphertextBit.BitIndex = 0

	// Flipped nonce bit
	flippedNonce := make([]byte, len(itemNonce))
	copy(flippedNonce, itemNonce)
	flippedNonce[0] ^= 0x01
	v.NegativeVectors.FlippedNonceBit.CiphertextB64 = base64.StdEncoding.EncodeToString(itemCiphertext)
	v.NegativeVectors.FlippedNonceBit.OriginalNonceB64 = base64.StdEncoding.EncodeToString(itemNonce)
	v.NegativeVectors.FlippedNonceBit.FlippedNonceB64 = base64.StdEncoding.EncodeToString(flippedNonce)
	v.NegativeVectors.FlippedNonceBit.AADB64 = base64.StdEncoding.EncodeToString(aad)
	v.NegativeVectors.FlippedNonceBit.KeyB64 = base64.StdEncoding.EncodeToString(itemKey)
	v.NegativeVectors.FlippedNonceBit.BitIndex = 0

	// Flipped AAD bit
	flippedAAD := make([]byte, len(aad))
	copy(flippedAAD, aad)
	flippedAAD[0] ^= 0x01
	v.NegativeVectors.FlippedAADBit.CiphertextB64 = base64.StdEncoding.EncodeToString(itemCiphertext)
	v.NegativeVectors.FlippedAADBit.NonceB64 = base64.StdEncoding.EncodeToString(itemNonce)
	v.NegativeVectors.FlippedAADBit.OriginalAADB64 = base64.StdEncoding.EncodeToString(aad)
	v.NegativeVectors.FlippedAADBit.FlippedAADB64 = base64.StdEncoding.EncodeToString(flippedAAD)
	v.NegativeVectors.FlippedAADBit.KeyB64 = base64.StdEncoding.EncodeToString(itemKey)
	v.NegativeVectors.FlippedAADBit.BitIndex = 0
}

func hkdfSHA256(ikm, salt, info []byte, length int) []byte {
	hkdf := hkdf.New(sha3.New256, ikm, salt, info)
	key := make([]byte, length)
	if _, err := hkdf.Read(key); err != nil {
		panic(err)
	}
	return key
}

func wrapXChaCha20Poly1305(key, nonce, plaintext, aad []byte) []byte {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		panic(err)
	}
	ciphertext := aead.Seal(nil, nonce, plaintext, aad)
	result := make([]byte, len(nonce)+len(ciphertext))
	copy(result, nonce)
	copy(result[len(nonce):], ciphertext)
	return result
}

func encryptXChaCha20Poly1305(key, nonce, plaintext, aad []byte) []byte {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		panic(err)
	}
	return aead.Seal(nil, nonce, plaintext, aad)
}

func sealCVK(cvk, recipientPublicKey []byte) []byte {
	// crypto_box_seal: generates ephemeral keypair, does DH, encrypts with XChaCha20-Poly1305
	// Sealed box = ephemeral_pubkey || ciphertext
	// Use fixed ephemeral key for deterministic test vectors
	ephemeralPrivateKey := make([]byte, 32)
	copy(ephemeralPrivateKey, []byte("ephemeral-key-for-test-vectors-123")) // 32 bytes
	var ephemeralPublicKey [32]byte
	curve25519.ScalarBaseMult(&ephemeralPublicKey, (*[32]byte)(ephemeralPrivateKey))

	var sharedKey [32]byte
	curve25519.ScalarMult(&sharedKey, (*[32]byte)(ephemeralPrivateKey), (*[32]byte)(recipientPublicKey))

	// Use HKDF to derive encryption key from shared key
	encKey := hkdfSHA256(sharedKey[:], []byte("ruru-cvk-seal-v1"), []byte(""), 32)

	// Fixed nonce for deterministic test vectors
	nonce := make([]byte, 24)
	copy(nonce, []byte("fixed-nonce-for-test-vectors")) // 24 bytes

	aead, err := chacha20poly1305.NewX(encKey)
	if err != nil {
		panic(err)
	}
	ciphertext := aead.Seal(nil, nonce, cvk, nil)

	// Sealed box = ephemeral_pubkey (32) || nonce (24) || ciphertext (len(cvk)+16)
	sealedBox := make([]byte, 32+len(nonce)+len(ciphertext))
	copy(sealedBox[:32], ephemeralPublicKey[:])
	copy(sealedBox[32:32+len(nonce)], nonce)
	copy(sealedBox[32+len(nonce):], ciphertext)

	return sealedBox
}

func base32Encode(data []byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	var output string
	var buffer uint32
	var bits int

	for _, b := range data {
		buffer = (buffer << 8) | uint32(b)
		bits += 8
		for bits >= 5 {
			output += string(alphabet[(buffer>>(bits-5))&31])
			bits -= 5
		}
	}
	if bits > 0 {
		output += string(alphabet[(buffer<<(5-bits))&31])
	}

	padding := (8 - (len(output) % 8)) % 8
	return output + string(make([]byte, padding))
}

func printSummary(v *VectorSet) {
	fmt.Println("\n=== Generated Test Vectors Summary ===")
	fmt.Printf("Argon2 params: time=%d, memory=%d KiB, threads=%d, keylen=%d\n",
		v.Argon2Params.Time, v.Argon2Params.Memory/1024, v.Argon2Params.Threads, v.Argon2Params.KeyLen)
	fmt.Printf("Master key: %s... (%d bytes)\n", v.MasterKeyDerivation.MasterKeyB64[:16], len(v.MasterKeyDerivation.MasterKeyB64))
	fmt.Printf("Recovery master key: %s... (%d bytes)\n", v.RecoveryKeyDerivation.MasterKeyB64[:16], len(v.RecoveryKeyDerivation.MasterKeyB64))
	fmt.Printf("Stretched master key: %s... (%d bytes)\n", v.HKDFStretch.StretchedMasterB64[:16], len(v.HKDFStretch.StretchedMasterB64))
	fmt.Printf("VEK wrap key: %s... (%d bytes)\n", v.HKDFStretch.VEKWrapKeyB64[:16], len(v.HKDFStretch.VEKWrapKeyB64))
	fmt.Printf("X25519 wrap key: %s... (%d bytes)\n", v.HKDFStretch.X25519WrapKeyB64[:16], len(v.HKDFStretch.X25519WrapKeyB64))
	fmt.Printf("Wrapped VEK: %s... (%d bytes)\n", v.VEKWrap.WrappedVEKB64[:16], len(v.VEKWrap.WrappedVEKB64))
	fmt.Printf("Wrapped X25519: %s... (%d bytes)\n", v.X25519Wrap.WrappedKeyB64[:16], len(v.X25519Wrap.WrappedKeyB64))
	fmt.Printf("CVK sealed box: %s... (%d bytes)\n", v.CVKSealedBox.SealedBoxB64[:16], len(v.CVKSealedBox.SealedBoxB64))
	fmt.Printf("Item ciphertext: %s... (%d bytes)\n", v.ItemEncryption.CiphertextB64[:16], len(v.ItemEncryption.CiphertextB64))
	fmt.Printf("Wrapped item key: %s... (%d bytes)\n", v.ItemEncryption.WrappedItemKeyB64[:16], len(v.ItemEncryption.WrappedItemKeyB64))
	fmt.Printf("Recovery key base32: %s\n", v.RecoveryKeyRoundTrip.RecoveryKeyBase32)
	fmt.Println("\nNegative vectors generated for:")
	fmt.Println("  - Wrong key")
	fmt.Println("  - Wrong nonce")
	fmt.Println("  - Wrong AAD")
	fmt.Println("  - Flipped ciphertext bit")
	fmt.Println("  - Flipped nonce bit")
	fmt.Println("  - Flipped AAD bit")
}
