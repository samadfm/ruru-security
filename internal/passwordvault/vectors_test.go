// SPDX-License-Identifier: AGPL-3.0-only
package passwordvault

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

var (
	ErrInvalidWrappedKey = errors.New("wrapped key too short")
	ErrInvalidSealedBox  = errors.New("invalid sealed box length")
)

// TestVectors holds the structure of the shared test vectors JSON.
type TestVectors struct {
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

var sharedVectors *TestVectors

func loadSharedVectors(t *testing.T) *TestVectors {
	if sharedVectors != nil {
		return sharedVectors
	}

	// Find the testdata directory relative to this file
	testDataPath := filepath.Join("testdata", "vault_vectors.json")
	data, err := os.ReadFile(testDataPath)
	if err != nil {
		t.Fatalf("failed to read test vectors: %v", err)
	}

	var vectors TestVectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("failed to parse test vectors: %v", err)
	}

	sharedVectors = &vectors
	return sharedVectors
}

func decodeB64(t *testing.T, s string) []byte {
	data, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("failed to decode base64: %v", err)
	}
	return data
}

func TestVectors_MasterKeyDerivation(t *testing.T) {
	v := loadSharedVectors(t)

	deviceKey := decodeB64(t, v.MasterKeyDerivation.DeviceKeyB64)
	salt := decodeB64(t, v.MasterKeyDerivation.SaltB64)
	expectedMasterKey := decodeB64(t, v.MasterKeyDerivation.MasterKeyB64)

	params := Argon2Params{
		Time:    v.Argon2Params.Time,
		Memory:  v.Argon2Params.Memory,
		Threads: v.Argon2Params.Threads,
		KeyLen:  v.Argon2Params.KeyLen,
	}

	masterKey, err := DeriveMasterKey(v.MasterKeyDerivation.MasterPassword, deviceKey, salt, params)
	if err != nil {
		t.Fatal(err)
	}

	if !bytesEqual(masterKey, expectedMasterKey) {
		t.Fatalf("master key mismatch: got %s, want %s",
			base64.StdEncoding.EncodeToString(masterKey),
			base64.StdEncoding.EncodeToString(expectedMasterKey))
	}

	// Test deterministic
	masterKey2, err := DeriveMasterKey(v.MasterKeyDerivation.MasterPassword, deviceKey, salt, params)
	if err != nil {
		t.Fatal(err)
	}
	if !bytesEqual(masterKey, masterKey2) {
		t.Fatal("master key derivation not deterministic")
	}
}

func TestVectors_RecoveryKeyDerivation(t *testing.T) {
	v := loadSharedVectors(t)

	recoveryKey := decodeB64(t, v.RecoveryKeyDerivation.RecoveryKeyB64)
	deviceKey := decodeB64(t, v.RecoveryKeyDerivation.DeviceKeyB64)
	expectedMasterKey := decodeB64(t, v.RecoveryKeyDerivation.MasterKeyB64)

	params := Argon2Params{
		Time:    v.Argon2Params.Time,
		Memory:  v.Argon2Params.Memory,
		Threads: v.Argon2Params.Threads,
		KeyLen:  v.Argon2Params.KeyLen,
	}

	masterKey, err := DeriveRecoveryMasterKey(recoveryKey, deviceKey, params)
	if err != nil {
		t.Fatal(err)
	}

	if !bytesEqual(masterKey, expectedMasterKey) {
		t.Fatalf("recovery master key mismatch: got %s, want %s",
			base64.StdEncoding.EncodeToString(masterKey),
			base64.StdEncoding.EncodeToString(expectedMasterKey))
	}

	// Test deterministic
	masterKey2, err := DeriveRecoveryMasterKey(recoveryKey, deviceKey, params)
	if err != nil {
		t.Fatal(err)
	}
	if !bytesEqual(masterKey, masterKey2) {
		t.Fatal("recovery master key derivation not deterministic")
	}
}

func TestVectors_HKDFStretch(t *testing.T) {
	v := loadSharedVectors(t)

	masterKey := decodeB64(t, v.HKDFStretch.MasterKeyB64)
	expectedStretchedMaster := decodeB64(t, v.HKDFStretch.StretchedMasterB64)
	expectedVEKWrapKey := decodeB64(t, v.HKDFStretch.VEKWrapKeyB64)
	expectedX25519WrapKey := decodeB64(t, v.HKDFStretch.X25519WrapKeyB64)

	// Test stretched master key
	stretchedInfo := []byte("stretched-master-key" + v.HKDFStretch.VaultType + v.HKDFStretch.VaultID)
	stretchedMaster := hkdfSHA256(masterKey, []byte("ruru-vault-key-derivation-v1"), stretchedInfo, 32)
	if !bytesEqual(stretchedMaster, expectedStretchedMaster) {
		t.Fatalf("stretched master key mismatch: got %s, want %s",
			base64.StdEncoding.EncodeToString(stretchedMaster),
			base64.StdEncoding.EncodeToString(expectedStretchedMaster))
	}

	// Test VEK wrap key
	vekWrapInfo := []byte("ruru-vek-wrap-v1" + v.HKDFStretch.VaultType + v.HKDFStretch.VaultID)
	vekWrapKey := hkdfSHA256(masterKey, []byte("ruru-vault-key-derivation-v1"), vekWrapInfo, 32)
	if !bytesEqual(vekWrapKey, expectedVEKWrapKey) {
		t.Fatalf("vek wrap key mismatch: got %s, want %s",
			base64.StdEncoding.EncodeToString(vekWrapKey),
			base64.StdEncoding.EncodeToString(expectedVEKWrapKey))
	}

	// Test X25519 wrap key
	x25519WrapInfo := []byte("ruru-x25519-wrap-v1" + v.HKDFStretch.VaultType + v.HKDFStretch.VaultID)
	x25519WrapKey := hkdfSHA256(masterKey, []byte("ruru-vault-key-derivation-v1"), x25519WrapInfo, 32)
	if !bytesEqual(x25519WrapKey, expectedX25519WrapKey) {
		t.Fatalf("x25519 wrap key mismatch: got %s, want %s",
			base64.StdEncoding.EncodeToString(x25519WrapKey),
			base64.StdEncoding.EncodeToString(expectedX25519WrapKey))
	}
}

func TestVectors_VEKWrap(t *testing.T) {
	v := loadSharedVectors(t)

	vekWrapKey := decodeB64(t, v.VEKWrap.VEKWrapKeyB64)
	vek := decodeB64(t, v.VEKWrap.VEKB64)
	nonce := decodeB64(t, v.VEKWrap.NonceB64)
	expectedWrappedVEK := decodeB64(t, v.VEKWrap.WrappedVEKB64)

	aad := []byte("ruru-vault-vek-v1:" + v.VEKWrap.DeviceKeyID)
	wrappedVEK := wrapXChaCha20Poly1305(vekWrapKey, nonce, vek, aad)

	if !bytesEqual(wrappedVEK, expectedWrappedVEK) {
		t.Fatalf("wrapped VEK mismatch: got %s, want %s",
			base64.StdEncoding.EncodeToString(wrappedVEK),
			base64.StdEncoding.EncodeToString(expectedWrappedVEK))
	}

	// Test unwrap
	unwrappedVEK, err := unwrapXChaCha20Poly1305(vekWrapKey, wrappedVEK, aad)
	if err != nil {
		t.Fatalf("unwrap VEK failed: %v", err)
	}
	if !bytesEqual(unwrappedVEK, vek) {
		t.Fatal("unwrap VEK returned wrong key")
	}
}

func TestVectors_X25519Wrap(t *testing.T) {
	v := loadSharedVectors(t)

	wrapKey := decodeB64(t, v.X25519Wrap.VEKWrapKeyB64)
	privateKey := decodeB64(t, v.X25519Wrap.X25519PrivateKeyB64)
	nonce := decodeB64(t, v.X25519Wrap.NonceB64)
	expectedWrapped := decodeB64(t, v.X25519Wrap.WrappedKeyB64)

	aad := []byte("ruru-x25519-wrap-v1:" + v.X25519Wrap.UserID)
	wrapped := wrapXChaCha20Poly1305(wrapKey, nonce, privateKey, aad)

	if !bytesEqual(wrapped, expectedWrapped) {
		t.Fatalf("wrapped X25519 private key mismatch: got %s, want %s",
			base64.StdEncoding.EncodeToString(wrapped),
			base64.StdEncoding.EncodeToString(expectedWrapped))
	}

	// Test unwrap
	unwrapped, err := unwrapXChaCha20Poly1305(wrapKey, wrapped, aad)
	if err != nil {
		t.Fatalf("unwrap X25519 private key failed: %v", err)
	}
	if !bytesEqual(unwrapped, privateKey) {
		t.Fatal("unwrap X25519 returned wrong key")
	}
}

func TestVectors_CVKSealedBox(t *testing.T) {
	v := loadSharedVectors(t)

	cvk := decodeB64(t, v.CVKSealedBox.CVKB64)
	recipientPublicKey := decodeB64(t, v.CVKSealedBox.RecipientPublicKeyB64)
	recipientPrivateKey := decodeB64(t, v.CVKSealedBox.RecipientPrivateKeyB64)
	expectedSealedBox := decodeB64(t, v.CVKSealedBox.SealedBoxB64)

	// Test seal
	sealedBox := sealCVK(cvk, recipientPublicKey)
	if !bytesEqual(sealedBox, expectedSealedBox) {
		t.Fatalf("CVK sealed box mismatch: got %s, want %s",
			base64.StdEncoding.EncodeToString(sealedBox),
			base64.StdEncoding.EncodeToString(expectedSealedBox))
	}

	// Test open
	openedCVK, err := openCVK(recipientPrivateKey, recipientPublicKey, sealedBox)
	if err != nil {
		t.Fatalf("open CVK failed: %v", err)
	}
	if !bytesEqual(openedCVK, cvk) {
		t.Fatal("open CVK returned wrong key")
	}
}

func TestVectors_ItemEncryption(t *testing.T) {
	v := loadSharedVectors(t)

	vek := decodeB64(t, v.ItemEncryption.VEKB64)
	itemKey := decodeB64(t, v.ItemEncryption.ItemKeyB64)
	nonce := decodeB64(t, v.ItemEncryption.NonceB64)
	expectedCiphertext := decodeB64(t, v.ItemEncryption.CiphertextB64)
	expectedWrappedItemKey := decodeB64(t, v.ItemEncryption.WrappedItemKeyB64)
	expectedPlaintext := decodeB64(t, v.ItemEncryption.PlaintextB64)

	aad := []byte(v.ItemEncryption.TenantID + ":" + v.ItemEncryption.ClientID + ":" + v.ItemEncryption.ItemID + ":" + v.ItemEncryption.FieldName)

	// Test item encryption
	ciphertext := encryptXChaCha20Poly1305(itemKey, nonce, expectedPlaintext, aad)
	if !bytesEqual(ciphertext, expectedCiphertext) {
		t.Fatalf("item ciphertext mismatch: got %s, want %s",
			base64.StdEncoding.EncodeToString(ciphertext),
			base64.StdEncoding.EncodeToString(expectedCiphertext))
	}

	// Test item decryption
	decrypted, err := decryptXChaCha20Poly1305(itemKey, nonce, ciphertext, aad)
	if err != nil {
		t.Fatalf("item decryption failed: %v", err)
	}
	if !bytesEqual(decrypted, expectedPlaintext) {
		t.Fatal("item decryption returned wrong plaintext")
	}

	// Test item key wrapping
	wrappedItemKey := wrapXChaCha20Poly1305(vek, nonce, itemKey, aad)
	if !bytesEqual(wrappedItemKey, expectedWrappedItemKey) {
		t.Fatalf("wrapped item key mismatch: got %s, want %s",
			base64.StdEncoding.EncodeToString(wrappedItemKey),
			base64.StdEncoding.EncodeToString(expectedWrappedItemKey))
	}

	// Test item key unwrapping
	unwrappedItemKey, err := unwrapXChaCha20Poly1305(vek, wrappedItemKey, aad)
	if err != nil {
		t.Fatalf("unwrap item key failed: %v", err)
	}
	if !bytesEqual(unwrappedItemKey, itemKey) {
		t.Fatal("unwrap item key returned wrong key")
	}
}

func TestVectors_RecoveryKeyRoundTrip(t *testing.T) {
	v := loadSharedVectors(t)

	recoveryKey := decodeB64(t, v.RecoveryKeyRoundTrip.RecoveryKeyB64)
	expectedBase32 := v.RecoveryKeyRoundTrip.RecoveryKeyBase32

	// Remove padding for comparison
	actualBase32 := base32Encode(recoveryKey)
	actualClean := stripBase32Padding(actualBase32)
	expectedClean := stripBase32Padding(expectedBase32)

	if actualClean != expectedClean {
		t.Fatalf("recovery key base32 mismatch: got %s, want %s", actualClean, expectedClean)
	}

	// Test decode
	decoded := base32Decode(actualClean)
	if !bytesEqual(decoded, recoveryKey) {
		t.Fatal("recovery key base32 decode failed")
	}
}

func TestVectors_Negative_WrongKey(t *testing.T) {
	v := loadSharedVectors(t)

	ciphertext := decodeB64(t, v.NegativeVectors.WrongKey.CiphertextB64)
	nonce := decodeB64(t, v.NegativeVectors.WrongKey.NonceB64)
	aad := decodeB64(t, v.NegativeVectors.WrongKey.AADB64)
	wrongKey := decodeB64(t, v.NegativeVectors.WrongKey.WrongKeyB64)

	_, err := decryptXChaCha20Poly1305(wrongKey, nonce, ciphertext, aad)
	if err == nil {
		t.Fatal("decrypt with wrong key should fail")
	}
}

func TestVectors_Negative_WrongNonce(t *testing.T) {
	v := loadSharedVectors(t)

	ciphertext := decodeB64(t, v.NegativeVectors.WrongNonce.CiphertextB64)
	wrongNonce := decodeB64(t, v.NegativeVectors.WrongNonce.WrongNonceB64)
	aad := decodeB64(t, v.NegativeVectors.WrongNonce.AADB64)
	key := decodeB64(t, v.NegativeVectors.WrongNonce.KeyB64)

	_, err := decryptXChaCha20Poly1305(key, wrongNonce, ciphertext, aad)
	if err == nil {
		t.Fatal("decrypt with wrong nonce should fail")
	}
}

func TestVectors_Negative_WrongAAD(t *testing.T) {
	v := loadSharedVectors(t)

	ciphertext := decodeB64(t, v.NegativeVectors.WrongAAD.CiphertextB64)
	nonce := decodeB64(t, v.NegativeVectors.WrongAAD.NonceB64)
	wrongAAD := decodeB64(t, v.NegativeVectors.WrongAAD.WrongAADB64)
	key := decodeB64(t, v.NegativeVectors.WrongAAD.KeyB64)

	_, err := decryptXChaCha20Poly1305(key, nonce, ciphertext, wrongAAD)
	if err == nil {
		t.Fatal("decrypt with wrong AAD should fail")
	}
}

func TestVectors_Negative_FlippedCiphertextBit(t *testing.T) {
	v := loadSharedVectors(t)

	flippedCiphertext := decodeB64(t, v.NegativeVectors.FlippedCiphertextBit.FlippedCiphertextB64)
	nonce := decodeB64(t, v.NegativeVectors.FlippedCiphertextBit.NonceB64)
	aad := decodeB64(t, v.NegativeVectors.FlippedCiphertextBit.AADB64)
	key := decodeB64(t, v.NegativeVectors.FlippedCiphertextBit.KeyB64)

	_, err := decryptXChaCha20Poly1305(key, nonce, flippedCiphertext, aad)
	if err == nil {
		t.Fatal("decrypt with flipped ciphertext bit should fail")
	}
}

func TestVectors_Negative_FlippedNonceBit(t *testing.T) {
	v := loadSharedVectors(t)

	ciphertext := decodeB64(t, v.NegativeVectors.FlippedNonceBit.CiphertextB64)
	flippedNonce := decodeB64(t, v.NegativeVectors.FlippedNonceBit.FlippedNonceB64)
	aad := decodeB64(t, v.NegativeVectors.FlippedNonceBit.AADB64)
	key := decodeB64(t, v.NegativeVectors.FlippedNonceBit.KeyB64)

	_, err := decryptXChaCha20Poly1305(key, flippedNonce, ciphertext, aad)
	if err == nil {
		t.Fatal("decrypt with flipped nonce bit should fail")
	}
}

func TestVectors_Negative_FlippedAADBit(t *testing.T) {
	v := loadSharedVectors(t)

	ciphertext := decodeB64(t, v.NegativeVectors.FlippedAADBit.CiphertextB64)
	nonce := decodeB64(t, v.NegativeVectors.FlippedAADBit.NonceB64)
	flippedAAD := decodeB64(t, v.NegativeVectors.FlippedAADBit.FlippedAADB64)
	key := decodeB64(t, v.NegativeVectors.FlippedAADBit.KeyB64)

	_, err := decryptXChaCha20Poly1305(key, nonce, ciphertext, flippedAAD)
	if err == nil {
		t.Fatal("decrypt with flipped AAD bit should fail")
	}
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

func unwrapXChaCha20Poly1305(key, wrapped, aad []byte) ([]byte, error) {
	if len(wrapped) < 24+16 {
		return nil, ErrInvalidWrappedKey
	}
	nonce := wrapped[:24]
	ciphertext := wrapped[24:]
	return decryptXChaCha20Poly1305(key, nonce, ciphertext, aad)
}

func encryptXChaCha20Poly1305(key, nonce, plaintext, aad []byte) []byte {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		panic(err)
	}
	return aead.Seal(nil, nonce, plaintext, aad)
}

func decryptXChaCha20Poly1305(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ciphertext, aad)
}

func sealCVK(cvk, recipientPublicKey []byte) []byte {
	// Use fixed ephemeral key for deterministic test vectors
	ephemeralPrivateKey := make([]byte, 32)
	copy(ephemeralPrivateKey, []byte("ephemeral-key-for-test-vectors-123")) // 32 bytes
	var ephemeralPublicKey [32]byte
	curve25519.ScalarBaseMult(&ephemeralPublicKey, (*[32]byte)(ephemeralPrivateKey))

	sharedKey, err := curve25519.X25519(ephemeralPrivateKey, recipientPublicKey)
	if err != nil {
		panic(err)
	}

	encKey := hkdfSHA256(sharedKey[:], []byte("ruru-cvk-seal-v1"), []byte(""), 32)

	// Fixed nonce for deterministic test vectors
	nonce := make([]byte, 24)
	copy(nonce, []byte("fixed-nonce-for-test-vectors")) // 24 bytes

	aead, err := chacha20poly1305.NewX(encKey)
	if err != nil {
		panic(err)
	}
	ciphertext := aead.Seal(nil, nonce, cvk, nil)

	sealedBox := make([]byte, 32+len(nonce)+len(ciphertext))
	copy(sealedBox[:32], ephemeralPublicKey[:])
	copy(sealedBox[32:32+len(nonce)], nonce)
	copy(sealedBox[32+len(nonce):], ciphertext)

	return sealedBox
}

func openCVK(recipientPrivateKey, recipientPublicKey, sealedBox []byte) ([]byte, error) {
	if len(sealedBox) < 32+24+16 {
		return nil, ErrInvalidSealedBox
	}
	ephemeralPublicKey := sealedBox[:32]
	nonce := sealedBox[32:56]
	ciphertext := sealedBox[56:]

	sharedKey, err := curve25519.X25519(recipientPrivateKey, ephemeralPublicKey[:])
	if err != nil {
		return nil, err
	}

	encKey := hkdfSHA256(sharedKey[:], []byte("ruru-cvk-seal-v1"), []byte(""), 32)

	aead, err := chacha20poly1305.NewX(encKey)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ciphertext, nil)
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

func base32Decode(str string) []byte {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	cleanStr := stripBase32Padding(str)
	var bytes []byte
	var buffer uint32
	var bits int

	for _, char := range cleanStr {
		val := -1
		for i, a := range alphabet {
			if a == char {
				val = i
				break
			}
		}
		if val == -1 {
			continue
		}
		buffer = (buffer << 5) | uint32(val)
		bits += 5
		if bits >= 8 {
			bytes = append(bytes, byte((buffer>>(bits-8))&0xff))
			bits -= 8
		}
	}

	return bytes
}

func stripBase32Padding(s string) string {
	for len(s) > 0 && s[len(s)-1] == '=' {
		s = s[:len(s)-1]
	}
	return s
}
