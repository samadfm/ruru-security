// SPDX-License-Identifier: AGPL-3.0-only
package passwordvault

import (
	"encoding/base64"
	"testing"
)

func TestArgon2Params_Validate(t *testing.T) {
	params := DefaultArgon2Params()
	if err := params.Validate(); err != nil {
		t.Fatalf("default params should validate: %v", err)
	}

	params.Time = 999
	if err := params.Validate(); err == nil {
		t.Fatal("invalid time should fail validation")
	}

	params = DefaultArgon2Params()
	params.Memory = 999
	if err := params.Validate(); err == nil {
		t.Fatal("invalid memory should fail validation")
	}

	params = DefaultArgon2Params()
	params.Threads = 99
	if err := params.Validate(); err == nil {
		t.Fatal("invalid threads should fail validation")
	}

	params = DefaultArgon2Params()
	params.KeyLen = 999
	if err := params.Validate(); err == nil {
		t.Fatal("invalid keylen should fail validation")
	}
}

func TestDeriveMasterKey(t *testing.T) {
	deviceKey, err := GenerateDeviceKey()
	if err != nil {
		t.Fatal(err)
	}

	salt, err := GenerateMasterKeySalt()
	if err != nil {
		t.Fatal(err)
	}

	params := DefaultArgon2Params()
	masterPassword := "correct-horse-battery-staple"

	key1, err := DeriveMasterKey(masterPassword, deviceKey, salt, params)
	if err != nil {
		t.Fatal(err)
	}
	if len(key1) != Argon2KeyLen {
		t.Fatalf("key length %d, want %d", len(key1), Argon2KeyLen)
	}

	// Same inputs should produce same key
	key2, err := DeriveMasterKey(masterPassword, deviceKey, salt, params)
	if err != nil {
		t.Fatal(err)
	}
	if string(key1) != string(key2) {
		t.Fatal("deterministic derivation failed")
	}

	// Different password should produce different key
	key3, err := DeriveMasterKey("different-password", deviceKey, salt, params)
	if err != nil {
		t.Fatal(err)
	}
	if string(key1) == string(key3) {
		t.Fatal("different passwords should produce different keys")
	}

	// Different device key should produce different key
	deviceKey2, err := GenerateDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	key4, err := DeriveMasterKey(masterPassword, deviceKey2, salt, params)
	if err != nil {
		t.Fatal(err)
	}
	if string(key1) == string(key4) {
		t.Fatal("different device keys should produce different keys")
	}

	// Different salt should produce different key
	salt2, err := GenerateMasterKeySalt()
	if err != nil {
		t.Fatal(err)
	}
	key5, err := DeriveMasterKey(masterPassword, deviceKey, salt2, params)
	if err != nil {
		t.Fatal(err)
	}
	if string(key1) == string(key5) {
		t.Fatal("different salts should produce different keys")
	}
}

func TestDeriveRecoveryMasterKey(t *testing.T) {
	deviceKey, err := GenerateDeviceKey()
	if err != nil {
		t.Fatal(err)
	}

	recoveryKey, err := GenerateRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}

	params := DefaultArgon2Params()

	key1, err := DeriveRecoveryMasterKey(recoveryKey, deviceKey, params)
	if err != nil {
		t.Fatal(err)
	}
	if len(key1) != Argon2KeyLen {
		t.Fatalf("key length %d, want %d", len(key1), Argon2KeyLen)
	}

	// Same inputs should produce same key
	key2, err := DeriveRecoveryMasterKey(recoveryKey, deviceKey, params)
	if err != nil {
		t.Fatal(err)
	}
	if string(key1) != string(key2) {
		t.Fatal("deterministic derivation failed")
	}

	// Different recovery key should produce different key
	recoveryKey2, err := GenerateRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	key3, err := DeriveRecoveryMasterKey(recoveryKey2, deviceKey, params)
	if err != nil {
		t.Fatal(err)
	}
	if string(key1) == string(key3) {
		t.Fatal("different recovery keys should produce different keys")
	}
}

func TestEncryptDecrypt(t *testing.T) {
	key, err := GenerateRandomBytes(XChaChaKeySize)
	if err != nil {
		t.Fatal(err)
	}

	nonce, err := GenerateRandomBytes(XChaChaNonceSize)
	if err != nil {
		t.Fatal(err)
	}

	plaintext := []byte("test plaintext data")
	ciphertext, err := Encrypt(key, nonce, plaintext)
	if err != nil {
		t.Fatal(err)
	}

	decrypted, err := Decrypt(key, nonce, ciphertext)
	if err != nil {
		t.Fatal(err)
	}

	if string(decrypted) != string(plaintext) {
		t.Fatal("decrypt failed: plaintext mismatch")
	}
}

func TestEncryptDecrypt_WrongKey(t *testing.T) {
	key1, err := GenerateRandomBytes(XChaChaKeySize)
	if err != nil {
		t.Fatal(err)
	}
	key2, err := GenerateRandomBytes(XChaChaKeySize)
	if err != nil {
		t.Fatal(err)
	}

	nonce, err := GenerateRandomBytes(XChaChaNonceSize)
	if err != nil {
		t.Fatal(err)
	}

	plaintext := []byte("test")
	ciphertext, err := Encrypt(key1, nonce, plaintext)
	if err != nil {
		t.Fatal(err)
	}

	_, err = Decrypt(key2, nonce, ciphertext)
	if err == nil {
		t.Fatal("decrypt with wrong key should fail")
	}
}

func TestEncryptDecrypt_WrongNonce(t *testing.T) {
	key, err := GenerateRandomBytes(XChaChaKeySize)
	if err != nil {
		t.Fatal(err)
	}

	nonce1, err := GenerateRandomBytes(XChaChaNonceSize)
	if err != nil {
		t.Fatal(err)
	}
	nonce2, err := GenerateRandomBytes(XChaChaNonceSize)
	if err != nil {
		t.Fatal(err)
	}

	plaintext := []byte("test")
	ciphertext, err := Encrypt(key, nonce1, plaintext)
	if err != nil {
		t.Fatal(err)
	}

	_, err = Decrypt(key, nonce2, ciphertext)
	if err == nil {
		t.Fatal("decrypt with wrong nonce should fail")
	}
}

func TestWrapUnwrapKey(t *testing.T) {
	wrappingKey, err := GenerateRandomBytes(XChaChaKeySize)
	if err != nil {
		t.Fatal(err)
	}

	keyToWrap, err := GenerateRandomBytes(XChaChaKeySize)
	if err != nil {
		t.Fatal(err)
	}

	wrapped, err := WrapKey(wrappingKey, keyToWrap)
	if err != nil {
		t.Fatal(err)
	}

	unwrapped, err := UnwrapKey(wrappingKey, wrapped)
	if err != nil {
		t.Fatal(err)
	}

	if string(unwrapped) != string(keyToWrap) {
		t.Fatal("unwrap failed: key mismatch")
	}
}

func TestWrapUnwrapKey_WrongWrappingKey(t *testing.T) {
	wrappingKey1, err := GenerateRandomBytes(XChaChaKeySize)
	if err != nil {
		t.Fatal(err)
	}
	wrappingKey2, err := GenerateRandomBytes(XChaChaKeySize)
	if err != nil {
		t.Fatal(err)
	}

	keyToWrap, err := GenerateRandomBytes(XChaChaKeySize)
	if err != nil {
		t.Fatal(err)
	}

	wrapped, err := WrapKey(wrappingKey1, keyToWrap)
	if err != nil {
		t.Fatal(err)
	}

	_, err = UnwrapKey(wrappingKey2, wrapped)
	if err == nil {
		t.Fatal("unwrap with wrong wrapping key should fail")
	}
}

func TestEncryptDecryptItem(t *testing.T) {
	vek, err := GenerateRandomBytes(XChaChaKeySize)
	if err != nil {
		t.Fatal(err)
	}

	item := ItemData{
		Username: "user@example.com",
		Password: "secret-password",
		URL:      "https://example.com",
		Notes:    "Test note",
	}

	ciphertext, nonce, wrappedKey, err := EncryptItem(vek, item)
	if err != nil {
		t.Fatal(err)
	}

	decrypted, err := DecryptItem(vek, ciphertext, nonce, wrappedKey)
	if err != nil {
		t.Fatal(err)
	}

	if decrypted.Username != item.Username {
		t.Fatalf("username mismatch: got %q want %q", decrypted.Username, item.Username)
	}
	if decrypted.Password != item.Password {
		t.Fatalf("password mismatch: got %q want %q", decrypted.Password, item.Password)
	}
	if decrypted.URL != item.URL {
		t.Fatalf("url mismatch: got %q want %q", decrypted.URL, item.URL)
	}
	if decrypted.Notes != item.Notes {
		t.Fatalf("notes mismatch: got %q want %q", decrypted.Notes, item.Notes)
	}
}

func TestEncryptDecryptItem_WithCard(t *testing.T) {
	vek, err := GenerateRandomBytes(XChaChaKeySize)
	if err != nil {
		t.Fatal(err)
	}

	item := ItemData{
		Notes: "Credit Card",
		Card: &CardData{
			Number: "4111 1111 1111 1111",
			Expiry: "12/25",
			CVV:    "123",
			Name:   "John Doe",
		},
	}

	ciphertext, nonce, wrappedKey, err := EncryptItem(vek, item)
	if err != nil {
		t.Fatal(err)
	}

	decrypted, err := DecryptItem(vek, ciphertext, nonce, wrappedKey)
	if err != nil {
		t.Fatal(err)
	}

	if decrypted.Card == nil {
		t.Fatal("card data missing after decrypt")
	}
	if decrypted.Card.Number != item.Card.Number {
		t.Fatalf("card number mismatch")
	}
}

func TestEncryptDecryptItem_WithIdentity(t *testing.T) {
	vek, err := GenerateRandomBytes(XChaChaKeySize)
	if err != nil {
		t.Fatal(err)
	}

	item := ItemData{
		Notes: "Identity",
		Identity: &IdentityData{
			Name:    "John Doe",
			Email:   "john@example.com",
			Phone:   "+1 555 123 4567",
			Address: "123 Main St, City, State",
		},
	}

	ciphertext, nonce, wrappedKey, err := EncryptItem(vek, item)
	if err != nil {
		t.Fatal(err)
	}

	decrypted, err := DecryptItem(vek, ciphertext, nonce, wrappedKey)
	if err != nil {
		t.Fatal(err)
	}

	if decrypted.Identity == nil {
		t.Fatal("identity data missing after decrypt")
	}
	if decrypted.Identity.Name != item.Identity.Name {
		t.Fatalf("identity name mismatch")
	}
}

func TestEncryptDecryptItem_WithTOTP(t *testing.T) {
	vek, err := GenerateRandomBytes(XChaChaKeySize)
	if err != nil {
		t.Fatal(err)
	}

	item := ItemData{
		Notes:      "GitHub",
		Username:   "user",
		TOTPSecret: "JBSWY3DPEHPK3PXP",
	}

	ciphertext, nonce, wrappedKey, err := EncryptItem(vek, item)
	if err != nil {
		t.Fatal(err)
	}

	decrypted, err := DecryptItem(vek, ciphertext, nonce, wrappedKey)
	if err != nil {
		t.Fatal(err)
	}

	if decrypted.TOTPSecret != item.TOTPSecret {
		t.Fatalf("totp secret mismatch")
	}
}

func TestGenerateFunctions(t *testing.T) {
	deviceKey, err := GenerateDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(deviceKey) != DeviceKeySize {
		t.Fatalf("device key length %d, want %d", len(deviceKey), DeviceKeySize)
	}

	recoveryKey, err := GenerateRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(recoveryKey) != RecoveryKeySize {
		t.Fatalf("recovery key length %d, want %d", len(recoveryKey), RecoveryKeySize)
	}

	salt, err := GenerateMasterKeySalt()
	if err != nil {
		t.Fatal(err)
	}
	if len(salt) != MasterKeySaltSize {
		t.Fatalf("salt length %d, want %d", len(salt), MasterKeySaltSize)
	}

	if string(deviceKey) == string(recoveryKey) {
		t.Fatal("device key and recovery key should be different")
	}
}

var testVectors = struct {
	MasterPassword   string
	DeviceKeyB64     string
	SaltB64          string
	RecoveryKeyB64   string
	VEKB64           string
	ItemKeyB64       string
	Plaintext        []byte
	ItemDataUsername string
	ItemDataPassword string
	ItemDataURL      string
	ItemDataNotes    string
	CardNumber       string
	CardExpiry       string
	CardCVV          string
	CardName         string
	IdentityName     string
	IdentityEmail    string
	IdentityPhone    string
	IdentityAddress  string
	TOTPSecret       string
}{
	MasterPassword:   "correct-horse-battery-staple",
	DeviceKeyB64:     "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
	SaltB64:          "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
	RecoveryKeyB64:   "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
	VEKB64:           "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
	ItemKeyB64:       "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
	Plaintext:        []byte("test plaintext data"),
	ItemDataUsername: "user@example.com",
	ItemDataPassword: "secret-password",
	ItemDataURL:      "https://example.com",
	ItemDataNotes:    "Test note",
	CardNumber:       "4111 1111 1111 1111",
	CardExpiry:       "12/25",
	CardCVV:          "123",
	CardName:         "John Doe",
	IdentityName:     "John Doe",
	IdentityEmail:    "john@example.com",
	IdentityPhone:    "+1 555 123 4567",
	IdentityAddress:  "123 Main St, City, State",
	TOTPSecret:       "JBSWY3DPEHPK3PXP",
}

func TestSharedVectors_DeriveMasterKey(t *testing.T) {
	deviceKey, err := decodeBase64(testVectors.DeviceKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	salt, err := decodeBase64(testVectors.SaltB64)
	if err != nil {
		t.Fatal(err)
	}

	params := DefaultArgon2Params()
	masterKey, err := DeriveMasterKey(testVectors.MasterPassword, deviceKey, salt, params)
	if err != nil {
		t.Fatal(err)
	}
	if len(masterKey) != Argon2KeyLen {
		t.Fatalf("master key length %d, want %d", len(masterKey), Argon2KeyLen)
	}

	masterKey2, err := DeriveMasterKey(testVectors.MasterPassword, deviceKey, salt, params)
	if err != nil {
		t.Fatal(err)
	}
	if !bytesEqual(masterKey, masterKey2) {
		t.Fatal("deterministic derivation failed")
	}
}

func TestSharedVectors_DeriveRecoveryMasterKey(t *testing.T) {
	deviceKey, err := decodeBase64(testVectors.DeviceKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	recoveryKey, err := decodeBase64(testVectors.RecoveryKeyB64)
	if err != nil {
		t.Fatal(err)
	}

	params := DefaultArgon2Params()
	masterKey, err := DeriveRecoveryMasterKey(recoveryKey, deviceKey, params)
	if err != nil {
		t.Fatal(err)
	}
	if len(masterKey) != Argon2KeyLen {
		t.Fatalf("recovery master key length %d, want %d", len(masterKey), Argon2KeyLen)
	}

	masterKey2, err := DeriveRecoveryMasterKey(recoveryKey, deviceKey, params)
	if err != nil {
		t.Fatal(err)
	}
	if !bytesEqual(masterKey, masterKey2) {
		t.Fatal("deterministic derivation failed")
	}
}

func TestSharedVectors_EncryptDecrypt(t *testing.T) {
	key, err := decodeBase64(testVectors.VEKB64)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := decodeBase64("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB") // 24 bytes
	if err != nil {
		t.Fatal(err)
	}

	ciphertext, err := Encrypt(key, nonce, testVectors.Plaintext)
	if err != nil {
		t.Fatal(err)
	}

	decrypted, err := Decrypt(key, nonce, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytesEqual(decrypted, testVectors.Plaintext) {
		t.Fatal("decrypt failed: plaintext mismatch")
	}
}

func TestSharedVectors_WrapUnwrapKey(t *testing.T) {
	wrappingKey, err := decodeBase64(testVectors.VEKB64)
	if err != nil {
		t.Fatal(err)
	}
	keyToWrap, err := decodeBase64(testVectors.ItemKeyB64)
	if err != nil {
		t.Fatal(err)
	}

	wrapped, err := WrapKey(wrappingKey, keyToWrap)
	if err != nil {
		t.Fatal(err)
	}

	unwrapped, err := UnwrapKey(wrappingKey, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if !bytesEqual(unwrapped, keyToWrap) {
		t.Fatal("unwrap failed: key mismatch")
	}
}

func TestSharedVectors_EncryptDecryptItem(t *testing.T) {
	vek, err := decodeBase64(testVectors.VEKB64)
	if err != nil {
		t.Fatal(err)
	}

	item := ItemData{
		Username: testVectors.ItemDataUsername,
		Password: testVectors.ItemDataPassword,
		URL:      testVectors.ItemDataURL,
		Notes:    testVectors.ItemDataNotes,
	}

	ciphertext, nonce, wrappedKey, err := EncryptItem(vek, item)
	if err != nil {
		t.Fatal(err)
	}

	decrypted, err := DecryptItem(vek, ciphertext, nonce, wrappedKey)
	if err != nil {
		t.Fatal(err)
	}
	if decrypted.Username != item.Username {
		t.Fatalf("username mismatch: got %q want %q", decrypted.Username, item.Username)
	}
	if decrypted.Password != item.Password {
		t.Fatalf("password mismatch: got %q want %q", decrypted.Password, item.Password)
	}
	if decrypted.URL != item.URL {
		t.Fatalf("url mismatch: got %q want %q", decrypted.URL, item.URL)
	}
	if decrypted.Notes != item.Notes {
		t.Fatalf("notes mismatch: got %q want %q", decrypted.Notes, item.Notes)
	}
}

func TestSharedVectors_EncryptDecryptItem_WithCard(t *testing.T) {
	vek, err := decodeBase64(testVectors.VEKB64)
	if err != nil {
		t.Fatal(err)
	}

	item := ItemData{
		Notes: "Credit Card",
		Card: &CardData{
			Number: testVectors.CardNumber,
			Expiry: testVectors.CardExpiry,
			CVV:    testVectors.CardCVV,
			Name:   testVectors.CardName,
		},
	}

	ciphertext, nonce, wrappedKey, err := EncryptItem(vek, item)
	if err != nil {
		t.Fatal(err)
	}

	decrypted, err := DecryptItem(vek, ciphertext, nonce, wrappedKey)
	if err != nil {
		t.Fatal(err)
	}
	if decrypted.Card == nil {
		t.Fatal("card data missing after decrypt")
	}
	if decrypted.Card.Number != item.Card.Number {
		t.Fatalf("card number mismatch")
	}
	if decrypted.Card.Expiry != item.Card.Expiry {
		t.Fatalf("card expiry mismatch")
	}
	if decrypted.Card.CVV != item.Card.CVV {
		t.Fatalf("card cvv mismatch")
	}
	if decrypted.Card.Name != item.Card.Name {
		t.Fatalf("card name mismatch")
	}
}

func TestSharedVectors_EncryptDecryptItem_WithIdentity(t *testing.T) {
	vek, err := decodeBase64(testVectors.VEKB64)
	if err != nil {
		t.Fatal(err)
	}

	item := ItemData{
		Notes: "Identity",
		Identity: &IdentityData{
			Name:    testVectors.IdentityName,
			Email:   testVectors.IdentityEmail,
			Phone:   testVectors.IdentityPhone,
			Address: testVectors.IdentityAddress,
		},
	}

	ciphertext, nonce, wrappedKey, err := EncryptItem(vek, item)
	if err != nil {
		t.Fatal(err)
	}

	decrypted, err := DecryptItem(vek, ciphertext, nonce, wrappedKey)
	if err != nil {
		t.Fatal(err)
	}
	if decrypted.Identity == nil {
		t.Fatal("identity data missing after decrypt")
	}
	if decrypted.Identity.Name != item.Identity.Name {
		t.Fatalf("identity name mismatch")
	}
	if decrypted.Identity.Email != item.Identity.Email {
		t.Fatalf("identity email mismatch")
	}
	if decrypted.Identity.Phone != item.Identity.Phone {
		t.Fatalf("identity phone mismatch")
	}
	if decrypted.Identity.Address != item.Identity.Address {
		t.Fatalf("identity address mismatch")
	}
}

func TestSharedVectors_EncryptDecryptItem_WithTOTP(t *testing.T) {
	vek, err := decodeBase64(testVectors.VEKB64)
	if err != nil {
		t.Fatal(err)
	}

	item := ItemData{
		Notes:      "GitHub",
		Username:   "user",
		TOTPSecret: testVectors.TOTPSecret,
	}

	ciphertext, nonce, wrappedKey, err := EncryptItem(vek, item)
	if err != nil {
		t.Fatal(err)
	}

	decrypted, err := DecryptItem(vek, ciphertext, nonce, wrappedKey)
	if err != nil {
		t.Fatal(err)
	}
	if decrypted.TOTPSecret != item.TOTPSecret {
		t.Fatalf("totp secret mismatch")
	}
}

func decodeBase64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
