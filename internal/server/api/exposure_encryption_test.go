// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"testing"

	"github.com/ruru-security/ruru/internal/server/masterkey"
)

func testExposureKeyV1(t *testing.T) (*masterkey.Key, func(tenantID, clientID, provider string, plain []byte) ([]byte, error), func(tenantID, clientID, provider string, sealed []byte) ([]byte, error)) {
	mk, err := masterkey.Generate()
	if err != nil {
		t.Fatalf("masterkey.Generate: %v", err)
	}
	subkeyBytes := mk.DeriveSubkey("exposure_api_keys")
	subkey, err := masterkey.FromBytes(subkeyBytes)
	if err != nil {
		t.Fatalf("masterkey.FromBytes: %v", err)
	}
	seal := func(tenantID, clientID, provider string, plain []byte) ([]byte, error) {
		return SealExposureV1(subkey, tenantID, clientID, provider, plain)
	}
	open := func(tenantID, clientID, provider string, sealed []byte) ([]byte, error) {
		return OpenExposureV1(subkey, tenantID, clientID, provider, sealed)
	}
	return subkey, seal, open
}

func TestExposureKeyAAD(t *testing.T) {
	// Test with client ID (client-scoped connector)
	aad := ExposureKeyAAD("tenant1", "client1", "hibp")
	expected := []byte("ruru-exposure-v1|tenant1|client1|hibp")
	if string(aad) != string(expected) {
		t.Errorf("ExposureKeyAAD with client = %q, want %q", aad, expected)
	}

	// Test with empty client ID (MSP's own tenant)
	aad = ExposureKeyAAD("tenant1", "", "hibp")
	expected = []byte("ruru-exposure-v1|tenant1||hibp")
	if string(aad) != string(expected) {
		t.Errorf("ExposureKeyAAD without client = %q, want %q", aad, expected)
	}
}

func TestExposureEncryptionRoundTripV1(t *testing.T) {
	_, seal, open := testExposureKeyV1(t)

	tenantID := "tenant-123"
	clientID := "client-456"
	provider := "hibp"
	apiKey := "test-key-not-real-0000"

	encrypted, err := seal(tenantID, clientID, provider, []byte(apiKey))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	// Verify version prefix
	if len(encrypted) < 4 || string(encrypted[:4]) != "v1||" {
		t.Errorf("encrypted missing v1|| prefix: %x", encrypted[:min(8, len(encrypted))])
	}

	decrypted, err := open(tenantID, clientID, provider, encrypted)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if string(decrypted) != apiKey {
		t.Errorf("decrypted = %q, want %q", decrypted, apiKey)
	}
}

func TestExposureEncryptionRoundTripV1EmptyClientID(t *testing.T) {
	_, seal, open := testExposureKeyV1(t)

	tenantID := "tenant-123"
	clientID := "" // MSP's own tenant
	provider := "hibp"
	apiKey := "test-key-not-real-0000"

	encrypted, err := seal(tenantID, clientID, provider, []byte(apiKey))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	decrypted, err := open(tenantID, clientID, provider, encrypted)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if string(decrypted) != apiKey {
		t.Errorf("decrypted = %q, want %q", decrypted, apiKey)
	}
}

func TestExposureEncryptionWrongTenantFails(t *testing.T) {
	_, seal, open := testExposureKeyV1(t)

	tenantID := "tenant-123"
	wrongTenant := "tenant-456"
	clientID := "client-123"
	provider := "hibp"
	apiKey := "test-key-not-real-0000"

	encrypted, err := seal(tenantID, clientID, provider, []byte(apiKey))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	_, err = open(wrongTenant, clientID, provider, encrypted)
	if err == nil {
		t.Error("Open with wrong tenant should fail")
	}
}

func TestExposureEncryptionWrongClientFails(t *testing.T) {
	_, seal, open := testExposureKeyV1(t)

	tenantID := "tenant-123"
	clientID := "client-123"
	wrongClient := "client-456"
	provider := "hibp"
	apiKey := "test-key-not-real-0000"

	encrypted, err := seal(tenantID, clientID, provider, []byte(apiKey))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	_, err = open(tenantID, wrongClient, provider, encrypted)
	if err == nil {
		t.Error("Open with wrong client should fail")
	}
}

func TestExposureEncryptionWrongProviderFails(t *testing.T) {
	_, seal, open := testExposureKeyV1(t)

	tenantID := "tenant-123"
	clientID := "client-123"
	provider := "hibp"
	wrongProvider := "hudsonrock"
	apiKey := "test-key-not-real-0000"

	encrypted, err := seal(tenantID, clientID, provider, []byte(apiKey))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	_, err = open(tenantID, clientID, wrongProvider, encrypted)
	if err == nil {
		t.Error("Open with wrong provider should fail")
	}
}

func TestExposureEncryptionTamperedCiphertextFails(t *testing.T) {
	_, seal, open := testExposureKeyV1(t)

	tenantID := "tenant-123"
	clientID := "client-123"
	provider := "hibp"
	apiKey := "test-key-not-real-0000"

	encrypted, err := seal(tenantID, clientID, provider, []byte(apiKey))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	// Tamper with the ciphertext (flip a bit after the version prefix)
	if len(encrypted) > 24 {
		encrypted[24] ^= 0x01
	}

	_, err = open(tenantID, clientID, provider, encrypted)
	if err == nil {
		t.Error("Open with tampered ciphertext should fail")
	}
}

func TestExposureEncryptionUnknownVersionRejected(t *testing.T) {
	_, _, open := testExposureKeyV1(t)

	tenantID := "tenant-123"
	clientID := "client-123"
	provider := "hibp"
	// Fake ciphertext with unknown version prefix
	unknownVersion := []byte("v2||fake_ciphertext")

	_, err := open(tenantID, clientID, provider, unknownVersion)
	if err == nil {
		t.Error("Open with unknown version should fail")
	}
}

func TestExposureEncryptionMissingVersionRejected(t *testing.T) {
	_, _, open := testExposureKeyV1(t)

	tenantID := "tenant-123"
	clientID := "client-123"
	provider := "hibp"
	// Ciphertext without version prefix (legacy format)
	legacyFormat := []byte("no_version_prefix_here")

	_, err := open(tenantID, clientID, provider, legacyFormat)
	if err == nil {
		t.Error("Open without version prefix should fail")
	}
}

func TestExposureEncryptionLegacyPlaintextRejected(t *testing.T) {
	_, _, open := testExposureKeyV1(t)

	tenantID := "tenant-123"
	clientID := "client-123"
	provider := "hibp"
	// Legacy format: plaintext key (what the old placeholder stored)
	legacyPlaintext := []byte("plaintext_api_key_12345")

	_, err := open(tenantID, clientID, provider, legacyPlaintext)
	if err == nil {
		t.Error("Open with legacy plaintext should fail")
	}
}

func TestExposureEncryptionDifferentKeysDifferentCiphertext(t *testing.T) {
	_, seal, open := testExposureKeyV1(t)

	tenantID := "tenant-123"
	clientID := "client-123"
	provider := "hibp"
	apiKey1 := "key_one"
	apiKey2 := "key_two"

	encrypted1, err := seal(tenantID, clientID, provider, []byte(apiKey1))
	if err != nil {
		t.Fatalf("Seal1: %v", err)
	}
	encrypted2, err := seal(tenantID, clientID, provider, []byte(apiKey2))
	if err != nil {
		t.Fatalf("Seal2: %v", err)
	}

	// Same inputs should produce different ciphertexts (random nonce)
	if string(encrypted1) == string(encrypted2) {
		t.Error("Encryption should be non-deterministic (different nonces)")
	}

	// But both should decrypt correctly
	decrypted1, err := open(tenantID, clientID, provider, encrypted1)
	if err != nil {
		t.Fatalf("Open1: %v", err)
	}
	decrypted2, err := open(tenantID, clientID, provider, encrypted2)
	if err != nil {
		t.Fatalf("Open2: %v", err)
	}

	if string(decrypted1) != apiKey1 {
		t.Errorf("decrypted1 = %q, want %q", decrypted1, apiKey1)
	}
	if string(decrypted2) != apiKey2 {
		t.Errorf("decrypted2 = %q, want %q", decrypted2, apiKey2)
	}
}

func TestExposureEncryptionEmptyKey(t *testing.T) {
	_, seal, open := testExposureKeyV1(t)

	tenantID := "tenant-123"
	clientID := "client-123"
	provider := "hibp"
	apiKey := ""

	encrypted, err := seal(tenantID, clientID, provider, []byte(apiKey))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	decrypted, err := open(tenantID, clientID, provider, encrypted)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if string(decrypted) != apiKey {
		t.Errorf("decrypted = %q, want %q", decrypted, apiKey)
	}
}

func TestExposureEncryptionLongKey(t *testing.T) {
	_, seal, open := testExposureKeyV1(t)

	tenantID := "tenant-123"
	clientID := "client-123"
	provider := "hudsonrock"
	// Hudson Rock keys can be longer
	apiKey := "hr_" + string(make([]byte, 200)) // 203 chars

	encrypted, err := seal(tenantID, clientID, provider, []byte(apiKey))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	decrypted, err := open(tenantID, clientID, provider, encrypted)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if string(decrypted) != apiKey {
		t.Errorf("decrypted length = %d, want %d", len(decrypted), len(apiKey))
	}
}

func TestExposureEncryptionSubkeyIsolation(t *testing.T) {
	// Test that different subkeys produce different ciphertexts and can't decrypt each other
	mk1, err := masterkey.Generate()
	if err != nil {
		t.Fatalf("masterkey.Generate 1: %v", err)
	}
	subkeyBytes1 := mk1.DeriveSubkey("exposure_api_keys")
	subkey1, err := masterkey.FromBytes(subkeyBytes1)
	if err != nil {
		t.Fatalf("masterkey.FromBytes 1: %v", err)
	}

	mk2, err := masterkey.Generate()
	if err != nil {
		t.Fatalf("masterkey.Generate 2: %v", err)
	}
	subkeyBytes2 := mk2.DeriveSubkey("exposure_api_keys")
	subkey2, err := masterkey.FromBytes(subkeyBytes2)
	if err != nil {
		t.Fatalf("masterkey.FromBytes 2: %v", err)
	}

	tenantID := "tenant-123"
	clientID := "client-123"
	provider := "hibp"
	apiKey := "test-key-not-real-0000"

	encrypted1, err := SealExposureV1(subkey1, tenantID, clientID, provider, []byte(apiKey))
	if err != nil {
		t.Fatalf("Seal1: %v", err)
	}

	// subkey2 should not be able to decrypt subkey1's ciphertext
	_, err = OpenExposureV1(subkey2, tenantID, clientID, provider, encrypted1)
	if err == nil {
		t.Error("Open with different master key's subkey should fail")
	}

	// subkey1 should decrypt correctly
	decrypted, err := OpenExposureV1(subkey1, tenantID, clientID, provider, encrypted1)
	if err != nil {
		t.Fatalf("Open with correct subkey: %v", err)
	}
	if string(decrypted) != apiKey {
		t.Errorf("decrypted = %q, want %q", decrypted, apiKey)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
