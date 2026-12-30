// SPDX-License-Identifier: AGPL-3.0-only
package passwordvault

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// CrossLangVaultVector is the shared JSON fixture format exchanged between
// Go internal/passwordvault and TypeScript console/src/lib/vault/crypto.ts.
type CrossLangVaultVector struct {
	Producer       string `json:"producer"`
	MasterPassword string `json:"master_password"`
	RecoveryKey    string `json:"recovery_code_formatted"`
	DeviceKeyID    string `json:"device_key_id"`
	Argon2Params   struct {
		Algorithm   string `json:"algorithm"`
		Memory      uint64 `json:"memory"`
		Iterations  uint32 `json:"iterations"`
		Parallelism uint8  `json:"parallelism"`
		SaltLen     uint32 `json:"salt_len"`
		KeyLen      uint32 `json:"key_len"`
	} `json:"argon2_params"`
	MasterKeySaltB64      string `json:"master_salt_b64"`
	RecoverySaltB64       string `json:"recovery_salt"`
	VEKNonceB64           string `json:"vek_nonce"`
	WrappedVEKB64         string `json:"wrapped_vek"`
	RecoveryWrappedVEKB64 string `json:"recovery_wrapped_vek"`
	ExpectedVEKB64        string `json:"expected_vek_b64"`
	TenantID              string `json:"tenant_id"`
	ClientID              string `json:"client_id"`
	ItemID                string `json:"item_id"`
	CiphertextB64         string `json:"ciphertext"`
	NonceB64              string `json:"nonce"`
	WrappedKeyB64         string `json:"wrapped_iek_b64"`
	ExpectedPlaintextJSON string `json:"expected_plaintext_json"`
}

func formatRecoveryKeyForVector(raw []byte) string {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	var parts []string
	for i := 0; i < len(enc); i += 4 {
		end := i + 4
		if end > len(enc) {
			end = len(enc)
		}
		parts = append(parts, enc[i:end])
	}
	return strings.Join(parts, "-")
}

// TestGenerateGoToTSInteropVector builds a deterministic Go-produced vault vector
// and verifies Go decrypts it cleanly. When RURU_WRITE_GO_VECTOR=1 is set, it writes
// the fixture to testdata/go_to_ts_vector.json.
func TestGenerateGoToTSInteropVector(t *testing.T) {
	params := DefaultArgon2Params()
	masterPw := "correct-horse-battery-staple-2026"
	deviceKeyID := "interop-device-001"
	salt := bytes.Repeat([]byte{0x1a}, MasterKeySaltSize)
	recoverySalt := bytes.Repeat([]byte{0x2b}, RecoverySaltSize)
	recoveryKey := bytes.Repeat([]byte{0x3c}, RecoveryKeySize)
	vek := bytes.Repeat([]byte{0x4d}, XChaChaKeySize)

	mk, err := DeriveMasterKeyV2(masterPw, salt, params)
	if err != nil {
		t.Fatalf("DeriveMasterKeyV2: %v", err)
	}
	rmk, err := DeriveRecoveryMasterKeyV2(recoveryKey, recoverySalt, params)
	if err != nil {
		t.Fatalf("DeriveRecoveryMasterKeyV2: %v", err)
	}
	vekWrapKey, err := DeriveVEKWrapKey(mk, "personal", deviceKeyID)
	if err != nil {
		t.Fatalf("DeriveVEKWrapKey: %v", err)
	}
	recWrapKey, err := DeriveVEKWrapKey(rmk, "personal", deviceKeyID)
	if err != nil {
		t.Fatalf("DeriveVEKWrapKey recovery: %v", err)
	}

	vekAAD := BuildVEKWrapAAD(deviceKeyID)
	wrappedVEK, err := WrapKeyAAD(vekWrapKey, vek, vekAAD)
	if err != nil {
		t.Fatalf("WrapKeyAAD VEK: %v", err)
	}
	recoveryWrappedVEK, err := WrapKeyAAD(recWrapKey, vek, vekAAD)
	if err != nil {
		t.Fatalf("WrapKeyAAD recovery VEK: %v", err)
	}

	tenantID := "11111111-1111-4111-8111-111111111111"
	clientID := ""
	itemID := "22222222-2222-4222-8222-222222222222"
	plaintext := `{"name":"Go Created Login","folder":"Engineering","favourite":true,"username":"sam@ruru.nz","password":"GoSidePassword#2026!","url":"https://console.ruru.nz","notes":"Cross-language interop vector"}`

	ct, nonce, wrappedKey, err := EncryptItemAAD(vek, tenantID, clientID, itemID, []byte(plaintext))
	if err != nil {
		t.Fatalf("EncryptItemAAD: %v", err)
	}

	vec := CrossLangVaultVector{
		Producer:              "go-passwordvault",
		MasterPassword:        masterPw,
		RecoveryKey:           formatRecoveryKeyForVector(recoveryKey),
		DeviceKeyID:           deviceKeyID,
		MasterKeySaltB64:      base64.StdEncoding.EncodeToString(salt),
		RecoverySaltB64:       base64.StdEncoding.EncodeToString(recoverySalt),
		VEKNonceB64:           base64.StdEncoding.EncodeToString(wrappedVEK[:XChaChaNonceSize]),
		WrappedVEKB64:         base64.StdEncoding.EncodeToString(wrappedVEK),
		RecoveryWrappedVEKB64: base64.StdEncoding.EncodeToString(recoveryWrappedVEK),
		ExpectedVEKB64:        base64.StdEncoding.EncodeToString(vek),
		TenantID:              tenantID,
		ClientID:              clientID,
		ItemID:                itemID,
		CiphertextB64:         base64.StdEncoding.EncodeToString(ct),
		NonceB64:              base64.StdEncoding.EncodeToString(nonce),
		WrappedKeyB64:         base64.StdEncoding.EncodeToString(wrappedKey),
		ExpectedPlaintextJSON: plaintext,
	}
	vec.Argon2Params.Algorithm = "argon2id"
	vec.Argon2Params.Memory = uint64(params.Memory) * 1024
	vec.Argon2Params.Iterations = params.Time
	vec.Argon2Params.Parallelism = params.Threads
	vec.Argon2Params.SaltLen = MasterKeySaltSize
	vec.Argon2Params.KeyLen = params.KeyLen

	if os.Getenv("RURU_WRITE_GO_VECTOR") == "1" {
		raw, err := json.MarshalIndent(vec, "", "  ")
		if err != nil {
			t.Fatalf("marshal vector: %v", err)
		}
		if err := os.WriteFile(filepath.Join("testdata", "go_to_ts_vector.json"), raw, 0o600); err != nil {
			t.Fatalf("write go_to_ts_vector.json: %v", err)
		}
	}

	// Self-verify Go decrypts its own vector.
	gotPT, err := DecryptItemAAD(vek, tenantID, clientID, itemID, ct, nonce, wrappedKey)
	if err != nil {
		t.Fatalf("DecryptItemAAD self-check: %v", err)
	}
	if string(gotPT) != plaintext {
		t.Fatalf("plaintext mismatch: got %q, want %q", string(gotPT), plaintext)
	}
}

// TestInteropDecryptTSProducedVector verifies Go internal/passwordvault decrypts
// a vault header and item produced by TypeScript (@noble/hashes + @noble/ciphers),
// and rejects wrong password, tampered ciphertext, and wrong AAD.
func TestInteropDecryptTSProducedVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "ts_to_go_vector.json"))
	if err != nil {
		t.Fatalf("read ts_to_go_vector.json: %v", err)
	}
	var vec CrossLangVaultVector
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatalf("unmarshal ts_to_go_vector.json: %v", err)
	}
	if vec.Argon2Params.Algorithm != "argon2id" {
		t.Fatalf("expected algorithm argon2id, got %q", vec.Argon2Params.Algorithm)
	}
	memKiB := vec.Argon2Params.Memory
	if memKiB >= 1024*1024 {
		memKiB /= 1024
	}
	params := Argon2Params{
		Time:    vec.Argon2Params.Iterations,
		Memory:  uint32(memKiB),
		Threads: vec.Argon2Params.Parallelism,
		KeyLen:  vec.Argon2Params.KeyLen,
	}

	salt := decodeB64(t, vec.MasterKeySaltB64)
	wrappedVEK := decodeB64(t, vec.WrappedVEKB64)
	expectedVEK := decodeB64(t, vec.ExpectedVEKB64)

	// 1. Correct master password unwraps VEK.
	mk, err := DeriveMasterKeyV2(vec.MasterPassword, salt, params)
	if err != nil {
		t.Fatalf("DeriveMasterKeyV2: %v", err)
	}
	vekWrapKey, err := DeriveVEKWrapKey(mk, "personal", vec.DeviceKeyID)
	if err != nil {
		t.Fatalf("DeriveVEKWrapKey: %v", err)
	}
	vek, err := UnwrapKeyAAD(vekWrapKey, wrappedVEK, BuildVEKWrapAAD(vec.DeviceKeyID))
	if err != nil {
		t.Fatalf("UnwrapKeyAAD VEK from TS vector: %v", err)
	}
	if !bytes.Equal(vek, expectedVEK) {
		t.Fatalf("unwrapped VEK mismatch")
	}

	// 2. Wrong master password fails unwrap.
	wrongMK, err := DeriveMasterKeyV2("wrong-password-for-interop-test", salt, params)
	if err != nil {
		t.Fatalf("DeriveMasterKeyV2 wrong: %v", err)
	}
	wrongWrapKey, err := DeriveVEKWrapKey(wrongMK, "personal", vec.DeviceKeyID)
	if err != nil {
		t.Fatalf("DeriveVEKWrapKey wrong: %v", err)
	}
	if _, err := UnwrapKeyAAD(wrongWrapKey, wrappedVEK, BuildVEKWrapAAD(vec.DeviceKeyID)); err == nil {
		t.Fatal("expected wrong master password to fail VEK unwrap")
	}

	// 3. Recovery key also unwraps identical VEK.
	recSalt := decodeB64(t, vec.RecoverySaltB64)
	recWrapped := decodeB64(t, vec.RecoveryWrappedVEKB64)
	recClean := strings.ReplaceAll(strings.ToUpper(vec.RecoveryKey), "-", "")
	recRaw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(recClean)
	if err != nil {
		t.Fatalf("decode recovery key: %v", err)
	}
	rmk, err := DeriveRecoveryMasterKeyV2(recRaw, recSalt, params)
	if err != nil {
		t.Fatalf("DeriveRecoveryMasterKeyV2: %v", err)
	}
	recWrapKey, err := DeriveVEKWrapKey(rmk, "personal", vec.DeviceKeyID)
	if err != nil {
		t.Fatalf("DeriveVEKWrapKey recovery: %v", err)
	}
	vekFromRec, err := UnwrapKeyAAD(recWrapKey, recWrapped, BuildVEKWrapAAD(vec.DeviceKeyID))
	if err != nil {
		t.Fatalf("UnwrapKeyAAD recovery VEK from TS vector: %v", err)
	}
	if !bytes.Equal(vekFromRec, expectedVEK) {
		t.Fatal("recovery VEK mismatch")
	}

	// 4. Decrypt TS-encrypted item with Go.
	ct := decodeB64(t, vec.CiphertextB64)
	nonce := decodeB64(t, vec.NonceB64)
	wrappedKey := decodeB64(t, vec.WrappedKeyB64)
	gotPT, err := DecryptItemAAD(vek, vec.TenantID, vec.ClientID, vec.ItemID, ct, nonce, wrappedKey)
	if err != nil {
		t.Fatalf("DecryptItemAAD TS item: %v", err)
	}
	if string(gotPT) != vec.ExpectedPlaintextJSON {
		t.Fatalf("TS item plaintext mismatch: got %q, want %q", string(gotPT), vec.ExpectedPlaintextJSON)
	}

	// 5. Tampered ciphertext fails.
	tampered := append([]byte(nil), ct...)
	tampered[0] ^= 0x01
	if _, err := DecryptItemAAD(vek, vec.TenantID, vec.ClientID, vec.ItemID, tampered, nonce, wrappedKey); err == nil {
		t.Fatal("expected tampered ciphertext to fail decryption")
	}

	// 6. Wrong AAD (wrong tenant, client, or item ID) fails.
	if _, err := DecryptItemAAD(vek, "99999999-9999-4999-8999-999999999999", vec.ClientID, vec.ItemID, ct, nonce, wrappedKey); err == nil {
		t.Fatal("expected wrong tenant_id AAD to fail")
	}
	if _, err := DecryptItemAAD(vek, vec.TenantID, "88888888-8888-4888-8888-888888888888", vec.ItemID, ct, nonce, wrappedKey); err == nil {
		t.Fatal("expected wrong client_id AAD to fail")
	}
	if _, err := DecryptItemAAD(vek, vec.TenantID, vec.ClientID, "77777777-7777-4777-8777-777777777777", ct, nonce, wrappedKey); err == nil {
		t.Fatal("expected wrong item_id AAD to fail")
	}
}
