//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/passwordvault"
)

func TestTrayVaultCryptoReusesPasswordVaultAndNeverLeaksSecrets(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	// 1. Validation checks.
	if _, _, _, err := createVaultWithCrypto("personal", "", "short", "short", now); err == nil {
		t.Fatal("expected error for short master password")
	}
	if _, _, _, err := createVaultWithCrypto("personal", "", "correct-horse-battery", "different-passphrase", now); err == nil {
		t.Fatal("expected error for mismatched confirmation")
	}
	if _, _, _, err := createVaultWithCrypto("shared", "", "correct-horse-battery", "correct-horse-battery", now); err == nil {
		t.Fatal("expected error for shared vault without client name")
	}

	// 2. Personal vault creation reuses Argon2id + XChaCha20-Poly1305 from internal/passwordvault.
	const masterPw = "correct-horse-battery-staple"
	rec, recKeyStr, deviceKey, err := createVaultWithCrypto("personal", "", masterPw, masterPw, now)
	if err != nil {
		t.Fatalf("createVaultWithCrypto personal: %v", err)
	}
	defer zeroBytes(deviceKey)

	if rec.VaultType != "personal" || rec.ID == "" {
		t.Fatalf("unexpected personal record: %+v", rec)
	}
	if recKeyStr == "" {
		t.Fatal("expected non-empty once-only recovery key")
	}

	// Serialized record must never contain master password or recovery key.
	rawJSON, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	if strings.Contains(string(rawJSON), masterPw) || strings.Contains(string(rawJSON), recKeyStr) {
		t.Fatal("persisted vault record must never contain master password or recovery key")
	}

	// Verify master key and recovery key both unwrap to the exact same VEK.
	salt, err := base64.StdEncoding.DecodeString(rec.MasterKeySaltB64)
	if err != nil {
		t.Fatalf("decode salt: %v", err)
	}
	wrappedVEK, err := base64.StdEncoding.DecodeString(rec.WrappedVEKB64)
	if err != nil {
		t.Fatalf("decode wrapped VEK: %v", err)
	}
	recoveryWrapped, err := base64.StdEncoding.DecodeString(rec.RecoveryWrappedB64)
	if err != nil {
		t.Fatalf("decode recovery wrapped VEK: %v", err)
	}
	mk, err := passwordvault.DeriveMasterKey(masterPw, deviceKey, salt, rec.Argon2Params)
	if err != nil {
		t.Fatalf("DeriveMasterKey: %v", err)
	}
	vekFromMaster, err := passwordvault.UnwrapKey(mk, wrappedVEK)
	if err != nil {
		t.Fatalf("UnwrapKey with master key: %v", err)
	}
	rawRecKey, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(recKeyStr, "-", ""))
	if err != nil {
		t.Fatalf("decode formatted recovery key: %v", err)
	}
	rmk, err := passwordvault.DeriveRecoveryMasterKey(rawRecKey, deviceKey, rec.Argon2Params)
	if err != nil {
		t.Fatalf("DeriveRecoveryMasterKey: %v", err)
	}
	vekFromRecovery, err := passwordvault.UnwrapKey(rmk, recoveryWrapped)
	if err != nil {
		t.Fatalf("UnwrapKey with recovery key: %v", err)
	}
	if !bytes.Equal(vekFromMaster, vekFromRecovery) {
		t.Fatal("VEK unwrapped via master password and recovery key must match")
	}

	// 3. Shared vault creation persists cleanly in temp dir.
	sharedRec, _, sharedDevKey, err := createVaultWithCrypto("shared", "Acme Ltd", masterPw, masterPw, now)
	if err != nil {
		t.Fatalf("createVaultWithCrypto shared: %v", err)
	}
	zeroBytes(sharedDevKey)
	if sharedRec.VaultType != "shared" || sharedRec.ClientLabel != "Acme Ltd" {
		t.Fatalf("unexpected shared record: %+v", sharedRec)
	}
	dir := t.TempDir()
	if err := saveLocalVaultRecords(dir, []localVaultRecord{rec, sharedRec}); err != nil {
		t.Fatalf("saveLocalVaultRecords: %v", err)
	}
	loaded, err := loadLocalVaultRecords(dir)
	if err != nil || len(loaded) != 2 {
		t.Fatalf("loadLocalVaultRecords = (%d, %v), want 2", len(loaded), err)
	}

	// 4. Plain warning & tab layout checks.
	warn := vaultRecoveryWarning()
	if !strings.Contains(warn, "Without the master password and the recovery key nobody can open the vault, not even an administrator") {
		t.Fatalf("unexpected recovery warning: %q", warn)
	}
	btns := visibleButtonsForTab(tabVault, false)
	if !btns[cmdIDVaultOpenCreate] {
		t.Fatalf("visibleButtonsForTab(tabVault) = %v, want cmdIDVaultOpenCreate", btns)
	}
	scale100 := func(v int32) int32 { return v }
	scale150 := func(v int32) int32 { return (v * 3) / 2 }
	h100 := calculateContentHeight(tabVault, 0, 0, scale100)
	h150 := calculateContentHeight(tabVault, 0, 0, scale150)
	if h100 <= 0 || h150 <= h100 {
		t.Fatalf("tabVault heights invalid: 100%%=%d 150%%=%d", h100, h150)
	}
}
