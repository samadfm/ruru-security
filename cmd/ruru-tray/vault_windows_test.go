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

func TestTrayVaultEndToEndItemsTrashFoldersFavouritesAndOfflineCache(t *testing.T) {
	dir := t.TempDir()
	deviceKey, err := loadOrCreateTrayDeviceKey(dir)
	if err != nil {
		t.Fatalf("loadOrCreateTrayDeviceKey: %v", err)
	}
	defer zeroBytes(deviceKey)

	const masterPw = "correct-horse-battery-staple"
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	rec, _, err := createVaultWithDeviceKey("personal", "", masterPw, masterPw, deviceKey, now)
	if err != nil {
		t.Fatalf("createVaultWithDeviceKey: %v", err)
	}

	if _, err := unlockLocalVault(rec, deviceKey, "wrong-password-123"); err == nil {
		t.Fatal("expected wrong master password to fail unlock")
	}
	vek, err := unlockLocalVault(rec, deviceKey, masterPw)
	if err != nil {
		t.Fatalf("unlockLocalVault: %v", err)
	}
	defer zeroBytes(vek)

	nowIso := now.Format(time.RFC3339)
	encLogin, err := encryptTrayVaultItem(vek, "item-1", "password", trayVaultItemPayload{
		Name:       "Work Portal",
		Folder:     "Work",
		Favourite:  true,
		Username:   "sam@example.nz",
		Password:   "SuperSecretPass!99",
		URL:        "https://portal.example.nz",
		TOTPSecret: "JBSWY3DPEHPK3PXP",
		Notes:      "Admin login",
	}, nowIso, nowIso, "")
	if err != nil {
		t.Fatalf("encryptTrayVaultItem login: %v", err)
	}
	encNote, err := encryptTrayVaultItem(vek, "item-2", "note", trayVaultItemPayload{
		Name:   "Recovery Codes",
		Folder: "Security",
		Notes:  "Offline backup codes",
	}, nowIso, nowIso, nowIso)
	if err != nil {
		t.Fatalf("encryptTrayVaultItem trashed note: %v", err)
	}

	if err := saveEncryptedVaultItems(dir, rec.ID, []trayEncryptedVaultItem{encLogin, encNote}); err != nil {
		t.Fatalf("saveEncryptedVaultItems: %v", err)
	}
	loadedEnc, err := loadEncryptedVaultItems(dir, rec.ID)
	if err != nil || len(loadedEnc) != 2 {
		t.Fatalf("loadEncryptedVaultItems = (%d, %v), want 2", len(loadedEnc), err)
	}
	rawDisk, _ := json.Marshal(loadedEnc)
	if strings.Contains(string(rawDisk), "SuperSecretPass!99") || strings.Contains(string(rawDisk), "Offline backup codes") {
		t.Fatal("offline encrypted item cache must never store plaintext secrets")
	}

	var dec []trayDecryptedVaultItem
	for _, e := range loadedEnc {
		d, derr := decryptTrayVaultItem(vek, e)
		if derr != nil {
			t.Fatalf("decryptTrayVaultItem(%s): %v", e.ID, derr)
		}
		dec = append(dec, d)
	}

	if got := filterTrayVaultItems(dec, vaultFilterAll, "", ""); len(got) != 1 {
		t.Fatalf("all filter got %d, want 1", len(got))
	}
	if got := filterTrayVaultItems(dec, vaultFilterFavourites, "", ""); len(got) != 1 {
		t.Fatalf("favourites filter got %d, want 1", len(got))
	}
	if got := filterTrayVaultItems(dec, vaultFilterFolder, "Work", ""); len(got) != 1 {
		t.Fatalf("folder filter got %d, want 1", len(got))
	}
	if got := filterTrayVaultItems(dec, vaultFilterTrash, "", ""); len(got) != 1 {
		t.Fatalf("trash filter got %d, want 1", len(got))
	}
	if got := filterTrayVaultItems(dec, vaultFilterAll, "", "portal.example.nz"); len(got) != 1 {
		t.Fatalf("search filter got %d, want 1", len(got))
	}
	folders := collectTrayVaultFolders(dec)
	if len(folders) != 1 || folders[0] != "Work" {
		t.Fatalf("collectTrayVaultFolders = %v, want [Work]", folders)
	}
}

func TestTrayVaultGeneratorStrengthAndTOTP(t *testing.T) {
	cfg := defaultTrayGeneratorConfig()
	pw, err := generateTrayPassword(cfg)
	if err != nil || len(pw) != 20 {
		t.Fatalf("generateTrayPassword = (%q, %v), want len 20", pw, err)
	}
	score, label := trayPasswordStrength(pw)
	if score < 3 || label == "" {
		t.Fatalf("unexpected strength for generated password: %d %q", score, label)
	}

	cfg.Passphrase = true
	cfg.WordCount = 5
	phrase, err := generateTrayPassword(cfg)
	if err != nil || len(strings.Split(phrase, "-")) != 5 {
		t.Fatalf("generateTrayPassword passphrase = (%q, %v), want 5 words", phrase, err)
	}

	code, rem, err := computeTrayTOTP("JBSWY3DPEHPK3PXP", time.Unix(59, 0))
	if err != nil || len(code) != 6 || rem <= 0 || rem > 30 {
		t.Fatalf("computeTrayTOTP = (%q, %d, %v)", code, rem, err)
	}
}

func TestTrayVaultImportExportAndDuplicateDetection(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	existing := []trayDecryptedVaultItem{
		{
			ID:   "ex-1",
			Type: "password",
			Payload: trayVaultItemPayload{
				Name:     "Git Hosting",
				Username: "dev@example.nz",
				Password: "OldPassword!1234",
				URL:      "https://git.example.nz/login",
			},
		},
	}

	// Chrome/Edge CSV with 1 duplicate + 1 new item
	chromeCSV := "name,url,username,password,note\nGit Hosting,https://git.example.nz,dev@example.nz,OldPassword!1234,\nMail,https://mail.example.nz,dev@example.nz,NewPass!5678,Work mail\n"
	prev, err := parseTrayVaultImport([]byte(chromeCSV), "", existing)
	if err != nil {
		t.Fatalf("parseTrayVaultImport chrome CSV: %v", err)
	}
	if prev.DuplicateCount != 1 || prev.NewCount != 1 {
		t.Fatalf("chrome CSV counts = (new=%d dup=%d), want (1, 1)", prev.NewCount, prev.DuplicateCount)
	}

	// Firefox CSV
	ffCSV := "url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\nhttps://bank.example.nz,user1,Pass!9999,,https://bank.example.nz,{guid},1,2,3\n"
	ffPrev, err := parseTrayVaultImport([]byte(ffCSV), "", existing)
	if err != nil || ffPrev.Format != "firefox-csv" || ffPrev.NewCount != 1 {
		t.Fatalf("firefox CSV = (%+v, %v)", ffPrev, err)
	}

	// Encrypted Ruru JSON export + round-trip import
	encBytes, err := exportTrayEncryptedJSON(existing, "ExportStrongPass!2026", now)
	if err != nil {
		t.Fatalf("exportTrayEncryptedJSON: %v", err)
	}
	if strings.Contains(string(encBytes), "OldPassword!1234") {
		t.Fatal("encrypted Ruru export must never contain plaintext passwords")
	}
	if _, err := parseTrayVaultImport(encBytes, "WrongExportPass!2026", nil); err == nil {
		t.Fatal("expected wrong export password to fail decryption")
	}
	encPrev, err := parseTrayVaultImport(encBytes, "ExportStrongPass!2026", nil)
	if err != nil || encPrev.Format != "ruru-encrypted-json" || encPrev.NewCount != 1 {
		t.Fatalf("encrypted Ruru JSON round-trip = (%+v, %v)", encPrev, err)
	}
}
