//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/ruru-security/ruru/internal/passwordvault"
)

const (
	vaultViewList         = 0
	vaultViewCreate       = 1
	vaultViewRecovery     = 2
	vaultViewUnlock       = 3
	vaultViewItems        = 4
	vaultViewItemForm     = 5
	vaultViewGenerator    = 6
	vaultViewImportExport = 7
	vaultViewConfirmPurge = 8

	minVaultMasterPasswordLen = 12
	vaultStoreFileName        = "vaults.json"
	vaultDeviceKeyFileName    = "vault_device.key"

	wsBorder        = 0x00800000
	esPassword      = 0x0020
	esAutohscroll   = 0x0080
	wmGetText       = 0x000D
	wmGetTextLength = 0x000E
	wmSetText       = 0x000C
	cfUnicodeText   = 13
	gmemMoveable    = 0x0002
)

var (
	procOpenClipboard    = modUser32.NewProc("OpenClipboard")
	procCloseClipboard   = modUser32.NewProc("CloseClipboard")
	procEmptyClipboard   = modUser32.NewProc("EmptyClipboard")
	procSetClipboardData = modUser32.NewProc("SetClipboardData")
	procGlobalAlloc      = modKernel32Tray.NewProc("GlobalAlloc")
	procGlobalLock       = modKernel32Tray.NewProc("GlobalLock")
	procGlobalUnlock     = modKernel32Tray.NewProc("GlobalUnlock")
	procGlobalFree       = modKernel32Tray.NewProc("GlobalFree")

	clipboardTimerMu sync.Mutex
	clipboardTimer   *time.Timer
)

// localVaultRecord stores ONLY encrypted vault header material on disk.
// Master passwords, recovery keys, and unwrapped VEKs/CVKs are never stored or logged.
type localVaultRecord struct {
	ID                 string                     `json:"id"`
	VaultType          string                     `json:"vault_type"` // "personal" or "shared"
	ClientLabel        string                     `json:"client_label,omitempty"`
	Argon2Params       passwordvault.Argon2Params `json:"argon2_params"`
	MasterKeySaltB64   string                     `json:"master_key_salt_b64"`
	WrappedVEKB64      string                     `json:"wrapped_vek_b64"`
	RecoveryWrappedB64 string                     `json:"recovery_wrapped_vek_b64"`
	CreatedAt          string                     `json:"created_at"`
}

// trayVaultControls holds Win32 handles for the extended Password Vault tab views.
type trayVaultControls struct {
	btnOpenUnlock      windows.Handle
	btnSubmitUnlock    windows.Handle
	btnCancelUnlock    windows.Handle
	editUnlockPw       windows.Handle
	btnLockNow         windows.Handle
	btnCycleAutoLock   windows.Handle
	btnFilterAll       windows.Handle
	btnFilterFav       windows.Handle
	btnFilterFolder    windows.Handle
	btnFilterTrash     windows.Handle
	editSearch         windows.Handle
	btnApplySearch     windows.Handle
	btnPrevItem        windows.Handle
	btnNextItem        windows.Handle
	btnAddItem         windows.Handle
	btnEditItem        windows.Handle
	btnToggleReveal    windows.Handle
	btnCopyUser        windows.Handle
	btnCopySecret      windows.Handle
	btnCopyTOTP        windows.Handle
	btnToggleFav       windows.Handle
	btnMoveTrash       windows.Handle
	btnRestoreItem     windows.Handle
	btnAskPurge        windows.Handle
	btnConfirmPurge    windows.Handle
	btnCancelPurge     windows.Handle
	btnFormTypeLogin   windows.Handle
	btnFormTypeNote    windows.Handle
	btnFormTypeCard    windows.Handle
	btnFormTypeId      windows.Handle
	editFormName       windows.Handle
	editFormFolder     windows.Handle
	editFormField1     windows.Handle
	editFormField2     windows.Handle
	editFormField3     windows.Handle
	editFormField4     windows.Handle
	editFormNotes      windows.Handle
	btnFormSave        windows.Handle
	btnFormCancel      windows.Handle
	btnFormGenPw       windows.Handle
	btnOpenGen         windows.Handle
	btnGenRegen        windows.Handle
	btnGenToggleUpper  windows.Handle
	btnGenToggleLower  windows.Handle
	btnGenToggleDigits windows.Handle
	btnGenToggleSym    windows.Handle
	btnGenTogglePhrase windows.Handle
	btnGenCycleLen     windows.Handle
	btnGenCopy         windows.Handle
	btnGenUse          windows.Handle
	btnGenBack         windows.Handle
	btnOpenIE          windows.Handle
	editIEPath         windows.Handle
	editIEPass         windows.Handle
	btnIEPreview       windows.Handle
	btnIEImport        windows.Handle
	btnIEExportEnc     windows.Handle
	btnIEExportPlain   windows.Handle
	btnIEBack          windows.Handle
}

type trayVaultState struct {
	view            int
	vaultType       string // "personal" or "shared"
	vaults          []localVaultRecord
	selectedVaultID string
	feedback        string
	recoveryKeyOnce string // held in memory only while recovery screen is open, wiped on Done

	// Unlocked session state (in memory only, zeroed on lock)
	unlockedVEK     []byte
	items           []trayDecryptedVaultItem
	filterSection   string
	selectedFolder  string
	searchQuery     string
	selectedIdx     int
	revealSecret    bool
	autoLockMinutes int
	autoLockTimer   *time.Timer
	offline         bool

	// Add / edit form state
	editingItemID string
	formType      string // password, note, card, identity

	// Generator state
	genConfig       trayGeneratorConfig
	genValue        string
	genReturnToForm bool

	// Import / export preview state
	importPreview *trayImportPreview

	// Permanent delete target
	purgeItemID string
}

// vaultRecoveryWarning returns the plain warning displayed alongside the
// once-only recovery key.
func vaultRecoveryWarning() string {
	return "Save this recovery key now. It is shown only once. Without the master password and the recovery key nobody can open the vault, not even an administrator."
}

// formatRecoveryKey encodes 32 random bytes into hyphen-grouped base32 blocks.
func formatRecoveryKey(raw []byte) string {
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

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func newVaultUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func loadOrCreateTrayDeviceKey(dir string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Clean(dir))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(vaultDeviceKeyFileName)
	if err == nil && len(raw) == passwordvault.DeviceKeySize {
		return raw, nil
	}
	key, err := passwordvault.GenerateDeviceKey()
	if err != nil {
		return nil, err
	}
	f, err := root.OpenFile(vaultDeviceKeyFileName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		zeroBytes(key)
		return nil, err
	}
	if _, err := f.Write(key); err != nil {
		_ = f.Close()
		zeroBytes(key)
		return nil, err
	}
	_ = f.Sync()
	_ = f.Close()
	return key, nil
}

// createVaultWithCrypto derives keys locally using internal/passwordvault
// (Argon2id + XChaCha20-Poly1305) and returns an encrypted localVaultRecord
// plus the formatted recovery key shown once. Sensitive key material is zeroed
// before returning.
func createVaultWithCrypto(vaultType, clientLabel, masterPassword, confirmPassword string, now time.Time) (localVaultRecord, string, []byte, error) {
	deviceKey, err := passwordvault.GenerateDeviceKey()
	if err != nil {
		return localVaultRecord{}, "", nil, err
	}
	rec, recKey, err := createVaultWithDeviceKey(vaultType, clientLabel, masterPassword, confirmPassword, deviceKey, now)
	if err != nil {
		zeroBytes(deviceKey)
		return localVaultRecord{}, "", nil, err
	}
	return rec, recKey, deviceKey, nil
}

func createVaultWithDeviceKey(vaultType, clientLabel, masterPassword, confirmPassword string, deviceKey []byte, now time.Time) (localVaultRecord, string, error) {
	vt := strings.ToLower(strings.TrimSpace(vaultType))
	if vt != "personal" && vt != "shared" {
		return localVaultRecord{}, "", errors.New("choose Personal vault or Shared vault")
	}
	label := strings.TrimSpace(clientLabel)
	if vt == "shared" && label == "" {
		return localVaultRecord{}, "", errors.New("enter a Client name for a Shared vault")
	}
	if len(masterPassword) < minVaultMasterPasswordLen {
		return localVaultRecord{}, "", fmt.Errorf("master password must be at least %d characters", minVaultMasterPasswordLen)
	}
	if masterPassword != confirmPassword {
		return localVaultRecord{}, "", errors.New("master password and confirmation do not match")
	}

	params := passwordvault.DefaultArgon2Params()
	salt, err := passwordvault.GenerateMasterKeySalt()
	if err != nil {
		return localVaultRecord{}, "", err
	}
	recoveryKey, err := passwordvault.GenerateRecoveryKey()
	if err != nil {
		return localVaultRecord{}, "", err
	}
	defer zeroBytes(recoveryKey)

	vek, err := passwordvault.GenerateRandomBytes(passwordvault.XChaChaKeySize)
	if err != nil {
		return localVaultRecord{}, "", err
	}
	defer zeroBytes(vek)

	masterKey, err := passwordvault.DeriveMasterKey(masterPassword, deviceKey, salt, params)
	if err != nil {
		return localVaultRecord{}, "", err
	}
	defer zeroBytes(masterKey)

	recoveryMasterKey, err := passwordvault.DeriveRecoveryMasterKey(recoveryKey, deviceKey, params)
	if err != nil {
		return localVaultRecord{}, "", err
	}
	defer zeroBytes(recoveryMasterKey)

	wrappedVEK, err := passwordvault.WrapKey(masterKey, vek)
	if err != nil {
		return localVaultRecord{}, "", err
	}
	recoveryWrapped, err := passwordvault.WrapKey(recoveryMasterKey, vek)
	if err != nil {
		return localVaultRecord{}, "", err
	}

	rec := localVaultRecord{
		ID:                 newVaultUUID(),
		VaultType:          vt,
		ClientLabel:        label,
		Argon2Params:       params,
		MasterKeySaltB64:   base64.StdEncoding.EncodeToString(salt),
		WrappedVEKB64:      base64.StdEncoding.EncodeToString(wrappedVEK),
		RecoveryWrappedB64: base64.StdEncoding.EncodeToString(recoveryWrapped),
		CreatedAt:          now.UTC().Format(time.RFC3339),
	}
	return rec, formatRecoveryKey(recoveryKey), nil
}

// unlockLocalVault unwraps the vault's VEK using the user's master password.
func unlockLocalVault(rec localVaultRecord, deviceKey []byte, masterPassword string) ([]byte, error) {
	if masterPassword == "" {
		return nil, errors.New("enter your master password")
	}
	salt, err := base64.StdEncoding.DecodeString(rec.MasterKeySaltB64)
	if err != nil {
		return nil, errors.New("invalid vault salt")
	}
	wrapped, err := base64.StdEncoding.DecodeString(rec.WrappedVEKB64)
	if err != nil {
		return nil, errors.New("invalid wrapped vault key")
	}
	mk, err := passwordvault.DeriveMasterKey(masterPassword, deviceKey, salt, rec.Argon2Params)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(mk)
	vek, err := passwordvault.UnwrapKey(mk, wrapped)
	if err != nil {
		return nil, errors.New("incorrect master password")
	}
	return vek, nil
}

func trayVaultDataDir() (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil || base == "" {
		return "", errors.New("local app data folder unavailable")
	}
	dir := filepath.Join(filepath.Clean(base), "Ruru")
	// #nosec G301,G703 -- dir is derived strictly from SHGetKnownFolderPath(FOLDERID_LocalAppData).
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

func loadLocalVaultRecords(dir string) ([]localVaultRecord, error) {
	root, err := os.OpenRoot(filepath.Clean(dir))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(vaultStoreFileName)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []localVaultRecord
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func saveLocalVaultRecords(dir string, records []localVaultRecord) error {
	raw, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(filepath.Clean(dir))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	tmp := vaultStoreFileName + ".tmp"
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return root.Rename(tmp, vaultStoreFileName)
}

func (a *trayApp) vaultControlHandles() []windows.Handle {
	u := &a.vaultUI
	return []windows.Handle{
		u.btnOpenUnlock, u.btnSubmitUnlock, u.btnCancelUnlock, u.editUnlockPw,
		u.btnLockNow, u.btnCycleAutoLock, u.btnFilterAll, u.btnFilterFav,
		u.btnFilterFolder, u.btnFilterTrash, u.editSearch, u.btnApplySearch,
		u.btnPrevItem, u.btnNextItem, u.btnAddItem, u.btnEditItem,
		u.btnToggleReveal, u.btnCopyUser, u.btnCopySecret, u.btnCopyTOTP,
		u.btnToggleFav, u.btnMoveTrash, u.btnRestoreItem, u.btnAskPurge,
		u.btnConfirmPurge, u.btnCancelPurge,
		u.btnFormTypeLogin, u.btnFormTypeNote, u.btnFormTypeCard, u.btnFormTypeId,
		u.editFormName, u.editFormFolder, u.editFormField1, u.editFormField2,
		u.editFormField3, u.editFormField4, u.editFormNotes,
		u.btnFormSave, u.btnFormCancel, u.btnFormGenPw,
		u.btnOpenGen, u.btnGenRegen, u.btnGenToggleUpper, u.btnGenToggleLower,
		u.btnGenToggleDigits, u.btnGenToggleSym, u.btnGenTogglePhrase,
		u.btnGenCycleLen, u.btnGenCopy, u.btnGenUse, u.btnGenBack,
		u.btnOpenIE, u.editIEPath, u.editIEPass, u.btnIEPreview,
		u.btnIEImport, u.btnIEExportEnc, u.btnIEExportPlain, u.btnIEBack,
	}
}

func (a *trayApp) createEditControl(password bool, w, h int32) windows.Handle {
	classPtr, _ := windows.UTF16PtrFromString("EDIT")
	emptyPtr, _ := windows.UTF16PtrFromString("")
	style := uintptr(wsChild | wsBorder | wsTabStop | esAutohscroll)
	if password {
		style |= esPassword
	}
	// #nosec G103,G115 -- Win32 CreateWindowExW for tray-local EDIT control.
	hWnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(classPtr)),
		uintptr(unsafe.Pointer(emptyPtr)),
		style,
		0, 0, uintptr(w), uintptr(h),
		uintptr(a.hwnd),
		0,
		uintptr(a.hInst),
		0,
	)
	if hWnd != 0 && a.fontUI != 0 {
		_, _, _ = procSendMessageW.Call(hWnd, 0x0030, uintptr(a.fontUI), 1)
	}
	return windows.Handle(hWnd)
}

func (a *trayApp) createVaultControls(btnH int32) {
	a.btnVaultOpenCreate = a.createButton("Create vault", 0, 0, a.scale(140), btnH, cmdIDVaultOpenCreate, false)
	a.btnVaultTypePersonal = a.createButton("Personal vault", 0, 0, a.scale(140), btnH, cmdIDVaultTypePersonal, false)
	a.btnVaultTypeShared = a.createButton("Shared vault", 0, 0, a.scale(140), btnH, cmdIDVaultTypeShared, false)
	a.btnVaultSubmitCreate = a.createButton("Create vault", 0, 0, a.scale(140), btnH, cmdIDVaultSubmitCreate, false)
	a.btnVaultCancelCreate = a.createButton("Cancel", 0, 0, a.scale(100), btnH, cmdIDVaultCancelCreate, false)
	a.btnVaultCopyRecovery = a.createButton("Copy", 0, 0, a.scale(110), btnH, cmdIDVaultCopyRecovery, false)
	a.btnVaultRecoveryDone = a.createButton("Done", 0, 0, a.scale(110), btnH, cmdIDVaultRecoveryDone, false)

	editH := a.scale(28)
	editW := a.scale(320)
	a.editVaultClient = a.createEditControl(false, editW, editH)
	a.editVaultMasterPw = a.createEditControl(true, editW, editH)
	a.editVaultConfirmPw = a.createEditControl(true, editW, editH)

	u := &a.vaultUI
	u.btnOpenUnlock = a.createButton("Unlock vault", 0, 0, a.scale(130), btnH, cmdIDVaultOpenUnlock, false)
	u.btnSubmitUnlock = a.createButton("Unlock", 0, 0, a.scale(120), btnH, cmdIDVaultSubmitUnlock, false)
	u.btnCancelUnlock = a.createButton("Back", 0, 0, a.scale(90), btnH, cmdIDVaultCancelUnlock, false)
	u.editUnlockPw = a.createEditControl(true, editW, editH)

	u.btnLockNow = a.createButton("Lock now", 0, 0, a.scale(90), btnH, cmdIDVaultLockNow, false)
	u.btnCycleAutoLock = a.createButton("Auto lock", 0, 0, a.scale(100), btnH, cmdIDVaultCycleAutoLock, false)
	u.btnOpenGen = a.createButton("Generator", 0, 0, a.scale(95), btnH, cmdIDVaultOpenGen, false)
	u.btnOpenIE = a.createButton("Import/Export", 0, 0, a.scale(115), btnH, cmdIDVaultOpenIE, false)

	u.btnFilterAll = a.createButton("All", 0, 0, a.scale(60), btnH, cmdIDVaultFilterAll, false)
	u.btnFilterFav = a.createButton("Favourites", 0, 0, a.scale(90), btnH, cmdIDVaultFilterFav, false)
	u.btnFilterFolder = a.createButton("Folder", 0, 0, a.scale(80), btnH, cmdIDVaultFilterFolder, false)
	u.btnFilterTrash = a.createButton("Trash", 0, 0, a.scale(70), btnH, cmdIDVaultFilterTrash, false)
	u.editSearch = a.createEditControl(false, a.scale(220), editH)
	u.btnApplySearch = a.createButton("Search", 0, 0, a.scale(80), btnH, cmdIDVaultApplySearch, false)

	u.btnPrevItem = a.createButton("Previous", 0, 0, a.scale(85), btnH, cmdIDVaultPrevItem, false)
	u.btnNextItem = a.createButton("Next", 0, 0, a.scale(75), btnH, cmdIDVaultNextItem, false)
	u.btnAddItem = a.createButton("Add item", 0, 0, a.scale(95), btnH, cmdIDVaultAddItem, false)
	u.btnEditItem = a.createButton("Edit", 0, 0, a.scale(70), btnH, cmdIDVaultEditItem, false)
	u.btnToggleReveal = a.createButton("Show/Hide", 0, 0, a.scale(90), btnH, cmdIDVaultToggleReveal, false)
	u.btnCopyUser = a.createButton("Copy user", 0, 0, a.scale(90), btnH, cmdIDVaultCopyUser, false)
	u.btnCopySecret = a.createButton("Copy secret", 0, 0, a.scale(100), btnH, cmdIDVaultCopySecret, false)
	u.btnCopyTOTP = a.createButton("Copy code", 0, 0, a.scale(90), btnH, cmdIDVaultCopyTOTP, false)
	u.btnToggleFav = a.createButton("Favourite", 0, 0, a.scale(85), btnH, cmdIDVaultToggleFav, false)
	u.btnMoveTrash = a.createButton("Move to trash", 0, 0, a.scale(110), btnH, cmdIDVaultMoveTrash, false)
	u.btnRestoreItem = a.createButton("Restore", 0, 0, a.scale(85), btnH, cmdIDVaultRestoreItem, false)
	u.btnAskPurge = a.createButton("Delete permanently", 0, 0, a.scale(140), btnH, cmdIDVaultAskPurge, false)
	u.btnConfirmPurge = a.createButton("Confirm delete permanently", 0, 0, a.scale(190), btnH, cmdIDVaultConfirmPurge, false)
	u.btnCancelPurge = a.createButton("Cancel", 0, 0, a.scale(90), btnH, cmdIDVaultCancelPurge, false)

	u.btnFormTypeLogin = a.createButton("Login", 0, 0, a.scale(75), btnH, cmdIDVaultFormTypeLogin, false)
	u.btnFormTypeNote = a.createButton("Note", 0, 0, a.scale(75), btnH, cmdIDVaultFormTypeNote, false)
	u.btnFormTypeCard = a.createButton("Card", 0, 0, a.scale(75), btnH, cmdIDVaultFormTypeCard, false)
	u.btnFormTypeId = a.createButton("Identity", 0, 0, a.scale(85), btnH, cmdIDVaultFormTypeId, false)
	u.editFormName = a.createEditControl(false, editW, editH)
	u.editFormFolder = a.createEditControl(false, editW, editH)
	u.editFormField1 = a.createEditControl(false, editW, editH)
	u.editFormField2 = a.createEditControl(false, editW, editH)
	u.editFormField3 = a.createEditControl(false, editW, editH)
	u.editFormField4 = a.createEditControl(false, editW, editH)
	u.editFormNotes = a.createEditControl(false, editW, editH)
	u.btnFormSave = a.createButton("Save item", 0, 0, a.scale(100), btnH, cmdIDVaultFormSave, false)
	u.btnFormCancel = a.createButton("Cancel", 0, 0, a.scale(90), btnH, cmdIDVaultFormCancel, false)
	u.btnFormGenPw = a.createButton("Generate", 0, 0, a.scale(90), btnH, cmdIDVaultFormGenPw, false)

	u.btnGenRegen = a.createButton("Regenerate", 0, 0, a.scale(105), btnH, cmdIDVaultGenRegen, false)
	u.btnGenToggleUpper = a.createButton("Upper", 0, 0, a.scale(70), btnH, cmdIDVaultGenToggleUpper, false)
	u.btnGenToggleLower = a.createButton("Lower", 0, 0, a.scale(70), btnH, cmdIDVaultGenToggleLower, false)
	u.btnGenToggleDigits = a.createButton("Digits", 0, 0, a.scale(70), btnH, cmdIDVaultGenToggleDigits, false)
	u.btnGenToggleSym = a.createButton("Symbols", 0, 0, a.scale(80), btnH, cmdIDVaultGenToggleSym, false)
	u.btnGenTogglePhrase = a.createButton("Passphrase", 0, 0, a.scale(95), btnH, cmdIDVaultGenTogglePhrase, false)
	u.btnGenCycleLen = a.createButton("Length", 0, 0, a.scale(80), btnH, cmdIDVaultGenCycleLen, false)
	u.btnGenCopy = a.createButton("Copy (30s)", 0, 0, a.scale(95), btnH, cmdIDVaultGenCopy, false)
	u.btnGenUse = a.createButton("Use password", 0, 0, a.scale(115), btnH, cmdIDVaultGenUse, false)
	u.btnGenBack = a.createButton("Back", 0, 0, a.scale(80), btnH, cmdIDVaultGenBack, false)

	u.editIEPath = a.createEditControl(false, editW, editH)
	u.editIEPass = a.createEditControl(true, editW, editH)
	u.btnIEPreview = a.createButton("Preview import", 0, 0, a.scale(120), btnH, cmdIDVaultIEPreview, false)
	u.btnIEImport = a.createButton("Import new", 0, 0, a.scale(105), btnH, cmdIDVaultIEImport, false)
	u.btnIEExportEnc = a.createButton("Export encrypted", 0, 0, a.scale(135), btnH, cmdIDVaultIEExportEnc, false)
	u.btnIEExportPlain = a.createButton("Export plain", 0, 0, a.scale(110), btnH, cmdIDVaultIEExportPlain, false)
	u.btnIEBack = a.createButton("Back", 0, 0, a.scale(80), btnH, cmdIDVaultIEBack, false)
}

func readEditControlText(hwnd windows.Handle) string {
	if hwnd == 0 {
		return ""
	}
	length, _, _ := procSendMessageW.Call(uintptr(hwnd), wmGetTextLength, 0, 0)
	if length == 0 || length > 2048 {
		return ""
	}
	buf := make([]uint16, length+1)
	// #nosec G103 -- reading UTF-16 text from Win32 EDIT control into Go slice.
	_, _, _ = procSendMessageW.Call(uintptr(hwnd), wmGetText, uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])))
	return windows.UTF16ToString(buf)
}

func setEditControlText(hwnd windows.Handle, text string) {
	if hwnd == 0 {
		return
	}
	ptr, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return
	}
	// #nosec G103 -- setting Win32 EDIT control text.
	_, _, _ = procSendMessageW.Call(uintptr(hwnd), wmSetText, 0, uintptr(unsafe.Pointer(ptr)))
}

func clearEditControlText(hwnd windows.Handle) {
	setEditControlText(hwnd, "")
}

func copyTextToClipboard(hwnd windows.Handle, text string) bool {
	u16, err := windows.UTF16FromString(text)
	if err != nil || len(u16) == 0 {
		return false
	}
	sizeBytes := uintptr(len(u16) * 2)
	hMem, _, _ := procGlobalAlloc.Call(gmemMoveable, sizeBytes)
	if hMem == 0 {
		return false
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return false
	}
	// #nosec G103 -- copying UTF-16 secret into GlobalAlloc clipboard buffer.
	_, _, _ = procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&u16[0])), sizeBytes)
	_, _, _ = procGlobalUnlock.Call(hMem)

	ok, _, _ := procOpenClipboard.Call(uintptr(hwnd))
	if ok == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return false
	}
	_, _, _ = procEmptyClipboard.Call()
	res, _, _ := procSetClipboardData.Call(cfUnicodeText, hMem)
	_, _, _ = procCloseClipboard.Call()
	if res == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return false
	}
	return true
}

func clearClipboardNow(hwnd windows.Handle) {
	ok, _, _ := procOpenClipboard.Call(uintptr(hwnd))
	if ok != 0 {
		_, _, _ = procEmptyClipboard.Call()
		_, _, _ = procCloseClipboard.Call()
	}
}

// copySecretToClipboardWithAutoClear copies text and schedules clipboard
// clearing after delay (30 seconds in production).
func copySecretToClipboardWithAutoClear(hwnd windows.Handle, text string, delay time.Duration, onCleared func()) bool {
	if !copyTextToClipboard(hwnd, text) {
		return false
	}
	clipboardTimerMu.Lock()
	if clipboardTimer != nil {
		clipboardTimer.Stop()
	}
	clipboardTimer = time.AfterFunc(delay, func() {
		clearClipboardNow(hwnd)
		if onCleared != nil {
			onCleared()
		}
	})
	clipboardTimerMu.Unlock()
	return true
}

func (a *trayApp) lockTrayVaultLocked(reason string) {
	if a.vaultState.unlockedVEK != nil {
		zeroBytes(a.vaultState.unlockedVEK)
		a.vaultState.unlockedVEK = nil
	}
	a.vaultState.items = nil
	a.vaultState.revealSecret = false
	a.vaultState.importPreview = nil
	a.vaultState.purgeItemID = ""
	if a.vaultState.autoLockTimer != nil {
		a.vaultState.autoLockTimer.Stop()
		a.vaultState.autoLockTimer = nil
	}
	a.vaultState.view = vaultViewList
	if reason != "" {
		a.vaultState.feedback = reason
	}
}

func (a *trayApp) resetTrayAutoLockTimerLocked() {
	if a.vaultState.autoLockTimer != nil {
		a.vaultState.autoLockTimer.Stop()
		a.vaultState.autoLockTimer = nil
	}
	if a.vaultState.unlockedVEK == nil {
		return
	}
	mins := a.vaultState.autoLockMinutes
	if mins <= 0 {
		mins = defaultAutoLockMinutes
		a.vaultState.autoLockMinutes = mins
	}
	a.vaultState.autoLockTimer = time.AfterFunc(time.Duration(mins)*time.Minute, func() {
		a.mu.Lock()
		a.lockTrayVaultLocked("Vault locked automatically after inactivity.")
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()
	})
}

func (a *trayApp) openVaultTab() {
	var records []localVaultRecord
	if dir, err := trayVaultDataDir(); err == nil {
		if loaded, lerr := loadLocalVaultRecords(dir); lerr == nil {
			records = loaded
		}
	}
	a.mu.Lock()
	a.vaultState.vaults = records
	if a.vaultState.vaultType == "" {
		a.vaultState.vaultType = "personal"
	}
	if a.vaultState.autoLockMinutes <= 0 {
		a.vaultState.autoLockMinutes = defaultAutoLockMinutes
	}
	if a.vaultState.filterSection == "" {
		a.vaultState.filterSection = vaultFilterAll
	}
	if a.vaultState.genConfig.Length == 0 {
		a.vaultState.genConfig = defaultTrayGeneratorConfig()
	}
	// Mark offline whenever the device is not enrolled or has no recent server check-in.
	a.vaultState.offline = !a.status.Enrolled || strings.TrimSpace(a.status.LastCheckIn) == ""
	if len(records) > 0 && a.vaultState.selectedVaultID == "" {
		a.vaultState.selectedVaultID = records[0].ID
	}
	if a.vaultState.unlockedVEK != nil && a.vaultState.view == vaultViewList {
		a.vaultState.view = vaultViewItems
	} else if a.vaultState.view != vaultViewRecovery && a.vaultState.unlockedVEK == nil {
		a.vaultState.view = vaultViewList
	}
	a.vaultState.feedback = ""
	a.mu.Unlock()
	a.switchTab(tabVault)
}

func (a *trayApp) positionVaultControl(h windows.Handle, layout contentLayout, relX, relY, w, hPx int32) {
	if h == 0 {
		return
	}
	sx, sy, sw, sh := layout.buttonScreenRect(relX, relY, w, hPx)
	if sw > 0 && sh > 0 {
		// #nosec G115 -- sx, sy, sw, sh are validated > 0 by buttonScreenRect.
		_, _, _ = procSetWindowPos.Call(uintptr(h), 0, uintptr(sx), uintptr(sy), uintptr(sw), uintptr(sh), 0x0004|0x0010|0x0040)
		_, _, _ = procShowWindow.Call(uintptr(h), swShowNormal)
	} else {
		_, _, _ = procShowWindow.Call(uintptr(h), swHide)
	}
}

func (a *trayApp) repositionVaultControls(layout contentLayout, btnH int32) {
	a.mu.RLock()
	st := a.vaultState
	hasVaults := len(st.vaults) > 0
	filtered := filterTrayVaultItems(st.items, st.filterSection, st.selectedFolder, st.searchQuery)
	a.mu.RUnlock()

	u := &a.vaultUI
	editH := a.scale(28)
	editW := a.scale(320)

	switch st.view {
	case vaultViewList:
		a.positionVaultControl(a.btnVaultOpenCreate, layout, a.scale(0), a.scale(48), a.scale(140), btnH)
		if hasVaults {
			a.positionVaultControl(u.btnOpenUnlock, layout, a.scale(152), a.scale(48), a.scale(130), btnH)
		}
		a.positionVaultControl(u.btnOpenGen, layout, a.scale(294), a.scale(48), a.scale(100), btnH)

	case vaultViewCreate:
		a.positionVaultControl(a.btnVaultTypePersonal, layout, a.scale(0), a.scale(72), a.scale(140), btnH)
		a.positionVaultControl(a.btnVaultTypeShared, layout, a.scale(152), a.scale(72), a.scale(140), btnH)
		fieldY := a.scale(124)
		if st.vaultType == "shared" {
			a.positionVaultControl(a.editVaultClient, layout, a.scale(0), fieldY+a.scale(22), editW, editH)
			fieldY += a.scale(62)
		}
		a.positionVaultControl(a.editVaultMasterPw, layout, a.scale(0), fieldY+a.scale(22), editW, editH)
		fieldY += a.scale(62)
		a.positionVaultControl(a.editVaultConfirmPw, layout, a.scale(0), fieldY+a.scale(22), editW, editH)
		fieldY += a.scale(66)
		a.positionVaultControl(a.btnVaultSubmitCreate, layout, a.scale(0), fieldY, a.scale(140), btnH)
		a.positionVaultControl(a.btnVaultCancelCreate, layout, a.scale(152), fieldY, a.scale(100), btnH)

	case vaultViewRecovery:
		a.positionVaultControl(a.btnVaultCopyRecovery, layout, a.scale(0), a.scale(236), a.scale(110), btnH)
		a.positionVaultControl(a.btnVaultRecoveryDone, layout, a.scale(122), a.scale(236), a.scale(110), btnH)

	case vaultViewUnlock:
		a.positionVaultControl(u.editUnlockPw, layout, a.scale(0), a.scale(96), editW, editH)
		a.positionVaultControl(u.btnSubmitUnlock, layout, a.scale(0), a.scale(140), a.scale(120), btnH)
		a.positionVaultControl(u.btnCancelUnlock, layout, a.scale(132), a.scale(140), a.scale(90), btnH)

	case vaultViewItems:
		// Row 1: Lock, Auto-lock, Generator, Import/Export
		a.positionVaultControl(u.btnLockNow, layout, a.scale(0), a.scale(44), a.scale(90), btnH)
		a.positionVaultControl(u.btnCycleAutoLock, layout, a.scale(98), a.scale(44), a.scale(105), btnH)
		a.positionVaultControl(u.btnOpenGen, layout, a.scale(211), a.scale(44), a.scale(95), btnH)
		a.positionVaultControl(u.btnOpenIE, layout, a.scale(314), a.scale(44), a.scale(115), btnH)
		// Row 2: Filters (All, Favourites, Folder, Trash)
		a.positionVaultControl(u.btnFilterAll, layout, a.scale(0), a.scale(86), a.scale(60), btnH)
		a.positionVaultControl(u.btnFilterFav, layout, a.scale(68), a.scale(86), a.scale(90), btnH)
		a.positionVaultControl(u.btnFilterFolder, layout, a.scale(166), a.scale(86), a.scale(80), btnH)
		a.positionVaultControl(u.btnFilterTrash, layout, a.scale(254), a.scale(86), a.scale(70), btnH)
		a.positionVaultControl(u.btnAddItem, layout, a.scale(334), a.scale(86), a.scale(95), btnH)
		// Row 3: Search
		a.positionVaultControl(u.editSearch, layout, a.scale(0), a.scale(130), a.scale(240), editH)
		a.positionVaultControl(u.btnApplySearch, layout, a.scale(248), a.scale(128), a.scale(80), btnH)
		// Row 4: Item navigation & actions
		if len(filtered) > 0 {
			a.positionVaultControl(u.btnPrevItem, layout, a.scale(0), a.scale(172), a.scale(85), btnH)
			a.positionVaultControl(u.btnNextItem, layout, a.scale(93), a.scale(172), a.scale(75), btnH)
			a.positionVaultControl(u.btnToggleReveal, layout, a.scale(176), a.scale(172), a.scale(90), btnH)
			a.positionVaultControl(u.btnCopyUser, layout, a.scale(274), a.scale(172), a.scale(90), btnH)
			a.positionVaultControl(u.btnCopySecret, layout, a.scale(0), a.scale(214), a.scale(100), btnH)
			a.positionVaultControl(u.btnCopyTOTP, layout, a.scale(108), a.scale(214), a.scale(90), btnH)
			if st.filterSection == vaultFilterTrash {
				a.positionVaultControl(u.btnRestoreItem, layout, a.scale(206), a.scale(214), a.scale(85), btnH)
				a.positionVaultControl(u.btnAskPurge, layout, a.scale(299), a.scale(214), a.scale(140), btnH)
			} else {
				a.positionVaultControl(u.btnToggleFav, layout, a.scale(206), a.scale(214), a.scale(85), btnH)
				a.positionVaultControl(u.btnEditItem, layout, a.scale(299), a.scale(214), a.scale(65), btnH)
				a.positionVaultControl(u.btnMoveTrash, layout, a.scale(372), a.scale(214), a.scale(110), btnH)
			}
		}

	case vaultViewItemForm:
		a.positionVaultControl(u.btnFormTypeLogin, layout, a.scale(0), a.scale(48), a.scale(75), btnH)
		a.positionVaultControl(u.btnFormTypeNote, layout, a.scale(83), a.scale(48), a.scale(75), btnH)
		a.positionVaultControl(u.btnFormTypeCard, layout, a.scale(166), a.scale(48), a.scale(75), btnH)
		a.positionVaultControl(u.btnFormTypeId, layout, a.scale(249), a.scale(48), a.scale(85), btnH)
		fy := a.scale(96)
		a.positionVaultControl(u.editFormName, layout, a.scale(0), fy+a.scale(18), editW, editH)
		fy += a.scale(52)
		a.positionVaultControl(u.editFormFolder, layout, a.scale(0), fy+a.scale(18), editW, editH)
		fy += a.scale(52)
		if st.formType != "note" {
			a.positionVaultControl(u.editFormField1, layout, a.scale(0), fy+a.scale(18), editW, editH)
			fy += a.scale(52)
			a.positionVaultControl(u.editFormField2, layout, a.scale(0), fy+a.scale(18), a.scale(230), editH)
			if st.formType == "password" {
				a.positionVaultControl(u.btnFormGenPw, layout, a.scale(238), fy+a.scale(16), a.scale(85), btnH)
			}
			fy += a.scale(52)
			a.positionVaultControl(u.editFormField3, layout, a.scale(0), fy+a.scale(18), editW, editH)
			fy += a.scale(52)
			a.positionVaultControl(u.editFormField4, layout, a.scale(0), fy+a.scale(18), editW, editH)
			fy += a.scale(52)
		}
		a.positionVaultControl(u.editFormNotes, layout, a.scale(0), fy+a.scale(18), editW, editH)
		fy += a.scale(56)
		a.positionVaultControl(u.btnFormSave, layout, a.scale(0), fy, a.scale(100), btnH)
		a.positionVaultControl(u.btnFormCancel, layout, a.scale(112), fy, a.scale(90), btnH)

	case vaultViewGenerator:
		a.positionVaultControl(u.btnGenToggleUpper, layout, a.scale(0), a.scale(120), a.scale(70), btnH)
		a.positionVaultControl(u.btnGenToggleLower, layout, a.scale(78), a.scale(120), a.scale(70), btnH)
		a.positionVaultControl(u.btnGenToggleDigits, layout, a.scale(156), a.scale(120), a.scale(70), btnH)
		a.positionVaultControl(u.btnGenToggleSym, layout, a.scale(234), a.scale(120), a.scale(80), btnH)
		a.positionVaultControl(u.btnGenTogglePhrase, layout, a.scale(0), a.scale(164), a.scale(95), btnH)
		a.positionVaultControl(u.btnGenCycleLen, layout, a.scale(103), a.scale(164), a.scale(85), btnH)
		a.positionVaultControl(u.btnGenRegen, layout, a.scale(196), a.scale(164), a.scale(105), btnH)
		a.positionVaultControl(u.btnGenCopy, layout, a.scale(0), a.scale(210), a.scale(95), btnH)
		if st.genReturnToForm {
			a.positionVaultControl(u.btnGenUse, layout, a.scale(103), a.scale(210), a.scale(115), btnH)
		}
		a.positionVaultControl(u.btnGenBack, layout, a.scale(226), a.scale(210), a.scale(80), btnH)

	case vaultViewImportExport:
		a.positionVaultControl(u.editIEPath, layout, a.scale(0), a.scale(82), editW, editH)
		a.positionVaultControl(u.editIEPass, layout, a.scale(0), a.scale(142), editW, editH)
		a.positionVaultControl(u.btnIEPreview, layout, a.scale(0), a.scale(186), a.scale(120), btnH)
		if st.importPreview != nil {
			a.positionVaultControl(u.btnIEImport, layout, a.scale(128), a.scale(186), a.scale(105), btnH)
		}
		a.positionVaultControl(u.btnIEExportEnc, layout, a.scale(0), a.scale(232), a.scale(135), btnH)
		a.positionVaultControl(u.btnIEExportPlain, layout, a.scale(143), a.scale(232), a.scale(110), btnH)
		a.positionVaultControl(u.btnIEBack, layout, a.scale(261), a.scale(232), a.scale(80), btnH)

	case vaultViewConfirmPurge:
		a.positionVaultControl(u.btnConfirmPurge, layout, a.scale(0), a.scale(148), a.scale(190), btnH)
		a.positionVaultControl(u.btnCancelPurge, layout, a.scale(202), a.scale(148), a.scale(90), btnH)
	}
}

func (a *trayApp) paintVaultTab(hdc windows.Handle, x, y, w int32, colTextMain, colTextMute, colTeal uint32, scrollPos int32) {
	a.mu.RLock()
	st := a.vaultState
	vaultsCopy := append([]localVaultRecord(nil), st.vaults...)
	itemsCopy := append([]trayDecryptedVaultItem(nil), st.items...)
	a.mu.RUnlock()

	y -= scrollPos
	switch st.view {
	case vaultViewList:
		heading := "Password vault"
		if st.offline {
			heading = "Password vault (Offline)"
		}
		a.drawTextWrapped(hdc, a.fontTitle, colTeal, rect{x, y, x + w, y + a.scale(34)}, heading)
		curY := y + a.scale(96)
		if len(vaultsCopy) == 0 {
			a.drawTextWrapped(hdc, a.fontUI, colTextMute, rect{x, curY, x + w, curY + a.scale(60)}, "No vaults created on this computer yet. Click Create vault to set up a Personal vault or a Shared vault for a Client.")
		} else {
			for _, v := range vaultsCopy {
				title := "Personal vault"
				if v.VaultType == "shared" {
					title = "Shared vault: " + v.ClientLabel
				}
				a.drawTextWrapped(hdc, a.fontBold, colTextMain, rect{x, curY, x + w, curY + a.scale(24)}, title)
				a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, curY + a.scale(24), x + w, curY + a.scale(44)}, "Created "+v.CreatedAt)
				curY += a.scale(54)
			}
		}
		if st.feedback != "" {
			a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, curY + a.scale(12), x + w, curY + a.scale(52)}, st.feedback)
		}

	case vaultViewCreate:
		a.drawTextWrapped(hdc, a.fontTitle, colTeal, rect{x, y, x + w, y + a.scale(34)}, "Create vault")
		typeLabel := "Selected: Personal vault"
		if st.vaultType == "shared" {
			typeLabel = "Selected: Shared vault for a Client"
		}
		a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, y + a.scale(40), x + w, y + a.scale(64)}, typeLabel)
		fieldY := y + a.scale(124)
		if st.vaultType == "shared" {
			a.drawTextWrapped(hdc, a.fontSmall, colTextMain, rect{x, fieldY, x + w, fieldY + a.scale(20)}, "Client name")
			fieldY += a.scale(62)
		}
		a.drawTextWrapped(hdc, a.fontSmall, colTextMain, rect{x, fieldY, x + w, fieldY + a.scale(20)}, "Master password (at least 12 characters, typed only here)")
		fieldY += a.scale(62)
		a.drawTextWrapped(hdc, a.fontSmall, colTextMain, rect{x, fieldY, x + w, fieldY + a.scale(20)}, "Confirm master password")
		if st.feedback != "" {
			a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, fieldY + a.scale(108), x + w, fieldY + a.scale(148)}, st.feedback)
		}

	case vaultViewRecovery:
		a.drawTextWrapped(hdc, a.fontTitle, colTeal, rect{x, y, x + w, y + a.scale(34)}, "Save your recovery key")
		a.drawTextWrapped(hdc, a.fontUI, colTextMain, rect{x, y + a.scale(44), x + w, y + a.scale(116)}, vaultRecoveryWarning())
		a.drawTextWrapped(hdc, a.fontMono, colTeal, rect{x, y + a.scale(128), x + w, y + a.scale(216)}, st.recoveryKeyOnce)
		if st.feedback != "" {
			a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, y + a.scale(282), x + w, y + a.scale(318)}, st.feedback)
		}

	case vaultViewUnlock:
		title := "Unlock vault"
		if st.offline {
			title = "Unlock vault (Offline)"
		}
		a.drawTextWrapped(hdc, a.fontTitle, colTeal, rect{x, y, x + w, y + a.scale(34)}, title)
		a.drawTextWrapped(hdc, a.fontSmall, colTextMain, rect{x, y + a.scale(72), x + w, y + a.scale(92)}, "Master password (decrypted locally on this computer)")
		if st.feedback != "" {
			a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, y + a.scale(190), x + w, y + a.scale(230)}, st.feedback)
		}

	case vaultViewItems:
		header := fmt.Sprintf("Password vault — Auto lock: %dm", st.autoLockMinutes)
		if st.offline {
			header = fmt.Sprintf("Password vault (Offline) — Auto lock: %dm", st.autoLockMinutes)
		}
		a.drawTextWrapped(hdc, a.fontTitle, colTeal, rect{x, y, x + w, y + a.scale(34)}, header)

		filtered := filterTrayVaultItems(itemsCopy, st.filterSection, st.selectedFolder, st.searchQuery)
		filterInfo := fmt.Sprintf("View: %s (%d items)", st.filterSection, len(filtered))
		if st.filterSection == vaultFilterFolder && st.selectedFolder != "" {
			filterInfo = fmt.Sprintf("Folder: %s (%d items)", st.selectedFolder, len(filtered))
		}
		curY := y + a.scale(262)
		a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, curY, x + w, curY + a.scale(22)}, filterInfo)
		curY += a.scale(26)

		if len(filtered) == 0 {
			emptyMsg := "No items match this view. Click Add item or Import/Export."
			if st.filterSection == vaultFilterTrash {
				emptyMsg = "Trash is empty."
			}
			a.drawTextWrapped(hdc, a.fontUI, colTextMute, rect{x, curY, x + w, curY + a.scale(48)}, emptyMsg)
			curY += a.scale(52)
		} else {
			idx := st.selectedIdx
			if idx < 0 || idx >= len(filtered) {
				idx = 0
			}
			it := filtered[idx]
			favTag := ""
			if it.Payload.Favourite {
				favTag = " [Favourite]"
			}
			a.drawTextWrapped(hdc, a.fontBold, colTextMain, rect{x, curY, x + w, curY + a.scale(24)}, fmt.Sprintf("(%d/%d) %s [%s]%s", idx+1, len(filtered), it.Payload.Name, it.Type, favTag))
			curY += a.scale(26)
			if it.Payload.Folder != "" {
				a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, curY, x + w, curY + a.scale(20)}, "Folder: "+it.Payload.Folder)
				curY += a.scale(22)
			}
			switch it.Type {
			case "password":
				a.drawTextWrapped(hdc, a.fontUI, colTextMain, rect{x, curY, x + w, curY + a.scale(22)}, "Username: "+it.Payload.Username)
				curY += a.scale(24)
				pwDisplay := strings.Repeat("\u2022", 12)
				if st.revealSecret {
					pwDisplay = it.Payload.Password
				}
				a.drawTextWrapped(hdc, a.fontMono, colTextMain, rect{x, curY, x + w, curY + a.scale(22)}, "Password: "+pwDisplay)
				curY += a.scale(24)
				if it.Payload.URL != "" {
					a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, curY, x + w, curY + a.scale(20)}, "Website: "+it.Payload.URL)
					curY += a.scale(22)
				}
				if it.Payload.TOTPSecret != "" {
					code, rem, err := computeTrayTOTP(it.Payload.TOTPSecret, time.Now())
					totpLine := "Authenticator code: invalid secret"
					if err == nil {
						totpLine = fmt.Sprintf("Authenticator code: %s (%ds)", code, rem)
					}
					a.drawTextWrapped(hdc, a.fontMono, colTeal, rect{x, curY, x + w, curY + a.scale(22)}, totpLine)
					curY += a.scale(24)
				}
			case "card":
				numDisplay := "•••• •••• ••••"
				cvvDisplay := "•••"
				if st.revealSecret {
					numDisplay = it.Payload.CardNumber
					cvvDisplay = it.Payload.CardCVV
				}
				a.drawTextWrapped(hdc, a.fontUI, colTextMain, rect{x, curY, x + w, curY + a.scale(22)}, "Cardholder: "+it.Payload.CardholderName)
				curY += a.scale(24)
				a.drawTextWrapped(hdc, a.fontMono, colTextMain, rect{x, curY, x + w, curY + a.scale(22)}, "Number: "+numDisplay+"  Exp: "+it.Payload.CardExpiry+"  CVV: "+cvvDisplay)
				curY += a.scale(24)
			case "identity":
				a.drawTextWrapped(hdc, a.fontUI, colTextMain, rect{x, curY, x + w, curY + a.scale(22)}, "Full name: "+it.Payload.FullName+"  Email: "+it.Payload.Email)
				curY += a.scale(24)
				a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, curY, x + w, curY + a.scale(22)}, "Phone: "+it.Payload.Phone+"  Address: "+it.Payload.Address)
				curY += a.scale(24)
			}
			if it.Payload.Notes != "" {
				a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, curY, x + w, curY + a.scale(40)}, "Notes: "+it.Payload.Notes)
				curY += a.scale(44)
			}
		}
		if st.feedback != "" {
			a.drawTextWrapped(hdc, a.fontSmall, colTeal, rect{x, curY + a.scale(6), x + w, curY + a.scale(44)}, st.feedback)
		}

	case vaultViewItemForm:
		heading := "Add vault item (" + st.formType + ")"
		if st.editingItemID != "" {
			heading = "Edit vault item (" + st.formType + ")"
		}
		a.drawTextWrapped(hdc, a.fontTitle, colTeal, rect{x, y, x + w, y + a.scale(34)}, heading)
		fy := y + a.scale(96)
		a.drawTextWrapped(hdc, a.fontSmall, colTextMain, rect{x, fy, x + w, fy + a.scale(18)}, "Name")
		fy += a.scale(52)
		a.drawTextWrapped(hdc, a.fontSmall, colTextMain, rect{x, fy, x + w, fy + a.scale(18)}, "Folder (optional)")
		fy += a.scale(52)
		if st.formType != "note" {
			l1, l2, l3, l4 := "Username", "Password", "Website", "Authenticator secret (TOTP)"
			if st.formType == "card" {
				l1, l2, l3, l4 = "Cardholder name", "Card number", "Expiry (MM/YY)", "Security code (CVV)"
			} else if st.formType == "identity" {
				l1, l2, l3, l4 = "Full name", "Email", "Phone", "Address"
			}
			a.drawTextWrapped(hdc, a.fontSmall, colTextMain, rect{x, fy, x + w, fy + a.scale(18)}, l1)
			fy += a.scale(52)
			a.drawTextWrapped(hdc, a.fontSmall, colTextMain, rect{x, fy, x + w, fy + a.scale(18)}, l2)
			fy += a.scale(52)
			a.drawTextWrapped(hdc, a.fontSmall, colTextMain, rect{x, fy, x + w, fy + a.scale(18)}, l3)
			fy += a.scale(52)
			a.drawTextWrapped(hdc, a.fontSmall, colTextMain, rect{x, fy, x + w, fy + a.scale(18)}, l4)
			fy += a.scale(52)
		}
		a.drawTextWrapped(hdc, a.fontSmall, colTextMain, rect{x, fy, x + w, fy + a.scale(18)}, "Notes")
		if st.feedback != "" {
			a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, fy + a.scale(96), x + w, fy + a.scale(132)}, st.feedback)
		}

	case vaultViewGenerator:
		a.drawTextWrapped(hdc, a.fontTitle, colTeal, rect{x, y, x + w, y + a.scale(34)}, "Password generator")
		_, strengthLabel := trayPasswordStrength(st.genValue)
		modeDesc := fmt.Sprintf("Random password (length %d) — Strength: %s", st.genConfig.Length, strengthLabel)
		if st.genConfig.Passphrase {
			modeDesc = fmt.Sprintf("Passphrase (%d words) — Strength: %s", st.genConfig.WordCount, strengthLabel)
		}
		a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, y + a.scale(42), x + w, y + a.scale(64)}, modeDesc)
		a.drawTextWrapped(hdc, a.fontMono, colTeal, rect{x, y + a.scale(68), x + w, y + a.scale(112)}, st.genValue)
		if st.feedback != "" {
			a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, y + a.scale(256), x + w, y + a.scale(292)}, st.feedback)
		}

	case vaultViewImportExport:
		a.drawTextWrapped(hdc, a.fontTitle, colTeal, rect{x, y, x + w, y + a.scale(34)}, "Import and export")
		a.drawTextWrapped(hdc, a.fontSmall, colTextMain, rect{x, y + a.scale(60), x + w, y + a.scale(80)}, "File path (Chrome, Edge, Firefox CSV or Ruru JSON)")
		a.drawTextWrapped(hdc, a.fontSmall, colTextMain, rect{x, y + a.scale(120), x + w, y + a.scale(140)}, "Export password (or master password for plain export)")
		infoY := y + a.scale(280)
		if st.importPreview != nil {
			a.drawTextWrapped(hdc, a.fontUI, colTextMain, rect{x, infoY, x + w, infoY + a.scale(40)},
				fmt.Sprintf("Preview (%s): %d total, %d new, %d duplicates skipped.",
					st.importPreview.Format, len(st.importPreview.Candidates), st.importPreview.NewCount, st.importPreview.DuplicateCount))
			infoY += a.scale(44)
		}
		a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, infoY, x + w, infoY + a.scale(44)}, "Warning: Plain export is unencrypted. Encrypted Ruru JSON is recommended.")
		if st.feedback != "" {
			a.drawTextWrapped(hdc, a.fontSmall, colTeal, rect{x, infoY + a.scale(48), x + w, infoY + a.scale(88)}, st.feedback)
		}

	case vaultViewConfirmPurge:
		a.drawTextWrapped(hdc, a.fontTitle, colTeal, rect{x, y, x + w, y + a.scale(34)}, "Delete item permanently")
		a.drawTextWrapped(hdc, a.fontUI, colTextMain, rect{x, y + a.scale(52), x + w, y + a.scale(128)}, "Permanently deleting this item from Trash cannot be undone. Are you sure?")
	}
}

func (a *trayApp) saveCurrentTrayVaultItemsLocked() error {
	if a.vaultState.unlockedVEK == nil || a.vaultState.selectedVaultID == "" {
		return errors.New("vault is locked")
	}
	dir, err := trayVaultDataDir()
	if err != nil {
		return err
	}
	enc := make([]trayEncryptedVaultItem, 0, len(a.vaultState.items))
	for _, it := range a.vaultState.items {
		e, err := encryptTrayVaultItem(a.vaultState.unlockedVEK, it.ID, it.Type, it.Payload, it.CreatedAt, it.UpdatedAt, it.DeletedAt)
		if err != nil {
			return err
		}
		enc = append(enc, e)
	}
	return saveEncryptedVaultItems(dir, a.vaultState.selectedVaultID, enc)
}

func (a *trayApp) handleVaultCommand(cmdID uintptr) {
	u := &a.vaultUI
	switch cmdID {
	case uintptr(cmdIDVaultOpenCreate):
		clearEditControlText(a.editVaultClient)
		clearEditControlText(a.editVaultMasterPw)
		clearEditControlText(a.editVaultConfirmPw)
		a.mu.Lock()
		a.vaultState.view = vaultViewCreate
		if a.vaultState.vaultType == "" {
			a.vaultState.vaultType = "personal"
		}
		a.vaultState.feedback = ""
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultTypePersonal):
		a.mu.Lock()
		a.vaultState.vaultType = "personal"
		a.vaultState.feedback = ""
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultTypeShared):
		a.mu.Lock()
		a.vaultState.vaultType = "shared"
		a.vaultState.feedback = ""
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultCancelCreate):
		clearEditControlText(a.editVaultClient)
		clearEditControlText(a.editVaultMasterPw)
		clearEditControlText(a.editVaultConfirmPw)
		a.mu.Lock()
		a.vaultState.view = vaultViewList
		a.vaultState.feedback = ""
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultSubmitCreate):
		clientLabel := readEditControlText(a.editVaultClient)
		masterPw := readEditControlText(a.editVaultMasterPw)
		confirmPw := readEditControlText(a.editVaultConfirmPw)
		clearEditControlText(a.editVaultMasterPw)
		clearEditControlText(a.editVaultConfirmPw)

		a.mu.RLock()
		vt := a.vaultState.vaultType
		a.mu.RUnlock()

		dir, derr := trayVaultDataDir()
		if derr != nil {
			a.mu.Lock()
			a.vaultState.feedback = derr.Error()
			a.mu.Unlock()
			a.redrawWindow()
			return
		}
		deviceKey, kerr := loadOrCreateTrayDeviceKey(dir)
		if kerr != nil {
			a.mu.Lock()
			a.vaultState.feedback = kerr.Error()
			a.mu.Unlock()
			a.redrawWindow()
			return
		}
		defer zeroBytes(deviceKey)

		rec, recKey, err := createVaultWithDeviceKey(vt, clientLabel, masterPw, confirmPw, deviceKey, time.Now().UTC())
		if err != nil {
			a.mu.Lock()
			a.vaultState.feedback = err.Error()
			a.mu.Unlock()
			a.redrawWindow()
			return
		}
		existing, _ := loadLocalVaultRecords(dir)
		existing = append(existing, rec)
		_ = saveLocalVaultRecords(dir, existing)
		a.mu.Lock()
		a.vaultState.vaults = existing
		a.vaultState.selectedVaultID = rec.ID
		a.vaultState.recoveryKeyOnce = recKey
		a.vaultState.view = vaultViewRecovery
		a.vaultState.feedback = ""
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultCopyRecovery):
		a.mu.RLock()
		recKey := a.vaultState.recoveryKeyOnce
		a.mu.RUnlock()
		if recKey != "" && copySecretToClipboardWithAutoClear(a.hwnd, recKey, trayClipboardClearDelay, nil) {
			a.mu.Lock()
			a.vaultState.feedback = "Recovery key copied. Clipboard clears in 30 seconds."
			a.mu.Unlock()
			a.redrawWindow()
		}

	case uintptr(cmdIDVaultRecoveryDone):
		a.mu.Lock()
		a.vaultState.recoveryKeyOnce = ""
		a.vaultState.view = vaultViewList
		a.vaultState.feedback = "Vault created on this computer."
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultOpenUnlock):
		clearEditControlText(u.editUnlockPw)
		a.mu.Lock()
		a.vaultState.view = vaultViewUnlock
		a.vaultState.feedback = ""
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultCancelUnlock):
		clearEditControlText(u.editUnlockPw)
		a.mu.Lock()
		a.vaultState.view = vaultViewList
		a.vaultState.feedback = ""
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultSubmitUnlock):
		pw := readEditControlText(u.editUnlockPw)
		clearEditControlText(u.editUnlockPw)
		dir, err := trayVaultDataDir()
		if err != nil {
			a.mu.Lock()
			a.vaultState.feedback = err.Error()
			a.mu.Unlock()
			a.redrawWindow()
			return
		}
		deviceKey, err := loadOrCreateTrayDeviceKey(dir)
		if err != nil {
			a.mu.Lock()
			a.vaultState.feedback = err.Error()
			a.mu.Unlock()
			a.redrawWindow()
			return
		}
		defer zeroBytes(deviceKey)

		a.mu.RLock()
		var targetRec *localVaultRecord
		for i := range a.vaultState.vaults {
			if a.vaultState.vaults[i].ID == a.vaultState.selectedVaultID || a.vaultState.selectedVaultID == "" {
				r := a.vaultState.vaults[i]
				targetRec = &r
				break
			}
		}
		a.mu.RUnlock()
		if targetRec == nil {
			a.mu.Lock()
			a.vaultState.feedback = "No vault available to unlock."
			a.mu.Unlock()
			a.redrawWindow()
			return
		}

		vek, err := unlockLocalVault(*targetRec, deviceKey, pw)
		if err != nil {
			a.mu.Lock()
			a.vaultState.feedback = err.Error()
			a.mu.Unlock()
			a.redrawWindow()
			return
		}
		encItems, _ := loadEncryptedVaultItems(dir, targetRec.ID)
		decrypted := make([]trayDecryptedVaultItem, 0, len(encItems))
		for _, enc := range encItems {
			if dec, derr := decryptTrayVaultItem(vek, enc); derr == nil {
				decrypted = append(decrypted, dec)
			}
		}
		a.mu.Lock()
		a.vaultState.selectedVaultID = targetRec.ID
		a.vaultState.unlockedVEK = vek
		a.vaultState.items = decrypted
		a.vaultState.filterSection = vaultFilterAll
		a.vaultState.selectedIdx = 0
		a.vaultState.revealSecret = false
		a.vaultState.view = vaultViewItems
		a.vaultState.feedback = "Vault unlocked."
		if a.vaultState.offline {
			a.vaultState.feedback = "Vault unlocked (Offline mode)."
		}
		a.resetTrayAutoLockTimerLocked()
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultLockNow):
		a.mu.Lock()
		a.lockTrayVaultLocked("Vault locked.")
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultCycleAutoLock):
		a.mu.Lock()
		switch a.vaultState.autoLockMinutes {
		case 5:
			a.vaultState.autoLockMinutes = 15
		case 15:
			a.vaultState.autoLockMinutes = 30
		default:
			a.vaultState.autoLockMinutes = 5
		}
		a.vaultState.feedback = fmt.Sprintf("Auto lock set to %d minutes.", a.vaultState.autoLockMinutes)
		a.resetTrayAutoLockTimerLocked()
		a.mu.Unlock()
		a.redrawWindow()

	case uintptr(cmdIDVaultFilterAll), uintptr(cmdIDVaultFilterFav), uintptr(cmdIDVaultFilterTrash):
		a.mu.Lock()
		switch cmdID {
		case uintptr(cmdIDVaultFilterAll):
			a.vaultState.filterSection = vaultFilterAll
		case uintptr(cmdIDVaultFilterFav):
			a.vaultState.filterSection = vaultFilterFavourites
		case uintptr(cmdIDVaultFilterTrash):
			a.vaultState.filterSection = vaultFilterTrash
		}
		a.vaultState.selectedIdx = 0
		a.vaultState.revealSecret = false
		a.resetTrayAutoLockTimerLocked()
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultFilterFolder):
		a.mu.Lock()
		folders := collectTrayVaultFolders(a.vaultState.items)
		if len(folders) == 0 {
			a.vaultState.feedback = "No folders yet. Add a folder name to any item."
		} else {
			nextIdx := 0
			if a.vaultState.filterSection == vaultFilterFolder {
				for i, f := range folders {
					if f == a.vaultState.selectedFolder {
						nextIdx = (i + 1) % len(folders)
						break
					}
				}
			}
			a.vaultState.filterSection = vaultFilterFolder
			a.vaultState.selectedFolder = folders[nextIdx]
			a.vaultState.selectedIdx = 0
			a.vaultState.feedback = "Showing folder: " + folders[nextIdx]
		}
		a.resetTrayAutoLockTimerLocked()
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultApplySearch):
		q := readEditControlText(u.editSearch)
		a.mu.Lock()
		a.vaultState.searchQuery = q
		a.vaultState.selectedIdx = 0
		a.resetTrayAutoLockTimerLocked()
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultPrevItem), uintptr(cmdIDVaultNextItem):
		a.mu.Lock()
		filtered := filterTrayVaultItems(a.vaultState.items, a.vaultState.filterSection, a.vaultState.selectedFolder, a.vaultState.searchQuery)
		if len(filtered) > 0 {
			if cmdID == uintptr(cmdIDVaultPrevItem) {
				a.vaultState.selectedIdx = (a.vaultState.selectedIdx - 1 + len(filtered)) % len(filtered)
			} else {
				a.vaultState.selectedIdx = (a.vaultState.selectedIdx + 1) % len(filtered)
			}
			a.vaultState.revealSecret = false
		}
		a.resetTrayAutoLockTimerLocked()
		a.mu.Unlock()
		a.redrawWindow()

	case uintptr(cmdIDVaultToggleReveal):
		a.mu.Lock()
		a.vaultState.revealSecret = !a.vaultState.revealSecret
		a.resetTrayAutoLockTimerLocked()
		a.mu.Unlock()
		a.redrawWindow()

	case uintptr(cmdIDVaultCopyUser), uintptr(cmdIDVaultCopySecret), uintptr(cmdIDVaultCopyTOTP):
		a.mu.RLock()
		filtered := filterTrayVaultItems(a.vaultState.items, a.vaultState.filterSection, a.vaultState.selectedFolder, a.vaultState.searchQuery)
		idx := a.vaultState.selectedIdx
		a.mu.RUnlock()
		if len(filtered) == 0 || idx < 0 || idx >= len(filtered) {
			return
		}
		it := filtered[idx]
		var val, label string
		switch cmdID {
		case uintptr(cmdIDVaultCopyUser):
			val, label = it.Payload.Username, "Username"
			if it.Type == "identity" {
				val, label = it.Payload.Email, "Email"
			} else if it.Type == "card" {
				val, label = it.Payload.CardholderName, "Cardholder"
			}
		case uintptr(cmdIDVaultCopySecret):
			val, label = it.Payload.Password, "Password"
			if it.Type == "card" {
				val, label = it.Payload.CardNumber, "Card number"
			} else if it.Type == "note" {
				val, label = it.Payload.Notes, "Note"
			}
		case uintptr(cmdIDVaultCopyTOTP):
			if code, _, err := computeTrayTOTP(it.Payload.TOTPSecret, time.Now()); err == nil {
				val, label = code, "Authenticator code"
			}
		}
		if val != "" && copySecretToClipboardWithAutoClear(a.hwnd, val, trayClipboardClearDelay, func() {
			a.mu.Lock()
			a.vaultState.feedback = "Clipboard cleared."
			a.mu.Unlock()
			a.redrawWindow()
		}) {
			a.mu.Lock()
			a.vaultState.feedback = label + " copied. Clipboard clears in 30 seconds."
			a.resetTrayAutoLockTimerLocked()
			a.mu.Unlock()
			a.redrawWindow()
		}

	case uintptr(cmdIDVaultToggleFav):
		a.mu.Lock()
		filtered := filterTrayVaultItems(a.vaultState.items, a.vaultState.filterSection, a.vaultState.selectedFolder, a.vaultState.searchQuery)
		if len(filtered) > 0 && a.vaultState.selectedIdx < len(filtered) {
			targetID := filtered[a.vaultState.selectedIdx].ID
			for i := range a.vaultState.items {
				if a.vaultState.items[i].ID == targetID {
					a.vaultState.items[i].Payload.Favourite = !a.vaultState.items[i].Payload.Favourite
					a.vaultState.items[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
					break
				}
			}
			_ = a.saveCurrentTrayVaultItemsLocked()
			a.vaultState.feedback = "Updated favourite."
		}
		a.resetTrayAutoLockTimerLocked()
		a.mu.Unlock()
		a.redrawWindow()

	case uintptr(cmdIDVaultMoveTrash):
		a.mu.Lock()
		filtered := filterTrayVaultItems(a.vaultState.items, a.vaultState.filterSection, a.vaultState.selectedFolder, a.vaultState.searchQuery)
		if len(filtered) > 0 && a.vaultState.selectedIdx < len(filtered) {
			targetID := filtered[a.vaultState.selectedIdx].ID
			nowIso := time.Now().UTC().Format(time.RFC3339)
			for i := range a.vaultState.items {
				if a.vaultState.items[i].ID == targetID {
					a.vaultState.items[i].DeletedAt = nowIso
					a.vaultState.items[i].UpdatedAt = nowIso
					break
				}
			}
			_ = a.saveCurrentTrayVaultItemsLocked()
			a.vaultState.selectedIdx = 0
			a.vaultState.feedback = "Item moved to Trash."
		}
		a.resetTrayAutoLockTimerLocked()
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultRestoreItem):
		a.mu.Lock()
		filtered := filterTrayVaultItems(a.vaultState.items, a.vaultState.filterSection, a.vaultState.selectedFolder, a.vaultState.searchQuery)
		if len(filtered) > 0 && a.vaultState.selectedIdx < len(filtered) {
			targetID := filtered[a.vaultState.selectedIdx].ID
			nowIso := time.Now().UTC().Format(time.RFC3339)
			for i := range a.vaultState.items {
				if a.vaultState.items[i].ID == targetID {
					a.vaultState.items[i].DeletedAt = ""
					a.vaultState.items[i].UpdatedAt = nowIso
					break
				}
			}
			_ = a.saveCurrentTrayVaultItemsLocked()
			a.vaultState.selectedIdx = 0
			a.vaultState.feedback = "Item restored from Trash."
		}
		a.resetTrayAutoLockTimerLocked()
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultAskPurge):
		a.mu.Lock()
		filtered := filterTrayVaultItems(a.vaultState.items, a.vaultState.filterSection, a.vaultState.selectedFolder, a.vaultState.searchQuery)
		if len(filtered) > 0 && a.vaultState.selectedIdx < len(filtered) {
			a.vaultState.purgeItemID = filtered[a.vaultState.selectedIdx].ID
			a.vaultState.view = vaultViewConfirmPurge
		}
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultCancelPurge):
		a.mu.Lock()
		a.vaultState.purgeItemID = ""
		a.vaultState.view = vaultViewItems
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultConfirmPurge):
		a.mu.Lock()
		targetID := a.vaultState.purgeItemID
		kept := make([]trayDecryptedVaultItem, 0, len(a.vaultState.items))
		for _, it := range a.vaultState.items {
			if it.ID != targetID {
				kept = append(kept, it)
			}
		}
		a.vaultState.items = kept
		a.vaultState.purgeItemID = ""
		a.vaultState.selectedIdx = 0
		a.vaultState.view = vaultViewItems
		_ = a.saveCurrentTrayVaultItemsLocked()
		a.vaultState.feedback = "Item permanently deleted."
		a.resetTrayAutoLockTimerLocked()
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultAddItem):
		clearEditControlText(u.editFormName)
		clearEditControlText(u.editFormFolder)
		clearEditControlText(u.editFormField1)
		clearEditControlText(u.editFormField2)
		clearEditControlText(u.editFormField3)
		clearEditControlText(u.editFormField4)
		clearEditControlText(u.editFormNotes)
		a.mu.Lock()
		a.vaultState.editingItemID = ""
		a.vaultState.formType = "password"
		a.vaultState.view = vaultViewItemForm
		a.vaultState.feedback = ""
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultEditItem):
		a.mu.RLock()
		filtered := filterTrayVaultItems(a.vaultState.items, a.vaultState.filterSection, a.vaultState.selectedFolder, a.vaultState.searchQuery)
		idx := a.vaultState.selectedIdx
		a.mu.RUnlock()
		if len(filtered) == 0 || idx < 0 || idx >= len(filtered) {
			return
		}
		it := filtered[idx]
		setEditControlText(u.editFormName, it.Payload.Name)
		setEditControlText(u.editFormFolder, it.Payload.Folder)
		setEditControlText(u.editFormNotes, it.Payload.Notes)
		switch it.Type {
		case "card":
			setEditControlText(u.editFormField1, it.Payload.CardholderName)
			setEditControlText(u.editFormField2, it.Payload.CardNumber)
			setEditControlText(u.editFormField3, it.Payload.CardExpiry)
			setEditControlText(u.editFormField4, it.Payload.CardCVV)
		case "identity":
			setEditControlText(u.editFormField1, it.Payload.FullName)
			setEditControlText(u.editFormField2, it.Payload.Email)
			setEditControlText(u.editFormField3, it.Payload.Phone)
			setEditControlText(u.editFormField4, it.Payload.Address)
		default:
			setEditControlText(u.editFormField1, it.Payload.Username)
			setEditControlText(u.editFormField2, it.Payload.Password)
			setEditControlText(u.editFormField3, it.Payload.URL)
			setEditControlText(u.editFormField4, it.Payload.TOTPSecret)
		}
		a.mu.Lock()
		a.vaultState.editingItemID = it.ID
		a.vaultState.formType = it.Type
		a.vaultState.view = vaultViewItemForm
		a.vaultState.feedback = ""
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultFormTypeLogin), uintptr(cmdIDVaultFormTypeNote), uintptr(cmdIDVaultFormTypeCard), uintptr(cmdIDVaultFormTypeId):
		a.mu.Lock()
		switch cmdID {
		case uintptr(cmdIDVaultFormTypeLogin):
			a.vaultState.formType = "password"
		case uintptr(cmdIDVaultFormTypeNote):
			a.vaultState.formType = "note"
		case uintptr(cmdIDVaultFormTypeCard):
			a.vaultState.formType = "card"
		case uintptr(cmdIDVaultFormTypeId):
			a.vaultState.formType = "identity"
		}
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultFormCancel):
		a.mu.Lock()
		a.vaultState.view = vaultViewItems
		a.vaultState.feedback = ""
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultFormSave):
		name := strings.TrimSpace(readEditControlText(u.editFormName))
		if name == "" {
			a.mu.Lock()
			a.vaultState.feedback = "Enter a name for this item."
			a.mu.Unlock()
			a.redrawWindow()
			return
		}
		folder := strings.TrimSpace(readEditControlText(u.editFormFolder))
		f1 := strings.TrimSpace(readEditControlText(u.editFormField1))
		f2 := readEditControlText(u.editFormField2)
		f3 := strings.TrimSpace(readEditControlText(u.editFormField3))
		f4 := strings.TrimSpace(readEditControlText(u.editFormField4))
		notes := strings.TrimSpace(readEditControlText(u.editFormNotes))

		a.mu.Lock()
		ft := a.vaultState.formType
		payload := trayVaultItemPayload{Name: name, Folder: folder, Notes: notes}
		switch ft {
		case "card":
			payload.CardholderName = f1
			payload.CardNumber = strings.TrimSpace(f2)
			payload.CardExpiry = f3
			payload.CardCVV = f4
		case "identity":
			payload.FullName = f1
			payload.Email = strings.TrimSpace(f2)
			payload.Phone = f3
			payload.Address = f4
		case "password":
			payload.Username = f1
			payload.Password = f2
			payload.URL = f3
			payload.TOTPSecret = f4
		}
		nowIso := time.Now().UTC().Format(time.RFC3339)
		if a.vaultState.editingItemID != "" {
			for i := range a.vaultState.items {
				if a.vaultState.items[i].ID == a.vaultState.editingItemID {
					payload.Favourite = a.vaultState.items[i].Payload.Favourite
					a.vaultState.items[i].Type = ft
					a.vaultState.items[i].Payload = payload
					a.vaultState.items[i].UpdatedAt = nowIso
					break
				}
			}
		} else {
			a.vaultState.items = append(a.vaultState.items, trayDecryptedVaultItem{
				ID:        newVaultUUID(),
				Type:      ft,
				Payload:   payload,
				CreatedAt: nowIso,
				UpdatedAt: nowIso,
			})
		}
		_ = a.saveCurrentTrayVaultItemsLocked()
		a.vaultState.view = vaultViewItems
		a.vaultState.feedback = "Item saved and encrypted locally."
		a.resetTrayAutoLockTimerLocked()
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultOpenGen), uintptr(cmdIDVaultFormGenPw):
		a.mu.Lock()
		if a.vaultState.genConfig.Length == 0 {
			a.vaultState.genConfig = defaultTrayGeneratorConfig()
		}
		a.vaultState.genReturnToForm = cmdID == uintptr(cmdIDVaultFormGenPw)
		if val, err := generateTrayPassword(a.vaultState.genConfig); err == nil {
			a.vaultState.genValue = val
		}
		a.vaultState.view = vaultViewGenerator
		a.vaultState.feedback = ""
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultGenRegen), uintptr(cmdIDVaultGenToggleUpper), uintptr(cmdIDVaultGenToggleLower),
		uintptr(cmdIDVaultGenToggleDigits), uintptr(cmdIDVaultGenToggleSym),
		uintptr(cmdIDVaultGenTogglePhrase), uintptr(cmdIDVaultGenCycleLen):
		a.mu.Lock()
		switch cmdID {
		case uintptr(cmdIDVaultGenToggleUpper):
			a.vaultState.genConfig.Upper = !a.vaultState.genConfig.Upper
		case uintptr(cmdIDVaultGenToggleLower):
			a.vaultState.genConfig.Lower = !a.vaultState.genConfig.Lower
		case uintptr(cmdIDVaultGenToggleDigits):
			a.vaultState.genConfig.Digits = !a.vaultState.genConfig.Digits
		case uintptr(cmdIDVaultGenToggleSym):
			a.vaultState.genConfig.Symbols = !a.vaultState.genConfig.Symbols
		case uintptr(cmdIDVaultGenTogglePhrase):
			a.vaultState.genConfig.Passphrase = !a.vaultState.genConfig.Passphrase
		case uintptr(cmdIDVaultGenCycleLen):
			switch a.vaultState.genConfig.Length {
			case 12:
				a.vaultState.genConfig.Length = 16
			case 16:
				a.vaultState.genConfig.Length = 20
			case 20:
				a.vaultState.genConfig.Length = 24
			case 24:
				a.vaultState.genConfig.Length = 32
			default:
				a.vaultState.genConfig.Length = 12
			}
		}
		val, err := generateTrayPassword(a.vaultState.genConfig)
		if err != nil {
			a.vaultState.feedback = err.Error()
		} else {
			a.vaultState.genValue = val
			a.vaultState.feedback = ""
		}
		a.mu.Unlock()
		a.redrawWindow()

	case uintptr(cmdIDVaultGenCopy):
		a.mu.RLock()
		val := a.vaultState.genValue
		a.mu.RUnlock()
		if val != "" && copySecretToClipboardWithAutoClear(a.hwnd, val, trayClipboardClearDelay, nil) {
			a.mu.Lock()
			a.vaultState.feedback = "Generated password copied. Clipboard clears in 30 seconds."
			a.mu.Unlock()
			a.redrawWindow()
		}

	case uintptr(cmdIDVaultGenUse):
		a.mu.Lock()
		val := a.vaultState.genValue
		a.vaultState.view = vaultViewItemForm
		a.mu.Unlock()
		setEditControlText(u.editFormField2, val)
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultGenBack):
		a.mu.Lock()
		if a.vaultState.genReturnToForm {
			a.vaultState.view = vaultViewItemForm
		} else if a.vaultState.unlockedVEK != nil {
			a.vaultState.view = vaultViewItems
		} else {
			a.vaultState.view = vaultViewList
		}
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultOpenIE):
		clearEditControlText(u.editIEPath)
		clearEditControlText(u.editIEPass)
		a.mu.Lock()
		a.vaultState.importPreview = nil
		a.vaultState.view = vaultViewImportExport
		a.vaultState.feedback = ""
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultIEBack):
		clearEditControlText(u.editIEPass)
		a.mu.Lock()
		a.vaultState.importPreview = nil
		a.vaultState.view = vaultViewItems
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultIEPreview):
		filePath := strings.TrimSpace(readEditControlText(u.editIEPath))
		pass := readEditControlText(u.editIEPass)
		if filePath == "" {
			a.mu.Lock()
			a.vaultState.feedback = "Enter the path to a CSV or JSON file."
			a.mu.Unlock()
			a.redrawWindow()
			return
		}
		// #nosec G304 -- user-selected local import file path entered explicitly in the tray UI.
		raw, err := os.ReadFile(filepath.Clean(filePath))
		if err != nil {
			a.mu.Lock()
			a.vaultState.feedback = "Could not read file: " + err.Error()
			a.mu.Unlock()
			a.redrawWindow()
			return
		}
		a.mu.RLock()
		existing := append([]trayDecryptedVaultItem(nil), a.vaultState.items...)
		a.mu.RUnlock()
		prev, err := parseTrayVaultImport(raw, pass, existing)
		if err != nil {
			a.mu.Lock()
			a.vaultState.importPreview = nil
			a.vaultState.feedback = err.Error()
			a.mu.Unlock()
			a.redrawWindow()
			return
		}
		a.mu.Lock()
		a.vaultState.importPreview = &prev
		a.vaultState.feedback = fmt.Sprintf("Ready: %d new item(s), %d duplicate(s) detected.", prev.NewCount, prev.DuplicateCount)
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultIEImport):
		a.mu.Lock()
		prev := a.vaultState.importPreview
		if prev == nil {
			a.mu.Unlock()
			return
		}
		nowIso := time.Now().UTC().Format(time.RFC3339)
		imported := 0
		for _, c := range prev.Candidates {
			if c.IsDuplicate {
				continue
			}
			a.vaultState.items = append(a.vaultState.items, trayDecryptedVaultItem{
				ID:        newVaultUUID(),
				Type:      c.Type,
				Payload:   c.Payload,
				CreatedAt: nowIso,
				UpdatedAt: nowIso,
			})
			imported++
		}
		_ = a.saveCurrentTrayVaultItemsLocked()
		a.vaultState.importPreview = nil
		a.vaultState.feedback = fmt.Sprintf("Imported %d new item(s).", imported)
		a.resetTrayAutoLockTimerLocked()
		a.mu.Unlock()
		a.repositionButtons()
		a.redrawWindow()

	case uintptr(cmdIDVaultIEExportEnc):
		outPath := strings.TrimSpace(readEditControlText(u.editIEPath))
		pass := readEditControlText(u.editIEPass)
		clearEditControlText(u.editIEPass)
		if outPath == "" {
			a.mu.Lock()
			a.vaultState.feedback = "Enter an output file path for the encrypted export."
			a.mu.Unlock()
			a.redrawWindow()
			return
		}
		a.mu.RLock()
		itemsCopy := append([]trayDecryptedVaultItem(nil), a.vaultState.items...)
		a.mu.RUnlock()
		encBytes, err := exportTrayEncryptedJSON(itemsCopy, pass, time.Now().UTC())
		if err != nil {
			a.mu.Lock()
			a.vaultState.feedback = err.Error()
			a.mu.Unlock()
			a.redrawWindow()
			return
		}
		if err := os.WriteFile(filepath.Clean(outPath), encBytes, 0o600); err != nil {
			a.mu.Lock()
			a.vaultState.feedback = "Unable to save export: " + err.Error()
			a.mu.Unlock()
			a.redrawWindow()
			return
		}
		a.mu.Lock()
		a.vaultState.feedback = "Encrypted Ruru JSON export saved."
		a.mu.Unlock()
		a.redrawWindow()

	case uintptr(cmdIDVaultIEExportPlain):
		outPath := strings.TrimSpace(readEditControlText(u.editIEPath))
		masterPw := readEditControlText(u.editIEPass)
		clearEditControlText(u.editIEPass)
		if outPath == "" {
			a.mu.Lock()
			a.vaultState.feedback = "Enter an output file path for the plain export."
			a.mu.Unlock()
			a.redrawWindow()
			return
		}
		dir, err := trayVaultDataDir()
		if err != nil {
			return
		}
		deviceKey, err := loadOrCreateTrayDeviceKey(dir)
		if err != nil {
			return
		}
		defer zeroBytes(deviceKey)
		a.mu.RLock()
		var rec *localVaultRecord
		for i := range a.vaultState.vaults {
			if a.vaultState.vaults[i].ID == a.vaultState.selectedVaultID {
				r := a.vaultState.vaults[i]
				rec = &r
				break
			}
		}
		itemsCopy := append([]trayDecryptedVaultItem(nil), a.vaultState.items...)
		a.mu.RUnlock()
		if rec == nil {
			return
		}
		verifiedVek, err := unlockLocalVault(*rec, deviceKey, masterPw)
		if err != nil {
			a.mu.Lock()
			a.vaultState.feedback = "Master password verification failed: " + err.Error()
			a.mu.Unlock()
			a.redrawWindow()
			return
		}
		zeroBytes(verifiedVek)
		plainDoc := buildTrayPlainExport(itemsCopy, time.Now().UTC())
		raw, err := json.MarshalIndent(plainDoc, "", "  ")
		if err != nil {
			return
		}
		if err := os.WriteFile(filepath.Clean(outPath), raw, 0o600); err != nil {
			a.mu.Lock()
			a.vaultState.feedback = "Unable to save plain export: " + err.Error()
			a.mu.Unlock()
			a.redrawWindow()
			return
		}
		a.mu.Lock()
		a.vaultState.feedback = "Unencrypted export saved. Protect this file and delete temporary copies."
		a.mu.Unlock()
		a.redrawWindow()
	}
}
