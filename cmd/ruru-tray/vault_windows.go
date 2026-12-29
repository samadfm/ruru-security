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
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/ruru-security/ruru/internal/passwordvault"
)

const (
	vaultViewList     = 0
	vaultViewCreate   = 1
	vaultViewRecovery = 2

	minVaultMasterPasswordLen = 12
	vaultStoreFileName        = "vaults.json"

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

type trayVaultState struct {
	view            int
	vaultType       string // "personal" or "shared"
	vaults          []localVaultRecord
	feedback        string
	recoveryKeyOnce string // held in memory only while recovery screen is open, wiped on Done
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

// createVaultWithCrypto derives keys locally using internal/passwordvault
// (Argon2id + XChaCha20-Poly1305) and returns an encrypted localVaultRecord
// plus the formatted recovery key shown once. Sensitive key material is zeroed
// before returning.
func createVaultWithCrypto(vaultType, clientLabel, masterPassword, confirmPassword string, now time.Time) (localVaultRecord, string, []byte, error) {
	vt := strings.ToLower(strings.TrimSpace(vaultType))
	if vt != "personal" && vt != "shared" {
		return localVaultRecord{}, "", nil, errors.New("choose Personal vault or Shared vault")
	}
	label := strings.TrimSpace(clientLabel)
	if vt == "shared" && label == "" {
		return localVaultRecord{}, "", nil, errors.New("enter a Client name for a Shared vault")
	}
	if len(masterPassword) < minVaultMasterPasswordLen {
		return localVaultRecord{}, "", nil, fmt.Errorf("master password must be at least %d characters", minVaultMasterPasswordLen)
	}
	if masterPassword != confirmPassword {
		return localVaultRecord{}, "", nil, errors.New("master password and confirmation do not match")
	}

	params := passwordvault.DefaultArgon2Params()
	deviceKey, err := passwordvault.GenerateDeviceKey()
	if err != nil {
		return localVaultRecord{}, "", nil, err
	}
	salt, err := passwordvault.GenerateMasterKeySalt()
	if err != nil {
		zeroBytes(deviceKey)
		return localVaultRecord{}, "", nil, err
	}
	recoveryKey, err := passwordvault.GenerateRecoveryKey()
	if err != nil {
		zeroBytes(deviceKey)
		return localVaultRecord{}, "", nil, err
	}
	defer zeroBytes(recoveryKey)

	vek, err := passwordvault.GenerateRandomBytes(passwordvault.XChaChaKeySize)
	if err != nil {
		zeroBytes(deviceKey)
		return localVaultRecord{}, "", nil, err
	}
	defer zeroBytes(vek)

	masterKey, err := passwordvault.DeriveMasterKey(masterPassword, deviceKey, salt, params)
	if err != nil {
		zeroBytes(deviceKey)
		return localVaultRecord{}, "", nil, err
	}
	defer zeroBytes(masterKey)

	recoveryMasterKey, err := passwordvault.DeriveRecoveryMasterKey(recoveryKey, deviceKey, params)
	if err != nil {
		zeroBytes(deviceKey)
		return localVaultRecord{}, "", nil, err
	}
	defer zeroBytes(recoveryMasterKey)

	wrappedVEK, err := passwordvault.WrapKey(masterKey, vek)
	if err != nil {
		zeroBytes(deviceKey)
		return localVaultRecord{}, "", nil, err
	}
	recoveryWrapped, err := passwordvault.WrapKey(recoveryMasterKey, vek)
	if err != nil {
		zeroBytes(deviceKey)
		return localVaultRecord{}, "", nil, err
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
	return rec, formatRecoveryKey(recoveryKey), deviceKey, nil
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
}

func readEditControlText(hwnd windows.Handle) string {
	if hwnd == 0 {
		return ""
	}
	length, _, _ := procSendMessageW.Call(uintptr(hwnd), wmGetTextLength, 0, 0)
	if length == 0 || length > 1024 {
		return ""
	}
	buf := make([]uint16, length+1)
	// #nosec G103 -- reading UTF-16 text from Win32 EDIT control into Go slice.
	_, _, _ = procSendMessageW.Call(uintptr(hwnd), wmGetText, uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])))
	return windows.UTF16ToString(buf)
}

func clearEditControlText(hwnd windows.Handle) {
	if hwnd == 0 {
		return
	}
	emptyPtr, _ := windows.UTF16PtrFromString("")
	// #nosec G103 -- clearing Win32 EDIT control text.
	_, _, _ = procSendMessageW.Call(uintptr(hwnd), wmSetText, 0, uintptr(unsafe.Pointer(emptyPtr)))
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
	// #nosec G103 -- copying UTF-16 recovery key into GlobalAlloc clipboard buffer.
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
	if a.vaultState.view != vaultViewRecovery {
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
	view := a.vaultState.view
	vt := a.vaultState.vaultType
	a.mu.RUnlock()

	switch view {
	case vaultViewList:
		a.positionVaultControl(a.btnVaultOpenCreate, layout, a.scale(0), a.scale(48), a.scale(140), btnH)
	case vaultViewCreate:
		a.positionVaultControl(a.btnVaultTypePersonal, layout, a.scale(0), a.scale(72), a.scale(140), btnH)
		a.positionVaultControl(a.btnVaultTypeShared, layout, a.scale(152), a.scale(72), a.scale(140), btnH)
		fieldY := a.scale(124)
		editW := a.scale(320)
		editH := a.scale(28)
		if vt == "shared" {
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
	}
}

func (a *trayApp) paintVaultTab(hdc windows.Handle, x, y, w int32, colTextMain, colTextMute, colTeal uint32, scrollPos int32) {
	a.mu.RLock()
	st := a.vaultState
	vaultsCopy := append([]localVaultRecord(nil), st.vaults...)
	a.mu.RUnlock()

	y -= scrollPos
	switch st.view {
	case vaultViewList:
		a.drawTextWrapped(hdc, a.fontTitle, colTeal, rect{x, y, x + w, y + a.scale(34)}, "Password vault")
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
			a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, curY + a.scale(12), x + w, curY + a.scale(48)}, st.feedback)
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
	}
}

func (a *trayApp) handleVaultCommand(cmdID uintptr) {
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

		rec, recKey, deviceKey, err := createVaultWithCrypto(vt, clientLabel, masterPw, confirmPw, time.Now().UTC())
		zeroBytes(deviceKey)
		if err != nil {
			a.mu.Lock()
			a.vaultState.feedback = err.Error()
			a.mu.Unlock()
			a.redrawWindow()
			return
		}
		if dir, derr := trayVaultDataDir(); derr == nil {
			existing, _ := loadLocalVaultRecords(dir)
			existing = append(existing, rec)
			_ = saveLocalVaultRecords(dir, existing)
			a.mu.Lock()
			a.vaultState.vaults = existing
			a.mu.Unlock()
		}
		a.mu.Lock()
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
		if recKey != "" && copyTextToClipboard(a.hwnd, recKey) {
			a.mu.Lock()
			a.vaultState.feedback = "Recovery key copied to clipboard."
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
	}
}
