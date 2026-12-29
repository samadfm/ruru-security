// SPDX-License-Identifier: AGPL-3.0-only
//go:build windows

package masterkey

import (
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modCrypt32              = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtectData    = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotectData  = modCrypt32.NewProc("CryptUnprotectData")
	dpapiEntropy            = []byte("ruru-server-masterkey-dpapi-v1")
	restrictedKeyFileSDDL   = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	unprivilegedKeyFileSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)"
)

const (
	cryptProtectUIForbidden  = 0x01
	cryptProtectLocalMachine = 0x04
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func makeBlob(b []byte) dataBlob {
	if len(b) == 0 {
		return dataBlob{}
	}
	// #nosec G115 -- caller slices are small key material (<= 8 KiB).
	return dataBlob{cbData: uint32(len(b)), pbData: &b[0]}
}

func dpapiProtect(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, ErrInvalidKey
	}
	in := makeBlob(plain)
	ent := makeBlob(dpapiEntropy)
	var out dataBlob
	flags := uint32(cryptProtectUIForbidden)
	if windows.GetCurrentProcessToken().IsElevated() {
		flags |= cryptProtectLocalMachine
	}
	// #nosec G103 -- Win32 CryptProtectData ABI requires pointers to DATA_BLOB structs.
	r1, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&in)), // #nosec G103
		0,
		uintptr(unsafe.Pointer(&ent)), // #nosec G103
		0,
		0,
		uintptr(flags),
		uintptr(unsafe.Pointer(&out)), // #nosec G103
	)
	if r1 == 0 {
		return nil, fmt.Errorf("masterkey: CryptProtectData failed: %w", err)
	}
	defer func() {
		if out.pbData != nil {
			// #nosec G103 -- LocalFree releases CryptProtectData output buffer.
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(out.pbData)))
		}
	}()
	// #nosec G103 -- out.pbData/out.cbData is owned buffer returned by CryptProtectData.
	return append([]byte(nil), unsafe.Slice(out.pbData, out.cbData)...), nil
}

func dpapiUnprotect(blob []byte) ([]byte, error) {
	if len(blob) == 0 {
		return nil, ErrInvalidKey
	}
	in := makeBlob(blob)
	ent := makeBlob(dpapiEntropy)
	var out dataBlob
	// #nosec G103 -- Win32 CryptUnprotectData ABI requires pointers to DATA_BLOB structs.
	r1, _, err := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&in)), // #nosec G103
		0,
		uintptr(unsafe.Pointer(&ent)), // #nosec G103
		0,
		0,
		uintptr(cryptProtectUIForbidden),
		uintptr(unsafe.Pointer(&out)), // #nosec G103
	)
	if r1 == 0 {
		return nil, fmt.Errorf("masterkey: CryptUnprotectData failed: %w", err)
	}
	defer func() {
		if out.pbData != nil {
			// #nosec G103 -- LocalFree releases CryptUnprotectData output buffer.
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(out.pbData)))
		}
	}()
	// #nosec G103 -- out.pbData/out.cbData is owned buffer returned by CryptUnprotectData.
	return append([]byte(nil), unsafe.Slice(out.pbData, out.cbData)...), nil
}

// checkKeyFilePermissions inspects the NTFS DACL on path and refuses files
// without a protected DACL (SE_DACL_PROTECTED) or accessible by Users,
// Authenticated Users, Everyone, Guests, or Anonymous Logon (A7).
func checkKeyFilePermissions(path string) error {
	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("masterkey: inspect ACL: %w", err)
	}
	control, _, err := sd.Control()
	if err != nil || (control&windows.SE_DACL_PROTECTED) == 0 {
		return ErrUnsafeKeyPerms
	}
	dacl, defaulted, err := sd.DACL()
	if err != nil || dacl == nil || defaulted {
		return ErrUnsafeKeyPerms
	}

	var forbiddenSIDs []*windows.SID
	for _, s := range []string{
		"S-1-1-0",      // Everyone
		"S-1-5-7",      // Anonymous Logon
		"S-1-5-11",     // Authenticated Users
		"S-1-5-32-545", // BUILTIN\Users
		"S-1-5-32-546", // BUILTIN\Guests
	} {
		sid, err := windows.StringToSid(s)
		if err == nil {
			forbiddenSIDs = append(forbiddenSIDs, sid)
		}
	}

	const accessAllowedACEType = 0
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil || ace == nil {
			continue
		}
		if ace.Header.AceType != accessAllowedACEType {
			continue
		}
		// #nosec G103 -- Win32 ACCESS_ALLOWED_ACE embeds inline SID starting at SidStart.
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		for _, bad := range forbiddenSIDs {
			if aceSID.Equals(bad) {
				return ErrUnsafeKeyPerms
			}
		}
	}
	return nil
}

func writeKeyFileRestricted(path string, content []byte) error {
	cleaned := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(cleaned))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	// Create empty file first and lock its protected DACL BEFORE writing key
	// bytes so key material never exists on disk with inherited Users: Read ACLs (A7).
	f, err := root.OpenFile(filepath.Base(cleaned), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	sddl := unprivilegedKeyFileSDDL
	if windows.GetCurrentProcessToken().IsElevated() {
		sddl = restrictedKeyFileSDDL
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("masterkey: parse SDDL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("masterkey: extract DACL: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(
		cleaned,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	); err != nil {
		return err
	}

	wf, err := root.OpenFile(filepath.Base(cleaned), os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := wf.Write(content); err != nil {
		_ = wf.Close()
		return err
	}
	return wf.Close()
}
