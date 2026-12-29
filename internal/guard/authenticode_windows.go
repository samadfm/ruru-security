// SPDX-License-Identifier: AGPL-3.0-only
//go:build windows

package guard

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modWintrust            = windows.NewLazySystemDLL("wintrust.dll")
	procWinVerifyTrust     = modWintrust.NewProc("WinVerifyTrust")
	modCrypt32Guard        = windows.NewLazySystemDLL("crypt32.dll")
	procCryptQueryObject   = modCrypt32Guard.NewProc("CryptQueryObject")
	procCryptMsgClose      = modCrypt32Guard.NewProc("CryptMsgClose")
	procCertGetNameStringW = modCrypt32Guard.NewProc("CertGetNameStringW")
)

const (
	wtdUIAll                  = 1
	wtdUINone                 = 2
	wtdRevokeNone             = 0
	wtdChoiceFile             = 1
	wtdStateActionVerify      = 1
	wtdStateActionClose       = 2
	certQueryObjectFile       = 1
	certQueryContentFlagPKCS7 = 1 << 10
	certQueryFormatFlagBinary = 1 << 1
	cmsgSignerInfoParam       = 6
	certNameSimpleDisplayType = 4
	pkcs7AsnEncoding          = 0x00010001
	invalidHandleValue        = ^uintptr(0)
)

// WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
var actionGenericVerifyV2 = windows.GUID{
	Data1: 0x00AAC56B,
	Data2: 0xCD44,
	Data3: 0x11D0,
	Data4: [8]byte{0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE},
}

type winTrustFileInfo struct {
	cbStruct      uint32
	pcwszFilePath *uint16
	_             windows.Handle
	_             *windows.GUID
}

type winTrustData struct {
	cbStruct            uint32
	pPolicyCallbackData uintptr
	pSIPClientData      uintptr
	dwUIChoice          uint32
	fdwRevocationChecks uint32
	dwUnionChoice       uint32
	pFile               *winTrustFileInfo
	dwStateAction       uint32
	hWVTStateData       windows.Handle
	pwszURLReference    *uint16
	dwProvFlags         uint32
	dwUIContext         uint32
	pSignatureSettings  uintptr
}

// VerifyAuthenticodeSignature verifies that path has a trusted, untampered
// Windows Authenticode signature via WinVerifyTrust and extracts the signing
// certificate's display publisher name.
func VerifyAuthenticodeSignature(path string) (AuthenticodeInfo, error) {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return AuthenticodeInfo{}, err
	}

	fileInfo := winTrustFileInfo{
		cbStruct:      uint32(unsafe.Sizeof(winTrustFileInfo{})), // #nosec G103
		pcwszFilePath: pathPtr,
	}
	trustData := winTrustData{
		cbStruct:            uint32(unsafe.Sizeof(winTrustData{})), // #nosec G103
		dwUIChoice:          wtdUINone,
		fdwRevocationChecks: wtdRevokeNone,
		dwUnionChoice:       wtdChoiceFile,
		pFile:               &fileInfo,
		dwStateAction:       wtdStateActionVerify,
	}

	// #nosec G103 -- WinVerifyTrust Win32 ABI requires pointers to GUID and WINTRUST_DATA.
	status, _, _ := procWinVerifyTrust.Call(
		invalidHandleValue,
		uintptr(unsafe.Pointer(&actionGenericVerifyV2)), // #nosec G103
		uintptr(unsafe.Pointer(&trustData)),             // #nosec G103
	)
	defer func() {
		trustData.dwStateAction = wtdStateActionClose
		// #nosec G103 -- closes WVT state handle allocated during verify.
		_, _, _ = procWinVerifyTrust.Call(
			invalidHandleValue,
			uintptr(unsafe.Pointer(&actionGenericVerifyV2)), // #nosec G103
			uintptr(unsafe.Pointer(&trustData)),             // #nosec G103
		)
	}()

	if status != 0 {
		return AuthenticodeInfo{Valid: false}, fmt.Errorf("WinVerifyTrust returned 0x%x", status)
	}

	pub, err := extractAuthenticodePublisher(pathPtr)
	if err != nil {
		return AuthenticodeInfo{Valid: false}, err
	}
	return AuthenticodeInfo{Valid: true, Publisher: pub}, nil
}

func extractAuthenticodePublisher(pathPtr *uint16) (string, error) {
	var (
		encodingType uint32
		contentType  uint32
		formatType   uint32
		hStore       windows.Handle
		hMsg         uintptr
	)
	// #nosec G103 -- Win32 CryptQueryObject ABI requires pointers to output parameters.
	r1, _, err := procCryptQueryObject.Call(
		certQueryObjectFile,
		uintptr(unsafe.Pointer(pathPtr)), // #nosec G103
		certQueryContentFlagPKCS7,
		certQueryFormatFlagBinary,
		0,
		uintptr(unsafe.Pointer(&encodingType)), // #nosec G103
		uintptr(unsafe.Pointer(&contentType)),  // #nosec G103
		uintptr(unsafe.Pointer(&formatType)),   // #nosec G103
		uintptr(unsafe.Pointer(&hStore)),       // #nosec G103
		uintptr(unsafe.Pointer(&hMsg)),         // #nosec G103
		0,
	)
	if r1 == 0 {
		return "", fmt.Errorf("CryptQueryObject failed: %w", err)
	}
	if hStore != 0 {
		defer func() { _ = windows.CertCloseStore(hStore, 0) }()
	}
	if hMsg != 0 {
		defer func() { _, _, _ = procCryptMsgClose.Call(hMsg) }()
	}

	// Enumerate certificates in the embedded PKCS#7 store and locate the leaf
	// code-signing certificate (excluding self-signed CAs when leaf is present).
	var leaf *windows.CertContext
	var prev *windows.CertContext
	for {
		cur, enumErr := windows.CertEnumCertificatesInStore(hStore, prev)
		if enumErr != nil || cur == nil {
			break
		}
		name := certSimpleDisplayName(cur)
		if name != "" {
			leaf = cur
			// Prefer the first non-CA certificate (embedded code signer).
			if !isCACert(cur) {
				break
			}
		}
		prev = cur
	}
	if leaf == nil {
		return "", errors.New("no signer certificate found in Authenticode signature")
	}
	pub := certSimpleDisplayName(leaf)
	if pub == "" {
		return "", errors.New("empty signer display name")
	}
	return pub, nil
}

func certSimpleDisplayName(ctx *windows.CertContext) string {
	buf := make([]uint16, 256)
	// #nosec G103 -- CertGetNameStringW populates caller UTF-16 buffer.
	n, _, _ := procCertGetNameStringW.Call(
		uintptr(unsafe.Pointer(ctx)), // #nosec G103
		certNameSimpleDisplayType,
		0,
		0,
		uintptr(unsafe.Pointer(&buf[0])), // #nosec G103
		uintptr(len(buf)),
	)
	if n <= 1 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func isCACert(ctx *windows.CertContext) bool {
	if ctx == nil || ctx.EncodedCert == nil || ctx.Length == 0 {
		return false
	}
	// Check key usage or basic constraints via standard x509 parsing.
	// #nosec G103 -- EncodedCert/Length is valid DER buffer owned by CertContext.
	raw := unsafe.Slice(ctx.EncodedCert, ctx.Length)
	cert, err := parseX509Minimal(raw)
	if err != nil {
		return false
	}
	return cert
}
