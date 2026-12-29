//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	msPlatformCryptoProvider = "Microsoft Platform Crypto Provider"
	msSoftwareKSP            = "Microsoft Software Key Storage Provider"
	bcryptECDSAP256Alg       = "ECDSA_P256"
	bcryptECCPublicBlob      = "ECCPUBLICBLOB"
	bcryptECCPrivateBlob     = "ECCPRIVATEBLOB"
	ncryptExportPolicyProp   = "Export Policy"

	ncryptMachineKeyFlag uint32 = 0x00000020
	ncryptSilentFlag     uint32 = 0x00000040
	ecdsaPubP256Magic    uint32 = 0x31534345 // "ECS1"
	p256CoordBytes              = 32
)

var (
	ncryptDLL                 = windows.NewLazySystemDLL("ncrypt.dll")
	procNCryptOpenStorageProv = ncryptDLL.NewProc("NCryptOpenStorageProvider")
	procNCryptOpenKey         = ncryptDLL.NewProc("NCryptOpenKey")
	procNCryptCreatePersKey   = ncryptDLL.NewProc("NCryptCreatePersistedKey")
	procNCryptSetProperty     = ncryptDLL.NewProc("NCryptSetProperty")
	procNCryptFinalizeKey     = ncryptDLL.NewProc("NCryptFinalizeKey")
	procNCryptExportKey       = ncryptDLL.NewProc("NCryptExportKey")
	procNCryptSignHash        = ncryptDLL.NewProc("NCryptSignHash")
	procNCryptDeleteKey       = ncryptDLL.NewProc("NCryptDeleteKey")
	procNCryptFreeObject      = ncryptDLL.NewProc("NCryptFreeObject")
)

type cngKey struct {
	mu      sync.Mutex
	hProv   uintptr
	hKey    uintptr
	pub     *ecdsa.PublicKey
	backend Backend
	name    string
	closed  bool
}

// OpenOrCreate opens an existing persisted Windows CNG ECDSA P-256 key or
// creates a new non-exportable one: tries the TPM 2.0 KSP first, then falls
// back to the Microsoft Software KSP (never writes a private key file).
func OpenOrCreate(opts Options) (Key, error) {
	name := opts.KeyName
	if name == "" {
		name = DefaultKeyName
	}
	if err := ValidateKeyName(name); err != nil {
		return nil, err
	}

	var openFlags uint32 = ncryptSilentFlag
	if opts.MachineKey {
		openFlags |= ncryptMachineKeyFlag
	}

	// 1. Try opening an existing persisted key (TPM first, then Software KSP).
	if opts.PreferTPM && !opts.ForceSoftwareKSP {
		if k, err := openCNGKey(msPlatformCryptoProvider, BackendWindowsCNGTPM, name, openFlags); err == nil {
			return k, nil
		}
	}
	if k, err := openCNGKey(msSoftwareKSP, BackendWindowsCNGSoftware, name, openFlags); err == nil {
		return k, nil
	}

	// 2. Create a new strictly non-exportable ECDSA P-256 key (TPM first, Software fallback).
	var tpmErr error
	if opts.PreferTPM && !opts.ForceSoftwareKSP {
		k, err := createCNGKey(msPlatformCryptoProvider, BackendWindowsCNGTPM, name, openFlags)
		if err == nil {
			return k, nil
		}
		tpmErr = err
	}

	k, err := createCNGKey(msSoftwareKSP, BackendWindowsCNGSoftware, name, openFlags)
	if err != nil {
		if tpmErr != nil {
			return nil, fmt.Errorf("identity: TPM KSP failed (%v) and Software KSP failed (%w)", tpmErr, err)
		}
		return nil, fmt.Errorf("identity: Software KSP failed: %w", err)
	}
	return k, nil
}

func openCNGKey(providerName string, backend Backend, keyName string, flags uint32) (*cngKey, error) {
	hProv, err := openStorageProvider(providerName)
	if err != nil {
		return nil, err
	}

	namePtr, err := windows.UTF16PtrFromString(keyName)
	if err != nil {
		freeNCryptObject(hProv)
		return nil, err
	}

	var hKey uintptr
	// #nosec G103 -- Win32 NCryptOpenKey requires UTF-16 name pointer and out handle pointer.
	r, _, _ := procNCryptOpenKey.Call(
		hProv,
		uintptr(unsafe.Pointer(&hKey)),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(flags),
	)
	if r != 0 || hKey == 0 {
		freeNCryptObject(hProv)
		return nil, fmt.Errorf("NCryptOpenKey(%s, %s) failed: 0x%08x", providerName, keyName, uint64(r&0xFFFFFFFF))
	}

	pub, err := exportECDSAPublicKey(hKey)
	if err != nil {
		freeNCryptObject(hKey)
		freeNCryptObject(hProv)
		return nil, err
	}
	return &cngKey{
		hProv:   hProv,
		hKey:    hKey,
		pub:     pub,
		backend: backend,
		name:    keyName,
	}, nil
}

func createCNGKey(providerName string, backend Backend, keyName string, flags uint32) (*cngKey, error) {
	hProv, err := openStorageProvider(providerName)
	if err != nil {
		return nil, err
	}

	algPtr, _ := windows.UTF16PtrFromString(bcryptECDSAP256Alg)
	namePtr, err := windows.UTF16PtrFromString(keyName)
	if err != nil {
		freeNCryptObject(hProv)
		return nil, err
	}

	var hKey uintptr
	// #nosec G103 -- Win32 NCryptCreatePersistedKey requires UTF-16 pointers and out handle pointer.
	r, _, _ := procNCryptCreatePersKey.Call(
		hProv,
		uintptr(unsafe.Pointer(&hKey)),
		uintptr(unsafe.Pointer(algPtr)),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(flags&ncryptMachineKeyFlag),
	)
	if r != 0 || hKey == 0 {
		freeNCryptObject(hProv)
		return nil, fmt.Errorf("NCryptCreatePersistedKey(%s) failed: 0x%08x", providerName, uint64(r&0xFFFFFFFF))
	}

	// Enforce strictly non-exportable private key (Export Policy = 0).
	propPtr, _ := windows.UTF16PtrFromString(ncryptExportPolicyProp)
	var exportPolicy uint32 // 0 = no export allowed
	// #nosec G103 -- Win32 NCryptSetProperty takes pointer to uint32 policy value.
	r, _, _ = procNCryptSetProperty.Call(
		hKey,
		uintptr(unsafe.Pointer(propPtr)),
		uintptr(unsafe.Pointer(&exportPolicy)),
		uintptr(unsafe.Sizeof(exportPolicy)),
		0,
	)
	if r != 0 {
		freeNCryptObject(hKey)
		freeNCryptObject(hProv)
		return nil, fmt.Errorf("NCryptSetProperty(Export Policy=0) failed: 0x%08x", uint64(r&0xFFFFFFFF))
	}

	r, _, _ = procNCryptFinalizeKey.Call(hKey, uintptr(ncryptSilentFlag))
	if r != 0 {
		freeNCryptObject(hKey)
		freeNCryptObject(hProv)
		return nil, fmt.Errorf("NCryptFinalizeKey(%s) failed: 0x%08x", providerName, uint64(r&0xFFFFFFFF))
	}

	pub, err := exportECDSAPublicKey(hKey)
	if err != nil {
		_, _, _ = procNCryptDeleteKey.Call(hKey, 0)
		freeNCryptObject(hProv)
		return nil, err
	}
	return &cngKey{
		hProv:   hProv,
		hKey:    hKey,
		pub:     pub,
		backend: backend,
		name:    keyName,
	}, nil
}

func openStorageProvider(providerName string) (uintptr, error) {
	provPtr, err := windows.UTF16PtrFromString(providerName)
	if err != nil {
		return 0, err
	}
	var hProv uintptr
	// #nosec G103 -- Win32 NCryptOpenStorageProvider requires UTF-16 provider name and out handle.
	r, _, _ := procNCryptOpenStorageProv.Call(
		uintptr(unsafe.Pointer(&hProv)),
		uintptr(unsafe.Pointer(provPtr)),
		0,
	)
	if r != 0 || hProv == 0 {
		return 0, fmt.Errorf("NCryptOpenStorageProvider(%s) failed: 0x%08x", providerName, uint64(r&0xFFFFFFFF))
	}
	return hProv, nil
}

func exportECDSAPublicKey(hKey uintptr) (*ecdsa.PublicKey, error) {
	blobTypePtr, _ := windows.UTF16PtrFromString(bcryptECCPublicBlob)
	var needed uint32
	// #nosec G103 -- Win32 NCryptExportKey queries required buffer size.
	r, _, _ := procNCryptExportKey.Call(
		hKey,
		0,
		uintptr(unsafe.Pointer(blobTypePtr)),
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&needed)),
		0,
	)
	if r != 0 || needed < 8+2*p256CoordBytes || needed > 4096 {
		return nil, fmt.Errorf("NCryptExportKey(ECCPUBLICBLOB size) failed: 0x%08x (size=%d)", uint64(r&0xFFFFFFFF), needed)
	}

	buf := make([]byte, needed)
	var actual uint32
	// #nosec G103 -- Win32 NCryptExportKey populates caller-allocated byte slice.
	r, _, _ = procNCryptExportKey.Call(
		hKey,
		0,
		uintptr(unsafe.Pointer(blobTypePtr)),
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(needed),
		uintptr(unsafe.Pointer(&actual)),
		0,
	)
	if r != 0 || actual < 8+2*p256CoordBytes {
		return nil, fmt.Errorf("NCryptExportKey(ECCPUBLICBLOB) failed: 0x%08x", uint64(r&0xFFFFFFFF))
	}

	magic := binary.LittleEndian.Uint32(buf[0:4])
	cbKey := binary.LittleEndian.Uint32(buf[4:8])
	if magic != ecdsaPubP256Magic || cbKey != p256CoordBytes {
		return nil, fmt.Errorf("unexpected CNG ECC public blob header magic=0x%08x cbKey=%d", magic, cbKey)
	}

	xBytes := buf[8 : 8+p256CoordBytes]
	yBytes := buf[8+p256CoordBytes : 8+2*p256CoordBytes]

	uncompressed := make([]byte, 1+2*p256CoordBytes)
	uncompressed[0] = 0x04
	copy(uncompressed[1:1+p256CoordBytes], xBytes)
	copy(uncompressed[1+p256CoordBytes:], yBytes)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
	if err != nil {
		return nil, fmt.Errorf("CNG returned invalid P-256 public key: %w", err)
	}
	return pub, nil
}

// Public returns the ECDSA P-256 public key (crypto.Signer).
func (k *cngKey) Public() crypto.PublicKey {
	return k.pub
}

// Sign signs digest using Windows CNG without ever exposing the private key,
// returning an ASN.1 DER ECDSA signature compatible with Go crypto/tls.
func (k *cngKey) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != crypto.SHA256 {
		return nil, fmt.Errorf("identity: unsupported hash %v (P-256 requires SHA-256)", opts.HashFunc())
	}
	if len(digest) != p256CoordBytes {
		return nil, fmt.Errorf("identity: expected 32-byte SHA-256 digest, got %d", len(digest))
	}

	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed || k.hKey == 0 {
		return nil, errors.New("identity: key handle closed")
	}

	var sigLen uint32
	// #nosec G103 -- Win32 NCryptSignHash queries signature byte length.
	r, _, _ := procNCryptSignHash.Call(
		k.hKey,
		0,
		uintptr(unsafe.Pointer(&digest[0])),
		uintptr(len(digest)),
		0,
		0,
		uintptr(unsafe.Pointer(&sigLen)),
		uintptr(ncryptSilentFlag),
	)
	if r != 0 || sigLen != 2*p256CoordBytes {
		return nil, fmt.Errorf("NCryptSignHash(size) failed: 0x%08x (sigLen=%d)", uint64(r&0xFFFFFFFF), sigLen)
	}

	rawSig := make([]byte, sigLen)
	var written uint32
	// #nosec G103 -- Win32 NCryptSignHash writes raw r||s signature bytes.
	r, _, _ = procNCryptSignHash.Call(
		k.hKey,
		0,
		uintptr(unsafe.Pointer(&digest[0])),
		uintptr(len(digest)),
		uintptr(unsafe.Pointer(&rawSig[0])),
		uintptr(sigLen),
		uintptr(unsafe.Pointer(&written)),
		uintptr(ncryptSilentFlag),
	)
	if r != 0 || written != 2*p256CoordBytes {
		return nil, fmt.Errorf("NCryptSignHash failed: 0x%08x", uint64(r&0xFFFFFFFF))
	}

	type ecdsaSig struct {
		R, S *big.Int
	}
	return asn1.Marshal(ecdsaSig{
		R: new(big.Int).SetBytes(rawSig[:p256CoordBytes]),
		S: new(big.Int).SetBytes(rawSig[p256CoordBytes:]),
	})
}

// Exportable probes Windows CNG to confirm whether the private key can be
// exported as ECCPRIVATEBLOB; always returns false for keys created by Ruru.
func (k *cngKey) Exportable() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed || k.hKey == 0 {
		return false
	}
	blobTypePtr, _ := windows.UTF16PtrFromString(bcryptECCPrivateBlob)
	var needed uint32
	// #nosec G103 -- probing NCryptExportKey(ECCPRIVATEBLOB) to prove non-exportability.
	r, _, _ := procNCryptExportKey.Call(
		k.hKey,
		0,
		uintptr(unsafe.Pointer(blobTypePtr)),
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&needed)),
		0,
	)
	return r == 0
}

func (k *cngKey) Backend() Backend { return k.backend }
func (k *cngKey) KeyName() string  { return k.name }

// Delete permanently removes the persisted CNG key container and frees handles.
func (k *cngKey) Delete() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return nil
	}
	k.closed = true
	var err error
	if k.hKey != 0 {
		// NCryptDeleteKey accepts flags=0 (NCRYPT_SILENT_FLAG returns NTE_BAD_FLAGS on TPM KSP).
		r, _, _ := procNCryptDeleteKey.Call(k.hKey, 0)
		if r != 0 {
			err = fmt.Errorf("NCryptDeleteKey failed: 0x%08x", uint64(r&0xFFFFFFFF))
			freeNCryptObject(k.hKey)
		}
		k.hKey = 0
	}
	if k.hProv != 0 {
		freeNCryptObject(k.hProv)
		k.hProv = 0
	}
	return err
}

// Close releases Windows CNG handles without deleting the persisted key.
func (k *cngKey) Close() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return nil
	}
	k.closed = true
	if k.hKey != 0 {
		freeNCryptObject(k.hKey)
		k.hKey = 0
	}
	if k.hProv != 0 {
		freeNCryptObject(k.hProv)
		k.hProv = 0
	}
	return nil
}

func freeNCryptObject(h uintptr) {
	if h != 0 {
		_, _, _ = procNCryptFreeObject.Call(h)
	}
}
