//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

type fileKey struct {
	priv    *ecdsa.PrivateKey
	path    string
	name    string
	backend Backend
}

// defaultKeyDir returns the platform-appropriate default key directory.
func defaultKeyDir() string {
	if runtime.GOOS == "darwin" {
		return "/usr/local/var/lib/ruru-agent/keys"
	}
	return "/var/lib/ruru-agent/keys"
}

// OpenOrCreate opens or creates a strict 0600 ECDSA P-256 identity key inside
// an 0700 directory on non-Windows hosts (T-079).
func OpenOrCreate(opts Options) (Key, error) {
	name := opts.KeyName
	if name == "" {
		name = DefaultKeyName
	}
	if err := ValidateKeyName(name); err != nil {
		return nil, err
	}
	dir := opts.KeyDir
	if dir == "" {
		dir = defaultKeyDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("identity: create key dir: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("identity: open key root: %w", err)
	}
	defer func() { _ = root.Close() }()

	fileName := name + ".key"
	fullPath := filepath.Join(dir, fileName)

	backend := BackendLinuxFile
	if runtime.GOOS == "darwin" {
		backend = BackendDarwinFile
	}
	if info, err := root.Stat(fileName); err == nil {
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%w: %s has mode %o", ErrUnsafeKeyPerms, fullPath, info.Mode().Perm())
		}
		f, err := root.Open(fileName)
		if err != nil {
			return nil, err
		}
		raw, rerr := io.ReadAll(io.LimitReader(f, 16<<10))
		_ = f.Close()
		if rerr != nil {
			return nil, rerr
		}
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, errors.New("identity: malformed PEM key file")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("identity: parse PKCS#8 key: %w", err)
		}
		ec, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("identity: expected ECDSA P-256 key")
		}
		return &fileKey{priv: ec, path: fullPath, name: name, backend: backend}, nil
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("identity: generate P-256 key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	f, err := root.OpenFile(fileName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("identity: write key file: %w", err)
	}
	if _, err := f.Write(pemBytes); err != nil {
		_ = f.Close()
		_ = root.Remove(fileName)
		return nil, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return &fileKey{priv: priv, path: fullPath, name: name, backend: backend}, nil
}

func (k *fileKey) Public() crypto.PublicKey { return k.priv.Public() }
func (k *fileKey) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return k.priv.Sign(r, digest, opts)
}
func (k *fileKey) Backend() Backend { return k.backend }
func (k *fileKey) KeyName() string  { return k.name }
func (k *fileKey) Exportable() bool { return true }
func (k *fileKey) Delete() error    { return os.Remove(k.path) }
func (k *fileKey) Close() error     { return nil }
