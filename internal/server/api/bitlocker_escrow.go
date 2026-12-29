// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"errors"
	"strings"
)

// Recovery keys that an agent sends over its mutual TLS channel are sealed by
// the server with its master key. The recovery key table was built for keys
// wrapped to a Client public key and requires a 12 byte nonce and a 32 byte
// public key, so server sealed rows carry all zero values of those lengths as
// a marker. The sealed value in Ciphertext holds its own nonce.
var (
	serverSealedNonce     = make([]byte, 12)
	serverSealedPublicKey = make([]byte, 32)
)

// IsServerSealedBitLockerKey reports whether the key was sealed by the server
// (all zero public key marker) instead of being wrapped to a Client public key.
func IsServerSealedBitLockerKey(k BitLockerRecoveryKey) bool {
	return len(k.ClientPublicKey) == len(serverSealedPublicKey) && bytes.Equal(k.ClientPublicKey, serverSealedPublicKey)
}

// EscrowBitLockerKey seals a recovery password reported by an agent and stores it.
func (s *PgStore) EscrowBitLockerKey(ctx context.Context, tenantID, deviceID, mount, keyID, recoveryPassword string) error {
	if s.SealBitLocker == nil {
		return errors.New("api: no key to seal BitLocker recovery keys")
	}
	sealed, err := s.SealBitLocker(tenantID, deviceID, mount, keyID, []byte(recoveryPassword))
	if err != nil {
		return err
	}
	_, err = s.CreateBitLockerRecoveryKey(ctx, BitLockerRecoveryKey{
		ClientID:        tenantID,
		DeviceID:        deviceID,
		Mount:           mount,
		KeyID:           keyID,
		Ciphertext:      sealed,
		Nonce:           append([]byte(nil), serverSealedNonce...),
		ClientPublicKey: append([]byte(nil), serverSealedPublicKey...),
	})
	return err
}

// OpenBitLockerRecoveryKey returns the recovery password of a server sealed key.
func (s *PgStore) OpenBitLockerRecoveryKey(_ context.Context, rec BitLockerRecoveryKey) (string, error) {
	if !IsServerSealedBitLockerKey(rec) {
		return "", errors.New("api: recovery key is not sealed by the server")
	}
	if s.OpenBitLocker == nil {
		return "", errors.New("api: no key to open BitLocker recovery keys")
	}
	plain, err := s.OpenBitLocker(rec.ClientID, rec.DeviceID, rec.Mount, rec.KeyID, rec.Ciphertext)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

const memBitLockerPrefix = "mem-sealed:"

// EscrowBitLockerKey stores a recovery password for tests. The in memory store
// is refused outside tests, so it does not seal.
func (m *MemStore) EscrowBitLockerKey(ctx context.Context, tenantID, deviceID, mount, keyID, recoveryPassword string) error {
	_, err := m.CreateBitLockerRecoveryKey(ctx, BitLockerRecoveryKey{
		ClientID:        tenantID,
		DeviceID:        deviceID,
		Mount:           mount,
		KeyID:           keyID,
		Ciphertext:      []byte(memBitLockerPrefix + recoveryPassword),
		Nonce:           append([]byte(nil), serverSealedNonce...),
		ClientPublicKey: append([]byte(nil), serverSealedPublicKey...),
	})
	return err
}

// OpenBitLockerRecoveryKey returns the recovery password stored by EscrowBitLockerKey.
func (m *MemStore) OpenBitLockerRecoveryKey(_ context.Context, rec BitLockerRecoveryKey) (string, error) {
	if !IsServerSealedBitLockerKey(rec) {
		return "", errors.New("api: recovery key is not sealed by the server")
	}
	return strings.TrimPrefix(string(rec.Ciphertext), memBitLockerPrefix), nil
}
