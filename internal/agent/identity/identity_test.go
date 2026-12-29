// SPDX-License-Identifier: AGPL-3.0-only
package identity

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"runtime"
	"testing"
)

func randomTestKeyName(t *testing.T) string {
	t.Helper()
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return "RuruTestKey-" + hex.EncodeToString(b[:])
}

func TestOpenOrCreateNonExportableKeySignReopenAndCSR(t *testing.T) {
	keyName := randomTestKeyName(t)
	opts := Options{
		KeyName:    keyName,
		MachineKey: false, // Current user KSP so test runs without Admin elevation on Windows
		PreferTPM:  true,
		KeyDir:     t.TempDir(),
	}

	k, err := OpenOrCreate(opts)
	if err != nil {
		t.Fatalf("OpenOrCreate: %v", err)
	}
	defer func() {
		if err := k.Delete(); err != nil {
			t.Errorf("Delete cleanup failed: %v", err)
		}
	}()

	t.Logf("created agent key on backend=%s name=%s", k.Backend(), k.KeyName())

	if runtime.GOOS == "windows" {
		if k.Backend() != BackendWindowsCNGTPM && k.Backend() != BackendWindowsCNGSoftware {
			t.Fatalf("expected Windows CNG backend, got %s", k.Backend())
		}
		if k.Exportable() {
			t.Fatal("SECURITY FAILURE: Windows CNG private key reported Exportable() == true")
		}
	}

	pub, ok := k.Public().(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("expected *ecdsa.PublicKey, got %T", k.Public())
	}

	// Sign a SHA-256 digest and verify with standard library crypto/ecdsa.
	msg := []byte("ruru-agent-mtls-handshake-transcript")
	digest := sha256.Sum256(msg)
	sig, err := k.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		t.Fatal("ECDSA signature produced by hardware/CNG key failed verification")
	}

	// Create and verify a real PKCS#10 enrollment CSR binding tenant + device UUID.
	tenantID := "11111111-1111-1111-1111-111111111111"
	deviceID := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	csrDER, err := CreateEnrollmentCSR(k, tenantID, deviceID)
	if err != nil {
		t.Fatalf("CreateEnrollmentCSR: %v", err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatalf("ParseCertificateRequest: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("CSR signature invalid: %v", err)
	}
	if csr.Subject.CommonName != deviceID || len(csr.URIs) != 2 {
		t.Fatalf("unexpected CSR identity: CN=%q URIs=%v", csr.Subject.CommonName, csr.URIs)
	}

	// Close handle and re-open the same persisted key -> identical public key.
	origBytes, err := pub.Bytes()
	if err != nil {
		t.Fatalf("pub.Bytes: %v", err)
	}
	if err := k.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := OpenOrCreate(opts)
	if err != nil {
		t.Fatalf("reopen OpenOrCreate: %v", err)
	}
	k = reopened // ensure defer deletes the reopened handle
	pub2, ok := reopened.Public().(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("reopened public key not *ecdsa.PublicKey")
	}
	gotBytes, err := pub2.Bytes()
	if err != nil || !bytes.Equal(gotBytes, origBytes) {
		t.Fatal("reopened persisted key did not match original public key")
	}
}

func TestWindowsSoftwareKSPFallbackWithoutTPM(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows CNG Software KSP fallback test runs on Windows")
	}

	keyName := randomTestKeyName(t)
	k, err := OpenOrCreate(Options{
		KeyName:          keyName,
		MachineKey:       false,
		PreferTPM:        true,
		ForceSoftwareKSP: true, // simulates VM without vTPM
	})
	if err != nil {
		t.Fatalf("Software KSP fallback failed: %v", err)
	}
	defer func() {
		_ = k.Delete()
	}()

	if k.Backend() != BackendWindowsCNGSoftware {
		t.Fatalf("expected BackendWindowsCNGSoftware, got %s", k.Backend())
	}
	if k.Exportable() {
		t.Fatal("Software KSP fallback key MUST still be non-exportable")
	}

	digest := sha256.Sum256([]byte("vm-without-tpm-test"))
	sig, err := k.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("Software KSP Sign: %v", err)
	}
	if !ecdsa.VerifyASN1(k.Public().(*ecdsa.PublicKey), digest[:], sig) {
		t.Fatal("Software KSP signature failed verification")
	}
}
