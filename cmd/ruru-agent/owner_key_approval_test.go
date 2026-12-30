// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/agent/report"
	"github.com/ruru-security/ruru/internal/agent/state"
	"github.com/ruru-security/ruru/internal/ipc"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

type fakeOwnerKeyClient struct {
	checkCalls   int
	approveCalls int
	status       report.OwnerKeyApprovalStatus
	roots        []signedcmd.RootAuthenticator
	err          error
}

func (f *fakeOwnerKeyClient) CheckOwnerKeyApproval(_ context.Context) (report.OwnerKeyApprovalStatus, error) {
	f.checkCalls++
	return f.status, f.err
}

func (f *fakeOwnerKeyClient) ApproveOwnerKey(_ context.Context, _ string) ([]signedcmd.RootAuthenticator, error) {
	f.approveCalls++
	return f.roots, f.err
}

func makeValidTestIdentity(t *testing.T, now time.Time, roots []signedcmd.RootAuthenticator) *state.Identity {
	t.Helper()
	const (
		tenantID = "11111111-1111-4111-8111-111111111111"
		deviceID = "22222222-2222-4222-8222-222222222222"
	)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Ruru Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	devKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen dev key: %v", err)
	}
	uTenant, _ := url.Parse("urn:ruru:tenant:" + tenantID)
	uDevice, _ := url.Parse("urn:ruru:device:" + deviceID)
	devTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: deviceID},
		URIs:         []*url.URL{uTenant, uDevice},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	devDER, err := x509.CreateCertificate(rand.Reader, devTmpl, caCert, &devKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create dev cert: %v", err)
	}
	return &state.Identity{
		Version:            1,
		DeviceID:           deviceID,
		TenantID:           tenantID,
		Status:             "active",
		CertDER:            devDER,
		CAPEM:              caPEM,
		CAPin:              sha256.Sum256(caCert.RawSubjectPublicKeyInfo),
		Servers:            []string{"https://127.0.0.1:8443"},
		RootAuthenticators: roots,
		RenewAt:            now.Add(12 * time.Hour),
		EnrolledAt:         now.Add(-time.Hour),
	}
}

func makeTestRootAuth(t *testing.T, keyID, adminID string) signedcmd.RootAuthenticator {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen root key: %v", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatalf("marshal spki: %v", err)
	}
	return signedcmd.RootAuthenticator{
		KeyID:         keyID,
		AdminID:       adminID,
		PublicKeySPKI: base64.RawURLEncoding.EncodeToString(spki),
	}
}

func TestOwnerKeyApproverPinsOnceAuditsAndRefusesReplace(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	const reqID = "33333333-3333-4333-8333-333333333333"

	id := makeValidTestIdentity(t, now, nil)
	id.InstallationID = "44444444-4444-4444-8444-444444444444"
	id.AllowedOrigins = []string{"https://localhost:8443"}
	if err := state.Save(dir, id, now); err != nil {
		t.Fatalf("save initial identity: %v", err)
	}

	root1 := makeTestRootAuth(t, "root-key-1", "owner-1")
	root2 := makeTestRootAuth(t, "root-key-2", "owner-2")

	cli := &fakeOwnerKeyClient{
		status: report.OwnerKeyApprovalStatus{
			Pending:   true,
			RequestID: reqID,
			ExpiresAt: now.Add(15 * time.Minute).Format(time.RFC3339),
		},
		roots: []signedcmd.RootAuthenticator{root1},
	}
	cache := newStatusCacheWithClock(dir, func() time.Time { return now })
	approver := newOwnerKeyApprover(id, dir, cli, cache, func() time.Time { return now })

	// 1. Agent with no pinned roots polls server and exposes pending approval via IPC status.
	if err := approver.PollPending(context.Background()); err != nil {
		t.Fatalf("PollPending: %v", err)
	}
	if cli.checkCalls != 1 {
		t.Fatalf("checkCalls = %d, want 1", cli.checkCalls)
	}
	// The owner confirmed in the console, so polling pins the roots by itself
	// once, with no click on this computer.
	if len(id.RootAuthenticators) != 1 || id.RootAuthenticators[0].KeyID != "root-key-1" {
		t.Fatalf("pinned roots = %+v, want root-key-1", id.RootAuthenticators)
	}
	if cache.Snapshot().OwnerKeyApproval != nil {
		t.Fatal("expected pending approval to be cleared after pinning")
	}

	// Persisted identity on disk holds the pinned root.
	loaded, err := state.Load(dir, now)
	if err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	if len(loaded.RootAuthenticators) != 1 || loaded.RootAuthenticators[0].KeyID != "root-key-1" {
		t.Fatalf("loaded roots = %+v, want root-key-1", loaded.RootAuthenticators)
	}

	// Audit event written without raw key material.
	auditRaw, err := os.ReadFile(filepath.Join(dir, ownerKeyAuditFileName))
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}
	if strings.Contains(string(auditRaw), root1.PublicKeySPKI) {
		t.Fatal("audit file must not contain raw public key material")
	}
	var ev ownerKeyAuditEvent
	if err := json.Unmarshal(auditRaw, &ev); err != nil {
		t.Fatalf("unmarshal audit event: %v", err)
	}
	if ev.Action != "owner_key.pinned" || ev.RequestID != reqID || ev.RootCount != 1 {
		t.Fatalf("audit event = %+v", ev)
	}

	// 4. Subsequent PollPending does NOT call server once roots are pinned.
	cli.roots = []signedcmd.RootAuthenticator{root2}
	if err := approver.PollPending(context.Background()); err != nil {
		t.Fatalf("PollPending after pin: %v", err)
	}
	if cli.checkCalls != 1 {
		t.Fatalf("checkCalls after pin = %d, want still 1", cli.checkCalls)
	}

	// 5. Attempting to replace existing roots through this path is strictly refused.
	if _, ipcErr := approver.ApproveOwnerKey(reqID); ipcErr == nil || ipcErr.Code != ipc.ErrAccess {
		t.Fatalf("replace attempt err = %+v, want E_ACCESS", ipcErr)
	}
	if len(id.RootAuthenticators) != 1 || id.RootAuthenticators[0].KeyID != "root-key-1" {
		t.Fatalf("existing roots must not be replaced: %+v", id.RootAuthenticators)
	}
}
