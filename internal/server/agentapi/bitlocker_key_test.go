// SPDX-License-Identifier: AGPL-3.0-only
package agentapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/api"
	srvenroll "github.com/ruru-security/ruru/internal/server/enroll"
	"github.com/ruru-security/ruru/internal/server/sync"
)

const (
	testEscrowMount    = "C:"
	testEscrowKeyID    = "{3F2504E0-4F89-41D3-9A0C-0305E82C3301}"
	testEscrowPassword = "111111-222222-333333-444444-555555-666666-777777-888888"
)

type stubActiveStore struct{ stubPendingStore }

func (stubActiveStore) AgentCertStatus(_ context.Context, _, _, _ string) (string, error) {
	return "active", nil
}

// escrowTLSState enrols a device and returns the TLS state an agent would present.
func escrowTLSState(t *testing.T) *tls.ConnectionState {
	t.Helper()
	now := time.Now().UTC()
	ca, err := srvenroll.NewCA("Escrow Test CA", now)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	devKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, devKey)
	mem := api.NewMemStore()
	c, _ := mem.CreateClient(context.Background(), api.Client{Name: "Escrow Co"})
	tok, _, _ := mem.CreateToken(context.Background(), c.ID, "Escrow", 2, time.Hour, true)
	en := &srvenroll.Enroller{CA: ca, Store: mem, Now: func() time.Time { return now }}
	res, err := en.Enroll(context.Background(), srvenroll.Request{
		Token:    tok,
		CSRPEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}),
		Hostname: "ESCROW-LAPTOP",
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	blk, _ := pem.Decode(res.CertPEM)
	devCert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return &tls.ConnectionState{
		Version:           tls.VersionTLS13,
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{devCert, ca.Cert},
		VerifiedChains:    [][]*x509.Certificate{{devCert, ca.Cert}},
	}
}

type escrowCall struct {
	tenantID, deviceID, mount, keyID, password string
}

func postEscrow(t *testing.T, h *Handler, tlsState *tls.ConnectionState, body string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	h.Routes(mux)
	req := httptest.NewRequest(http.MethodPost, "/agent/v1/bitlocker/key", strings.NewReader(body))
	req.TLS = tlsState
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestBitLockerKeyUploadStoresKeyForCertificateDevice(t *testing.T) {
	t.Parallel()
	tlsState := escrowTLSState(t)
	id, err := sync.ValidatePeerIdentity(tlsState)
	if err != nil {
		t.Fatalf("ValidatePeerIdentity: %v", err)
	}
	var calls []escrowCall
	h := &Handler{
		Store: stubActiveStore{},
		OnBitLockerKeyEscrow: func(_ context.Context, tenantID, deviceID, mount, keyID, pw string) error {
			calls = append(calls, escrowCall{tenantID, deviceID, mount, keyID, pw})
			return nil
		},
	}
	body := `{"mount":"` + testEscrowMount + `","key_id":"` + testEscrowKeyID + `","recovery_password":"` + testEscrowPassword + `"}`
	rec := postEscrow(t, h, tlsState, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if len(calls) != 1 {
		t.Fatalf("callback calls = %d, want 1", len(calls))
	}
	got := calls[0]
	if got.tenantID != id.TenantID || got.deviceID != id.DeviceID {
		t.Fatalf("callback got tenant %q device %q, want values from the certificate", got.tenantID, got.deviceID)
	}
	if got.mount != testEscrowMount || got.keyID != testEscrowKeyID || got.password != testEscrowPassword {
		t.Fatalf("callback did not receive the posted key material")
	}
	if strings.Contains(rec.Body.String(), testEscrowPassword) {
		t.Fatalf("response must never echo the recovery password")
	}
}

func TestBitLockerKeyUploadRejectsInvalidBodies(t *testing.T) {
	t.Parallel()
	tlsState := escrowTLSState(t)
	cases := map[string]string{
		"short password": `{"mount":"C:","key_id":"` + testEscrowKeyID + `","recovery_password":"111111-222222"}`,
		"letters":        `{"mount":"C:","key_id":"` + testEscrowKeyID + `","recovery_password":"aaaaaa-222222-333333-444444-555555-666666-777777-888888"}`,
		"bad mount":      `{"mount":"C:\\Windows","key_id":"` + testEscrowKeyID + `","recovery_password":"` + testEscrowPassword + `"}`,
		"bad key id":     `{"mount":"C:","key_id":"not-a-guid","recovery_password":"` + testEscrowPassword + `"}`,
		"unknown field":  `{"mount":"C:","key_id":"` + testEscrowKeyID + `","recovery_password":"` + testEscrowPassword + `","device_id":"other"}`,
		"not json":       `recovery`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			called := false
			h := &Handler{
				Store: stubActiveStore{},
				OnBitLockerKeyEscrow: func(context.Context, string, string, string, string, string) error {
					called = true
					return nil
				},
			}
			rec := postEscrow(t, h, tlsState, body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
			if called {
				t.Fatalf("callback must not run for an invalid body")
			}
		})
	}
}

func TestBitLockerKeyUploadRejectsOversizedBody(t *testing.T) {
	t.Parallel()
	tlsState := escrowTLSState(t)
	h := &Handler{
		Store: stubActiveStore{},
		OnBitLockerKeyEscrow: func(context.Context, string, string, string, string, string) error {
			t.Fatalf("callback must not run for an oversized body")
			return nil
		},
	}
	rec := postEscrow(t, h, tlsState, strings.Repeat("a", MaxBitLockerKeyBodyBytes+10))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}
}

func TestBitLockerKeyUploadPendingDeviceForbidden(t *testing.T) {
	t.Parallel()
	tlsState := escrowTLSState(t)
	h := &Handler{
		Store: stubPendingStore{},
		OnBitLockerKeyEscrow: func(context.Context, string, string, string, string, string) error {
			t.Fatalf("callback must not run for a pending device")
			return nil
		},
	}
	body := `{"mount":"C:","key_id":"` + testEscrowKeyID + `","recovery_password":"` + testEscrowPassword + `"}`
	rec := postEscrow(t, h, tlsState, body)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestBitLockerKeyUploadWithoutCertificateUnauthorized(t *testing.T) {
	t.Parallel()
	h := &Handler{
		Store: stubActiveStore{},
		OnBitLockerKeyEscrow: func(context.Context, string, string, string, string, string) error {
			t.Fatalf("callback must not run without a client certificate")
			return nil
		},
	}
	rec := postEscrow(t, h, nil, "{}")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}
