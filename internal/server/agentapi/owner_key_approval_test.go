// SPDX-License-Identifier: AGPL-3.0-only
package agentapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/api"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

func TestAgentOwnerKeyApprovalRoutes(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	const (
		tenantUUID = "11111111-1111-4111-8111-111111111111"
		deviceUUID = "22222222-2222-4222-8222-222222222222"
	)

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tenantURI, _ := url.Parse("urn:ruru:tenant:" + tenantUUID)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(201),
		Subject:      pkix.Name{CommonName: deviceUUID},
		URIs:         []*url.URL{tenantURI},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	tlsState := &tls.ConnectionState{
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{cert},
		VerifiedChains:    [][]*x509.Certificate{{cert}},
	}

	approvals := api.NewOwnerKeyApprovalStore()
	roots := []signedcmd.RootAuthenticator{{
		KeyID:         "root-cred-1",
		AdminID:       "owner-1",
		PublicKeySPKI: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEagenttestkey",
	}}

	h := &Handler{
		Store: &stubDetectionStore{},
		Now:   func() time.Time { return now },
		OwnerKeyTrust: func() (string, []string) {
			return "44444444-4444-4444-8444-444444444444", []string{"https://localhost:8443"}
		},
		CheckOwnerKeyApproval: func(_ context.Context, tid, did string, at time.Time) (string, time.Time, bool) {
			req, ok := approvals.PendingForDevice(tid, did, at)
			if !ok {
				return "", time.Time{}, false
			}
			return req.RequestID, req.ExpiresAt, true
		},
		ApproveOwnerKeyRelease: func(_ context.Context, tid, did, reqID string, at time.Time) ([]signedcmd.RootAuthenticator, error) {
			if _, err := approvals.ConsumeOnTrayApprove(tid, did, reqID, at); err != nil {
				return nil, err
			}
			return roots, nil
		},
	}
	mux := http.NewServeMux()
	h.Routes(mux)

	// 1. No TLS -> 401.
	recNoTLS := httptest.NewRecorder()
	mux.ServeHTTP(recNoTLS, httptest.NewRequest(http.MethodGet, "/agent/v1/owner-key-approval", nil))
	if recNoTLS.Code != http.StatusUnauthorized {
		t.Fatalf("no TLS GET = %d, want 401", recNoTLS.Code)
	}

	// 2. Before owner confirms in console: pending = false, approve refuses.
	reqCheck := httptest.NewRequest(http.MethodGet, "/agent/v1/owner-key-approval", nil)
	reqCheck.TLS = tlsState
	recCheck := httptest.NewRecorder()
	mux.ServeHTTP(recCheck, reqCheck)
	if recCheck.Code != http.StatusOK {
		t.Fatalf("GET check = %d %s", recCheck.Code, recCheck.Body.String())
	}
	var chk ownerKeyApprovalCheckResponse
	if err := json.Unmarshal(recCheck.Body.Bytes(), &chk); err != nil {
		t.Fatalf("unmarshal check: %v", err)
	}
	if chk.Pending {
		t.Fatal("expected pending=false before owner confirmation")
	}

	// 3. Owner confirms in console for this device.
	created := approvals.Create(tenantUUID, deviceUUID, "owner-1", "owner@ruru.nz", now)

	// 4. GET check returns pending=true with request_id, NEVER returns keys.
	reqCheck2 := httptest.NewRequest(http.MethodGet, "/agent/v1/owner-key-approval", nil)
	reqCheck2.TLS = tlsState
	recCheck2 := httptest.NewRecorder()
	mux.ServeHTTP(recCheck2, reqCheck2)
	if recCheck2.Code != http.StatusOK {
		t.Fatalf("GET check2 = %d %s", recCheck2.Code, recCheck2.Body.String())
	}
	if strings.Contains(recCheck2.Body.String(), "MFkwEwYHKoZIzj0") || strings.Contains(recCheck2.Body.String(), "root-cred-1") {
		t.Fatalf("check endpoint must never return key material: %s", recCheck2.Body.String())
	}
	var chk2 ownerKeyApprovalCheckResponse
	if err := json.Unmarshal(recCheck2.Body.Bytes(), &chk2); err != nil {
		t.Fatalf("unmarshal check2: %v", err)
	}
	if !chk2.Pending || chk2.RequestID != created.RequestID {
		t.Fatalf("check2 = %+v, want pending=true request_id=%s", chk2, created.RequestID)
	}

	// 5. POST approve with matching request_id releases roots once.
	approveBody, _ := json.Marshal(ownerKeyApproveRequest{RequestID: created.RequestID})
	reqApprove := httptest.NewRequest(http.MethodPost, "/agent/v1/owner-key-approval/approve", bytes.NewReader(approveBody))
	reqApprove.TLS = tlsState
	recApprove := httptest.NewRecorder()
	mux.ServeHTTP(recApprove, reqApprove)
	if recApprove.Code != http.StatusOK {
		t.Fatalf("POST approve = %d %s", recApprove.Code, recApprove.Body.String())
	}
	var rel struct {
		RootAuthenticators []signedcmd.RootAuthenticator `json:"root_authenticators"`
		InstallationID     string                        `json:"installation_id"`
		AllowedOrigins     []string                      `json:"allowed_origins"`
	}
	if err := json.Unmarshal(recApprove.Body.Bytes(), &rel); err != nil {
		t.Fatalf("unmarshal release: %v", err)
	}
	if len(rel.RootAuthenticators) != 1 || rel.RootAuthenticators[0].KeyID != "root-cred-1" {
		t.Fatalf("released roots = %+v, want root-cred-1", rel.RootAuthenticators)
	}
	if rel.InstallationID != "44444444-4444-4444-8444-444444444444" || len(rel.AllowedOrigins) != 1 || rel.AllowedOrigins[0] != "https://localhost:8443" {
		t.Fatalf("trust fields = %q %v", rel.InstallationID, rel.AllowedOrigins)
	}

	// 6. Replay of POST approve must fail with 404.
	reqReplay := httptest.NewRequest(http.MethodPost, "/agent/v1/owner-key-approval/approve", bytes.NewReader(approveBody))
	reqReplay.TLS = tlsState
	recReplay := httptest.NewRecorder()
	mux.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusNotFound {
		t.Fatalf("replay POST approve = %d, want 404", recReplay.Code)
	}
}
