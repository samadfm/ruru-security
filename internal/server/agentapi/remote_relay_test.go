// SPDX-License-Identifier: AGPL-3.0-only
package agentapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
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
	"testing"
	"time"
)

func TestRemoteRelaySignedPolicyAndRemoteDesktopIDReport(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	tenantID := "11111111-1111-4111-8111-111111111111"
	deviceID := "22222222-2222-4222-8222-222222222222"

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tenantURI, _ := url.Parse("urn:ruru:tenant:" + tenantID)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(305),
		Subject:      pkix.Name{CommonName: deviceID},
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

	st := &captureDeviceStore{}
	h := &Handler{
		Store: st,
		Now:   func() time.Time { return now },
		OfferRemoteRelay: func(_ context.Context, tid, did string) *RemoteRelayPolicy {
			p, err := SignRemoteRelayPolicy("policy-test-1", priv, tid, did, "relay.example.nz:21116", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+=")
			if err != nil {
				t.Fatalf("SignRemoteRelayPolicy: %v", err)
			}
			return p
		},
	}

	mux := http.NewServeMux()
	h.Routes(mux)

	// 1. Policy endpoint delivers signed relay host + pinned public key over mTLS.
	req := httptest.NewRequest(http.MethodGet, "/agent/v1/policy", nil)
	req.TLS = tlsState
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /agent/v1/policy: got %d (%s)", rec.Code, rec.Body.String())
	}
	var pol Policy
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatalf("decode policy: %v", err)
	}
	if pol.RemoteRelay == nil {
		t.Fatal("expected remote_relay in policy, got nil")
	}
	verified, err := VerifyRemoteRelayPolicy(pub, *pol.RemoteRelay)
	if err != nil {
		t.Fatalf("VerifyRemoteRelayPolicy failed: %v", err)
	}
	if verified.TenantID != tenantID || verified.DeviceID != deviceID || verified.RelayHost != "relay.example.nz:21116" {
		t.Fatalf("unexpected verified payload: %+v", verified)
	}

	// Tampering with relay_public_key must fail verification.
	tampered := *pol.RemoteRelay
	tampered.RelayPublicKey = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ=="
	if _, err := VerifyRemoteRelayPolicy(pub, tampered); err == nil {
		t.Fatal("expected tampered remote relay policy to fail verification")
	}

	// 2. Report endpoint persists valid remote_desktop_id and rejects unsafe strings.
	body, _ := json.Marshal(Report{
		AgentVersion:    "0.1.0",
		Hostname:        "DESK-01",
		OSName:          "Windows 11",
		RemoteDesktopID: "987654321",
	})
	repReq := httptest.NewRequest(http.MethodPost, "/agent/v1/report", bytes.NewReader(body))
	repReq.TLS = tlsState
	repRec := httptest.NewRecorder()
	mux.ServeHTTP(repRec, repReq)
	if repRec.Code != http.StatusOK {
		t.Fatalf("POST /agent/v1/report: got %d (%s)", repRec.Code, repRec.Body.String())
	}
	if st.lastDevice.RemoteDesktopID != "987654321" {
		t.Fatalf("RemoteDesktopID = %q, want 987654321", st.lastDevice.RemoteDesktopID)
	}

	// Unsafe remote_desktop_id is dropped.
	if got := sanitizeRemoteDesktopID("12345; rm -rf /"); got != "" {
		t.Fatalf("expected unsafe remote_desktop_id to be dropped, got %q", got)
	}
}
