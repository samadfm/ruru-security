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
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/api"
	srvenroll "github.com/ruru-security/ruru/internal/server/enroll"
	"github.com/ruru-security/ruru/internal/server/remoterelay"
)

func TestAgentRemoteSessionWSAuthAndPairing(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	ca, err := srvenroll.NewCA("Remote WS Test CA", now)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	devKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, devKey)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}

	mem := api.NewMemStore()
	c, err := mem.CreateClient(context.Background(), api.Client{Name: "WS Test Co"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	tok, _, err := mem.CreateToken(context.Background(), c.ID, "WS", 2, time.Hour, false)
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	en := &srvenroll.Enroller{CA: ca, Store: mem, Now: func() time.Time { return now }}
	res, err := en.Enroll(context.Background(), srvenroll.Request{
		Token:    tok,
		CSRPEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}),
		Hostname: "WS-LAPTOP",
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	blk, _ := pem.Decode(res.CertPEM)
	clientTLSCert := tls.Certificate{
		Certificate: [][]byte{blk.Bytes},
		PrivateKey:  devKey,
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(ca.Cert)

	const sessionID = "33333333-3333-4333-8333-333333333333"
	hub := remoterelay.NewHub(remoterelay.Config{
		Now:         func() time.Time { return now },
		MaxDuration: 5 * time.Second,
		IdleTimeout: 2 * time.Second,
	})
	if err := hub.Register(remoterelay.SessionMeta{
		ID:        sessionID,
		TenantID:  c.ID,
		DeviceID:  res.DeviceID,
		StartedAt: now,
		ExpiresAt: now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	h := &Handler{
		Store:       stubActiveStore{},
		Now:         func() time.Time { return now },
		RemoteRelay: hub,
	}
	mux := http.NewServeMux()
	h.Routes(mux)
	mux.HandleFunc("GET /test-console/{sessionID}", func(w http.ResponseWriter, r *http.Request) {
		hub.ServeConsole(w, r, c.ID, r.PathValue("sessionID"))
	})

	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientCAs:  caPool,
		ClientAuth: tls.VerifyClientCertIfGiven,
	}
	ts.StartTLS()
	defer ts.Close()

	wsBase := "wss" + strings.TrimPrefix(ts.URL, "https")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Unauthenticated agent WS (no client cert) must fail with 401.
	noCertTLS := &tls.Config{InsecureSkipVerify: true} // #nosec G402 -- local httptest server in unit test
	_, respNoCert, err := remoterelay.Dial(ctx, wsBase+"/agent/v1/remote-sessions/"+sessionID+"/ws", nil, noCertTLS)
	if err == nil || respNoCert == nil || respNoCert.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated agent WS expected 401, got err=%v resp=%v", err, respNoCert)
	}

	// 2. Authenticated mTLS agent pairs with console and relays binary frames.
	agentTLS := &tls.Config{
		InsecureSkipVerify: true, // #nosec G402 -- local httptest server in unit test
		Certificates:       []tls.Certificate{clientTLSCert},
	}
	consoleConn, _, err := remoterelay.Dial(ctx, wsBase+"/test-console/"+sessionID, nil, noCertTLS)
	if err != nil {
		t.Fatalf("Dial console: %v", err)
	}
	defer func() { _ = consoleConn.Close(remoterelay.CloseNormal, "") }()

	agentConn, _, err := remoterelay.Dial(ctx, wsBase+"/agent/v1/remote-sessions/"+sessionID+"/ws", nil, agentTLS)
	if err != nil {
		t.Fatalf("Dial mTLS agent: %v", err)
	}
	defer func() { _ = agentConn.Close(remoterelay.CloseNormal, "") }()

	want := []byte("ruru-frame-bytes")
	if err := agentConn.WriteBinary(want, time.Now().Add(time.Second)); err != nil {
		t.Fatalf("agent WriteBinary: %v", err)
	}
	got, err := consoleConn.ReadBinary(4096, time.Now().Add(2*time.Second))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("console ReadBinary: got %q err=%v", got, err)
	}
}
