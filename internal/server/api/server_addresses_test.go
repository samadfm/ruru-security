// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

func TestServerAddressesAPISaveReissueAndReachabilityProbe(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()

	ca, err := serverenroll.NewCA("Ruru Test MSP", now)
	if err != nil {
		t.Fatal(err)
	}
	otherCA, err := serverenroll.NewCA("Wrong CA", now)
	if err != nil {
		t.Fatal(err)
	}

	// Start 2 local TLS 1.3 listeners: 1 with our Ruru CA, 1 with a different CA.
	startTLSListener := func(issuer *serverenroll.CA) string {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := issuer.IssueServer(&key.PublicKey, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, now)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			MinVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{{
				Certificate: [][]byte{leaf.Raw, issuer.Cert.Raw},
				PrivateKey:  key,
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					if tc, ok := conn.(*tls.Conn); ok {
						_ = tc.Handshake()
					}
				}(c)
			}
		}()
		return "https://" + ln.Addr().String()
	}

	goodAddr := startTLSListener(ca)
	wrongCAAddr := startTLSListener(otherCA)

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore})
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemStore()
	if err := store.SetInstallationMeta(ctx, "Test MSP", []string{goodAddr, wrongCAAddr}, "", ""); err != nil {
		t.Fatal(err)
	}

	var reissuedDNS []string
	srv, err := NewServer(Dependencies{
		CanonicalOrigin:        "https://localhost:9443",
		AllowedOrigins:         []string{"https://localhost:9443"},
		DefaultAgentPort:       "8443",
		DetectedAgentAddresses: []string{goodAddr},
		Store:                  store,
		Auth:                   authSvc,
		CA:                     ca,
		OnServerAddressesChanged: func(_ context.Context, dnsNames []string) error {
			reissuedDNS = append([]string(nil), dnsNames...)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ownerKey := newAPITestKey(t, "addr-owner-key")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	invPlain, _, err := authSvc.CreateInvite(ctx, owner.ID, "admin@ruru.local", auth.RoleMSPAdmin, nil)
	if err != nil {
		t.Fatal(err)
	}
	aKey := newAPITestKey(t, "addr-admin-key")
	aRegID, aRegCh, err := authSvc.BeginPasskeyRegistration(ctx, "admin@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	mspAdmin, err := authSvc.AcceptInvite(ctx, aRegID, invPlain, "Admin", "", aKey.register(t, base64.RawURLEncoding.EncodeToString(aRegCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	adminCookie, adminSess, err := authSvc.RotateSession(ctx, mspAdmin.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	adminCSRF := auth.CSRFTokenForSession(adminSess)

	doJSON := func(method, path string, body any, cookie, csrf string) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Origin", "https://localhost:9443")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("X-Ruru-Request", "1")
		req.Header.Set("Content-Type", "application/json")
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookie})
		}
		if csrf != "" {
			req.Header.Set(auth.CSRFHeaderName, csrf)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. GET /api/v1/settings/server-addresses returns settings.
	recGet := doJSON(http.MethodGet, "/api/v1/settings/server-addresses", nil, adminCookie, adminCSRF)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET server-addresses = %d: %s", recGet.Code, recGet.Body.String())
	}

	// 2. POST /api/v1/settings/server-addresses/test probes ONLY saved addresses (R2.2).
	recTest := doJSON(http.MethodPost, "/api/v1/settings/server-addresses/test", map[string]any{
		"url": "https://169.254.169.254/latest/meta-data",
	}, adminCookie, adminCSRF)
	if recTest.Code != http.StatusOK {
		t.Fatalf("POST server-addresses/test = %d: %s", recTest.Code, recTest.Body.String())
	}
	var probeResp struct {
		Results []ServerAddressProbeResult `json:"results"`
	}
	if err := json.Unmarshal(recTest.Body.Bytes(), &probeResp); err != nil {
		t.Fatal(err)
	}
	if len(probeResp.Results) != 2 {
		t.Fatalf("got %d probe results, want 2: %+v", len(probeResp.Results), probeResp.Results)
	}
	if !probeResp.Results[0].Reachable || !probeResp.Results[0].RuruCAVerified {
		t.Fatalf("expected goodAddr verified, got %+v", probeResp.Results[0])
	}
	if !probeResp.Results[1].Reachable || probeResp.Results[1].RuruCAVerified {
		t.Fatalf("expected wrongCAAddr reachable=true ruru_ca_verified=false, got %+v", probeResp.Results[1])
	}

	// 3. Non-owner PUT is rejected with 403.
	recAdminPut := doJSON(http.MethodPut, "/api/v1/settings/server-addresses", map[string]any{
		"public_name":       "ruru.example.co.nz",
		"public_agent_port": 8443,
	}, adminCookie, adminCSRF)
	if recAdminPut.Code != http.StatusForbidden {
		t.Fatalf("non-owner PUT = %d, want 403", recAdminPut.Code)
	}

	// 4. Bare public IP without confirm_bare_ip is rejected with 400 + bare_ip_confirm_needed.
	recBareIP := doJSON(http.MethodPut, "/api/v1/settings/server-addresses", map[string]any{
		"public_name":       "203.0.113.10",
		"public_agent_port": 8443,
	}, ownerCookie, ownerCSRF)
	if recBareIP.Code != http.StatusBadRequest {
		t.Fatalf("bare IP without confirm = %d, want 400", recBareIP.Code)
	}

	// 5. Owner PUT without step-up is rejected with 403.
	recNoStepUp := doJSON(http.MethodPut, "/api/v1/settings/server-addresses", map[string]any{
		"public_name":       "ruru.example.co.nz",
		"public_agent_port": 443,
	}, ownerCookie, ownerCSRF)
	if recNoStepUp.Code != http.StatusForbidden {
		t.Fatalf("owner PUT without stepup = %d, want 403", recNoStepUp.Code)
	}

	// 6. Owner PUT with passkey step-up succeeds, persists, reissues cert, and writes audit.
	recBegin := doJSON(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
		"action_type": StepUpActionServerAddresses,
		"payload": map[string]any{
			"public_name":       "ruru.example.co.nz",
			"public_agent_port": 443,
			"extra_names":       []string{"backup.example.co.nz"},
		},
	}, ownerCookie, ownerCSRF)
	if recBegin.Code != http.StatusOK {
		t.Fatalf("stepup/begin = %d: %s", recBegin.Code, recBegin.Body.String())
	}
	var stepOut struct {
		StepUpID  string `json:"stepup_id"`
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(recBegin.Body.Bytes(), &stepOut); err != nil {
		t.Fatal(err)
	}
	stepProof := &auth.ActionStepUpProof{
		StepUpID:  stepOut.StepUpID,
		Assertion: ownerKey.assert(t, stepOut.Challenge, rp),
	}

	recSave := doJSON(http.MethodPut, "/api/v1/settings/server-addresses", map[string]any{
		"public_name":       "ruru.example.co.nz",
		"public_agent_port": 443,
		"extra_names":       []string{"backup.example.co.nz"},
		"stepup":            stepProof,
	}, ownerCookie, ownerCSRF)
	if recSave.Code != http.StatusOK {
		t.Fatalf("owner PUT with stepup = %d: %s", recSave.Code, recSave.Body.String())
	}
	if len(reissuedDNS) != 2 || reissuedDNS[0] != "ruru.example.co.nz" || reissuedDNS[1] != "backup.example.co.nz" {
		t.Fatalf("reissuedDNS = %v, want [ruru.example.co.nz backup.example.co.nz]", reissuedDNS)
	}
	_, storedAfter, _, _, _ := store.GetInstallationMeta(ctx)
	if len(storedAfter) < 2 || storedAfter[0] != "https://ruru.example.co.nz:443" {
		t.Fatalf("storedAfter = %v, want public URL first", storedAfter)
	}
	audits, _ := store.ListAudit(ctx, AuditQuery{Limit: 20})
	foundAudit := false
	for _, a := range audits {
		if a.Action == "server_addresses.update" && a.Target == "ruru.example.co.nz" {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("expected server_addresses.update audit entry, got %+v", audits)
	}
}
