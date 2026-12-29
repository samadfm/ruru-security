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
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/api"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

func TestAgentPolicyCommandsCRLandResultRoutes(t *testing.T) {
	now := time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)
	const (
		tenantUUID = "11111111-1111-4111-8111-111111111111"
		deviceUUID = "22222222-2222-4222-8222-222222222222"
		cmdUUID    = "33333333-3333-4333-8333-333333333333"
	)

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tenantURI, _ := url.Parse("urn:ruru:tenant:" + tenantUUID)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(105),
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

	var gotStatus, gotStage string
	h := &Handler{
		Store: &stubDetectionStore{},
		Now:   func() time.Time { return now },
		OfferPendingCommands: func(_ context.Context, tid, did string, _ time.Time) []signedcmd.Envelope {
			if tid == tenantUUID && did == deviceUUID {
				return []signedcmd.Envelope{{
					V: 1, CommandID: cmdUUID, ClientID: tenantUUID, Targets: []string{deviceUUID},
					Action: signedcmd.ActionFirewallEnable, Params: json.RawMessage(`{}`),
				}}
			}
			return nil
		},
		GetLatestCRL: func(_ context.Context) *api.CommandRevocationRecord {
			return &api.CommandRevocationRecord{
				CRLVersion: 3,
				CRL:        signedcmd.RevocationList{V: 1, CRLVersion: 3, RevokedKeyIDs: []string{"old-key"}},
			}
		},
		OnCommandResult: func(_ context.Context, _, _, cid string, rep CommandResultReport) error {
			if cid == cmdUUID {
				gotStatus = rep.Status
				gotStage = rep.TamperStage
			}
			return nil
		},
	}
	mux := http.NewServeMux()
	h.Routes(mux)

	// 1. Policy returns server_utc, crl_version=3, and pending_commands.
	reqPol := httptest.NewRequest(http.MethodGet, "/agent/v1/policy", nil)
	reqPol.TLS = tlsState
	recPol := httptest.NewRecorder()
	mux.ServeHTTP(recPol, reqPol)
	if recPol.Code != http.StatusOK {
		t.Fatalf("GET /agent/v1/policy = %d: %s", recPol.Code, recPol.Body.String())
	}
	var pol Policy
	if err := json.Unmarshal(recPol.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}
	if pol.CRLVersion != 3 || pol.ServerUTC == "" || len(pol.PendingCommands) != 1 {
		t.Fatalf("unexpected policy: %+v", pol)
	}

	// 2. GET /agent/v1/crl returns the signed revocation list.
	reqCRL := httptest.NewRequest(http.MethodGet, "/agent/v1/crl", nil)
	reqCRL.TLS = tlsState
	recCRL := httptest.NewRecorder()
	mux.ServeHTTP(recCRL, reqCRL)
	if recCRL.Code != http.StatusOK {
		t.Fatalf("GET /agent/v1/crl = %d", recCRL.Code)
	}
	var crl signedcmd.RevocationList
	if err := json.Unmarshal(recCRL.Body.Bytes(), &crl); err != nil || crl.CRLVersion != 3 {
		t.Fatalf("unexpected CRL: %+v err=%v", crl, err)
	}

	// 3. POST /agent/v1/commands/{id}/result records refused + tamper_stage.
	body, _ := json.Marshal(CommandResultReport{Status: "refused", Detail: "bad signature", TamperStage: "signature"})
	reqRes := httptest.NewRequest(http.MethodPost, "/agent/v1/commands/"+cmdUUID+"/result", bytes.NewReader(body))
	reqRes.TLS = tlsState
	recRes := httptest.NewRecorder()
	mux.ServeHTTP(recRes, reqRes)
	if recRes.Code != http.StatusOK {
		t.Fatalf("POST result = %d: %s", recRes.Code, recRes.Body.String())
	}
	if gotStatus != "refused" || gotStage != "signature" {
		t.Fatalf("got (%q, %q), want (refused, signature)", gotStatus, gotStage)
	}
}
