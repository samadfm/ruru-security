// SPDX-License-Identifier: AGPL-3.0-only

package report

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/agentapi"
	"github.com/ruru-security/ruru/internal/server/api"
	srvenroll "github.com/ruru-security/ruru/internal/server/enroll"
	"github.com/ruru-security/ruru/internal/serverdb"
)

func setupAgentTest(t *testing.T) (*api.PgStore, context.Context, *http.Client, string) {
	t.Helper()
	dsn := os.Getenv("RURU_TEST_API_DSN")
	if dsn == "" {
		t.Skip("RURU_TEST_API_DSN not set")
	}
	db, err := serverdb.Open(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	s := &api.PgStore{DB: db, Resolve: func(ctx context.Context) ([]string, bool, error) {
		return nil, true, nil
	}}
	msp := context.Background()

	ca, _ := srvenroll.NewCA("Test MSP", time.Now())
	en := &srvenroll.Enroller{CA: ca, Store: s, Now: time.Now}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	res, err := en.Enroll(context.Background(), srvenroll.Request{Token: "test-token", CSRPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), Hostname: "TEST-PC"})
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(res.CertPEM)

	skey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	scert, _ := ca.IssueServer(&skey.PublicKey, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Now())
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	mux := http.NewServeMux()
	(&agentapi.Handler{Store: s}).Routes(mux)
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool,
		Certificates: []tls.Certificate{{Certificate: [][]byte{scert.Raw, ca.Cert.Raw}, PrivateKey: skey}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	agent := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "127.0.0.1",
		Certificates: []tls.Certificate{{Certificate: [][]byte{blk.Bytes}, PrivateKey: key}}}}}

	return s, msp, agent, srv.URL
}

// TestClientPolicyETagCaching verifies that the agent client caches ETag and handles 304.
func TestClientPolicyETagCaching(t *testing.T) {
	s, msp, agent, url := setupAgentTest(t)
	client := &Client{HTTP: agent, Base: url}

	// First fetch - should get 200 and cache ETag
	p1, err := client.Policy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if p1.Modules == nil {
		t.Fatal("policy modules should not be nil")
	}
	if client.policyETag == "" {
		t.Fatal("client should have cached ETag after first fetch")
	}
	originalETag := client.policyETag

	// Second fetch - should send If-None-Match and get 304, return cached policy
	p2, err := client.Policy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if client.policyETag != originalETag {
		t.Fatal("ETag should not change on 304 response")
	}
	// Policy should be the same (from cache)
	if !policyEqual(p1, p2) {
		t.Fatal("policy returned on 304 should equal cached policy")
	}

	// Simulate server policy change by updating device modules
	_, _ = s.UpdateDeviceModules(msp, p1.DeviceID, p1.DeviceID, map[string]bool{"antivirus": false})

	// Third fetch with stale ETag - should get 200 with new policy and new ETag
	p3, err := client.Policy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if client.policyETag == originalETag {
		t.Fatal("ETag should update after policy change")
	}
	if policyEqual(p1, p3) {
		t.Fatal("policy should change after server-side update")
	}
}

// TestClientPolicyBadETag verifies that a bad ETag results in 200 with full policy.
func TestClientPolicyBadETag(t *testing.T) {
	_, _, agent, url := setupAgentTest(t)
	client := &Client{HTTP: agent, Base: url}

	// Prime the cache
	_, err := client.Policy(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// Corrupt the cached ETag
	client.policyETag = "bad-etag-value"

	// Fetch should succeed with 200 and update ETag
	p, err := client.Policy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if client.policyETag == "bad-etag-value" {
		t.Fatal("ETag should be replaced with valid one from server")
	}
	if p.Modules == nil {
		t.Fatal("policy modules should not be nil")
	}
}

func policyEqual(a, b Policy) bool {
	// Compare relevant fields (excluding ServerUTC which changes)
	aj, _ := json.Marshal(struct {
		DeviceID        string
		Status          string
		Modules         map[string]bool
		CRLVersion      uint64
		ServerAddresses []string
	}{
		DeviceID:        a.DeviceID,
		Status:          a.Status,
		Modules:         a.Modules,
		CRLVersion:      a.CRLVersion,
		ServerAddresses: a.ServerAddresses,
	})
	bj, _ := json.Marshal(struct {
		DeviceID        string
		Status          string
		Modules         map[string]bool
		CRLVersion      uint64
		ServerAddresses []string
	}{
		DeviceID:        b.DeviceID,
		Status:          b.Status,
		Modules:         b.Modules,
		CRLVersion:      b.CRLVersion,
		ServerAddresses: b.ServerAddresses,
	})
	return bytes.Equal(aj, bj)
}
