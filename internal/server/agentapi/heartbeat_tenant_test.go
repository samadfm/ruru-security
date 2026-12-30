// SPDX-License-Identifier: AGPL-3.0-only

// Package agentapi heartbeat tenant isolation test.
//
// A heartbeat is authenticated strictly from the mTLS client certificate
// (sync.ValidatePeerIdentity): the tenant and device come from the certificate,
// never from the request body. This test locks in that invariant so a heartbeat
// from a device in one tenant cannot be retargeted to, or update, a device in
// another tenant. The test fails if the certificate-identity binding is removed
// or weakened so the handler trusts a tenant_id or device_id from the body.

package agentapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/api"
)

// heartbeatMockStore implements api.Store well enough to exercise the heartbeat
// handler. AgentCertStatus only accepts the cert's own (tenantID, deviceID);
// every other identity is refused, simulating a device enrolled in a different
// tenant. UpsertDevice calls are recorded so the test can assert no device
// belonging to another tenant is ever written.
type heartbeatMockStore struct {
	tenantID string
	deviceID string
	status   string

	mu      sync.Mutex
	lookups []certLookup
	upserts []api.Device
}

type certLookup struct {
	tenantID string
	deviceID string
	serial   string
}

func (s *heartbeatMockStore) AgentCertStatus(_ context.Context, tenantID, deviceID, serial string) (string, error) {
	s.mu.Lock()
	s.lookups = append(s.lookups, certLookup{tenantID: tenantID, deviceID: deviceID, serial: serial})
	s.mu.Unlock()
	if tenantID == s.tenantID && deviceID == s.deviceID {
		return s.status, nil
	}
	return "", errors.New("device not allowed")
}

func (s *heartbeatMockStore) GetDevice(context.Context, string, string) (api.Device, error) {
	return api.Device{}, nil
}

func (s *heartbeatMockStore) UpsertDevice(_ context.Context, d api.Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upserts = append(s.upserts, d)
	return nil
}

func (s *heartbeatMockStore) AddAlert(context.Context, api.Alert) (api.Alert, error) {
	return api.Alert{}, nil
}
func (s *heartbeatMockStore) AddAgentAlert(context.Context, api.Alert) (api.Alert, error) {
	return api.Alert{}, nil
}
func (s *heartbeatMockStore) ListUSBExceptions(context.Context, string, time.Time) ([]api.USBException, error) {
	return nil, nil
}
func (s *heartbeatMockStore) GetFeatureFlags(context.Context) (api.FeatureFlags, error) {
	return api.FeatureFlags{}, nil
}
func (s *heartbeatMockStore) GetInstallationMeta(context.Context) (string, []string, string, string, error) {
	return "", nil, "", "", nil
}
func (s *heartbeatMockStore) SaveDiagBundle(context.Context, string, string, []byte) error {
	return nil
}
func (s *heartbeatMockStore) InsertDeviceMetrics(context.Context, string, string, []api.DeviceMetricSample) error {
	return nil
}
func (s *heartbeatMockStore) GetDeviceMetricsLiveUntil(context.Context, string, string) (time.Time, error) {
	return time.Time{}, nil
}

func (s *heartbeatMockStore) recordedUpserts() []api.Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]api.Device, len(s.upserts))
	copy(out, s.upserts)
	return out
}

func (s *heartbeatMockStore) recordedLookups() []certLookup {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]certLookup, len(s.lookups))
	copy(out, s.lookups)
	return out
}

func heartbeatSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n
}

// heartbeatTestCA creates a self-signed installation CA.
func heartbeatTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          heartbeatSerial(),
		Subject:               pkix.Name{CommonName: "Heartbeat Test CA"},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	return cert, key
}

// heartbeatTestCert creates a leaf certificate signed by ca. When isServer is
// true it carries server auth and localhost names; otherwise client auth with
// the device identity (tenant URI SAN + device CN).
func heartbeatTestCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, tenantID, deviceID string, isServer bool) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate cert key: %v", err)
	}
	eku := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	uri := []*url.URL{mustParseURL("urn:ruru:tenant:" + tenantID)}
	if isServer {
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber: heartbeatSerial(),
		Subject:      pkix.Name{CommonName: deviceID},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
		URIs:         uri,
	}
	if isServer {
		tmpl.DNSNames = []string{"localhost"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return cert, key
}

func mustParseURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

// heartbeatTestServer builds an mTLS httptest server serving the heartbeat
// route and an http.Client presenting the given client certificate.
func heartbeatTestServer(t *testing.T, handler http.Handler, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, tenantID, deviceID string) (*httptest.Server, *http.Client) {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("POST /agent/v1/heartbeat", handler)

	serverCert, serverKey := heartbeatTestCert(t, caCert, caKey, tenantID, deviceID, true)
	clientCert, clientKey := heartbeatTestCert(t, caCert, caKey, tenantID, deviceID, false)

	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{serverCert.Raw}, PrivateKey: serverKey}},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
		MinVersion:   tls.VersionTLS13,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs:      caPool,
		Certificates: []tls.Certificate{{Certificate: [][]byte{clientCert.Raw}, PrivateKey: clientKey}},
		ServerName:   "localhost",
	}}}
	return srv, client
}

// TestHeartbeatCannotUpdateOtherTenantDevice verifies that a heartbeat from a
// device in tenant A is accepted and attributed only to that cert's own device,
// even when the request body claims to be a device in tenant B. The heartbeat
// cannot update a device belonging to another tenant because the handler uses
// the certificate identity (tenant_id and device_id from the mTLS cert), never
// the request body. The test fails if the certificate-identity binding is
// removed and the handler starts trusting tenant_id/device_id from the body.
func TestHeartbeatCannotUpdateOtherTenantDevice(t *testing.T) {
	const (
		tenantA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
		deviceA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaab1"
		tenantB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
		deviceB = "bbbbbbbb-bbbb-4bbb-4bbb-bbbbbbbbbbb2"
	)

	store := &heartbeatMockStore{tenantID: tenantA, deviceID: deviceA, status: "active"}
	h := &Handler{Store: store}

	caCert, caKey := heartbeatTestCA(t)
	srv, client := heartbeatTestServer(t, http.HandlerFunc(h.heartbeat), caCert, caKey, tenantA, deviceA)

	// Body claims to be tenant B's device B. The handler must ignore this and
	// attribute the heartbeat to the cert's own device A in tenant A.
	body, err := json.Marshal(map[string]any{
		"tenant_id": tenantB,
		"device_id": deviceB,
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Post(srv.URL+"/agent/v1/heartbeat", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("post heartbeat: %v", err)
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read heartbeat response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat from tenant A device = %d: %s, want %d", resp.StatusCode, string(raw), http.StatusOK)
	}
	var out struct {
		OK       bool   `json:"ok"`
		DeviceID string `json:"device_id"`
		Status   string `json:"status"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode heartbeat response: %v", err)
	}
	if out.DeviceID != deviceA {
		t.Fatalf("heartbeat attributed to device %s, want cert device %s (body claimed %s)", out.DeviceID, deviceA, deviceB)
	}
	if out.Status != "active" {
		t.Errorf("status = %q, want %q", out.Status, "active")
	}

	// The certificate identity, not the body, must be validated against the
	// store: only tenant A's device A may be looked up.
	for _, lk := range store.recordedLookups() {
		if lk.tenantID != tenantA || lk.deviceID != deviceA {
			t.Fatalf("AgentCertStatus looked up %s/%s, want cert identity %s/%s", lk.tenantID, lk.deviceID, tenantA, deviceA)
		}
	}

	// No device belonging to tenant B may be written by this heartbeat.
	for _, d := range store.recordedUpserts() {
		if d.TenantID == tenantB || d.ID == deviceB {
			t.Fatalf("heartbeat wrote device %s/%s belonging to another tenant", d.TenantID, d.ID)
		}
	}
}
