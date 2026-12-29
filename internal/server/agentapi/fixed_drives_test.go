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

	serverapi "github.com/ruru-security/ruru/internal/server/api"
)

type captureDeviceStore struct {
	stubDetectionStore
	lastDevice serverapi.Device
}

func (c *captureDeviceStore) UpsertDevice(_ context.Context, d serverapi.Device) error {
	c.lastDevice = d
	return nil
}

func TestAgentReportNormalizesFixedDrives(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	const (
		tenantUUID = "11111111-1111-4111-8111-111111111111"
		deviceUUID = "22222222-2222-4222-8222-222222222222"
	)

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tenantURI, _ := url.Parse("urn:ruru:tenant:" + tenantUUID)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(301),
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

	st := &captureDeviceStore{}
	h := &Handler{Store: st, Now: func() time.Time { return now }}
	mux := http.NewServeMux()
	h.Routes(mux)

	body, _ := json.Marshal(Report{
		AgentVersion: "0.2.0",
		Hostname:     "multi-drive-host",
		OSName:       "Windows 11",
		FixedDrives:  []string{"c:\\", "D:", "d:", "E:\\"},
		Disks: []serverapi.DiskSummary{
			{Mount: "C:", FileSystem: "NTFS", SizeGB: 500, FreeGB: 200},
			{Mount: "D:", FileSystem: "NTFS", SizeGB: 1000, FreeGB: 600},
			{Mount: "E:", FileSystem: "NTFS", SizeGB: 2000, FreeGB: 1500},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/agent/v1/report", bytes.NewReader(body))
	req.TLS = tlsState
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /agent/v1/report = %d %s", rec.Code, rec.Body.String())
	}
	if len(st.lastDevice.FixedDrives) != 3 || st.lastDevice.FixedDrives[0] != "C:" || st.lastDevice.FixedDrives[1] != "D:" || st.lastDevice.FixedDrives[2] != "E:" {
		t.Fatalf("FixedDrives = %v, want [C: D: E:]", st.lastDevice.FixedDrives)
	}
}
