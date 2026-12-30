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
)

type stubDetectionStore struct {
	upserted api.Device
}

func (s *stubDetectionStore) AgentCertStatus(_ context.Context, _, _, _ string) (string, error) {
	return "active", nil
}
func (s *stubDetectionStore) GetDevice(_ context.Context, _, _ string) (api.Device, error) {
	return api.Device{}, nil
}
func (s *stubDetectionStore) UpsertDevice(_ context.Context, d api.Device) error {
	s.upserted = d
	return nil
}
func (s *stubDetectionStore) AddAlert(_ context.Context, a api.Alert) (api.Alert, error) {
	return a, nil
}
func (s *stubDetectionStore) AddAgentAlert(_ context.Context, a api.Alert) (api.Alert, error) {
	return a, nil
}
func (s *stubDetectionStore) ListUSBExceptions(_ context.Context, _ string, _ time.Time) ([]api.USBException, error) {
	return nil, nil
}
func (s *stubDetectionStore) GetFeatureFlags(_ context.Context) (api.FeatureFlags, error) {
	return api.FeatureFlags{}, nil
}

func (s *stubDetectionStore) GetInstallationMeta(_ context.Context) (string, []string, string, string, error) {
	return "", nil, "", "", nil
}

func (s *stubDetectionStore) SaveDiagBundle(_ context.Context, _, _ string, _ []byte) error {
	return nil
}

func (s *stubDetectionStore) InsertDeviceMetrics(_ context.Context, _, _ string, _ []api.DeviceMetricSample) error {
	return nil
}

func (s *stubDetectionStore) GetDeviceMetricsLiveUntil(_ context.Context, _, _ string) (time.Time, error) {
	return time.Time{}, nil
}

// TestReportDropsOutOfWindowDetections verifies G3 at the agentapi
// ingestion boundary: detections dated later than now+1h or older than
// api.DetectionRetention are dropped before UpsertDevice is called.
func TestReportDropsOutOfWindowDetections(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const (
		tenantUUID = "11111111-1111-4111-8111-111111111111"
		deviceUUID = "22222222-2222-4222-8222-222222222222"
	)
	tenantURI, err := url.Parse("urn:ruru:tenant:" + tenantUUID)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject: pkix.Name{
			CommonName: deviceUUID,
		},
		URIs:        []*url.URL{tenantURI},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	store := &stubDetectionStore{}
	h := &Handler{
		Store: store,
		Now:   func() time.Time { return now },
	}
	mux := http.NewServeMux()
	h.Routes(mux)

	rep := Report{
		AgentVersion: "1.0.0",
		Hostname:     "pc-01",
		OSName:       "Windows 11",
		Detections: []api.DetectionSummary{
			{DetectedAt: now.Add(2 * time.Hour).Format(time.RFC3339), ThreatName: "TooFarFuture"},
			{DetectedAt: now.Add(-api.DetectionRetention - time.Minute).Format(time.RFC3339), ThreatName: "TooOld"},
			{DetectedAt: now.Add(30 * time.Minute).Format(time.RFC3339), ThreatName: "AllowedFutureSkew"},
			{DetectedAt: now.Add(-24 * time.Hour).Format(time.RFC3339), ThreatName: "AllowedRecent"},
		},
	}
	body, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/agent/v1/report", bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{cert},
		VerifiedChains:    [][]*x509.Certificate{{cert}},
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /agent/v1/report status = %d, body = %s", rec.Code, rec.Body.String())
	}

	if len(store.upserted.Detections) != 2 {
		t.Fatalf("stored detections = %d (%+v), want 2", len(store.upserted.Detections), store.upserted.Detections)
	}
	if store.upserted.Detections[0].ThreatName != "AllowedFutureSkew" || store.upserted.Detections[1].ThreatName != "AllowedRecent" {
		t.Fatalf("unexpected kept detections: %+v", store.upserted.Detections)
	}
}
