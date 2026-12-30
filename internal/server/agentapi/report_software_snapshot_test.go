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

// stubSnapshotStore captures the Device the report handler hands to UpsertDevice.
type stubSnapshotStore struct {
	upserted serverapi.Device
}

func (s *stubSnapshotStore) AgentCertStatus(_ context.Context, _, _, _ string) (string, error) {
	return "active", nil
}
func (s *stubSnapshotStore) GetDevice(_ context.Context, _, _ string) (serverapi.Device, error) {
	return serverapi.Device{}, nil
}
func (s *stubSnapshotStore) UpsertDevice(_ context.Context, d serverapi.Device) error {
	s.upserted = d
	return nil
}
func (s *stubSnapshotStore) AddAlert(_ context.Context, _ serverapi.Alert) (serverapi.Alert, error) {
	return serverapi.Alert{}, nil
}
func (s *stubSnapshotStore) AddAgentAlert(_ context.Context, _ serverapi.Alert) (serverapi.Alert, error) {
	return serverapi.Alert{}, nil
}
func (s *stubSnapshotStore) ListUSBExceptions(_ context.Context, _ string, _ time.Time) ([]serverapi.USBException, error) {
	return nil, nil
}
func (s *stubSnapshotStore) GetFeatureFlags(_ context.Context) (serverapi.FeatureFlags, error) {
	return serverapi.FeatureFlags{}, nil
}
func (s *stubSnapshotStore) GetInstallationMeta(_ context.Context) (string, []string, string, string, error) {
	return "", nil, "", "", nil
}
func (s *stubSnapshotStore) SaveDiagBundle(_ context.Context, _, _ string, _ []byte) error {
	return nil
}
func (s *stubSnapshotStore) InsertDeviceMetrics(_ context.Context, _, _ string, _ []serverapi.DeviceMetricSample) error {
	return nil
}
func (s *stubSnapshotStore) GetDeviceMetricsLiveUntil(_ context.Context, _, _ string) (time.Time, error) {
	return time.Time{}, nil
}

// TestReportPreservesSoftwareSnapshotFields verifies inventory fidelity:
// registry_key, msi_product_code, install_source and system_component reported
// by the agent survive conversion in POST /agent/v1/report and reach the store.
func TestReportPreservesSoftwareSnapshotFields(t *testing.T) {
	now := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	const (
		tenantUUID = "33333333-3333-4333-8333-333333333333"
		deviceUUID = "44444444-4444-4444-8444-444444444444"
	)

	tenantURI, err := url.Parse("urn:ruru:tenant:" + tenantUUID)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(43),
		Subject:      pkix.Name{CommonName: deviceUUID},
		URIs:         []*url.URL{tenantURI},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	store := &stubSnapshotStore{}
	h := &Handler{
		Store: store,
		Now:   func() time.Time { return now },
	}
	mux := http.NewServeMux()
	h.Routes(mux)

	rep := Report{
		AgentVersion: "1.0.0",
		Hostname:     "snap-pc",
		OSName:       "Windows 11",
		OSVersion:    "24H2",
		Software: []serverapi.SoftwareSummary{
			{
				Name:            "Test MSI App",
				Version:         "2.1.0",
				Publisher:       "Test Co",
				Architecture:    "x64",
				RegistryKey:     `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{11111111-1111-1111-1111-111111111111}`,
				MSIProductCode:  "{11111111-1111-1111-1111-111111111111}",
				InstallSource:   "msi",
				SystemComponent: false,
			},
			{
				Name:            "Test Winget App",
				Version:         "1.0.0",
				Publisher:       "Winget Co",
				InstallSource:   "winget",
				SystemComponent: true,
			},
			{
				Name:            "Test EXE App",
				Version:         "3.0.0",
				Publisher:       "EXE Co",
				InstallSource:   "exe",
				SystemComponent: false,
			},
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

	if len(store.upserted.Software) != 3 {
		t.Fatalf("stored software = %d items, want 3: %+v", len(store.upserted.Software), store.upserted.Software)
	}

	msi := store.upserted.Software[0]
	if msi.RegistryKey != `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{11111111-1111-1111-1111-111111111111}` {
		t.Errorf("registry_key = %q, want preserved", msi.RegistryKey)
	}
	if msi.MSIProductCode != "{11111111-1111-1111-1111-111111111111}" {
		t.Errorf("msi_product_code = %q, want normalized braced GUID", msi.MSIProductCode)
	}
	if msi.InstallSource != "msi" {
		t.Errorf("install_source = %q, want msi", msi.InstallSource)
	}
	if msi.SystemComponent != false {
		t.Errorf("system_component = %v, want false", msi.SystemComponent)
	}

	winget := store.upserted.Software[1]
	if winget.InstallSource != "winget" {
		t.Errorf("install_source = %q, want winget", winget.InstallSource)
	}
	if winget.SystemComponent != true {
		t.Errorf("system_component = %v, want true", winget.SystemComponent)
	}

	exe := store.upserted.Software[2]
	if exe.InstallSource != "exe" {
		t.Errorf("install_source = %q, want exe", exe.InstallSource)
	}
	if exe.SystemComponent != false {
		t.Errorf("system_component = %v, want false", exe.SystemComponent)
	}
	if exe.RegistryKey != "" || exe.MSIProductCode != "" {
		t.Errorf("non-msi item carried unexpected identity fields: %+v", exe)
	}
}
