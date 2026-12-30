// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/server/agentapi"
	serverapi "github.com/ruru-security/ruru/internal/server/api"
	serversync "github.com/ruru-security/ruru/internal/server/sync"
)

type certStatusChecker interface {
	AgentCertStatus(ctx context.Context, tenantID, deviceID, serial string) (string, error)
}

// agentStoreAdapter bridges serverapi.Store (PgStore in production, MemStore in
// unit tests) to agentapi.Store and updates the in-memory HeartbeatStore on every
// accepted agent report.
type agentStoreAdapter struct {
	store      serverapi.Store
	heartbeats *serversync.HeartbeatStore
	now        func() time.Time
}

func (a *agentStoreAdapter) AgentCertStatus(ctx context.Context, tenantID, deviceID, serial string) (string, error) {
	if pg, ok := a.store.(certStatusChecker); ok {
		return pg.AgentCertStatus(ctx, tenantID, deviceID, serial)
	}
	dev, err := a.store.GetDevice(ctx, tenantID, deviceID)
	if err != nil {
		return "", serverapi.ErrCertRevoked
	}
	if strings.EqualFold(dev.Status, "revoked") {
		return "", serverapi.ErrCertRevoked
	}
	if dev.CertSerial != "" && !strings.EqualFold(strings.TrimSpace(dev.CertSerial), strings.TrimSpace(serial)) {
		return "", serverapi.ErrCertRevoked
	}
	now := time.Now().UTC()
	if a.now != nil {
		now = a.now().UTC()
	}
	if !dev.CertNotAfter.IsZero() && now.After(dev.CertNotAfter) {
		return "", serverapi.ErrCertRevoked
	}
	return dev.Status, nil
}

func (a *agentStoreAdapter) GetDevice(ctx context.Context, tenantID, deviceID string) (serverapi.Device, error) {
	return a.store.GetDevice(ctx, tenantID, deviceID)
}

func (a *agentStoreAdapter) UpsertDevice(ctx context.Context, d serverapi.Device) error {
	now := time.Now().UTC()
	if a.now != nil {
		now = a.now().UTC()
	}
	// Preserve server-authoritative fields (Status, Modules, CertSerial, CertNotAfter)
	// when running against MemStore in unit tests (PgStore enforces this in SQL).
	if existing, err := a.store.GetDevice(ctx, d.TenantID, d.ID); err == nil {
		d.Status = existing.Status
		d.Modules = existing.Modules
		d.CertSerial = existing.CertSerial
		d.CertNotAfter = existing.CertNotAfter
		if d.Software == nil {
			d.Software = existing.Software
		}
	}
	d.Online = true
	d.LastSeen = now
	if err := a.store.UpsertDevice(ctx, d); err != nil {
		return err
	}
	if a.heartbeats != nil {
		_ = a.heartbeats.Record(serversync.Heartbeat{
			TenantID:     d.TenantID,
			DeviceID:     d.ID,
			PostureScore: d.PostureScore,
			LastSeen:     now,
		})
	}
	return nil
}

func (a *agentStoreAdapter) AddAlert(ctx context.Context, al serverapi.Alert) (serverapi.Alert, error) {
	return a.store.AddAlert(ctx, al)
}

func (a *agentStoreAdapter) AddAgentAlert(ctx context.Context, al serverapi.Alert) (serverapi.Alert, error) {
	return a.store.AddAgentAlert(ctx, al)
}

func (a *agentStoreAdapter) ListUSBExceptions(ctx context.Context, clientID string, now time.Time) ([]serverapi.USBException, error) {
	return a.store.ListUSBExceptions(ctx, clientID, now)
}

func (a *agentStoreAdapter) GetFeatureFlags(ctx context.Context) (serverapi.FeatureFlags, error) {
	return a.store.GetFeatureFlags(ctx)
}

func (a *agentStoreAdapter) GetInstallationMeta(ctx context.Context) (name string, serverAddrs []string, chromeExtID string, edgeExtID string, err error) {
	return a.store.GetInstallationMeta(ctx)
}

func (a *agentStoreAdapter) SaveDiagBundle(ctx context.Context, tenantID, deviceID string, data []byte) error {
	return a.store.SaveDiagBundle(ctx, tenantID, deviceID, data)
}

func (a *agentStoreAdapter) InsertDeviceMetrics(ctx context.Context, tenantID, deviceID string, samples []serverapi.DeviceMetricSample) error {
	return a.store.InsertDeviceMetrics(ctx, tenantID, deviceID, samples)
}

func (a *agentStoreAdapter) GetDeviceMetricsLiveUntil(ctx context.Context, tenantID, deviceID string) (time.Time, error) {
	return a.store.GetDeviceMetricsLiveUntil(ctx, tenantID, deviceID)
}

var _ agentapi.Store = (*agentStoreAdapter)(nil)
