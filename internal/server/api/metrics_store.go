// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	// MetricResolution30s is the raw 30-second (or 5-second live) sample resolution.
	MetricResolution30s = "30s"
	// MetricResolution5m is the rolled-up 5-minute average resolution.
	MetricResolution5m = "5m"
	// MetricRetention30s is how long raw 30-second samples are kept.
	MetricRetention30s = 7 * 24 * time.Hour
	// MetricRetention5m is how long 5-minute rolled-up averages are kept.
	MetricRetention5m = 90 * 24 * time.Hour
	// MaxMetricSamplesPerBatch bounds samples inserted from 1 agent report.
	MaxMetricSamplesPerBatch = 120
)

// DeviceMetricDisk records used and total bytes for 1 fixed volume.
type DeviceMetricDisk struct {
	Mount      string `json:"mount"`
	UsedBytes  uint64 `json:"used_bytes"`
	TotalBytes uint64 `json:"total_bytes"`
}

// DeviceMetricProcess identifies 1 top process by sanitised name and PID only.
type DeviceMetricProcess struct {
	Name string `json:"name"`
	PID  uint32 `json:"pid"`
}

// DeviceMetricSample is 1 stored performance sample (30s raw or 5m average).
type DeviceMetricSample struct {
	SampledAt       time.Time             `json:"sampled_at"`
	Resolution      string                `json:"resolution"`
	CPUPct          float64               `json:"cpu_pct"`
	RAMUsedBytes    uint64                `json:"ram_used_bytes"`
	RAMTotalBytes   uint64                `json:"ram_total_bytes"`
	DiskUsedPct     float64               `json:"disk_used_pct"`
	Disks           []DeviceMetricDisk    `json:"disks,omitempty"`
	DiskReadBPS     uint64                `json:"disk_read_bps"`
	DiskWriteBPS    uint64                `json:"disk_write_bps"`
	NetInBPS        uint64                `json:"net_in_bps"`
	NetOutBPS       uint64                `json:"net_out_bps"`
	UptimeSeconds   uint64                `json:"uptime_seconds"`
	TopCPUProcesses []DeviceMetricProcess `json:"top_cpu_processes,omitempty"`
	TopMemProcesses []DeviceMetricProcess `json:"top_mem_processes,omitempty"`
}

// FleetFilterOption is a selectable Site or Group option in the Monitoring view.
type FleetFilterOption struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// FleetMonitoringDevice is 1 device card in GET /api/v1/monitoring/fleet.
type FleetMonitoringDevice struct {
	DeviceID  string              `json:"device_id"`
	TenantID  string              `json:"tenant_id"`
	Hostname  string              `json:"hostname"`
	OSName    string              `json:"os_name"`
	Online    bool                `json:"online"`
	LastSeen  time.Time           `json:"last_seen"`
	SiteID    string              `json:"site_id,omitempty"`
	SiteName  string              `json:"site_name,omitempty"`
	GroupID   string              `json:"group_id,omitempty"`
	GroupName string              `json:"group_name,omitempty"`
	LiveUntil *time.Time          `json:"live_until,omitempty"`
	Latest    *DeviceMetricSample `json:"latest,omitempty"`
}

// FleetMonitoringResponse is returned by GET /api/v1/monitoring/fleet.
type FleetMonitoringResponse struct {
	Devices []FleetMonitoringDevice `json:"devices"`
	Sites   []FleetFilterOption     `json:"sites"`
	Groups  []FleetFilterOption     `json:"groups"`
}

// ComputeMaxDiskUsedPct returns the highest used percentage across disks (0..100).
func ComputeMaxDiskUsedPct(disks []DeviceMetricDisk) float64 {
	maxPct := 0.0
	for _, d := range disks {
		if d.TotalBytes == 0 {
			continue
		}
		used := d.UsedBytes
		if used > d.TotalBytes {
			used = d.TotalBytes
		}
		pct := float64(used) * 100.0 / float64(d.TotalBytes)
		if pct > maxPct {
			maxPct = pct
		}
	}
	if maxPct > 100 {
		maxPct = 100
	}
	return math.Round(maxPct*10) / 10
}

// u64ToInt64 limits an agent supplied counter to what a bigint column can hold.
func u64ToInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v) // #nosec G115 -- checked against MaxInt64 above.
}

func clampMetricSample(s DeviceMetricSample) DeviceMetricSample {
	if s.Resolution != MetricResolution5m {
		s.Resolution = MetricResolution30s
	}
	if math.IsNaN(s.CPUPct) || math.IsInf(s.CPUPct, 0) || s.CPUPct < 0 {
		s.CPUPct = 0
	} else if s.CPUPct > 100 {
		s.CPUPct = 100
	}
	s.CPUPct = math.Round(s.CPUPct*10) / 10
	if s.RAMTotalBytes > 0 && s.RAMUsedBytes > s.RAMTotalBytes {
		s.RAMUsedBytes = s.RAMTotalBytes
	}
	if len(s.Disks) > 0 && s.DiskUsedPct == 0 {
		s.DiskUsedPct = ComputeMaxDiskUsedPct(s.Disks)
	}
	if math.IsNaN(s.DiskUsedPct) || math.IsInf(s.DiskUsedPct, 0) || s.DiskUsedPct < 0 {
		s.DiskUsedPct = 0
	} else if s.DiskUsedPct > 100 {
		s.DiskUsedPct = 100
	}
	return s
}

func memMetricKey(tenantID, deviceID string) string {
	return tenantID + ":" + deviceID
}

// --- MemStore implementation ---

func (m *MemStore) InsertDeviceMetrics(_ context.Context, tenantID, deviceID string, samples []DeviceMetricSample) error {
	if len(samples) == 0 {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.deviceMetrics == nil {
		m.deviceMetrics = make(map[string][]DeviceMetricSample)
	}
	key := memMetricKey(tenantID, deviceID)
	for _, s := range samples {
		m.deviceMetrics[key] = append(m.deviceMetrics[key], clampMetricSample(s))
	}
	sort.Slice(m.deviceMetrics[key], func(i, j int) bool {
		return m.deviceMetrics[key][i].SampledAt.Before(m.deviceMetrics[key][j].SampledAt)
	})
	return nil
}

func (m *MemStore) ListDeviceMetrics(_ context.Context, tenantID, deviceID, resolution string, since time.Time, limit int) ([]DeviceMetricSample, error) {
	if limit <= 0 || limit > 4000 {
		limit = 2000
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	all := m.deviceMetrics[memMetricKey(tenantID, deviceID)]
	out := make([]DeviceMetricSample, 0)
	for _, s := range all {
		if resolution != "" && s.Resolution != resolution {
			continue
		}
		if !since.IsZero() && s.SampledAt.Before(since) {
			continue
		}
		out = append(out, s)
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, nil
}

func (m *MemStore) GetLatestDeviceMetric(_ context.Context, tenantID, deviceID string) (*DeviceMetricSample, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	all := m.deviceMetrics[memMetricKey(tenantID, deviceID)]
	var latest *DeviceMetricSample
	for i := len(all) - 1; i >= 0; i-- {
		if all[i].Resolution == MetricResolution30s {
			cp := all[i]
			latest = &cp
			break
		}
	}
	if latest == nil && len(all) > 0 {
		cp := all[len(all)-1]
		latest = &cp
	}
	return latest, nil
}

func (m *MemStore) FindDeviceTenant(_ context.Context, tenantIDs []string, deviceID string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, tid := range tenantIDs {
		if devs, ok := m.devices[tid]; ok {
			if _, exists := devs[deviceID]; exists {
				return tid, nil
			}
		}
	}
	return "", ErrNotFound
}

func (m *MemStore) SetDeviceMetricsLiveUntil(_ context.Context, tenantID, deviceID string, liveUntil time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	devs, ok := m.devices[tenantID]
	if !ok {
		return ErrNotFound
	}
	if _, exists := devs[deviceID]; !exists {
		return ErrNotFound
	}
	if m.deviceMetricsLiveUntil == nil {
		m.deviceMetricsLiveUntil = make(map[string]time.Time)
	}
	m.deviceMetricsLiveUntil[memMetricKey(tenantID, deviceID)] = liveUntil.UTC()
	return nil
}

func (m *MemStore) GetDeviceMetricsLiveUntil(_ context.Context, tenantID, deviceID string) (time.Time, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.deviceMetricsLiveUntil == nil {
		return time.Time{}, nil
	}
	return m.deviceMetricsLiveUntil[memMetricKey(tenantID, deviceID)], nil
}

func (m *MemStore) ListFleetLatestMetrics(_ context.Context, tenantIDs []string, siteID, groupID string) (FleetMonitoringResponse, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	resp := FleetMonitoringResponse{
		Devices: make([]FleetMonitoringDevice, 0),
		Sites:   make([]FleetFilterOption, 0),
		Groups:  make([]FleetFilterOption, 0),
	}
	seenSites := make(map[string]bool)

	for _, tid := range tenantIDs {
		if sites, ok := m.clientSites[tid]; ok {
			for _, st := range sites {
				if !seenSites[st.ID] {
					seenSites[st.ID] = true
					resp.Sites = append(resp.Sites, FleetFilterOption{ID: st.ID, Name: st.Name})
				}
			}
		}
		devs, ok := m.devices[tid]
		if !ok {
			continue
		}
		for _, d := range devs {
			if strings.EqualFold(d.Status, "revoked") {
				continue
			}
			if siteID != "" && d.SiteID != siteID {
				continue
			}
			if groupID != "" {
				// MemStore devices do not currently store a separate group_id unless set via Site;
				// skip devices that don't match groupID when filtered.
				continue
			}
			siteName := d.SiteName
			if siteName == "" && d.SiteID != "" {
				if st, ok := m.clientSites[tid][d.SiteID]; ok {
					siteName = st.Name
				}
			}
			var latest *DeviceMetricSample
			all := m.deviceMetrics[memMetricKey(tid, d.ID)]
			for i := len(all) - 1; i >= 0; i-- {
				if all[i].Resolution == MetricResolution30s {
					cp := all[i]
					latest = &cp
					break
				}
			}
			if latest == nil && len(all) > 0 {
				cp := all[len(all)-1]
				latest = &cp
			}
			var liveUntil *time.Time
			if m.deviceMetricsLiveUntil != nil {
				if lu := m.deviceMetricsLiveUntil[memMetricKey(tid, d.ID)]; !lu.IsZero() {
					cp := lu
					liveUntil = &cp
				}
			}
			resp.Devices = append(resp.Devices, FleetMonitoringDevice{
				DeviceID:  d.ID,
				TenantID:  d.TenantID,
				Hostname:  d.Hostname,
				OSName:    d.OSName,
				Online:    d.Online,
				LastSeen:  d.LastSeen,
				SiteID:    d.SiteID,
				SiteName:  siteName,
				LiveUntil: liveUntil,
				Latest:    latest,
			})
		}
	}
	sort.Slice(resp.Sites, func(i, j int) bool { return resp.Sites[i].Name < resp.Sites[j].Name })
	sort.Slice(resp.Groups, func(i, j int) bool { return resp.Groups[i].Name < resp.Groups[j].Name })
	sort.Slice(resp.Devices, func(i, j int) bool { return resp.Devices[i].Hostname < resp.Devices[j].Hostname })
	return resp, nil
}

func (m *MemStore) RollupAndPruneDeviceMetrics(_ context.Context, now time.Time) (rolledUp, pruned30s, pruned5m int, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now = now.UTC()
	cutoff30s := now.Add(-MetricRetention30s)
	cutoff5m := now.Add(-MetricRetention5m)
	currentBucket := now.Truncate(5 * time.Minute)

	for key, samples := range m.deviceMetrics {
		type bucketAcc struct {
			count     int
			cpuSum    float64
			ramUsed   float64
			ramTotal  uint64
			diskPct   float64
			diskRd    float64
			diskWr    float64
			netIn     float64
			netOut    float64
			maxUptime uint64
		}
		buckets := make(map[time.Time]*bucketAcc)
		existing5m := make(map[time.Time]bool)
		for _, s := range samples {
			if s.Resolution == MetricResolution5m {
				existing5m[s.SampledAt.UTC().Truncate(5*time.Minute)] = true
				continue
			}
			b := s.SampledAt.UTC().Truncate(5 * time.Minute)
			if !b.Before(currentBucket) {
				continue
			}
			acc := buckets[b]
			if acc == nil {
				acc = &bucketAcc{}
				buckets[b] = acc
			}
			acc.count++
			acc.cpuSum += s.CPUPct
			acc.ramUsed += float64(s.RAMUsedBytes)
			if s.RAMTotalBytes > acc.ramTotal {
				acc.ramTotal = s.RAMTotalBytes
			}
			acc.diskPct += s.DiskUsedPct
			acc.diskRd += float64(s.DiskReadBPS)
			acc.diskWr += float64(s.DiskWriteBPS)
			acc.netIn += float64(s.NetInBPS)
			acc.netOut += float64(s.NetOutBPS)
			if s.UptimeSeconds > acc.maxUptime {
				acc.maxUptime = s.UptimeSeconds
			}
		}

		// Create missing 5-minute rollup rows.
		for b, acc := range buckets {
			if existing5m[b] || acc.count == 0 {
				continue
			}
			n := float64(acc.count)
			samples = append(samples, clampMetricSample(DeviceMetricSample{
				SampledAt:     b,
				Resolution:    MetricResolution5m,
				CPUPct:        acc.cpuSum / n,
				RAMUsedBytes:  uint64(acc.ramUsed / n),
				RAMTotalBytes: acc.ramTotal,
				DiskUsedPct:   math.Round((acc.diskPct/n)*10) / 10,
				DiskReadBPS:   uint64(acc.diskRd / n),
				DiskWriteBPS:  uint64(acc.diskWr / n),
				NetInBPS:      uint64(acc.netIn / n),
				NetOutBPS:     uint64(acc.netOut / n),
				UptimeSeconds: acc.maxUptime,
			}))
			rolledUp++
		}

		// Prune expired 30s (>7d) and 5m (>90d) rows.
		kept := make([]DeviceMetricSample, 0, len(samples))
		for _, s := range samples {
			if s.Resolution == MetricResolution30s && s.SampledAt.Before(cutoff30s) {
				pruned30s++
				continue
			}
			if s.Resolution == MetricResolution5m && s.SampledAt.Before(cutoff5m) {
				pruned5m++
				continue
			}
			kept = append(kept, s)
		}
		sort.Slice(kept, func(i, j int) bool {
			return kept[i].SampledAt.Before(kept[j].SampledAt)
		})
		m.deviceMetrics[key] = kept
	}
	return rolledUp, pruned30s, pruned5m, nil
}

// --- PgStore implementation ---

func (s *PgStore) InsertDeviceMetrics(ctx context.Context, tenantID, deviceID string, samples []DeviceMetricSample) error {
	if len(samples) == 0 {
		return nil
	}
	if len(samples) > MaxMetricSamplesPerBatch {
		samples = samples[len(samples)-MaxMetricSamplesPerBatch:]
	}
	return s.in(ctx, tenantID, func(tx pgx.Tx) error {
		for _, raw := range samples {
			m := clampMetricSample(raw)
			disksJSON, _ := json.Marshal(m.Disks)
			if len(m.Disks) == 0 {
				disksJSON = []byte("[]")
			}
			topCPUJSON, _ := json.Marshal(m.TopCPUProcesses)
			if len(m.TopCPUProcesses) == 0 {
				topCPUJSON = []byte("[]")
			}
			topMemJSON, _ := json.Marshal(m.TopMemProcesses)
			if len(m.TopMemProcesses) == 0 {
				topMemJSON = []byte("[]")
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO device_metrics (
					tenant_id, device_id, sampled_at, resolution,
					cpu_pct, ram_used_bytes, ram_total_bytes, disk_used_pct, disks,
					disk_read_bps, disk_write_bps, net_in_bps, net_out_bps,
					uptime_seconds, top_cpu_processes, top_mem_processes
				) VALUES (
					$1::uuid, $2::uuid, $3, $4,
					$5, $6, $7, $8, $9::jsonb,
					$10, $11, $12, $13,
					$14, $15::jsonb, $16::jsonb
				) ON CONFLICT (tenant_id, device_id, resolution, sampled_at) DO NOTHING`,
				tenantID, deviceID, m.SampledAt.UTC(), m.Resolution,
				m.CPUPct, u64ToInt64(m.RAMUsedBytes), u64ToInt64(m.RAMTotalBytes), m.DiskUsedPct, string(disksJSON),
				u64ToInt64(m.DiskReadBPS), u64ToInt64(m.DiskWriteBPS), u64ToInt64(m.NetInBPS), u64ToInt64(m.NetOutBPS),
				u64ToInt64(m.UptimeSeconds), string(topCPUJSON), string(topMemJSON),
			); err != nil {
				return err
			}
		}
		return nil
	})
}

func scanDeviceMetricSample(row pgx.Row) (DeviceMetricSample, error) {
	var m DeviceMetricSample
	var ramUsed, ramTotal, diskRd, diskWr, netIn, netOut, uptime int64
	var disksJSON, topCPUJSON, topMemJSON []byte
	err := row.Scan(
		&m.SampledAt, &m.Resolution,
		&m.CPUPct, &ramUsed, &ramTotal, &m.DiskUsedPct, &disksJSON,
		&diskRd, &diskWr, &netIn, &netOut,
		&uptime, &topCPUJSON, &topMemJSON,
	)
	if err != nil {
		return DeviceMetricSample{}, err
	}
	if ramUsed > 0 {
		m.RAMUsedBytes = uint64(ramUsed)
	}
	if ramTotal > 0 {
		m.RAMTotalBytes = uint64(ramTotal)
	}
	if diskRd > 0 {
		m.DiskReadBPS = uint64(diskRd)
	}
	if diskWr > 0 {
		m.DiskWriteBPS = uint64(diskWr)
	}
	if netIn > 0 {
		m.NetInBPS = uint64(netIn)
	}
	if netOut > 0 {
		m.NetOutBPS = uint64(netOut)
	}
	if uptime > 0 {
		m.UptimeSeconds = uint64(uptime)
	}
	if len(disksJSON) > 0 {
		_ = json.Unmarshal(disksJSON, &m.Disks)
	}
	if len(topCPUJSON) > 0 {
		_ = json.Unmarshal(topCPUJSON, &m.TopCPUProcesses)
	}
	if len(topMemJSON) > 0 {
		_ = json.Unmarshal(topMemJSON, &m.TopMemProcesses)
	}
	return m, nil
}

func (s *PgStore) ListDeviceMetrics(ctx context.Context, tenantID, deviceID, resolution string, since time.Time, limit int) ([]DeviceMetricSample, error) {
	if limit <= 0 || limit > 4000 {
		limit = 2000
	}
	if resolution != MetricResolution5m {
		resolution = MetricResolution30s
	}
	out := make([]DeviceMetricSample, 0)
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT sampled_at, resolution,
			       cpu_pct, ram_used_bytes, ram_total_bytes, disk_used_pct, disks,
			       disk_read_bps, disk_write_bps, net_in_bps, net_out_bps,
			       uptime_seconds, top_cpu_processes, top_mem_processes
			  FROM device_metrics
			 WHERE tenant_id = $1::uuid
			   AND device_id = $2::uuid
			   AND resolution = $3
			   AND sampled_at >= $4
			 ORDER BY sampled_at ASC
			 LIMIT $5`,
			tenantID, deviceID, resolution, since.UTC(), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			sample, err := scanDeviceMetricSample(rows)
			if err != nil {
				return err
			}
			out = append(out, sample)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) GetLatestDeviceMetric(ctx context.Context, tenantID, deviceID string) (*DeviceMetricSample, error) {
	var out *DeviceMetricSample
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			SELECT sampled_at, resolution,
			       cpu_pct, ram_used_bytes, ram_total_bytes, disk_used_pct, disks,
			       disk_read_bps, disk_write_bps, net_in_bps, net_out_bps,
			       uptime_seconds, top_cpu_processes, top_mem_processes
			  FROM device_metrics
			 WHERE tenant_id = $1::uuid AND device_id = $2::uuid
			 ORDER BY (resolution = '30s') DESC, sampled_at DESC
			 LIMIT 1`,
			tenantID, deviceID)
		sample, err := scanDeviceMetricSample(row)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out = &sample
		return nil
	})
	return out, err
}

func isValidMetricUUID(s string) bool {
	_, err := uuid.Parse(strings.TrimSpace(s))
	return err == nil
}

func (s *PgStore) FindDeviceTenant(ctx context.Context, tenantIDs []string, deviceID string) (string, error) {
	if len(tenantIDs) == 0 || !isValidMetricUUID(deviceID) {
		return "", ErrNotFound
	}
	for _, tid := range tenantIDs {
		if !isValidMetricUUID(tid) {
			continue
		}
		var found string
		err := s.in(ctx, tid, func(tx pgx.Tx) error {
			err := tx.QueryRow(ctx, `
				SELECT tenant_id::text
				  FROM devices
				 WHERE tenant_id = $1::uuid AND id = $2::uuid AND status <> 'revoked'`,
				tid, deviceID).Scan(&found)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		})
		if err == nil && found != "" {
			return found, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return "", err
		}
	}
	return "", ErrNotFound
}

func (s *PgStore) SetDeviceMetricsLiveUntil(ctx context.Context, tenantID, deviceID string, liveUntil time.Time) error {
	return s.in(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE devices
			   SET metrics_live_until = $3
			 WHERE tenant_id = $1::uuid AND id = $2::uuid AND status <> 'revoked'`,
			tenantID, deviceID, liveUntil.UTC())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (s *PgStore) GetDeviceMetricsLiveUntil(ctx context.Context, tenantID, deviceID string) (time.Time, error) {
	var liveUntil *time.Time
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT metrics_live_until
			  FROM devices
			 WHERE tenant_id = $1::uuid AND id = $2::uuid`,
			tenantID, deviceID).Scan(&liveUntil)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil || liveUntil == nil {
		return time.Time{}, err
	}
	return liveUntil.UTC(), nil
}

func (s *PgStore) ListFleetLatestMetrics(ctx context.Context, tenantIDs []string, siteID, groupID string) (FleetMonitoringResponse, error) {
	resp := FleetMonitoringResponse{
		Devices: make([]FleetMonitoringDevice, 0),
		Sites:   make([]FleetFilterOption, 0),
		Groups:  make([]FleetFilterOption, 0),
	}
	if len(tenantIDs) == 0 {
		return resp, nil
	}
	seenSites := make(map[string]bool)
	seenGroups := make(map[string]bool)

	for _, tid := range tenantIDs {
		if !isValidMetricUUID(tid) {
			continue
		}
		err := s.in(ctx, tid, func(tx pgx.Tx) error {
			// Load sites for filter options.
			siteRows, err := tx.Query(ctx, `
				SELECT id::text, name
				  FROM client_sites
				 WHERE tenant_id = $1::uuid
				 ORDER BY name ASC`, tid)
			if err == nil {
				for siteRows.Next() {
					var id, name string
					if err := siteRows.Scan(&id, &name); err == nil && !seenSites[id] {
						seenSites[id] = true
						resp.Sites = append(resp.Sites, FleetFilterOption{ID: id, Name: name})
					}
				}
				siteRows.Close()
			}

			// Load groups for filter options.
			groupRows, err := tx.Query(ctx, `
				SELECT id::text, name
				  FROM device_groups
				 WHERE tenant_id = $1::uuid
				 ORDER BY name ASC`, tid)
			if err == nil {
				for groupRows.Next() {
					var id, name string
					if err := groupRows.Scan(&id, &name); err == nil && !seenGroups[id] {
						seenGroups[id] = true
						resp.Groups = append(resp.Groups, FleetFilterOption{ID: id, Name: name})
					}
				}
				groupRows.Close()
			}

			// Load active/isolated devices with latest metric via LATERAL join.
			var siteFilter, groupFilter any
			if isValidMetricUUID(siteID) {
				siteFilter = siteID
			}
			if isValidMetricUUID(groupID) {
				groupFilter = groupID
			}
			rows, err := tx.Query(ctx, `
				SELECT d.id::text, d.tenant_id::text, d.hostname, COALESCE(d.os_name, ''),
				       COALESCE(d.last_seen_at, to_timestamp(0)),
				       COALESCE(d.site_id::text, ''), COALESCE(cs.name, ''),
				       COALESCE(d.group_id::text, ''), COALESCE(dg.name, ''),
				       d.metrics_live_until,
				       m.sampled_at, m.resolution, m.cpu_pct, m.ram_used_bytes, m.ram_total_bytes,
				       m.disk_used_pct, m.disks, m.disk_read_bps, m.disk_write_bps,
				       m.net_in_bps, m.net_out_bps, m.uptime_seconds,
				       m.top_cpu_processes, m.top_mem_processes
				  FROM devices d
				  LEFT JOIN client_sites cs ON cs.tenant_id = d.tenant_id AND cs.id = d.site_id
				  LEFT JOIN device_groups dg ON dg.tenant_id = d.tenant_id AND dg.id = d.group_id
				  LEFT JOIN LATERAL (
				    SELECT sampled_at, resolution, cpu_pct, ram_used_bytes, ram_total_bytes,
				           disk_used_pct, disks, disk_read_bps, disk_write_bps,
				           net_in_bps, net_out_bps, uptime_seconds,
				           top_cpu_processes, top_mem_processes
				      FROM device_metrics dm
				     WHERE dm.tenant_id = d.tenant_id AND dm.device_id = d.id
				     ORDER BY (dm.resolution = '30s') DESC, dm.sampled_at DESC
				     LIMIT 1
				  ) m ON true
				 WHERE d.tenant_id = $1::uuid
				   AND d.status <> 'revoked'
				   AND ($2::uuid IS NULL OR d.site_id = $2::uuid)
				   AND ($3::uuid IS NULL OR d.group_id = $3::uuid)
				 ORDER BY d.hostname ASC`,
				tid, siteFilter, groupFilter)
			if err != nil {
				return err
			}
			defer rows.Close()
			now := s.now().UTC()
			for rows.Next() {
				var item FleetMonitoringDevice
				var sampledAt *time.Time
				var res *string
				var cpuPct, diskPct *float64
				var ramUsed, ramTotal, diskRd, diskWr, netIn, netOut, uptime *int64
				var disksJSON, topCPUJSON, topMemJSON []byte
				if err := rows.Scan(
					&item.DeviceID, &item.TenantID, &item.Hostname, &item.OSName,
					&item.LastSeen, &item.SiteID, &item.SiteName,
					&item.GroupID, &item.GroupName, &item.LiveUntil,
					&sampledAt, &res, &cpuPct, &ramUsed, &ramTotal,
					&diskPct, &disksJSON, &diskRd, &diskWr,
					&netIn, &netOut, &uptime, &topCPUJSON, &topMemJSON,
				); err != nil {
					return err
				}
				item.Online = !item.LastSeen.IsZero() && now.Sub(item.LastSeen) < 5*time.Minute
				if sampledAt != nil && res != nil && cpuPct != nil {
					sm := DeviceMetricSample{
						SampledAt:  sampledAt.UTC(),
						Resolution: *res,
						CPUPct:     *cpuPct,
					}
					if ramUsed != nil && *ramUsed > 0 {
						sm.RAMUsedBytes = uint64(*ramUsed)
					}
					if ramTotal != nil && *ramTotal > 0 {
						sm.RAMTotalBytes = uint64(*ramTotal)
					}
					if diskPct != nil {
						sm.DiskUsedPct = *diskPct
					}
					if diskRd != nil && *diskRd > 0 {
						sm.DiskReadBPS = uint64(*diskRd)
					}
					if diskWr != nil && *diskWr > 0 {
						sm.DiskWriteBPS = uint64(*diskWr)
					}
					if netIn != nil && *netIn > 0 {
						sm.NetInBPS = uint64(*netIn)
					}
					if netOut != nil && *netOut > 0 {
						sm.NetOutBPS = uint64(*netOut)
					}
					if uptime != nil && *uptime > 0 {
						sm.UptimeSeconds = uint64(*uptime)
					}
					if len(disksJSON) > 0 {
						_ = json.Unmarshal(disksJSON, &sm.Disks)
					}
					if len(topCPUJSON) > 0 {
						_ = json.Unmarshal(topCPUJSON, &sm.TopCPUProcesses)
					}
					if len(topMemJSON) > 0 {
						_ = json.Unmarshal(topMemJSON, &sm.TopMemProcesses)
					}
					item.Latest = &sm
				}
				resp.Devices = append(resp.Devices, item)
			}
			return rows.Err()
		})
		if err != nil {
			return resp, err
		}
	}
	return resp, nil
}

func (s *PgStore) RollupAndPruneDeviceMetrics(ctx context.Context, now time.Time) (rolledUp, pruned30s, pruned5m int, err error) {
	now = now.UTC()
	cutoff30s := now.Add(-MetricRetention30s)
	cutoff5m := now.Add(-MetricRetention5m)
	currentBucket := now.Truncate(5 * time.Minute)

	tenantIDs, err := s.ListTenantIDs(ctx)
	if err != nil {
		return 0, 0, 0, err
	}
	for _, tid := range tenantIDs {
		tCtx := WithAgentTenant(ctx, tid)
		err := s.in(tCtx, tid, func(tx pgx.Tx) error {
			// 1. Roll up completed 5-minute buckets from 30s samples.
			tag, err := tx.Exec(tCtx, `
				INSERT INTO device_metrics (
					tenant_id, device_id, sampled_at, resolution,
					cpu_pct, ram_used_bytes, ram_total_bytes, disk_used_pct,
					disk_read_bps, disk_write_bps, net_in_bps, net_out_bps, uptime_seconds
				)
				SELECT
					tenant_id,
					device_id,
					to_timestamp(floor(extract(epoch FROM sampled_at) / 300) * 300) AS bucket,
					'5m',
					ROUND(AVG(cpu_pct)::numeric, 1)::double precision,
					AVG(ram_used_bytes)::bigint,
					MAX(ram_total_bytes)::bigint,
					ROUND(AVG(disk_used_pct)::numeric, 1)::double precision,
					AVG(disk_read_bps)::bigint,
					AVG(disk_write_bps)::bigint,
					AVG(net_in_bps)::bigint,
					AVG(net_out_bps)::bigint,
					MAX(uptime_seconds)::bigint
				  FROM device_metrics
				 WHERE tenant_id = $1::uuid
				   AND resolution = '30s'
				   AND sampled_at < $2
				 GROUP BY tenant_id, device_id, bucket
				ON CONFLICT (tenant_id, device_id, resolution, sampled_at) WHERE resolution = '5m'
				DO NOTHING`,
				tid, currentBucket)
			if err != nil {
				return err
			}
			rolledUp += int(tag.RowsAffected())

			// 2. Prune 30s samples older than 7 days.
			tag30, err := tx.Exec(tCtx, `
				DELETE FROM device_metrics
				 WHERE tenant_id = $1::uuid
				   AND resolution = '30s'
				   AND sampled_at < $2`,
				tid, cutoff30s)
			if err != nil {
				return err
			}
			pruned30s += int(tag30.RowsAffected())

			// 3. Prune 5m averages older than 90 days.
			tag5, err := tx.Exec(tCtx, `
				DELETE FROM device_metrics
				 WHERE tenant_id = $1::uuid
				   AND resolution = '5m'
				   AND sampled_at < $2`,
				tid, cutoff5m)
			if err != nil {
				return err
			}
			pruned5m += int(tag5.RowsAffected())
			return nil
		})
		if err != nil {
			return rolledUp, pruned30s, pruned5m, err
		}
	}
	return rolledUp, pruned30s, pruned5m, nil
}
