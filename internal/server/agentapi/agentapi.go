// SPDX-License-Identifier: AGPL-3.0-only

// Package agentapi serves the authenticated agent routes on port 8443
// (task T-086 part 4): POST /agent/v1/report and GET /agent/v1/policy.
//
// Every request must carry a client certificate that TLS verified against
// the installation CA. The tenant and device come only from that
// certificate; the database then confirms the serial is the device's current,
// unrevoked certificate. Nothing in the request body can change which tenant
// or device is written.
package agentapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	gosync "sync"
	"time"

	serverapi "github.com/ruru-security/ruru/internal/server/api"
	"github.com/ruru-security/ruru/internal/server/remoterelay"
	"github.com/ruru-security/ruru/internal/server/sanitize"
	"github.com/ruru-security/ruru/internal/server/sync"
	"github.com/ruru-security/ruru/internal/signedcmd"
	"github.com/ruru-security/ruru/internal/softwarepolicy"
	"github.com/ruru-security/ruru/internal/version"
)

// Limits.
const (
	MaxReportBytes    = 1 << 20
	MaxDisks          = 64
	MaxAdapters       = 64
	MaxSoftware       = 2048
	MaxPostureChecks  = 64
	MaxPendingUpdates = 100
	MaxDetections     = 50
	MaxAlertsPerPost  = 50
	MaxMetricsPerPost = 120
	// MaxAlertsStored is how many alerts from 1 report are stored; extra ones are dropped so a busy device still reports its posture.
	MaxAlertsStored  = 20
	MinReportGap     = 10 * time.Second
	MinLiveReportGap = 3 * time.Second
)

// MinAgentVersionForPreviewFeatures is the minimum agent version that understands
// Preview features (vault, ransomware restore, software install, application control).
// Agents older than this version will not receive preview feature flags or new policy fields.
const MinAgentVersionForPreviewFeatures = "0.1.0"

// Store is what the handlers need (implemented by serverapi.PgStore via adapter).
type Store interface {
	AgentCertStatus(ctx context.Context, tenantID, deviceID, serial string) (string, error)
	GetDevice(ctx context.Context, tenantID, deviceID string) (serverapi.Device, error)
	UpsertDevice(ctx context.Context, d serverapi.Device) error
	AddAlert(ctx context.Context, a serverapi.Alert) (serverapi.Alert, error)
	AddAgentAlert(ctx context.Context, a serverapi.Alert) (serverapi.Alert, error)
	ListUSBExceptions(ctx context.Context, clientID string, now time.Time) ([]serverapi.USBException, error)
	GetFeatureFlags(ctx context.Context) (serverapi.FeatureFlags, error)
	GetInstallationMeta(ctx context.Context) (name string, serverAddrs []string, chromeExtID string, edgeExtID string, err error)
	SaveDiagBundle(ctx context.Context, tenantID, deviceID string, data []byte) error
	InsertDeviceMetrics(ctx context.Context, tenantID, deviceID string, samples []serverapi.DeviceMetricSample) error
	GetDeviceMetricsLiveUntil(ctx context.Context, tenantID, deviceID string) (time.Time, error)
}

// ReportMetricDisk is 1 disk usage entry inside an agent metrics sample.
type ReportMetricDisk struct {
	Mount      string `json:"mount"`
	UsedBytes  uint64 `json:"used_bytes"`
	TotalBytes uint64 `json:"total_bytes"`
}

// ReportMetricProcess is 1 top process entry inside an agent metrics sample.
type ReportMetricProcess struct {
	Name string `json:"name"`
	PID  uint32 `json:"pid"`
}

// ReportMetricSample is 1 performance sample batched inside POST /agent/v1/report.
type ReportMetricSample struct {
	SampledAt       string                `json:"sampled_at"`
	CPUPct          float64               `json:"cpu_pct"`
	RAMUsedBytes    uint64                `json:"ram_used_bytes"`
	RAMTotalBytes   uint64                `json:"ram_total_bytes"`
	Disks           []ReportMetricDisk    `json:"disks,omitempty"`
	DiskReadBPS     uint64                `json:"disk_read_bps"`
	DiskWriteBPS    uint64                `json:"disk_write_bps"`
	NetInBPS        uint64                `json:"net_in_bps"`
	NetOutBPS       uint64                `json:"net_out_bps"`
	UptimeSeconds   uint64                `json:"uptime_seconds"`
	TopCPUProcesses []ReportMetricProcess `json:"top_cpu_processes,omitempty"`
	TopMemProcesses []ReportMetricProcess `json:"top_mem_processes,omitempty"`
}

// Report is what an agent sends every cycle.
type Report struct {
	AgentVersion       string                            `json:"agent_version"`
	Hostname           string                            `json:"hostname"`
	OSName             string                            `json:"os_name"`
	OSVersion          string                            `json:"os_version"`
	PrimaryIP          string                            `json:"primary_ip,omitempty"`
	PrimaryEgressIP    string                            `json:"primary_egress_ip,omitempty"`
	PhysicalLANIPs     []string                          `json:"physical_lan_ips,omitempty"`
	Network            []serverapi.NetworkAdapterSummary `json:"network,omitempty"`
	PostureScore       int                               `json:"posture_score"`
	Defender           serverapi.DefenderSummary         `json:"defender"`
	Hardware           *serverapi.HardwareSummary        `json:"hardware,omitempty"`
	Health             *serverapi.AgentHealthSummary     `json:"health,omitempty"`
	PostureChecks      []serverapi.PostureCheckSummary   `json:"posture_checks,omitempty"`
	Disks              []serverapi.DiskSummary           `json:"disks"`
	FixedDrives        []string                          `json:"fixed_drives,omitempty"`
	Software           []serverapi.SoftwareSummary       `json:"software"` // nil means unchanged
	PendingUpdates     int                               `json:"pending_updates"`
	PendingUpdateItems []serverapi.PendingUpdateSummary  `json:"pending_update_items,omitempty"`
	Detections         []serverapi.DetectionSummary      `json:"detections,omitempty"`
	Alerts             []ReportAlert                     `json:"alerts"`
	Firewall           *FirewallStatus                   `json:"firewall,omitempty"`
	Metrics            []ReportMetricSample              `json:"metrics,omitempty"`
}

// FirewallStatus represents the firewall status reported by the agent.
type FirewallStatus struct {
	Backend  string                 `json:"backend"`
	Active   bool                   `json:"active"`
	Profiles map[string]interface{} `json:"profiles,omitempty"`
	Tables   map[string]interface{} `json:"tables,omitempty"`
	Rules    []string               `json:"rules,omitempty"`
	Zones    map[string]interface{} `json:"zones,omitempty"`
	Error    string                 `json:"error,omitempty"`
}

// ReportAlert is 1 finding raised on the device.
type ReportAlert struct {
	Severity string `json:"severity"`
	Category string `json:"category"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

// USBException is a time-bounded USB/removable storage exception for the agent.
type USBException struct {
	ID        string `json:"id"`
	Mode      string `json:"mode"` // "allow" or "read_only"
	ExpiresAt string `json:"expires_at"`
}

// Policy is what the agent applies.
type Policy struct {
	DeviceID               string                    `json:"device_id"`
	Status                 string                    `json:"status"`
	Modules                map[string]bool           `json:"modules"`
	OfferedRelease         *serverapi.OfferedRelease `json:"offered_release,omitempty"`
	ServerAddresses        []string                  `json:"server_addresses,omitempty"`
	ServerUTC              string                    `json:"server_utc,omitempty"`
	CRLVersion             uint64                    `json:"crl_version,omitempty"`
	PendingCommands        []signedcmd.Envelope      `json:"pending_commands,omitempty"`
	USBExceptions          []USBException            `json:"usb_exceptions,omitempty"`
	FeatureFlags           serverapi.FeatureFlags    `json:"feature_flags,omitempty"`
	ChromeExtensionID      string                    `json:"chrome_extension_id,omitempty"`
	EdgeExtensionID        string                    `json:"edge_extension_id,omitempty"`
	MetricsIntervalSeconds int                       `json:"metrics_interval_seconds,omitempty"`
	MetricsLiveUntil       string                    `json:"metrics_live_until,omitempty"`
}

// Handler serves the agent routes.
type Handler struct {
	Store                  Store
	Now                    func() time.Time
	OfferRelease           func(ctx context.Context, tenantID, deviceID, currentVersion string) *serverapi.OfferedRelease
	OfferServerAddresses   func(ctx context.Context) []string
	OfferPendingCommands   func(ctx context.Context, tenantID, deviceID string, now time.Time) []signedcmd.Envelope
	GetLatestCRL           func(ctx context.Context) *serverapi.CommandRevocationRecord
	OnCommandResult        func(ctx context.Context, tenantID, deviceID, commandID string, res CommandResultReport) error
	OnDiagBundleUpload     func(ctx context.Context, tenantID, deviceID string, data []byte) error
	OnBitLockerKeyEscrow   BitLockerKeyEscrowFunc
	OnRollback             func(ctx context.Context, tenantID, deviceID string, ev RollbackEvent) (paused bool)
	LookupRelease          func(ctx context.Context, releaseID string) (storageDir string, allowedArtifacts []string, ok bool)
	CheckOwnerKeyApproval  func(ctx context.Context, tenantID, deviceID string, now time.Time) (requestID string, expiresAt time.Time, pending bool)
	ApproveOwnerKeyRelease func(ctx context.Context, tenantID, deviceID, requestID string, now time.Time) ([]signedcmd.RootAuthenticator, error)
	// OwnerKeyTrust returns the installation ID and the exact console origins the
	// agent must pin together with the owner roots, so signed commands verify.
	OwnerKeyTrust func() (installationID string, allowedOrigins []string)
	RemoteRelay   *remoterelay.Hub

	mu                   gosync.Mutex
	last                 map[string]time.Time
	rollbackTimes        map[string][]time.Time
	diagRateLimiter      *diagBundleRateLimiter
	bitlockerRateLimiter *diagBundleRateLimiter
}

// Routes registers the authenticated agent routes on mux.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /agent/v1/heartbeat", h.heartbeat)
	mux.HandleFunc("POST /agent/v1/report", h.report)
	mux.HandleFunc("GET /agent/v1/policy", h.policy)
	mux.HandleFunc("POST /agent/v1/rollback", h.rollback)
	mux.HandleFunc("GET /agent/v1/releases/{id}/{file...}", h.serveReleaseFile)
	mux.HandleFunc("GET /agent/v1/crl", h.serveCRL)
	mux.HandleFunc("POST /agent/v1/commands/{id}/result", h.commandResult)
	mux.HandleFunc("POST /agent/v1/devices/{deviceID}/diag-bundle", h.diagBundleUpload)
	mux.HandleFunc("POST /agent/v1/bitlocker/key", h.bitlockerKeyUpload)
	mux.HandleFunc("GET /agent/v1/owner-key-approval", h.ownerKeyApprovalCheck)
	mux.HandleFunc("POST /agent/v1/owner-key-approval/approve", h.ownerKeyApprovalApprove)
	mux.HandleFunc("GET /agent/v1/remote-sessions/{sessionID}/ws", h.remoteSessionWS)
	// Legacy routes removed in this release: return 410 Gone so old agents
	// treat them with normal backoff and stop retrying.
	mux.HandleFunc("POST /agent/v1/shell/poll", h.legacyGone)
	mux.HandleFunc("POST /agent/v1/shell/command/{id}/result", h.legacyGone)
}

func (h *Handler) heartbeat(w http.ResponseWriter, r *http.Request) {
	c, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":        true,
		"device_id": c.id.DeviceID,
		"status":    c.status,
	})
}

type caller struct {
	id     sync.DeviceIdentity
	status string
}

// authenticate returns the verified device or writes the error response.
func (h *Handler) authenticate(w http.ResponseWriter, r *http.Request) (*caller, bool) {
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil {
		http.Error(w, `{"error":"tls required"}`, http.StatusUnauthorized)
		return nil, false
	}
	id, err := sync.ValidatePeerIdentity(r.TLS)
	if err != nil {
		http.Error(w, `{"error":"client certificate required"}`, http.StatusUnauthorized)
		return nil, false
	}
	status, err := h.Store.AgentCertStatus(serverapi.WithAgentTenant(r.Context(), id.TenantID), id.TenantID, id.DeviceID, id.CertSerial)
	if err != nil {
		http.Error(w, `{"error":"device not allowed"}`, http.StatusForbidden)
		return nil, false
	}
	return &caller{id: id, status: status}, true
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *Handler) allowWithGap(deviceID string, minGap time.Duration) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.last == nil {
		h.last = make(map[string]time.Time)
	}
	now := h.now()
	if t, ok := h.last[deviceID]; ok && now.Sub(t) < minGap {
		return false
	}
	h.last[deviceID] = now
	if len(h.last) > 100000 { // bound memory; old entries are harmless to drop
		for k, t := range h.last {
			if now.Sub(t) > time.Hour {
				delete(h.last, k)
			}
		}
	}
	return true
}

func (h *Handler) report(w http.ResponseWriter, r *http.Request) {
	c, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	// Pending devices may only call /agent/v1/heartbeat until approved.
	if c.status == "pending" {
		http.Error(w, `{"error":"device pending approval"}`, http.StatusForbidden)
		return
	}
	minGap := MinReportGap
	if liveUntil, err := h.Store.GetDeviceMetricsLiveUntil(serverapi.WithAgentTenant(r.Context(), c.id.TenantID), c.id.TenantID, c.id.DeviceID); err == nil && liveUntil.After(h.now().UTC()) {
		minGap = MinLiveReportGap
	}
	if !h.allowWithGap(c.id.DeviceID, minGap) {
		http.Error(w, `{"error":"slow down"}`, http.StatusTooManyRequests)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxReportBytes+1))
	if err != nil || len(body) > MaxReportBytes {
		http.Error(w, `{"error":"too large"}`, http.StatusRequestEntityTooLarge)
		return
	}
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&rep); err != nil || dec.More() {
		http.Error(w, `{"error":"bad report"}`, http.StatusBadRequest)
		return
	}
	if err := validateReportLimits(rep); err != nil {
		http.Error(w, `{"error":"report over limits"}`, http.StatusRequestEntityTooLarge)
		return
	}
	ctx := serverapi.WithAgentTenant(r.Context(), c.id.TenantID)
	d := serverapi.Device{
		ID: c.id.DeviceID, TenantID: c.id.TenantID, // identity only from the certificate
		Hostname: clean(rep.Hostname, 255), OSName: clean(rep.OSName, 128), OSVersion: clean(rep.OSVersion, 64), AgentVersion: clean(rep.AgentVersion, 64),
		PrimaryIP:       clean(rep.PrimaryIP, 64),
		PrimaryEgressIP: clean(rep.PrimaryEgressIP, 64),
		PostureScore:    rep.PostureScore, Defender: rep.Defender, PendingUpdates: rep.PendingUpdates,
	}
	for i, ip := range rep.PhysicalLANIPs {
		if i >= 16 {
			break
		}
		if cleaned := clean(ip, 64); cleaned != "" {
			d.PhysicalLANIPs = append(d.PhysicalLANIPs, cleaned)
		}
	}
	for _, nic := range rep.Network {
		addrs := make([]string, 0, min(len(nic.Addresses), 32))
		for i, a := range nic.Addresses {
			if i >= 32 {
				break
			}
			if cleaned := clean(a, 128); cleaned != "" {
				addrs = append(addrs, cleaned)
			}
		}
		d.Network = append(d.Network, serverapi.NetworkAdapterSummary{
			Name:      clean(nic.Name, 128),
			MAC:       clean(nic.MAC, 64),
			Up:        nic.Up,
			Primary:   nic.Primary,
			Virtual:   nic.Virtual,
			PrimaryIP: clean(nic.PrimaryIP, 64),
			Addresses: addrs,
		})
	}
	d.Defender.LastQuickScan = clean(d.Defender.LastQuickScan, 40)
	d.Defender.LastFullScan = clean(d.Defender.LastFullScan, 40)
	d.Defender.LastCustomScan = clean(d.Defender.LastCustomScan, 40)
	if rep.Hardware != nil {
		hw := *rep.Hardware
		hw.Arch = clean(hw.Arch, 32)
		hw.Edition = clean(hw.Edition, 64)
		d.Hardware = &hw
	}
	if rep.Health != nil {
		hl := *rep.Health
		d.Health = &hl
	}
	for _, pc := range rep.PostureChecks {
		ded := pc.Deduction
		if ded < 0 {
			ded = 0
		}
		if ded > 100 {
			ded = 100
		}
		d.PostureChecks = append(d.PostureChecks, serverapi.PostureCheckSummary{
			ID:        clean(pc.ID, 64),
			Title:     clean(pc.Title, 160),
			Group:     clean(pc.Group, 64),
			State:     strings.ToLower(clean(pc.State, 32)),
			Weight:    pc.Weight,
			Deduction: ded,
			Reason:    clean(pc.Reason, 256),
		})
	}
	d.PostureMeasured = len(d.PostureChecks) > 0
	for _, dk := range rep.Disks {
		dk.Mount, dk.FileSystem = clean(dk.Mount, 64), clean(dk.FileSystem, 16)
		d.Disks = append(d.Disks, dk)
	}
	seenDrives := make(map[string]bool, 8)
	addDrive := func(raw string) {
		if len(d.FixedDrives) >= 26 {
			return
		}
		m := strings.TrimSpace(strings.TrimRight(clean(raw, 16), `\/`))
		if len(m) == 2 && ((m[0] >= 'A' && m[0] <= 'Z') || (m[0] >= 'a' && m[0] <= 'z')) && m[1] == ':' {
			m = strings.ToUpper(m)
		}
		if m == "" || seenDrives[m] {
			return
		}
		seenDrives[m] = true
		d.FixedDrives = append(d.FixedDrives, m)
	}
	for _, dr := range rep.FixedDrives {
		addDrive(dr)
	}
	if len(d.FixedDrives) == 0 {
		for _, dk := range d.Disks {
			addDrive(dk.Mount)
		}
	}
	if rep.Software != nil {
		d.Software = make([]serverapi.SoftwareSummary, 0, len(rep.Software))
		for _, s := range rep.Software {
			src := strings.ToLower(clean(s.InstallSource, 16))
			if src != "" && !softwarepolicy.IsValidInstallSource(src) {
				src = softwarepolicy.SourceUnknown
			}
			msiCode := ""
			if norm, ok := softwarepolicy.NormalizeMSIGUID(clean(s.MSIProductCode, 64)); ok {
				msiCode = norm
			}
			d.Software = append(d.Software, serverapi.SoftwareSummary{
				Name:            clean(s.Name, 256),
				Version:         clean(s.Version, 64),
				Publisher:       clean(s.Publisher, 256),
				Architecture:    clean(s.Architecture, 32),
				RegistryKey:     clean(s.RegistryKey, 256),
				MSIProductCode:  msiCode,
				InstallSource:   src,
				SystemComponent: s.SystemComponent,
			})
		}
	}
	if len(rep.PendingUpdateItems) > 0 {
		d.PendingUpdateItems = make([]serverapi.PendingUpdateSummary, 0, len(rep.PendingUpdateItems))
		for _, u := range rep.PendingUpdateItems {
			title := clean(u.Title, 256)
			if title == "" {
				continue
			}
			age := u.AgeDays
			if age < 0 {
				age = 0
			} else if age > 36500 {
				age = 36500
			}
			sev := clean(u.Severity, 32)
			if sev == "" {
				sev = "Unspecified"
			}
			d.PendingUpdateItems = append(d.PendingUpdateItems, serverapi.PendingUpdateSummary{
				KB:          clean(u.KB, 32),
				Title:       title,
				Severity:    sev,
				PublishedAt: clean(u.PublishedAt, 40),
				AgeDays:     age,
			})
		}
		if len(d.PendingUpdateItems) > d.PendingUpdates {
			d.PendingUpdates = len(d.PendingUpdateItems)
		}
	}
	if len(rep.Detections) > 0 {
		now := h.now()
		d.Detections = make([]serverapi.DetectionSummary, 0, len(rep.Detections))
		for _, det := range rep.Detections {
			name := clean(det.ThreatName, 160)
			if name == "" {
				continue
			}
			// F4 & G3: parse DetectedAt strictly as RFC3339, normalize to UTC,
			// and drop invalid timestamps or timestamps outside [now-DetectionRetention, now+DetectionFutureSkew].
			rawTS := clean(det.DetectedAt, 40)
			ts, err := time.Parse(time.RFC3339Nano, rawTS)
			if err != nil {
				ts, err = time.Parse(time.RFC3339, rawTS)
				if err != nil {
					continue
				}
			}
			if !serverapi.IsDetectionTimeInWindow(ts, now) {
				continue
			}
			// F1: never invent Severity or ActionTaken when Defender did not report them.
			d.Detections = append(d.Detections, serverapi.DetectionSummary{
				DetectedAt:   ts.UTC().Format(time.RFC3339),
				ThreatName:   name,
				ResourcePath: clean(det.ResourcePath, 512),
				ActionTaken:  clean(det.ActionTaken, 96),
				Severity:     clean(det.Severity, 32),
			})
		}
	}
	if err := h.Store.UpsertDevice(ctx, d); err != nil {
		http.Error(w, `{"error":"not stored"}`, http.StatusInternalServerError)
		return
	}
	if len(rep.Metrics) > 0 {
		now := h.now().UTC()
		metricBatch := make([]serverapi.DeviceMetricSample, 0, len(rep.Metrics))
		seenAt := make(map[int64]bool, len(rep.Metrics))
		for _, rm := range rep.Metrics {
			ts := now
			if parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(rm.SampledAt)); err == nil {
				parsed = parsed.UTC()
				if parsed.After(now.Add(-serverapi.MetricRetention30s)) && parsed.Before(now.Add(5*time.Minute)) {
					ts = parsed
				}
			}
			if seenAt[ts.UnixMilli()] {
				continue
			}
			seenAt[ts.UnixMilli()] = true
			disks := make([]serverapi.DeviceMetricDisk, 0, len(rm.Disks))
			for i, dk := range rm.Disks {
				if i >= 32 {
					break
				}
				m := clean(dk.Mount, 32)
				if m == "" {
					continue
				}
				disks = append(disks, serverapi.DeviceMetricDisk{
					Mount:      m,
					UsedBytes:  dk.UsedBytes,
					TotalBytes: dk.TotalBytes,
				})
			}
			topCPU := make([]serverapi.DeviceMetricProcess, 0, len(rm.TopCPUProcesses))
			for i, p := range rm.TopCPUProcesses {
				if i >= 5 {
					break
				}
				name := clean(p.Name, 64)
				if name == "" {
					continue
				}
				topCPU = append(topCPU, serverapi.DeviceMetricProcess{Name: name, PID: p.PID})
			}
			topMem := make([]serverapi.DeviceMetricProcess, 0, len(rm.TopMemProcesses))
			for i, p := range rm.TopMemProcesses {
				if i >= 5 {
					break
				}
				name := clean(p.Name, 64)
				if name == "" {
					continue
				}
				topMem = append(topMem, serverapi.DeviceMetricProcess{Name: name, PID: p.PID})
			}
			metricBatch = append(metricBatch, serverapi.DeviceMetricSample{
				SampledAt:       ts,
				Resolution:      serverapi.MetricResolution30s,
				CPUPct:          rm.CPUPct,
				RAMUsedBytes:    rm.RAMUsedBytes,
				RAMTotalBytes:   rm.RAMTotalBytes,
				DiskUsedPct:     serverapi.ComputeMaxDiskUsedPct(disks),
				Disks:           disks,
				DiskReadBPS:     rm.DiskReadBPS,
				DiskWriteBPS:    rm.DiskWriteBPS,
				NetInBPS:        rm.NetInBPS,
				NetOutBPS:       rm.NetOutBPS,
				UptimeSeconds:   rm.UptimeSeconds,
				TopCPUProcesses: topCPU,
				TopMemProcesses: topMem,
			})
		}
		if err := h.Store.InsertDeviceMetrics(ctx, c.id.TenantID, c.id.DeviceID, metricBatch); err != nil {
			slog.Warn("failed to store device metrics batch", "device_id", c.id.DeviceID, "error", err)
		}
	}
	droppedAntivirus := false
	alerts := rep.Alerts
	if len(alerts) > MaxAlertsStored {
		alerts = alerts[:MaxAlertsStored]
	}
	for _, a := range alerts {
		category := clean(a.Category, 64)
		if !acceptAgentAlert(d.OSName, category) {
			if !droppedAntivirus {
				slog.Warn("dropped antivirus alert from non-Windows device", "device_id", c.id.DeviceID)
				droppedAntivirus = true
			}
			continue
		}
		if _, err := h.Store.AddAgentAlert(ctx, serverapi.Alert{TenantID: c.id.TenantID, DeviceID: c.id.DeviceID,
			Severity: strings.ToLower(clean(a.Severity, 16)), Category: category,
			Title: clean(a.Title, 128), Detail: clean(a.Detail, 4000)}); err != nil {
			http.Error(w, `{"error":"alert not stored"}`, http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func validateReportLimits(rep Report) error {
	if len(rep.Disks) > MaxDisks || len(rep.Network) > MaxAdapters || len(rep.Software) > MaxSoftware || len(rep.Alerts) > MaxAlertsPerPost || len(rep.PostureChecks) > MaxPostureChecks || len(rep.PendingUpdateItems) > MaxPendingUpdates || len(rep.Detections) > MaxDetections || len(rep.Metrics) > MaxMetricsPerPost {
		return errors.New("report over limits")
	}
	return nil
}

func acceptAgentAlert(osName, category string) bool {
	return !strings.EqualFold(category, "antivirus") || strings.Contains(strings.ToLower(osName), "windows")
}

func (h *Handler) policy(w http.ResponseWriter, r *http.Request) {
	c, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	// Pending devices receive 403 on operational routes until admin approval.
	if c.status == "pending" {
		http.Error(w, `{"error":"device pending approval"}`, http.StatusForbidden)
		return
	}
	p := Policy{DeviceID: c.id.DeviceID, Status: c.status, Modules: map[string]bool{}}
	if c.status == "active" || c.status == "isolated" {
		d, err := h.Store.GetDevice(serverapi.WithAgentTenant(r.Context(), c.id.TenantID), c.id.TenantID, c.id.DeviceID)
		if err != nil {
			http.Error(w, `{"error":"no policy"}`, http.StatusInternalServerError)
			return
		}
		p.Modules = d.Modules
		if c.status == "active" && h.OfferRelease != nil {
			p.OfferedRelease = h.OfferRelease(r.Context(), c.id.TenantID, c.id.DeviceID, d.AgentVersion)
		}
		if h.OfferServerAddresses != nil {
			addrs := h.OfferServerAddresses(r.Context())
			if len(addrs) > serverapi.MaxPolicyServerAddresses {
				addrs = addrs[:serverapi.MaxPolicyServerAddresses]
			}
			if len(addrs) > 0 {
				p.ServerAddresses = addrs
			}
		}
		now := h.now().UTC()
		p.ServerUTC = now.Format(time.RFC3339)
		if h.GetLatestCRL != nil {
			if crl := h.GetLatestCRL(r.Context()); crl != nil {
				p.CRLVersion = crl.CRLVersion
			}
		}
		if c.status == "active" && h.OfferPendingCommands != nil {
			if cmds := h.OfferPendingCommands(r.Context(), c.id.TenantID, c.id.DeviceID, now); len(cmds) > 0 {
				p.PendingCommands = cmds
			}
		}
		// Add active USB exceptions for this device
		if usbExs, err := h.Store.ListUSBExceptions(serverapi.WithAgentTenant(r.Context(), c.id.TenantID), c.id.TenantID, now); err == nil {
			for _, ex := range usbExs {
				if ex.DeviceID != "" && ex.DeviceID != c.id.DeviceID {
					continue
				}
				if ex.Mode != "allow" && ex.Mode != "read_only" {
					continue
				}
				if expTime, err := time.Parse(time.RFC3339, ex.ExpiresAt.UTC().Format(time.RFC3339)); err != nil || !expTime.After(now) {
					continue
				}
				p.USBExceptions = append(p.USBExceptions, USBException{
					ID:        ex.ID,
					Mode:      ex.Mode,
					ExpiresAt: ex.ExpiresAt.UTC().Format(time.RFC3339),
				})
			}
		}
		// Load installation feature flags for the agent
		if flags, err := h.Store.GetFeatureFlags(r.Context()); err == nil {
			// Filter out preview features for agents older than MinAgentVersionForPreviewFeatures
			if d.AgentVersion != "" && version.Compare(d.AgentVersion, MinAgentVersionForPreviewFeatures) < 0 {
				flags.Vault = false
				flags.RansomwareRestore = false
				flags.SoftwareInstall = false
				flags.ApplicationControl = false
			}
			p.FeatureFlags = flags
		}
		// Load vault browser extension IDs for the agent (only for agents that support vault)
		if _, _, chromeExtID, edgeExtID, err := h.Store.GetInstallationMeta(r.Context()); err == nil {
			if d.AgentVersion == "" || version.Compare(d.AgentVersion, MinAgentVersionForPreviewFeatures) >= 0 {
				p.ChromeExtensionID = chromeExtID
				p.EdgeExtensionID = edgeExtID
			}
		}
		if liveUntil, err := h.Store.GetDeviceMetricsLiveUntil(serverapi.WithAgentTenant(r.Context(), c.id.TenantID), c.id.TenantID, c.id.DeviceID); err == nil && liveUntil.After(now) {
			p.MetricsIntervalSeconds = 5
			p.MetricsLiveUntil = liveUntil.UTC().Format(time.RFC3339)
		}
	}
	// A pending device (waiting for admin approval) gets no modules.

	// Compute ETag from stable policy fields (excluding ServerUTC which changes every request).
	etag := computePolicyETag(p)
	ifNoneMatch := r.Header.Get("If-None-Match")
	if ifNoneMatch != "" && ifNoneMatch == etag {
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ETag", etag)
	_ = json.NewEncoder(w).Encode(p)
}

// computePolicyETag returns a SHA-256 hex digest of the stable policy fields.
// ServerUTC is excluded because it changes on every request.
func computePolicyETag(p Policy) string {
	// Create a copy with ServerUTC zeroed for stable hashing.
	stable := p
	stable.ServerUTC = ""
	data, _ := json.Marshal(stable)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// clean sanitizes any untrusted agent string using the shared B-006 sanitizer
// (NFC normalization, C0/C1 control removal, Trojan Source bidi override/isolate
// removal, zero-width removal, and UTF-8 rune-safe length capping).
func clean(s string, max int) string {
	return sanitize.Clean(s, max)
}
