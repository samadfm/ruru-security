// SPDX-License-Identifier: AGPL-3.0-only

// Package report is the agent side of the report and policy cycle (task
// T-086 part 4). Every cycle the agent fetches its policy, applies the module
// list through the module manager, then sends 1 small report. The interval
// has 20 percent jitter so a fleet never reports in lockstep.
package report

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/ruru-security/ruru/internal/signedcmd"
)

// Wire types (mirror of internal/server/agentapi; the agent does not import server code).
type (
	Defender struct {
		RealTimeProtection bool   `json:"real_time_protection"`
		TamperProtected    bool   `json:"tamper_protected"`
		SignatureAgeDays   int    `json:"signature_age_days"`
		LastQuickScan      string `json:"last_quick_scan,omitempty"`
		LastFullScan       string `json:"last_full_scan,omitempty"`
		LastCustomScan     string `json:"last_custom_scan,omitempty"`
	}
	Disk struct {
		Mount               string   `json:"mount"`
		FileSystem          string   `json:"file_system"`
		SizeGB              int      `json:"size_gb"`
		FreeGB              int      `json:"free_gb"`
		FreePercent         int      `json:"free_percent"`
		BitLockerStatus     string   `json:"bitlocker_status,omitempty"`
		BitLockerType       string   `json:"bitlocker_type,omitempty"`
		BitLockerEncMethod  string   `json:"bitlocker_enc_method,omitempty"`
		BitLockerTPM        bool     `json:"bitlocker_tpm,omitempty"`
		BitLockerProtectors []string `json:"bitlocker_protectors,omitempty"`
	}
	Software struct {
		Name            string `json:"name"`
		Version         string `json:"version"`
		Publisher       string `json:"publisher"`
		Architecture    string `json:"architecture,omitempty"`
		RegistryKey     string `json:"registry_key,omitempty"`
		MSIProductCode  string `json:"msi_product_code,omitempty"`
		InstallSource   string `json:"install_source,omitempty"`
		SystemComponent bool   `json:"system_component,omitempty"`
	}
	Alert struct {
		Severity string `json:"severity"`
		Category string `json:"category"`
		Title    string `json:"title"`
		Detail   string `json:"detail"`
	}
	Hardware struct {
		Arch          string `json:"arch,omitempty"`
		Edition       string `json:"edition,omitempty"`
		CPUCores      int    `json:"cpu_cores,omitempty"`
		TotalRAMMB    uint64 `json:"total_ram_mb,omitempty"`
		UptimeSeconds uint64 `json:"uptime_seconds,omitempty"`
	}
	Health struct {
		MemoryLoadPct          uint32 `json:"memory_load_pct"`
		AvailRAMMB             uint64 `json:"avail_ram_mb"`
		AgentHeapMB            uint64 `json:"agent_heap_mb"`
		AgentGoroutines        int    `json:"agent_goroutines"`
		WithinBudget           bool   `json:"within_budget"`
		WithinWorkingSetBudget bool   `json:"within_working_set_budget"`
	}
	PostureCheck struct {
		ID        string `json:"id"`
		Title     string `json:"title"`
		Group     string `json:"group"`
		State     string `json:"state"`
		Weight    int    `json:"weight"`
		Deduction int    `json:"deduction"`
		Reason    string `json:"reason,omitempty"`
	}
	NetworkAdapter struct {
		Name      string   `json:"name"`
		MAC       string   `json:"mac,omitempty"`
		Up        bool     `json:"up"`
		Primary   bool     `json:"primary,omitempty"`
		Virtual   bool     `json:"virtual,omitempty"`
		PrimaryIP string   `json:"primary_ip,omitempty"`
		Addresses []string `json:"addresses,omitempty"`
	}
	PendingUpdate struct {
		KB          string `json:"kb"`
		Title       string `json:"title"`
		Severity    string `json:"severity"`
		PublishedAt string `json:"published_at,omitempty"`
		AgeDays     int    `json:"age_days"`
	}
	Detection struct {
		DetectedAt   string `json:"detected_at"`
		ThreatName   string `json:"threat_name"`
		ResourcePath string `json:"resource_path,omitempty"`
		ActionTaken  string `json:"action_taken"`
		Severity     string `json:"severity,omitempty"`
	}

	FirewallStatus struct {
		Backend  string                 `json:"backend"` // "windows", "nftables", "ufw", "firewalld", "iptables"
		Active   bool                   `json:"active"`
		Profiles map[string]interface{} `json:"profiles,omitempty"` // Windows profile states
		Tables   map[string]interface{} `json:"tables,omitempty"`   // nftables tables
		Rules    []string               `json:"rules,omitempty"`    // ufw rules
		Zones    map[string]interface{} `json:"zones,omitempty"`    // firewalld zones
		Error    string                 `json:"error,omitempty"`
	}
	MetricDiskUsage struct {
		Mount      string `json:"mount"`
		UsedBytes  uint64 `json:"used_bytes"`
		TotalBytes uint64 `json:"total_bytes"`
	}
	MetricProcessStat struct {
		Name string `json:"name"`
		PID  uint32 `json:"pid"`
	}
	MetricSample struct {
		SampledAt       string              `json:"sampled_at"`
		CPUPct          float64             `json:"cpu_pct"`
		RAMUsedBytes    uint64              `json:"ram_used_bytes"`
		RAMTotalBytes   uint64              `json:"ram_total_bytes"`
		Disks           []MetricDiskUsage   `json:"disks,omitempty"`
		DiskReadBPS     uint64              `json:"disk_read_bps"`
		DiskWriteBPS    uint64              `json:"disk_write_bps"`
		NetInBPS        uint64              `json:"net_in_bps"`
		NetOutBPS       uint64              `json:"net_out_bps"`
		UptimeSeconds   uint64              `json:"uptime_seconds"`
		TopCPUProcesses []MetricProcessStat `json:"top_cpu_processes,omitempty"`
		TopMemProcesses []MetricProcessStat `json:"top_mem_processes,omitempty"`
	}
	Report struct {
		AgentVersion       string           `json:"agent_version"`
		Hostname           string           `json:"hostname"`
		OSName             string           `json:"os_name"`
		OSVersion          string           `json:"os_version"`
		PrimaryIP          string           `json:"primary_ip,omitempty"`
		PrimaryEgressIP    string           `json:"primary_egress_ip,omitempty"`
		PhysicalLANIPs     []string         `json:"physical_lan_ips,omitempty"`
		Network            []NetworkAdapter `json:"network,omitempty"`
		PostureScore       int              `json:"posture_score"`
		Defender           Defender         `json:"defender"`
		Hardware           *Hardware        `json:"hardware,omitempty"`
		Health             *Health          `json:"health,omitempty"`
		PostureChecks      []PostureCheck   `json:"posture_checks,omitempty"`
		Disks              []Disk           `json:"disks"`
		FixedDrives        []string         `json:"fixed_drives,omitempty"`
		Software           []Software       `json:"software"` // nil when unchanged since last report
		PendingUpdates     int              `json:"pending_updates"`
		PendingUpdateItems []PendingUpdate  `json:"pending_update_items,omitempty"`
		Detections         []Detection      `json:"detections,omitempty"`
		Alerts             []Alert          `json:"alerts"`
		Firewall           *FirewallStatus  `json:"firewall,omitempty"`
		Metrics            []MetricSample   `json:"metrics,omitempty"`
	}
	// USBException is a time-bounded USB/removable storage exception from the server.
	USBException struct {
		ID        string `json:"id"`
		Mode      string `json:"mode"`
		ExpiresAt string `json:"expires_at"`
	}
	// Policy is what the agent applies.
	Policy struct {
		DeviceID               string               `json:"device_id"`
		Status                 string               `json:"status"`
		Modules                map[string]bool      `json:"modules"`
		ServerAddresses        []string             `json:"server_addresses,omitempty"`
		ServerUTC              string               `json:"server_utc,omitempty"`
		CRLVersion             uint64               `json:"crl_version,omitempty"`
		PendingCommands        []signedcmd.Envelope `json:"pending_commands,omitempty"`
		USBExceptions          []USBException       `json:"usb_exceptions,omitempty"`
		FeatureFlags           FeatureFlags         `json:"feature_flags,omitempty"`
		ChromeExtensionID      string               `json:"chrome_extension_id,omitempty"`
		EdgeExtensionID        string               `json:"edge_extension_id,omitempty"`
		MetricsIntervalSeconds int                  `json:"metrics_interval_seconds,omitempty"`
		MetricsLiveUntil       string               `json:"metrics_live_until,omitempty"`
	}

	// FeatureFlags holds the installation-level feature flags for Preview and Beta features.
	FeatureFlags struct {
		Vault              bool `json:"vault"`
		RansomwareRestore  bool `json:"ransomware_restore"`
		SoftwareInstall    bool `json:"software_install"`
		ApplicationControl bool `json:"application_control"`
		MacAgentEnrollment bool `json:"mac_agent_enrollment"`
	}
	CommandResultReport struct {
		Status      string `json:"status"`
		Detail      string `json:"detail,omitempty"`
		TamperStage string `json:"tamper_stage,omitempty"`
	}
)

// ErrRejected means the Server refused this device (revoked or unknown).
var ErrRejected = errors.New("report: server rejected this device")

// Client talks to 1 Server over the agent's mutual TLS session.
type Client struct {
	HTTP         *http.Client // built with state.SessionTLSConfig
	Base         string       // https://host:port
	policyETag   string       // ETag from last successful policy fetch
	cachedPolicy Policy       // cached policy for 304 responses
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return resp.StatusCode, ErrRejected
	case resp.StatusCode == http.StatusNotModified:
		return resp.StatusCode, nil
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return resp.StatusCode, fmt.Errorf("report: %s %s: status %d", method, path, resp.StatusCode)
	}
	if out != nil {
		return resp.StatusCode, json.Unmarshal(raw, out)
	}
	return resp.StatusCode, nil
}

// Policy fetches the module list for this device.
func (c *Client) Policy(ctx context.Context) (Policy, error) {
	var p Policy
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+"/agent/v1/policy", nil)
	if err != nil {
		return Policy{}, err
	}
	if c.policyETag != "" {
		req.Header.Set("If-None-Match", c.policyETag)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return Policy{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Policy{}, err
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return Policy{}, ErrRejected
	case resp.StatusCode == http.StatusNotModified:
		// Return cached policy
		if c.cachedPolicy.Modules == nil {
			c.cachedPolicy.Modules = map[string]bool{}
		}
		return c.cachedPolicy, nil
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return Policy{}, fmt.Errorf("report: %s %s: status %d", http.MethodGet, "/agent/v1/policy", resp.StatusCode)
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return Policy{}, err
	}
	if p.Modules == nil {
		p.Modules = map[string]bool{}
	}
	// Cache policy and ETag for future conditional requests
	if etag := resp.Header.Get("ETag"); etag != "" {
		c.policyETag = etag
		c.cachedPolicy = p
	}
	return p, nil
}

// Send posts 1 report.
func (c *Client) Send(ctx context.Context, r Report) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, "/agent/v1/report", b, nil)
	return err
}

// FetchCRL retrieves the latest signed revocation list from GET /agent/v1/crl.
func (c *Client) FetchCRL(ctx context.Context) (signedcmd.RevocationList, error) {
	var crl signedcmd.RevocationList
	_, err := c.do(ctx, http.MethodGet, "/agent/v1/crl", nil, &crl)
	return crl, err
}

// ReportCommandResult posts the agent's execution or refusal result for a signed command.
func (c *Client) ReportCommandResult(ctx context.Context, commandID string, rep CommandResultReport) error {
	b, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, "/agent/v1/commands/"+commandID+"/result", b, nil)
	return err
}

// UploadDiagBundle uploads a diagnostic bundle zip to the server for this device.
func (c *Client) UploadDiagBundle(ctx context.Context, deviceID string, data []byte) error {
	path := "/agent/v1/devices/" + deviceID + "/diag-bundle"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/zip")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return ErrRejected
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("upload diag bundle: status %d", resp.StatusCode)
	}
	return nil
}

// UploadBitLockerKey sends a new BitLocker recovery password to the server over the agent's
// mutual TLS channel. The server seals it before it is stored.
func (c *Client) UploadBitLockerKey(ctx context.Context, mount, keyID, recoveryPassword string) error {
	body, err := json.Marshal(map[string]string{"mount": mount, "key_id": keyID, "recovery_password": recoveryPassword})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+"/agent/v1/bitlocker/key", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return ErrRejected
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("store bitlocker key: status %d", resp.StatusCode)
	}
	return nil
}

// OwnerKeyApprovalStatus is returned by GET /agent/v1/owner-key-approval.
// It carries only the pending flag and request ID, never key material.
type OwnerKeyApprovalStatus struct {
	Pending   bool   `json:"pending"`
	RequestID string `json:"request_id,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

// CheckOwnerKeyApproval asks the server over mTLS whether the owner has
// confirmed a pending root approval for this device.
func (c *Client) CheckOwnerKeyApproval(ctx context.Context) (OwnerKeyApprovalStatus, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+"/agent/v1/owner-key-approval", nil)
	if err != nil {
		return OwnerKeyApprovalStatus{}, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return OwnerKeyApprovalStatus{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return OwnerKeyApprovalStatus{}, ErrRejected
	}
	if resp.StatusCode >= 300 {
		return OwnerKeyApprovalStatus{}, fmt.Errorf("owner key approval check: status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	if err != nil {
		return OwnerKeyApprovalStatus{}, err
	}
	var st OwnerKeyApprovalStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return OwnerKeyApprovalStatus{}, err
	}
	return st, nil
}

// ApproveOwnerKey tells the server over mTLS that the local user clicked
// Approve in the tray for requestID and receives the owner passkey roots once.
// OwnerKeyTrust is what the server releases after the owner passkey and the tray
// Approve both match: the owner roots plus the installation ID and console
// origins that signed commands are checked against.
type OwnerKeyTrust struct {
	RootAuthenticators []signedcmd.RootAuthenticator `json:"root_authenticators"`
	InstallationID     string                        `json:"installation_id,omitempty"`
	AllowedOrigins     []string                      `json:"allowed_origins,omitempty"`
}

func (c *Client) ApproveOwnerKey(ctx context.Context, requestID string) ([]signedcmd.RootAuthenticator, error) {
	t, err := c.ApproveOwnerKeyTrust(ctx, requestID)
	if err != nil {
		return nil, err
	}
	return t.RootAuthenticators, nil
}

// ApproveOwnerKeyTrust is ApproveOwnerKey plus the installation ID and origins.
func (c *Client) ApproveOwnerKeyTrust(ctx context.Context, requestID string) (OwnerKeyTrust, error) {
	body, err := json.Marshal(struct {
		RequestID string `json:"request_id"`
	}{RequestID: requestID})
	if err != nil {
		return OwnerKeyTrust{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+"/agent/v1/owner-key-approval/approve", bytes.NewReader(body))
	if err != nil {
		return OwnerKeyTrust{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return OwnerKeyTrust{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return OwnerKeyTrust{}, ErrRejected
	}
	if resp.StatusCode >= 300 {
		return OwnerKeyTrust{}, fmt.Errorf("owner key approve: status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return OwnerKeyTrust{}, err
	}
	var out OwnerKeyTrust
	if err := json.Unmarshal(raw, &out); err != nil {
		return OwnerKeyTrust{}, err
	}
	return out, nil
}

// Loop runs the cycle until ctx ends.
type Loop struct {
	Client     *Client
	Collect    func(ctx context.Context) (Report, error)
	Apply      func(ctx context.Context, p Policy) error
	OnSent     func(r Report) // Called strictly after POST /agent/v1/report returns 2xx (B-002)
	Interval   time.Duration  // default 60 s
	IntervalFn func() time.Duration
	OnError    func(error)
}

// Once runs 1 cycle: policy, apply, collect, send.
func (l *Loop) Once(ctx context.Context) error {
	p, err := l.Client.Policy(ctx)
	if err != nil {
		return err
	}
	if l.Apply != nil {
		if err := l.Apply(ctx, p); err != nil && l.OnError != nil {
			l.OnError(fmt.Errorf("apply policy: %w", err))
		}
	}
	r, err := l.Collect(ctx)
	if err != nil {
		return err
	}
	if err := l.Client.Send(ctx, r); err != nil {
		return err
	}
	if l.OnSent != nil {
		l.OnSent(r)
	}
	return nil
}

// Run repeats Once with jitter; a rejected device stops the loop.
func (l *Loop) Run(ctx context.Context) error {
	defaultInterval := l.Interval
	if defaultInterval <= 0 {
		defaultInterval = time.Minute
	}
	for {
		err := l.Once(ctx)
		if errors.Is(err, ErrRejected) {
			return err
		}
		if err != nil && l.OnError != nil {
			l.OnError(err)
		}
		interval := defaultInterval
		if l.IntervalFn != nil {
			if next := l.IntervalFn(); next > 0 {
				interval = next
			}
		}
		wait := jitter(interval)
		if interval <= 10*time.Second {
			wait = interval
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// jitter returns d plus or minus 20 percent, from crypto/rand.
func jitter(d time.Duration) time.Duration {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return d
	}
	f := float64(binary.LittleEndian.Uint64(b[:])>>11)/(1<<53)*0.4 - 0.2
	return d + time.Duration(float64(d)*f)
}
