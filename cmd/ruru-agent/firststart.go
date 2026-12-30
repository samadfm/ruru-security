// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ruru-security/ruru/internal/agent/actions"
	"github.com/ruru-security/ruru/internal/agent/ai_posture"
	agentenroll "github.com/ruru-security/ruru/internal/agent/enroll"
	"github.com/ruru-security/ruru/internal/agent/identity"
	"github.com/ruru-security/ruru/internal/agent/inventory"
	agentmetrics "github.com/ruru-security/ruru/internal/agent/metrics"
	"github.com/ruru-security/ruru/internal/agent/modules"
	"github.com/ruru-security/ruru/internal/agent/remotedesktop"
	"github.com/ruru-security/ruru/internal/agent/report"
	"github.com/ruru-security/ruru/internal/agent/servicemonitor"
	"github.com/ruru-security/ruru/internal/agent/settings"
	"github.com/ruru-security/ruru/internal/agent/state"
	"github.com/ruru-security/ruru/internal/agent/storagecap"
	"github.com/ruru-security/ruru/internal/ipc"
	"github.com/ruru-security/ruru/internal/posture"
	"github.com/ruru-security/ruru/internal/shield"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

const (
	// DefaultReportInterval is the default agent telemetry report cadence (60 s + 20% jitter).
	DefaultReportInterval = time.Minute
	// postureScanInterval caches heavy WMI posture + Defender scans between 60 s heartbeats (A5).
	postureScanInterval = 5 * time.Minute
	// inventoryScanInterval caches full Uninstall registry + disk scans between heartbeats (A5).
	inventoryScanInterval = 15 * time.Minute
)

// defaultAgentDataDir returns C:\ProgramData\Ruru\Agent on Windows or
// /var/lib/ruru-agent on Unix.
func defaultAgentDataDir() string {
	if runtime.GOOS == "windows" {
		pd := strings.TrimSpace(os.Getenv("ProgramData"))
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(filepath.Clean(pd), "Ruru", "Agent")
	}
	return "/var/lib/ruru-agent"
}

// hasEnrollmentOrIdentity reports whether dir already contains a saved
// agent-identity.json or a first-start enrollment-bundle.json.
func hasEnrollmentOrIdentity(dir string) bool {
	root, err := os.OpenRoot(filepath.Clean(dir))
	if err != nil {
		return false
	}
	defer func() { _ = root.Close() }()
	if _, err := root.Stat(state.FileName); err == nil {
		return true
	}
	if _, err := root.Stat(state.BundleFileName); err == nil {
		return true
	}
	return false
}

// SyncConfig configures the M1 agent first-start enrollment and report/policy loop.
type SyncConfig struct {
	DataDir           string
	Collector         *Collector
	InventoryProvider inventory.Provider
	MetricsProvider   agentmetrics.Provider
	// AIDetector reports local AI runtimes and exposed AI service ports. When
	// nil on Windows, a default read-only detector is used.
	AIDetector     *ai_posture.Detector
	Key            crypto.Signer // Optional override for unit tests; production opens CNG/TPM key.
	Interval       time.Duration
	Now            func() time.Time
	OnError        func(error)
	StatusCache    *statusCache
	StorageCap     *storagecap.StorageCap
	ServiceMonitor servicemonitor.ServiceMonitorInterface
}

// AgentSyncRunner owns the agent's non-exportable device key, enrolled identity,
// module manager, and mTLS Server report/policy loop (T-086 part 4 / ).
type AgentSyncRunner struct {
	cfg                  SyncConfig
	key                  crypto.Signer
	closeKey             func() error
	id                   *state.Identity
	manager              *modules.Manager
	settingsEngine       *settings.Engine
	loop                 *report.Loop
	httpClient           *http.Client
	serverBase           string
	ownerKeyApprover     *ownerKeyApprover
	remoteDesktop        *remotedesktop.Manager
	metricsSampler       *agentmetrics.Sampler
	startupMemoryRelease sync.Once

	swMu             sync.Mutex
	sentSoft         bool
	lastSoftHash     [32]byte
	cachedSoftware   []report.Software
	lastSnapAt       time.Time
	cachedSnap       SnapshotRecord
	lastInvAt        time.Time
	cachedOSName     string
	cachedOSVer      string
	cachedHost       string
	cachedPrimaryIP  string
	cachedEgressIP   string
	cachedPhysLANIPs []string
	cachedNetwork    []report.NetworkAdapter
	cachedDisks      []report.Disk
	cachedHW         *report.Hardware
	cachedUpdates    []report.PendingUpdate
}

// BootstrapAndStartSync opens/creates the device key (Windows CNG TPM-first or
// 0600 file on Linux), runs state.Starter.Ensure to load or enroll identity,
// builds the pinned mTLS session client (with Server list failover), and returns
// a ready AgentSyncRunner.
func BootstrapAndStartSync(ctx context.Context, cfg SyncConfig) (*AgentSyncRunner, error) {
	if strings.TrimSpace(cfg.DataDir) == "" {
		cfg.DataDir = defaultAgentDataDir()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultReportInterval
	}
	if cfg.Collector == nil {
		col, err := NewDefaultCollector(defaultLogDir())
		if err != nil {
			return nil, fmt.Errorf("init collector: %w", err)
		}
		cfg.Collector = col
	}
	if cfg.InventoryProvider == nil {
		cfg.InventoryProvider = inventory.NewOSProvider()
	}
	if cfg.MetricsProvider == nil {
		cfg.MetricsProvider = agentmetrics.NewOSProvider()
	}
	// AI posture detection is Windows-only; other platforms report no AI
	// telemetry (detector stays nil and no AI checks are emitted).
	if cfg.AIDetector == nil && runtime.GOOS == "windows" {
		cfg.AIDetector = ai_posture.NewDetector()
	}
	if cfg.StorageCap == nil {
		cap, err := storagecap.NewStorageCap(cfg.DataDir, storagecap.DefaultMaxTotalSize)
		if err != nil {
			return nil, fmt.Errorf("init storage cap: %w", err)
		}
		cfg.StorageCap = cap
	}
	initServiceMonitor(&cfg)

	signer := cfg.Key
	var closeKey func() error
	if signer == nil {
		devKey, err := identity.OpenOrCreate(identity.NewDefaultOptions(cfg.DataDir))
		if err != nil {
			return nil, fmt.Errorf("open or create agent device key: %w", err)
		}
		signer = devKey
		closeKey = devKey.Close
	}

	hostname, _ := os.Hostname()
	if strings.TrimSpace(hostname) == "" {
		hostname = "ruru-endpoint"
	}

	starter := &state.Starter{
		Dir:      cfg.DataDir,
		Key:      signer,
		Hostname: hostname,
		Now:      cfg.Now,
	}
	id, err := starter.Ensure(ctx)
	if err != nil {
		if closeKey != nil {
			_ = closeKey()
		}
		return nil, fmt.Errorf("agent first-start enrollment: %w", err)
	}

	srv, httpClient, err := buildSessionClient(id, signer, cfg.Now)
	if err != nil {
		if closeKey != nil {
			_ = closeKey()
		}
		return nil, fmt.Errorf("build agent mTLS session client: %w", err)
	}

	mgr := modules.NewManager(modules.NewEventBus())
	_ = mgr.Register(inventory.NewInventoryModule(cfg.InventoryProvider, id.DeviceID, Version))
	_ = mgr.Register(inventory.NewHealthModule(cfg.InventoryProvider, id.DeviceID, runtime.GOOS, Version))
	settingsEngine := settings.NewEngine(nil, nil)
	_ = mgr.Register(settings.NewSettingsModule(settingsEngine, id.DeviceID))

	serverBase := "https://" + srv.String()
	cfg.StatusCache.SetServerAddress(serverBase, cfg.DataDir, true)

	runner := &AgentSyncRunner{
		cfg:            cfg,
		key:            signer,
		closeKey:       closeKey,
		id:             id,
		manager:        mgr,
		settingsEngine: settingsEngine,
		httpClient:     httpClient,
		serverBase:     serverBase,
		metricsSampler: agentmetrics.NewSampler(agentmetrics.SamplerConfig{
			Provider:        cfg.MetricsProvider,
			Capacity:        agentmetrics.DefaultBufferCapacity,
			DefaultInterval: agentmetrics.DefaultSampleInterval,
			Now:             cfg.Now,
			OnError:         cfg.OnError,
		}),
	}

	client := &report.Client{
		HTTP: httpClient,
		Base: serverBase,
	}
	runner.ownerKeyApprover = newOwnerKeyApprover(id, cfg.DataDir, client, cfg.StatusCache, cfg.Now)
	runner.remoteDesktop = remotedesktop.NewManager(remotedesktop.Config{
		Now: cfg.Now,
	})
	if cfg.StatusCache != nil {
		cfg.StatusCache.SetRemoteDesktopProvider(runner.remoteDesktop.LocalIPCStatus)
	}
	runner.loop = &report.Loop{
		Client:   client,
		Interval: cfg.Interval,
		IntervalFn: func() time.Duration {
			if runner.metricsSampler != nil && runner.metricsSampler.IsLive(cfg.Now()) {
				return agentmetrics.LiveSampleInterval
			}
			return cfg.Interval
		},
		OnError: cfg.OnError,
		Collect: runner.collectReport,
		Apply:   runner.applyPolicy,
		OnSent:  runner.onReportSent,
	}
	return runner, nil
}

// OwnerKeyActions returns the IPC handler for local tray owner-key approval.
func (r *AgentSyncRunner) OwnerKeyActions() ipc.OwnerKeyActions {
	if r == nil {
		return nil
	}
	return r.ownerKeyApprover
}

// RemoteDesktopActions returns the IPC handler for local tray Accept, Deny, and Disconnect now actions.
func (r *AgentSyncRunner) RemoteDesktopActions() ipc.RemoteDesktopActions {
	if r == nil {
		return nil
	}
	return r.remoteDesktop
}

// launchRemoteSession starts a verified remote.session.start session in the
// background using the agent's existing outbound mTLS TLS configuration.
func (r *AgentSyncRunner) launchRemoteSession(params signedcmd.RemoteSessionStartParams) error {
	if r == nil || r.remoteDesktop == nil {
		return errors.New("remote desktop manager is not initialised")
	}
	var tlsCfg *tls.Config
	if r.httpClient != nil {
		if tr, ok := r.httpClient.Transport.(*http.Transport); ok && tr.TLSClientConfig != nil {
			tlsCfg = tr.TLSClientConfig.Clone()
		}
	}
	req := remotedesktop.SessionRequest{
		SessionID:      params.SessionID,
		SessionKey:     params.SessionKey,
		Mode:           params.Mode,
		TechnicianName: params.TechnicianName,
		ClientName:     params.ClientName,
		ServerBase:     r.serverBase,
		TLSConfig:      tlsCfg,
	}
	go func() {
		if err := r.remoteDesktop.RunSession(context.Background(), req); err != nil && r.cfg.OnError != nil {
			r.cfg.OnError(fmt.Errorf("remote desktop session: %w", err))
		}
	}()
	return nil
}

// Identity returns the enrolled agent identity.
func (r *AgentSyncRunner) Identity() *state.Identity {
	return r.id
}

// RunOnce executes 1 full policy fetch, module reconciliation, telemetry collection,
// and report upload cycle.
func (r *AgentSyncRunner) RunOnce(ctx context.Context) error {
	return r.loop.Once(ctx)
}

// Run executes the continuous jittered report/policy loop until ctx is cancelled
// or the Server explicitly rejects/revokes this device.
func (r *AgentSyncRunner) Run(ctx context.Context) error {
	if r.cfg.ServiceMonitor != nil {
		if err := r.cfg.ServiceMonitor.Start(ctx); err != nil && r.cfg.OnError != nil {
			r.cfg.OnError(fmt.Errorf("start service monitor: %w", err))
		}
	}
	if r.metricsSampler != nil {
		go r.metricsSampler.Run(ctx)
	}
	return r.loop.Run(ctx)
}

// Close stops all running modules, closes idle HTTP connections, and releases
// the CNG/file key handle within a tight 1-second budget.
func (r *AgentSyncRunner) Close() {
	if r.httpClient != nil {
		r.httpClient.CloseIdleConnections()
	}
	if r.manager != nil {
		stopCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		_ = r.manager.StopAll(stopCtx)
		cancel()
	}
	if r.cfg.Collector != nil {
		_ = r.cfg.Collector.Close()
	}
	if r.cfg.ServiceMonitor != nil {
		r.cfg.ServiceMonitor.Stop()
	}
	if r.closeKey != nil {
		_ = r.closeKey()
	}
}

func (r *AgentSyncRunner) applyPolicy(ctx context.Context, pol report.Policy) error {
	// B-052 item 3: update stored server address list from policy while keeping
	// original enrollment addresses as last fallback.
	if r.id != nil && len(pol.ServerAddresses) > 0 {
		if changed, _ := r.id.ApplyServerAddresses(pol.ServerAddresses); changed && r.cfg.DataDir != "" {
			if err := state.Save(r.cfg.DataDir, r.id, r.cfg.Now()); err != nil && r.cfg.OnError != nil {
				r.cfg.OnError(fmt.Errorf("save updated server addresses: %w", err))
			}
		}
	}
	// Poll for a pending owner-key approval over mTLS only when this agent has
	// no pinned roots yet; exposes the request to the tray over IPC.
	if r.ownerKeyApprover != nil {
		if err := r.ownerKeyApprover.PollPending(ctx); err != nil && r.cfg.OnError != nil {
			r.cfg.OnError(fmt.Errorf("owner key approval poll: %w", err))
		}
	}
	// B-017 commit 10: verify and execute any pending signed commands before
	// Collect runs so posture changes (e.g. firewall.enable) are reported immediately.
	if r.id != nil && r.cfg.DataDir != "" && (len(pol.PendingCommands) > 0 || pol.ServerUTC != "") {
		var cmdCli commandClient
		if r.loop != nil && r.loop.Client != nil {
			cmdCli = r.loop.Client
		}
		executed, err := processSignedCommands(ctx, pol, r.id, r.cfg.DataDir, cmdCli, actions.FirewallExecutor{}, r.cfg.Now(), r.cfg.StatusCache, r.launchRemoteSession)
		if err != nil && r.cfg.OnError != nil {
			r.cfg.OnError(fmt.Errorf("signed commands: %w", err))
		}
		if executed {
			// A command ran (for example a software install or uninstall), so the
			// cached inventory is out of date. Rescan on the next report cycle so
			// the console shows the change within a minute instead of hours.
			r.swMu.Lock()
			r.lastInvAt = time.Time{}
			r.swMu.Unlock()
		}
	}
	// Update metrics live-mode sampling cadence from server policy.
	if r.metricsSampler != nil {
		if pol.MetricsIntervalSeconds > 0 && pol.MetricsLiveUntil != "" {
			if exp, err := time.Parse(time.RFC3339, pol.MetricsLiveUntil); err == nil {
				r.metricsSampler.SetLiveMode(pol.MetricsIntervalSeconds, exp)
			} else {
				r.metricsSampler.SetLiveMode(0, time.Time{})
			}
		} else {
			r.metricsSampler.SetLiveMode(0, time.Time{})
		}
	}
	// Update settings engine with USB exceptions from policy
	if r.settingsEngine != nil && len(pol.USBExceptions) > 0 {
		exceptions := make([]settings.USBException, len(pol.USBExceptions))
		for i, ex := range pol.USBExceptions {
			exceptions[i] = settings.USBException{
				ID:        ex.ID,
				Mode:      ex.Mode,
				ExpiresAt: ex.ExpiresAt,
			}
		}
		r.settingsEngine.USBExceptions = exceptions
	}
	if r.manager == nil {
		return nil
	}
	desired := make(map[string]json.RawMessage)
	for modName, enabled := range pol.Modules {
		if !enabled {
			continue
		}
		// Only pass modules currently registered with the local manager.
		if modName == inventory.InventoryModuleName || modName == inventory.HealthModuleName || modName == settings.ModuleName {
			desired[modName] = json.RawMessage(`{}`)
		}
	}
	rep := r.manager.Reconcile(ctx, desired)
	if len(rep.Errors) > 0 {
		for k, err := range rep.Errors {
			return fmt.Errorf("module %s: %w", k, err)
		}
	}
	return nil
}

func (r *AgentSyncRunner) collectReport(ctx context.Context) (report.Report, error) {
	if err := ctx.Err(); err != nil {
		return report.Report{}, err
	}
	now := r.cfg.Now()
	// B-047 4d6: run the 10-minute updater heartbeat watchdog on every sync cycle.
	_, _ = runUpdaterWatchdogCheck(ctx, r.cfg.DataDir, defaultAgentUpdaterControl(), now)
	// Check and enforce storage cap on every sync cycle.
	if r.cfg.StorageCap != nil {
		freed, hit, err := r.cfg.StorageCap.CheckAndEnforce()
		if err != nil && r.cfg.OnError != nil {
			r.cfg.OnError(fmt.Errorf("storage cap enforcement: %w", err))
		}
		if hit && r.cfg.OnError != nil {
			// Report cap hit as a non-fatal error so it's logged and can be monitored.
			r.cfg.OnError(fmt.Errorf("storage cap hit: freed %d bytes, total size exceeded 100 MB limit", freed))
		}
	}
	didHeavyScan := false

	r.swMu.Lock()
	needPosture := r.lastSnapAt.IsZero() || now.Sub(r.lastSnapAt) >= postureScanInterval
	snap := r.cachedSnap
	r.swMu.Unlock()

	if needPosture {
		snap = r.cfg.Collector.Collect(ctx)
		if err := ctx.Err(); err != nil {
			return report.Report{}, err
		}
		r.swMu.Lock()
		r.cachedSnap = snap
		r.lastSnapAt = now
		r.swMu.Unlock()
		r.cfg.StatusCache.UpdateSnapshot(snap, true)
		didHeavyScan = true
	}

	rep := report.Report{
		AgentVersion:  Version,
		Hostname:      snap.Hostname,
		PostureScore:  snap.Posture.Score.TotalScore,
		PostureChecks: buildPostureDeductions(snap.Posture, r.cfg.Collector.Checks),
	}
	if r.cfg.AIDetector != nil {
		rep.PostureChecks = append(rep.PostureChecks, aiPostureChecks(r.cfg.AIDetector)...)
	}
	if snap.Defender.Status != nil {
		st := snap.Defender.Status
		rep.Defender = report.Defender{
			RealTimeProtection: st.RealTimeProtectionEnabled,
			TamperProtected:    st.IsTamperProtected,
			SignatureAgeDays:   int(st.AntivirusSignatureAge),
		}
		if !st.RealTimeProtectionEnabled {
			rep.Alerts = append(rep.Alerts, report.Alert{
				Severity: "high",
				Category: "antivirus",
				Title:    "Microsoft Defender real-time protection is off",
				Detail:   "Real-time protection was reported disabled on this endpoint.",
			})
		}
	}
	if scanRes := r.cfg.StatusCache.PeekPendingScanReport(); scanRes != nil {
		applyPendingScanReport(&rep, scanRes)
	}

	if r.cfg.InventoryProvider != nil {
		if hl, err := r.cfg.InventoryProvider.CollectHealth(); err == nil {
			rep.Health = &report.Health{
				MemoryLoadPct:          hl.MemoryLoadPct,
				AvailRAMMB:             hl.AvailRAMMB,
				AgentHeapMB:            hl.AgentHeapBytes / (1024 * 1024),
				AgentGoroutines:        hl.AgentGoroutines,
				WithinBudget:           hl.WithinBudget,
				WithinWorkingSetBudget: hl.WithinWorkingSetBudget,
			}
		}

		r.swMu.Lock()
		needInv := r.lastInvAt.IsZero() || now.Sub(r.lastInvAt) >= inventoryScanInterval
		cachedHost := r.cachedHost
		cachedOSName := r.cachedOSName
		cachedOSVer := r.cachedOSVer
		cachedPrimaryIP := r.cachedPrimaryIP
		cachedEgressIP := r.cachedEgressIP
		cachedPhysLANIPs := append([]string(nil), r.cachedPhysLANIPs...)
		cachedNetwork := append([]report.NetworkAdapter(nil), r.cachedNetwork...)
		cachedDisks := append([]report.Disk(nil), r.cachedDisks...)
		cachedHW := r.cachedHW
		cachedUpdates := append([]report.PendingUpdate(nil), r.cachedUpdates...)
		r.swMu.Unlock()

		if needInv {
			if err := ctx.Err(); err != nil {
				return report.Report{}, err
			}
			type invRes struct {
				snap inventory.Snapshot
				err  error
			}
			invCh := make(chan invRes, 1)
			go func() {
				s, e := r.cfg.InventoryProvider.CollectSnapshot()
				invCh <- invRes{snap: s, err: e}
			}()
			var inv inventory.Snapshot
			var invErr error
			select {
			case res := <-invCh:
				inv, invErr = res.snap, res.err
			case <-ctx.Done():
				return report.Report{}, ctx.Err()
			}
			if invErr == nil {
				didHeavyScan = true
				disks := make([]report.Disk, 0, len(inv.Disks))
				for _, d := range inv.Disks {
					disks = append(disks, report.Disk{
						Mount:               d.Mount,
						FileSystem:          d.FileSystem,
						SizeGB:              bytesToGB(d.SizeBytes),
						FreeGB:              bytesToGB(d.FreeBytes),
						FreePercent:         d.FreePercent,
						BitLockerStatus:     d.BitLockerStatus,
						BitLockerType:       d.BitLockerType,
						BitLockerEncMethod:  d.BitLockerEncMethod,
						BitLockerTPM:        d.BitLockerTPM,
						BitLockerProtectors: d.BitLockerProtectors,
					})
				}
				hw := &report.Hardware{
					Arch:          inv.System.Arch,
					Edition:       inv.System.Edition,
					CPUCores:      inv.Hardware.CPUCores,
					TotalRAMMB:    inv.Hardware.TotalRAMMB,
					UptimeSeconds: inv.System.UptimeSeconds,
				}
				netAdapters := make([]report.NetworkAdapter, 0, len(inv.Network))
				primaryIP := ""
				for _, nic := range inv.Network {
					if primaryIP == "" && nic.Primary && !nic.Virtual && nic.PrimaryIP != "" {
						primaryIP = nic.PrimaryIP
					}
					netAdapters = append(netAdapters, report.NetworkAdapter{
						Name:      nic.Name,
						MAC:       nic.MAC,
						Up:        nic.Up,
						Primary:   nic.Primary,
						Virtual:   nic.Virtual,
						PrimaryIP: nic.PrimaryIP,
						Addresses: append([]string(nil), nic.Addresses...),
					})
				}
				swList := make([]report.Software, 0, len(inv.Software))
				for _, sw := range inv.Software {
					swList = append(swList, report.Software{
						Name:            sw.Name,
						Version:         sw.Version,
						Publisher:       sw.Publisher,
						Architecture:    sw.Architecture,
						RegistryKey:     sw.RegistryKey,
						MSIProductCode:  sw.MSIProductCode,
						InstallSource:   sw.InstallSource,
						SystemComponent: sw.SystemComponent,
					})
				}
				updList := make([]report.PendingUpdate, 0, len(inv.PendingUpdates))
				for _, u := range inv.PendingUpdates {
					updList = append(updList, report.PendingUpdate{
						KB:          u.KB,
						Title:       u.Title,
						Severity:    u.Severity,
						PublishedAt: u.PublishedAt,
						AgeDays:     u.AgeDays,
					})
				}
				r.swMu.Lock()
				r.lastInvAt = now
				r.cachedHost = inv.System.Hostname
				r.cachedOSName = inv.System.OSName
				r.cachedOSVer = inv.System.OSVersion
				r.cachedPrimaryIP = primaryIP
				r.cachedEgressIP = inv.PrimaryEgressIP
				r.cachedPhysLANIPs = append([]string(nil), inv.PhysicalLANIPs...)
				r.cachedNetwork = netAdapters
				r.cachedDisks = disks
				r.cachedHW = hw
				r.cachedSoftware = swList
				r.cachedUpdates = updList
				cachedHost = r.cachedHost
				cachedOSName = r.cachedOSName
				cachedOSVer = r.cachedOSVer
				cachedPrimaryIP = primaryIP
				cachedEgressIP = inv.PrimaryEgressIP
				cachedPhysLANIPs = append([]string(nil), inv.PhysicalLANIPs...)
				cachedNetwork = append([]report.NetworkAdapter(nil), netAdapters...)
				cachedDisks = append([]report.Disk(nil), disks...)
				cachedHW = hw
				cachedUpdates = append([]report.PendingUpdate(nil), updList...)
				r.swMu.Unlock()
			}
		}

		// Attach software whenever it has never been acknowledged (2xx) OR its
		// content hash changed. Never mark sentSoft=true until onReportSent (B-002).
		r.swMu.Lock()
		if len(r.cachedSoftware) > 0 {
			curHash := hashSoftwareList(r.cachedSoftware)
			if !r.sentSoft || curHash != r.lastSoftHash {
				rep.Software = append([]report.Software(nil), r.cachedSoftware...)
			}
		}
		r.swMu.Unlock()

		if cachedHost != "" {
			rep.Hostname = cachedHost
		}
		rep.OSName = cachedOSName
		rep.OSVersion = cachedOSVer
		rep.PrimaryIP = cachedPrimaryIP
		rep.PrimaryEgressIP = cachedEgressIP
		rep.PhysicalLANIPs = cachedPhysLANIPs
		rep.Network = cachedNetwork
		rep.Disks = cachedDisks
		if len(cachedDisks) > 0 {
			seenDrives := make(map[string]bool, len(cachedDisks))
			for _, dk := range cachedDisks {
				m := strings.TrimSpace(strings.TrimRight(dk.Mount, `\/`))
				if m != "" && !seenDrives[m] && len(rep.FixedDrives) < 26 {
					seenDrives[m] = true
					rep.FixedDrives = append(rep.FixedDrives, m)
				}
			}
		}
		rep.Hardware = cachedHW
		rep.PendingUpdateItems = cachedUpdates
		rep.PendingUpdates = len(cachedUpdates)
	}
	// Read recent Microsoft Defender Operational log detections & history (Item 2/5/8).
	lCtx, lCancel := context.WithTimeout(ctx, 5*time.Second)
	if logSnap, err := shield.ReadDefenderOperationalLog(lCtx); err == nil {
		if r.cfg.StatusCache != nil {
			r.cfg.StatusCache.SetDefenderLog(logSnap)
		}
		for _, det := range logSnap.Detections {
			if len(rep.Detections) >= 50 {
				break
			}
			rep.Detections = append(rep.Detections, report.Detection{
				DetectedAt:   det.DetectedAt,
				ThreatName:   det.ThreatName,
				ResourcePath: det.ResourcePath,
				ActionTaken:  det.ActionTaken,
				Severity:     det.Severity,
			})
		}
	}
	lCancel()
	if len(rep.Detections) == 0 && r.cfg.StatusCache != nil {
		for _, det := range r.cfg.StatusCache.Snapshot().Threats {
			if len(rep.Detections) >= 50 {
				break
			}
			rep.Detections = append(rep.Detections, report.Detection{
				DetectedAt:   det.DetectedAt,
				ThreatName:   det.ThreatName,
				ResourcePath: det.ResourcePath,
				ActionTaken:  det.ActionTaken,
				Severity:     det.Severity,
			})
		}
	}

	// Add USB enforcement events as detections
	if r.manager != nil {
		if settingsMod := r.manager.GetModule(settings.ModuleName); settingsMod != nil {
			if sm, ok := settingsMod.(*settings.SettingsModule); ok {
				for _, evt := range sm.GetUSBEnforcementEvents() {
					if len(rep.Detections) >= 50 {
						break
					}
					severity := "medium"
					if evt.Action == "blocked" {
						severity = "high"
					}
					rep.Detections = append(rep.Detections, report.Detection{
						DetectedAt:   evt.Timestamp.UTC().Format(time.RFC3339),
						ThreatName:   "USB removable storage " + evt.Action,
						ResourcePath: evt.Detail,
						ActionTaken:  "Policy enforced: " + evt.Mode,
						Severity:     severity,
					})
				}
			}
		}
	}

	// Collect firewall status for reporting (read-only on Linux, full state on Windows)
	if runtime.GOOS == "windows" {
		// On Windows, read profile states from registry
		if r.cfg.InventoryProvider != nil {
			if wp, ok := r.cfg.InventoryProvider.(interface {
				CollectFirewallStatus() (map[string]interface{}, error)
			}); ok {
				if profiles, err := wp.CollectFirewallStatus(); err == nil {
					rep.Firewall = &report.FirewallStatus{
						Backend:  "windows",
						Active:   true,
						Profiles: profiles,
					}
				}
			}
		}
	} else {
		// On Linux, read nftables/ufw/firewalld status (read-only)
		if fwStatus := settings.GetLinuxFirewallStatus(ctx); fwStatus.Backend != "unknown" {
			rep.Firewall = &report.FirewallStatus{
				Backend: fwStatus.Backend,
				Active:  fwStatus.Active,
				Tables:  fwStatus.Tables,
				Rules:   fwStatus.Rules,
				Zones:   fwStatus.Zones,
				Error:   fwStatus.Error,
			}
		} else if fwStatus.Error != "" {
			rep.Firewall = &report.FirewallStatus{
				Backend: "unknown",
				Active:  false,
				Error:   fwStatus.Error,
			}
		}
	}

	if rep.OSName == "" {
		rep.OSName = runtime.GOOS
	}
	if r.metricsSampler != nil {
		pending := r.metricsSampler.Pending()
		if len(pending) == 0 {
			_ = r.metricsSampler.SampleOnce()
			pending = r.metricsSampler.Pending()
		}
		if len(pending) > 0 {
			rep.Metrics = make([]report.MetricSample, 0, len(pending))
			for _, m := range pending {
				disks := make([]report.MetricDiskUsage, 0, len(m.Disks))
				for _, d := range m.Disks {
					disks = append(disks, report.MetricDiskUsage{
						Mount:      d.Mount,
						UsedBytes:  d.UsedBytes,
						TotalBytes: d.TotalBytes,
					})
				}
				topCPU := make([]report.MetricProcessStat, 0, len(m.TopCPUProcesses))
				for _, p := range m.TopCPUProcesses {
					topCPU = append(topCPU, report.MetricProcessStat{Name: p.Name, PID: p.PID})
				}
				topMem := make([]report.MetricProcessStat, 0, len(m.TopMemProcesses))
				for _, p := range m.TopMemProcesses {
					topMem = append(topMem, report.MetricProcessStat{Name: p.Name, PID: p.PID})
				}
				rep.Metrics = append(rep.Metrics, report.MetricSample{
					SampledAt:       m.SampledAt.UTC().Format(time.RFC3339),
					CPUPct:          m.CPUPct,
					RAMUsedBytes:    m.RAMUsedBytes,
					RAMTotalBytes:   m.RAMTotalBytes,
					Disks:           disks,
					DiskReadBPS:     m.DiskReadBPS,
					DiskWriteBPS:    m.DiskWriteBPS,
					NetInBPS:        m.NetInBPS,
					NetOutBPS:       m.NetOutBPS,
					UptimeSeconds:   m.UptimeSeconds,
					TopCPUProcesses: topCPU,
					TopMemProcesses: topMem,
				})
			}
		}
	}
	if didHeavyScan {
		trimWorkingSet()
	}
	return rep, nil
}

func applyPendingScanReport(rep *report.Report, scanRes *ipc.ScanResult) {
	if rep == nil || scanRes == nil {
		return
	}
	switch scanRes.ScanType {
	case "quick":
		rep.Defender.LastQuickScan = scanRes.FinishedAt
	case "full":
		rep.Defender.LastFullScan = scanRes.FinishedAt
	case "custom":
		rep.Defender.LastCustomScan = scanRes.FinishedAt
	}
	itemsPart := "Items not reported by Defender"
	if scanRes.ItemsKnown {
		itemsPart = fmt.Sprintf("Items scanned: %d", scanRes.ItemsScanned)
	}
	if scanRes.ThreatsFound > 0 {
		target := scanRes.Target
		if target == "" {
			target = "This PC"
		}
		rep.Alerts = append(rep.Alerts, report.Alert{
			Severity: "high",
			Category: "antivirus",
			Title:    fmt.Sprintf("Microsoft Defender %s scan found %d threat(s)", scanRes.ScanType, scanRes.ThreatsFound),
			Detail:   fmt.Sprintf("Target: %s | %s | Action: %s", target, itemsPart, scanRes.ActionTaken),
		})
	}
}

func pendingScanMatchesReport(rep report.Report, scanRes *ipc.ScanResult) bool {
	if scanRes == nil {
		return false
	}
	switch scanRes.ScanType {
	case "quick":
		return rep.Defender.LastQuickScan == scanRes.FinishedAt
	case "full":
		return rep.Defender.LastFullScan == scanRes.FinishedAt
	case "custom":
		return rep.Defender.LastCustomScan == scanRes.FinishedAt
	default:
		return true
	}
}

// onReportSent updates last check-in time and commits software delivery state
// strictly AFTER the server acknowledges POST /agent/v1/report with HTTP 2xx (B-002).
func (r *AgentSyncRunner) onReportSent(rep report.Report) {
	r.startupMemoryRelease.Do(debug.FreeOSMemory)
	r.cfg.StatusCache.MarkCheckIn(r.cfg.Now(), r.serverBase, r.cfg.DataDir)
	if scanRes := r.cfg.StatusCache.PeekPendingScanReport(); pendingScanMatchesReport(rep, scanRes) {
		r.cfg.StatusCache.ClearPendingScanReport(scanRes.ScanID)
	}
	if len(rep.Metrics) > 0 && r.metricsSampler != nil {
		r.metricsSampler.Ack(len(rep.Metrics))
	}
	if rep.Software == nil {
		return
	}
	h := hashSoftwareList(rep.Software)
	r.swMu.Lock()
	r.sentSoft = true
	r.lastSoftHash = h
	r.swMu.Unlock()
}

func hashSoftwareList(items []report.Software) [32]byte {
	h := sha256.New()
	for _, sw := range items {
		_, _ = h.Write([]byte(sw.Name))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(sw.Version))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(sw.Publisher))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(sw.RegistryKey))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(sw.MSIProductCode))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(sw.InstallSource))
		if sw.SystemComponent {
			_, _ = h.Write([]byte{1})
		} else {
			_, _ = h.Write([]byte{0})
		}
		_, _ = h.Write([]byte{'\n'})
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

func buildSessionClient(id *state.Identity, key crypto.Signer, now func() time.Time) (agentenroll.Server, *http.Client, error) {
	var parsed []agentenroll.Server
	for _, raw := range id.Servers {
		srv, err := parseServerAddr(raw)
		if err == nil {
			parsed = append(parsed, srv)
		}
	}
	var lastGood agentenroll.Server
	if id.LastGood != "" {
		if srv, err := parseServerAddr(id.LastGood); err == nil {
			lastGood = srv
		}
	}
	if len(parsed) == 0 && lastGood.Host != "" {
		parsed = []agentenroll.Server{lastGood}
	}
	if len(parsed) == 0 {
		return agentenroll.Server{}, nil, errors.New("no valid server addresses in saved agent identity")
	}

	sel := agentenroll.NewSelector(parsed, lastGood)
	srv, ok, _ := sel.Next()
	if !ok {
		srv = parsed[0]
	}
	tlsConf, err := state.SessionTLSConfig(id, key, srv.Host, now)
	if err != nil {
		return agentenroll.Server{}, nil, err
	}
	return srv, state.DefaultHTTPClient(srv, tlsConf), nil
}

func parseServerAddr(raw string) (agentenroll.Server, error) {
	s := strings.TrimSpace(raw)
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" {
		return agentenroll.Server{}, fmt.Errorf("invalid server address %q", raw)
	}
	port := uint16(agentenroll.DefaultPort)
	if pStr := u.Port(); pStr != "" {
		p, err := strconv.ParseUint(pStr, 10, 16)
		if err != nil || p == 0 {
			return agentenroll.Server{}, fmt.Errorf("invalid server port in %q", raw)
		}
		port = uint16(p)
	}
	return agentenroll.Server{
		Host: strings.ToLower(u.Hostname()),
		Port: port,
	}, nil
}

func bytesToGB(b uint64) int {
	gb := b / (1024 * 1024 * 1024)
	const maxGB = uint64(10_000_000)
	if gb > maxGB {
		return int(maxGB)
	}
	return int(gb) // #nosec G115 -- clamped to [0, 10_000_000] directly above.
}

// buildPostureDeductions turns evaluated posture results into deterministic
// per-control point deductions whose sum equals 100 - TotalScore (W1.b).
func buildPostureDeductions(ps PostureSnapshot, checks []posture.Check) []report.PostureCheck {
	if len(ps.Results) == 0 {
		return nil
	}
	meta := make(map[string]posture.Check, len(checks))
	for _, c := range checks {
		meta[c.ID] = c
	}
	applicableWeight := 0
	for _, r := range ps.Results {
		if r.State == "pass" || r.State == "fail" {
			applicableWeight += r.Weight
		}
	}
	out := make([]report.PostureCheck, 0, len(ps.Results))
	deductionSum := 0
	maxFailIdx := -1
	maxFailWeight := -1
	for _, r := range ps.Results {
		ded := 0
		if r.State == "fail" && applicableWeight > 0 {
			ded = (r.Weight*100 + applicableWeight/2) / applicableWeight
			deductionSum += ded
		}
		idx := len(out)
		if r.State == "fail" && r.Weight > maxFailWeight {
			maxFailWeight = r.Weight
			maxFailIdx = idx
		}
		chk := meta[r.CheckID]
		title := chk.Title
		if title == "" {
			title = r.CheckID
		}
		reason := r.Error
		if reason == "" && r.State == "fail" {
			if chk.Reason != "" {
				reason = chk.Reason
			} else {
				reason = fmt.Sprintf("Control %s is not compliant.", title)
			}
		}
		out = append(out, report.PostureCheck{
			ID:        r.CheckID,
			Title:     title,
			Group:     string(r.Group),
			State:     string(r.State),
			Weight:    r.Weight,
			Deduction: ded,
			Reason:    reason,
		})
	}
	// Adjust rounding residual (+/-1) on the highest-weight failed control so
	// 100 - sum(deductions) == TotalScore deterministically.
	if ps.Score.HasTotalScore && maxFailIdx >= 0 {
		targetDed := 100 - ps.Score.TotalScore
		diff := targetDed - deductionSum
		if out[maxFailIdx].Deduction+diff >= 0 {
			out[maxFailIdx].Deduction += diff
		}
	}
	return out
}

// aiPostureChecks appends read-only AI detection posture checks (GOV-01 local
// AI runtime inventory, SUP-05 MCP server vetting, ACC-06 exposed AI services)
// to the report. Detection errors are reported as unknown with the reason
// recorded; they never fail the report cycle or leave the device unreachable.
// The checks carry weight but no deduction so the posture score math
// (100 - sum(deductions) == TotalScore) stays deterministic over the embedded
// check catalogue.
func aiPostureChecks(d *ai_posture.Detector) []report.PostureCheck {
	var checks []report.PostureCheck

	runtimes, err := d.DetectRuntimes()
	state, reason := "pass", "no local AI runtimes detected"
	if err != nil {
		state, reason = "unknown", "AI runtime detection failed: "+err.Error()
	} else if len(runtimes) > 0 {
		state, reason = "fail", "local AI runtimes detected: "+runtimeNames(runtimes)
	}
	checks = append(checks, report.PostureCheck{
		ID:     ai_posture.GOV01CheckID,
		Title:  "Local AI runtime inventory",
		Group:  "governance",
		State:  state,
		Weight: ai_posture.AICheckWeight,
		Reason: sanitizeReason(reason),
	})

	// MCP config detection reports names and transport kind only; secret
	// values from env, args or headers are never included.
	configs, err := d.DetectMCPConfigs()
	state, reason = "pass", "no MCP servers configured in AI tool config files"
	if err != nil {
		state, reason = "unknown", "MCP config detection failed: "+err.Error()
	} else if summary := mcpServerSummary(configs); summary != "" {
		state, reason = "fail", "MCP servers configured: "+summary
	}
	checks = append(checks, report.PostureCheck{
		ID:     ai_posture.SUP05CheckID,
		Title:  "Plugin and MCP server vetting",
		Group:  "supply_chain",
		State:  state,
		Weight: ai_posture.AICheckWeight,
		Reason: sanitizeReason(reason),
	})

	_, exposed, err := d.DetectListeners()
	state, reason = "pass", "no AI model API exposed on the network"
	if err != nil {
		state, reason = "unknown", "AI listener detection failed: "+err.Error()
	} else if len(exposed) > 0 {
		state, reason = "fail", "AI model API listening on non-loopback address: "+exposedEndpoints(exposed)
	}
	checks = append(checks, report.PostureCheck{
		ID:     ai_posture.ACC06CheckID,
		Title:  "Exposed AI services",
		Group:  "access",
		State:  state,
		Weight: ai_posture.AICheckWeight,
		Reason: sanitizeReason(reason),
	})
	return checks
}

func runtimeNames(runtimes []ai_posture.Runtime) string {
	names := make([]string, 0, len(runtimes))
	for _, rt := range runtimes {
		names = append(names, rt.Name)
	}
	return strings.Join(names, ", ")
}

func exposedEndpoints(exposed []ai_posture.TCPListener) string {
	endpoints := make([]string, 0, len(exposed))
	for _, l := range exposed {
		endpoints = append(endpoints, l.LocalIP+":"+strconv.Itoa(int(l.Port)))
	}
	return strings.Join(endpoints, ", ")
}

// mcpServerSummary returns a sorted, de-duplicated "name (local|remote)" list so
// the SUP-05 reason is stable between reports and carries no secret values.
func mcpServerSummary(configs []ai_posture.MCPConfig) string {
	seen := make(map[string]bool)
	items := make([]string, 0)
	for _, config := range configs {
		for _, server := range config.Servers {
			kind := "local"
			if server.Remote {
				kind = "remote"
			}
			key := server.Name + "\x00" + kind
			if seen[key] {
				continue
			}
			seen[key] = true
			items = append(items, server.Name+" ("+kind+")")
		}
	}
	sort.Strings(items)
	return strings.Join(items, ", ")
}

// sanitizeReason truncates reason text so the telemetry payload and the
// server-side field limit stay bounded.
func sanitizeReason(s string) string {
	const max = 200
	if len(s) <= max {
		return s
	}
	n := max
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
