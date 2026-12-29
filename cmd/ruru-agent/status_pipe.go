// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ruru-security/ruru/internal/ipc"
	"github.com/ruru-security/ruru/internal/shield"
)

// defenderStartupGrace is how long after agent startup an unknown Defender state
// stays green before escalating to ActionNeeded.
const defenderStartupGrace = 10 * time.Minute

// statusCache holds the latest read-only endpoint status served over the
// Tier 0 user named pipe to ruru-tray (docs/IPC.md).
type statusCache struct {
	mu                sync.RWMutex
	nowFn             func() time.Time
	startedAt         time.Time
	version           string
	hostname          string
	hasScore          bool
	postureScore      int
	lastCheckIn       time.Time
	defKnown          bool
	defQueryFailed    bool
	defRealTime       bool
	defTamper         bool
	defSigAge         int
	thirdPartyAV      bool
	engineVersion     string
	signatureVersion  string
	activeScan        *ipc.ScanProgress
	lastScan          *ipc.ScanResult
	pendingScanRep    *ipc.ScanResult
	threats           []ipc.ThreatDetection
	history           []ipc.HistoryEvent
	cooldownFn        func() map[string]string
	consoleURL        string
	enrolled          bool
	defRestartReq     bool
	defManualStepsReq bool
	logRestartReq     bool
	isolatedByIT      bool
	supportName       string
	supportPhone      string
	supportURL        string
	updatedAt         time.Time
	rebootNotice      *ipc.RebootNotice
	ownerKeyApproval  *ipc.OwnerKeyApprovalPending
	remoteDesktopFn   func() *ipc.RemoteDesktopStatus

	// MSP branding for tray app
	mspName       string
	mspColour     string
	mspLogoBase64 string
}

func newStatusCache(dataDir string) *statusCache {
	return newStatusCacheWithClock(dataDir, time.Now)
}

func newStatusCacheWithClock(dataDir string, nowFn func() time.Time) *statusCache {
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	host, _ := os.Hostname()
	return &statusCache{
		nowFn:      nowFn,
		startedAt:  now,
		version:    Version,
		hostname:   host,
		consoleURL: loadConfiguredConsoleURL(dataDir, ""),
		updatedAt:  now,
	}
}

func (c *statusCache) now() time.Time {
	if c != nil && c.nowFn != nil {
		return c.nowFn().UTC()
	}
	return time.Now().UTC()
}

func (c *statusCache) UpdateSnapshot(snap SnapshotRecord, enrolled bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if snap.Hostname != "" {
		c.hostname = snap.Hostname
	}
	c.enrolled = enrolled
	c.hasScore = snap.Posture.Score.HasTotalScore
	c.postureScore = snap.Posture.Score.TotalScore
	c.thirdPartyAV = snap.Defender.ThirdPartyAVActive
	if snap.Defender.Status != nil {
		c.defKnown = true
		c.defQueryFailed = false
		c.defRealTime = snap.Defender.Status.RealTimeProtectionEnabled
		c.defTamper = snap.Defender.Status.IsTamperProtected
		c.defSigAge = int(snap.Defender.Status.AntivirusSignatureAge)
		c.engineVersion = snap.Defender.Status.AMEngineVersion
		c.signatureVersion = snap.Defender.Status.AntivirusSignatureVersion
		// F3: recompute on every refresh so flags clear automatically when resolved.
		// MSFT_MpComputerStatus.ComputerState: 0x02 = reboot required, 0x04 = pending manual steps.
		c.defRestartReq = (snap.Defender.Status.ComputerState & 0x02) != 0
		c.defManualStepsReq = (snap.Defender.Status.ComputerState & 0x04) != 0
	} else if strings.TrimSpace(snap.Defender.Error) != "" {
		c.defKnown = false
		c.defQueryFailed = true
	}
	c.updatedAt = c.now()
}

func (c *statusCache) SetCooldownProvider(fn func() map[string]string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.cooldownFn = fn
	c.mu.Unlock()
}

// SetRemoteDesktopProvider attaches the local remote desktop status provider
// (including the 10-minute rotating one-time password) strictly for local IPC.
func (c *statusCache) SetRemoteDesktopProvider(fn func() *ipc.RemoteDesktopStatus) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.remoteDesktopFn = fn
	c.mu.Unlock()
}

// SetMSPBranding updates the MSP branding info from server policy.
// Called when agent receives MSP branding via signed command or policy update.
func (c *statusCache) SetMSPBranding(name, colour, logoBase64 string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.mspName = name
	c.mspColour = colour
	c.mspLogoBase64 = logoBase64
	c.mu.Unlock()
}

func (c *statusCache) SetDefenderLog(snap shield.DefenderLogSnapshot) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if snap.Detections != nil {
		c.threats = append([]ipc.ThreatDetection(nil), snap.Detections...)
	}
	if snap.History != nil {
		c.history = append([]ipc.HistoryEvent(nil), snap.History...)
	}
	// F3: always recompute (both set and clear) on every log refresh.
	c.logRestartReq = snap.RestartRequired
	c.updatedAt = time.Now().UTC()
}

func (c *statusCache) SetActiveScan(p *ipc.ScanProgress) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if p == nil {
		c.activeScan = nil
	} else {
		cp := *p
		c.activeScan = &cp
	}
	c.updatedAt = time.Now().UTC()
}

func (c *statusCache) RecordScanComplete(res ipc.ScanResult, threats []ipc.ThreatDetection) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.activeScan = nil
	resCopy := res
	c.lastScan = &resCopy
	pendingCopy := res
	c.pendingScanRep = &pendingCopy
	if threats != nil {
		c.threats = append([]ipc.ThreatDetection(nil), threats...)
	}
	c.updatedAt = time.Now().UTC()
}

func (c *statusCache) SetThreats(threats []ipc.ThreatDetection) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.threats = append([]ipc.ThreatDetection(nil), threats...)
	c.updatedAt = time.Now().UTC()
}

// SetRebootNotice sets a pending reboot notice to be shown in the tray app.
func (c *statusCache) SetRebootNotice(notice *ipc.RebootNotice) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rebootNotice = notice
	c.updatedAt = time.Now().UTC()
}

// ClearRebootNotice clears any pending reboot notice.
func (c *statusCache) ClearRebootNotice() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rebootNotice = nil
	c.updatedAt = time.Now().UTC()
}

// SetOwnerKeyApproval updates the pending owner-key approval state exposed to
// the tray over the user pipe.
func (c *statusCache) SetOwnerKeyApproval(pending *ipc.OwnerKeyApprovalPending) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if pending == nil {
		c.ownerKeyApproval = nil
	} else {
		cp := *pending
		c.ownerKeyApproval = &cp
	}
	c.updatedAt = c.now()
}

func (c *statusCache) PeekPendingScanReport() *ipc.ScanResult {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.pendingScanRep == nil {
		return nil
	}
	cp := *c.pendingScanRep
	return &cp
}

func (c *statusCache) ClearPendingScanReport(scanID string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pendingScanRep != nil && c.pendingScanRep.ScanID == scanID {
		c.pendingScanRep = nil
	}
}

func (c *statusCache) MarkCheckIn(t time.Time, serverAddr string, dataDir string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.enrolled = true
	c.lastCheckIn = t.UTC()
	if u := loadConfiguredConsoleURL(dataDir, serverAddr); u != "" {
		c.consoleURL = u
	}
	c.updatedAt = t.UTC()
}

func (c *statusCache) SetServerAddress(serverAddr string, dataDir string, enrolled bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.enrolled = enrolled
	if u := loadConfiguredConsoleURL(dataDir, serverAddr); u != "" {
		c.consoleURL = u
	}
}

func (c *statusCache) Snapshot() ipc.SystemStatus {
	if c == nil {
		return ipc.SystemStatus{
			Version:       Version,
			State:         ipc.StateUnreachable,
			DefenderState: "Unknown",
			UpdatedAt:     time.Now().UTC().Format(time.RFC3339),
		}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	defLabel := "Unknown"
	if c.thirdPartyAV && (!c.defKnown || !c.defRealTime) {
		defLabel = "Third-party AV"
	} else if c.defKnown {
		if !c.defRealTime {
			defLabel = "Off"
		} else if c.defTamper {
			defLabel = "On (Tamper protected)"
		} else {
			defLabel = "On"
		}
	}
	restartRequired := c.defRestartReq || c.logRestartReq
	manualStepsRequired := c.defManualStepsReq
	// G1 follow-up:
	//  - An active third-party antivirus (SecurityCenter2) keeps the tray protected
	//    even when Defender runs in passive mode with real-time off.
	//  - Before the first snapshot, unknown Defender stays protected for up to
	//    defenderStartupGrace (10 min) unless a Defender query has already failed.
	avKnown := c.defKnown || c.thirdPartyAV
	avRealTime := c.defRealTime || c.thirdPartyAV
	if !avKnown && !c.defQueryFailed && !c.startedAt.IsZero() && c.now().Sub(c.startedAt) < defenderStartupGrace {
		avKnown = true
		avRealTime = true
	}
	state := ipc.ComputeTrayState(c.activeScan != nil, restartRequired, manualStepsRequired, c.isolatedByIT, avKnown, avRealTime)
	lastCheck := ""
	if !c.lastCheckIn.IsZero() {
		lastCheck = c.lastCheckIn.Format(time.RFC3339)
	}
	var activeCopy *ipc.ScanProgress
	if c.activeScan != nil {
		cp := *c.activeScan
		activeCopy = &cp
	}
	var lastScanCopy *ipc.ScanResult
	if c.lastScan != nil {
		cp := *c.lastScan
		lastScanCopy = &cp
	}
	threatsCopy := append([]ipc.ThreatDetection(nil), c.threats...)
	historyCopy := append([]ipc.HistoryEvent(nil), c.history...)
	var cooldowns map[string]string
	if c.activeScan == nil && c.cooldownFn != nil {
		cooldowns = c.cooldownFn()
	}

	var rebootNoticeCopy *ipc.RebootNotice
	if c.rebootNotice != nil {
		cp := *c.rebootNotice
		rebootNoticeCopy = &cp
	}
	var ownerKeyCopy *ipc.OwnerKeyApprovalPending
	if c.ownerKeyApproval != nil {
		cp := *c.ownerKeyApproval
		ownerKeyCopy = &cp
	}
	var remoteDesktopCopy *ipc.RemoteDesktopStatus
	if c.remoteDesktopFn != nil {
		remoteDesktopCopy = c.remoteDesktopFn()
	}

	return ipc.SystemStatus{
		Version:             c.version,
		Hostname:            c.hostname,
		State:               state,
		PostureScore:        c.postureScore,
		HasPostureScore:     c.hasScore,
		LastCheckIn:         lastCheck,
		DefenderState:       defLabel,
		DefenderRealTime:    c.defRealTime,
		DefenderTamper:      c.defTamper,
		DefenderSigAge:      c.defSigAge,
		EngineVersion:       c.engineVersion,
		SignatureVersion:    c.signatureVersion,
		LastScan:            lastScanCopy,
		ActiveScan:          activeCopy,
		Cooldowns:           cooldowns,
		Threats:             threatsCopy,
		History:             historyCopy,
		ConsoleURL:          c.consoleURL,
		Enrolled:            c.enrolled,
		RestartRequired:     restartRequired,
		ManualStepsRequired: manualStepsRequired,
		IsolatedByIT:        c.isolatedByIT,
		SupportName:         c.supportName,
		SupportPhone:        c.supportPhone,
		SupportURL:          c.supportURL,
		UpdatedAt:           c.updatedAt.Format(time.RFC3339),
		RebootNotice:        rebootNoticeCopy,
		OwnerKeyApproval:    ownerKeyCopy,
		RemoteDesktop:       remoteDesktopCopy,
		MSPName:             c.mspName,
		MSPColour:           c.mspColour,
		MSPLogoBase64:       c.mspLogoBase64,
	}
}

// loadConfiguredConsoleURL reads an optional console-url.txt file inside the
// protected agent data directory, falling back to https://<serverHost>:9443 or
// https://localhost:9443. Every candidate is strictly validated with
// ipc.ValidateConsoleURL.
func loadConfiguredConsoleURL(dataDir, serverAddr string) string {
	if strings.TrimSpace(dataDir) != "" {
		if root, err := os.OpenRoot(filepath.Clean(dataDir)); err == nil {
			raw, readErr := root.ReadFile("console-url.txt")
			_ = root.Close()
			if readErr == nil {
				if clean, ok := ipc.ValidateConsoleURL(string(raw)); ok {
					return clean
				}
			}
		}
	}
	if u := ipc.DeriveConsoleURLFromServer(serverAddr); u != "" {
		return u
	}
	return "https://localhost:9443"
}

// remoteDesktopActionProxy delegates local tray Accept, Deny, and Disconnect
// commands to the active remotedesktop.Manager once sync starts.
type remoteDesktopActionProxy struct {
	mu     sync.RWMutex
	target ipc.RemoteDesktopActions
}

func (p *remoteDesktopActionProxy) Set(target ipc.RemoteDesktopActions) {
	p.mu.Lock()
	p.target = target
	p.mu.Unlock()
}

func (p *remoteDesktopActionProxy) AcceptRemoteConsent(sessionID string) (ipc.RemoteActionAck, *ipc.Error) {
	p.mu.RLock()
	t := p.target
	p.mu.RUnlock()
	if t == nil {
		return ipc.RemoteActionAck{}, &ipc.Error{Code: ipc.ErrUnknownCmd, Message: "remote desktop controls are not ready"}
	}
	return t.AcceptRemoteConsent(sessionID)
}

func (p *remoteDesktopActionProxy) DenyRemoteConsent(sessionID string) (ipc.RemoteActionAck, *ipc.Error) {
	p.mu.RLock()
	t := p.target
	p.mu.RUnlock()
	if t == nil {
		return ipc.RemoteActionAck{}, &ipc.Error{Code: ipc.ErrUnknownCmd, Message: "remote desktop controls are not ready"}
	}
	return t.DenyRemoteConsent(sessionID)
}

func (p *remoteDesktopActionProxy) DisconnectRemoteSession() (ipc.RemoteActionAck, *ipc.Error) {
	p.mu.RLock()
	t := p.target
	p.mu.RUnlock()
	if t == nil {
		return ipc.RemoteActionAck{}, &ipc.Error{Code: ipc.ErrUnknownCmd, Message: "remote desktop controls are not ready"}
	}
	return t.DisconnectRemoteSession()
}
