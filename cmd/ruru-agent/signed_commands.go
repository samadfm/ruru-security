// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/agent"
	"github.com/ruru-security/ruru/internal/agent/actions"
	"github.com/ruru-security/ruru/internal/agent/inventory"
	"github.com/ruru-security/ruru/internal/agent/report"
	"github.com/ruru-security/ruru/internal/agent/settings"
	"github.com/ruru-security/ruru/internal/agent/state"
	"github.com/ruru-security/ruru/internal/guard"
	"github.com/ruru-security/ruru/internal/ipc"
	"github.com/ruru-security/ruru/internal/release"
	"github.com/ruru-security/ruru/internal/res"
	"github.com/ruru-security/ruru/internal/shadow"
	"github.com/ruru-security/ruru/internal/signedcmd"
	"github.com/ruru-security/ruru/internal/softwarepolicy"
)

type commandClient interface {
	FetchCRL(ctx context.Context) (signedcmd.RevocationList, error)
	ReportCommandResult(ctx context.Context, commandID string, rep report.CommandResultReport) error
	UploadDiagBundle(ctx context.Context, deviceID string, data []byte) error
	UploadBitLockerKey(ctx context.Context, mount, keyID, recoveryPassword string) error
}

// processSignedCommands updates monotonic clock + CRL state and verifies and
// executes any pending B-017 signed commands returned in Policy.
func processSignedCommands(
	ctx context.Context,
	pol report.Policy,
	id *state.Identity,
	dataDir string,
	client commandClient,
	fwExec actions.FirewallExecutor,
	now time.Time,
	statusCache *statusCache,
	remoteLaunchers ...func(signedcmd.RemoteSessionStartParams) error,
) (executedAny bool, err error) {
	if id == nil || dataDir == "" {
		return false, nil
	}
	store, err := signedcmd.OpenStateStore(dataDir)
	if err != nil {
		return false, fmt.Errorf("open signedcmd state store: %w", err)
	}
	if pol.ServerUTC != "" {
		if t, perr := time.Parse(time.RFC3339, pol.ServerUTC); perr == nil {
			_ = store.UpdateLastTrustedUTC(t)
		}
	}

	trust := signedcmd.TrustStore{
		InstallationID: id.InstallationID,
		Roots:          id.RootAuthenticators,
		WebAuthn:       signedcmd.WebAuthnPolicy{AllowedOrigins: id.AllowedOrigins},
	}

	snap := store.Snapshot()
	// crlBlock, when set, makes this check in refuse every pending command
	// (fail closed): the server announced a revocation list that the agent could
	// not fetch or verify, or it reported a list older than the one already held.
	crlBlock := ""
	serverTimeOK := false
	if pol.ServerUTC != "" {
		if st, perr := time.Parse(time.RFC3339, pol.ServerUTC); perr == nil &&
			!st.Before(snap.LastTrustedUTC.Add(-signedcmd.MaxClockSkew)) {
			serverTimeOK = true
		}
	}
	switch {
	case pol.CRLVersion > snap.CRLVersion:
		if client == nil || len(trust.Roots) == 0 {
			crlBlock = "crl: server announced a newer revocation list and this agent cannot fetch it"
			break
		}
		crl, cerr := client.FetchCRL(ctx)
		if cerr != nil {
			crlBlock = "crl: could not fetch the revocation list announced by the server"
			break
		}
		if crl.CRLVersion < pol.CRLVersion {
			crlBlock = "crl: fetched revocation list is older than the version the server announced"
			break
		}
		prevRootSC := uint32(0)
		if crl.RootSignature != nil {
			prevRootSC = snap.SignCounts[crl.RootSignature.KeyID]
		}
		newSC, verr := signedcmd.VerifyRevocationList(crl, trust, snap.CRLVersion, prevRootSC)
		if verr != nil {
			crlBlock = "crl: revocation list failed verification: " + verr.Error()
			break
		}
		if crl.RootSignature != nil {
			_ = store.UpdateSignCount(crl.RootSignature.KeyID, newSC)
		}
		if uerr := store.UpdateCRL(crl.CRLVersion, crl.RevokedKeyIDs, crl.RevokedDelegationIDs, now); uerr != nil {
			crlBlock = "crl: could not store the revocation list"
		}
	case pol.CRLVersion < snap.CRLVersion:
		if pol.ServerUTC != "" {
			crlBlock = "crl: server reported an older revocation list than the one this agent holds"
		}
	default:
		// Same version. The server confirmed over mTLS that the cached list is
		// still the latest (this also covers a fresh installation with no list
		// published yet). Renew the freshness time only for a sane server clock
		// reading. This keeps the R2.9 window as a liveness check of the verified
		// server connection; it does not stop a compromised server from hiding a
		// newer list (see docs/design/B-017-signed-commands.md, residual risk).
		if serverTimeOK {
			_ = store.UpdateCRL(snap.CRLVersion, snap.RevokedKeyIDs, snap.RevokedDelegationIDs, now)
		}
	}
	if len(pol.PendingCommands) == 0 {
		return false, nil
	}

	isServer, isCritical := detectDeviceRole()
	devCtx := signedcmd.DeviceContext{
		DeviceID:        id.DeviceID,
		ClientID:        id.TenantID,
		IsServerRole:    isServer,
		IsCriticalInfra: isCritical,
	}

	for _, env := range pol.PendingCommands {
		// A command with a signed delay (single admin safety window) is not an error
		// before not_before: leave it pending so the owner can still cancel it.
		if issuedAt, notBefore, _, terr := env.ParseEnvelopeTimestamps(); terr == nil {
			hold := notBefore.Add(-signedcmd.MaxClockSkew)
			if notBefore.After(issuedAt) {
				hold = notBefore
			}
			if now.UTC().Before(hold) {
				continue
			}
		}
		if crlBlock != "" {
			if client != nil {
				_ = client.ReportCommandResult(ctx, env.CommandID, report.CommandResultReport{
					Status:      "refused",
					Detail:      crlBlock,
					TamperStage: "crl",
				})
			}
			continue
		}
		vc, alert, verr := signedcmd.Verify(env, devCtx, trust, store, now)
		if verr != nil {
			stage := "verify"
			reason := verr.Error()
			if alert != nil {
				stage = alert.Stage
				reason = alert.Reason
			}
			if client != nil {
				_ = client.ReportCommandResult(ctx, env.CommandID, report.CommandResultReport{
					Status:      "refused",
					Detail:      reason,
					TamperStage: stage,
				})
			}
			continue
		}

		// Check if the command's feature is enabled
		if !isFeatureEnabledForAction(vc.Envelope.Action, pol.FeatureFlags) {
			if client != nil {
				_ = client.ReportCommandResult(ctx, env.CommandID, report.CommandResultReport{
					Status:      "refused",
					Detail:      fmt.Sprintf("feature required for action %q is disabled", vc.Envelope.Action),
					TamperStage: "policy",
				})
			}
			continue
		}

		var detail string
		var execErr error
		switch vc.Envelope.Action {
		case signedcmd.ActionFirewallEnable:
			detail, execErr = fwExec.EnableFirewall(ctx)
		case signedcmd.ActionFirewallRules:
			detail, execErr = applyFirewallRules(ctx, id, vc.Envelope)
		case signedcmd.ActionPolicyApply:
			detail, execErr = applyPolicy(ctx, id, vc.Envelope, pol.FeatureFlags, pol.ChromeExtensionID, pol.EdgeExtensionID)
		case signedcmd.ActionDefenderQuickScan:
			detail, execErr = executeDefenderScan(ctx, id, vc.Envelope, "quick")
		case signedcmd.ActionDefenderFullScan:
			detail, execErr = executeDefenderScan(ctx, id, vc.Envelope, "full")
		case signedcmd.ActionDefenderQuarantine:
			detail, execErr = executeDefenderQuarantine(ctx, id, dataDir, vc.Envelope)
		case signedcmd.ActionNetIsolate:
			detail, execErr = executeNetIsolate(ctx, id, vc.Envelope)
		case signedcmd.ActionNetRelease:
			detail, execErr = executeNetRelease(ctx, id, vc.Envelope)
		case signedcmd.ActionWindowsUpdateInstall:
			detail, execErr = executeWindowsUpdateInstall(ctx, id, dataDir, vc.Envelope, statusCache)
		case signedcmd.ActionSoftwareInstall:
			detail, execErr = executeSoftwareInstall(ctx, id, dataDir, vc.Envelope)
		case signedcmd.ActionSoftwareUninstall:
			detail, execErr = executeSoftwareUninstall(ctx, id, dataDir, vc.Envelope)
		case signedcmd.ActionSoftwareUpgrade:
			detail, execErr = executeSoftwareUpgrade(ctx, id, dataDir, vc.Envelope)
		case signedcmd.ActionScriptRun:
			detail, execErr = executeScriptRun(ctx, id, dataDir, vc.Envelope)
		case signedcmd.ActionProcessList:
			detail, execErr = executeProcessList(ctx, id, dataDir, vc.Envelope)
		case signedcmd.ActionProcessKill:
			detail, execErr = executeProcessKill(ctx, id, dataDir, vc.Envelope)
		case signedcmd.ActionServiceList:
			detail, execErr = executeServiceList(ctx, id, dataDir, vc.Envelope)
		case signedcmd.ActionServiceRestart:
			detail, execErr = executeServiceRestart(ctx, id, dataDir, vc.Envelope)
		case signedcmd.ActionEventLogRead:
			detail, execErr = executeEventLogRead(ctx, id, dataDir, vc.Envelope)
		case signedcmd.ActionFileBrowse:
			detail, execErr = executeFileBrowse(ctx, id, dataDir, vc.Envelope)
		case signedcmd.ActionShadowCopyRestore:
			detail, execErr = executeShadowCopyRestore(ctx, id, dataDir, vc.Envelope)
		case signedcmd.ActionBitLockerEnable:
			detail, execErr = executeBitLockerEnable(ctx, id, dataDir, vc.Envelope, client)
		case signedcmd.ActionBitLockerDisable:
			detail, execErr = executeBitLockerDisable(ctx, id, dataDir, vc.Envelope)
		case signedcmd.ActionDiagBundle:
			detail, execErr = executeDiagBundle(ctx, id, dataDir, vc.Envelope, client)
		case signedcmd.ActionRemoteSessionStart:
			var launcher func(signedcmd.RemoteSessionStartParams) error
			if len(remoteLaunchers) > 0 {
				launcher = remoteLaunchers[0]
			}
			detail, execErr = executeRemoteSessionStart(vc.Envelope, launcher)
		default:
			execErr = fmt.Errorf("action %q is not implemented on this agent version", vc.Envelope.Action)
		}

		// Record executed command_id regardless of executor error so it can never be replayed.
		_ = store.RecordExecuted(vc.Envelope.CommandID, vc.ExpiresAt, now)

		if execErr != nil {
			if client != nil {
				_ = client.ReportCommandResult(ctx, vc.Envelope.CommandID, report.CommandResultReport{
					Status: "failed",
					Detail: execErr.Error(),
				})
			}
			continue
		}
		executedAny = true
		if client != nil {
			_ = client.ReportCommandResult(ctx, vc.Envelope.CommandID, report.CommandResultReport{
				Status: "executed",
				Detail: detail,
			})
		}
	}
	return executedAny, nil
}

// applyPolicy handles the policy.apply signed command action.
// It parses the policy params, applies the settings via the settings engine,
// and reports per-setting results back to the server.
func applyPolicy(ctx context.Context, id *state.Identity, env signedcmd.Envelope, flags report.FeatureFlags, chromeExtID, edgeExtID string) (string, error) {
	var params settings.PolicyApplyParams
	if err := json.Unmarshal(env.Params, &params); err != nil {
		return "", fmt.Errorf("invalid policy.apply params: %w", err)
	}

	// Unmarshal policy JSON into DesiredPolicyV2
	var policy settings.DesiredPolicyV2
	if err := json.Unmarshal(params.Policy, &policy); err != nil {
		return "", fmt.Errorf("invalid policy settings: %w", err)
	}

	// Merge installation-level vault extension IDs into the policy
	if policy.Vault.Managed {
		if chromeExtID != "" {
			policy.Vault.ChromeExtensionID = chromeExtID
		}
		if edgeExtID != "" {
			policy.Vault.EdgeExtensionID = edgeExtID
		}
	}

	// Hard clamp: application control mode must be one of the allowed values.
	// Only "off" and "audit" are accepted in this release. "enforce" is rejected.
	// Input is trimmed and lowercased before validation.
	if policy.AppControl.Managed {
		// Gate application control behind the application_control feature flag.
		if !flags.ApplicationControl {
			return "", fmt.Errorf("application control is not enabled (feature flag application_control is disabled)")
		}
		mode := strings.ToLower(strings.TrimSpace(string(policy.AppControl.Mode)))
		const (
			allowedAppControlOff   = "off"
			allowedAppControlAudit = "audit"
		)
		if mode != allowedAppControlOff && mode != allowedAppControlAudit {
			return "", fmt.Errorf("application control mode %q is not supported in this release; allowed values are %q and %q",
				policy.AppControl.Mode, allowedAppControlOff, allowedAppControlAudit)
		}
		// Normalize the mode back to the canonical constant for the settings engine.
		if mode == allowedAppControlOff {
			policy.AppControl.Mode = settings.AppControlOff
		} else {
			policy.AppControl.Mode = settings.AppControlAudit
		}
	}

	// Gate vault browser extension deployment behind the vault feature flag.
	if policy.Vault.Managed && policy.Vault.DeployExtension {
		if !flags.Vault {
			return "", fmt.Errorf("vault browser extension deployment is not enabled (feature flag vault is disabled)")
		}
	}

	// Create settings engine
	engine := settings.NewEngine(nil, nil)
	engine.DeviceID = id.DeviceID

	// Run reconciliation
	statuses, _, expired, _, err := engine.ReconcileV2(ctx, policy)
	if err != nil {
		return "", fmt.Errorf("policy reconciliation failed: %w", err)
	}

	// Build summary detail
	applied := 0
	failed := 0
	managedByGP := 0
	managedByIntune := 0
	blockedByTP := 0
	changedOnDevice := 0
	notEffective := 0

	for _, st := range statuses {
		switch st.State {
		case settings.StateApplied:
			applied++
		case settings.StateFailed:
			failed++
		case settings.StateManagedByGroupPolicy:
			managedByGP++
		case settings.StateManagedByIntune:
			managedByIntune++
		case settings.StateBlockedByTamperProtection:
			blockedByTP++
		case settings.StateChangedOnDevice:
			changedOnDevice++
		case settings.StateNotEffective:
			notEffective++
		}
	}

	summary := fmt.Sprintf("Policy v%d applied: %d applied, %d failed, %d managed by GP, %d managed by Intune, %d blocked by TP, %d changed on device, %d not effective",
		params.TemplateVersion, applied, failed, managedByGP, managedByIntune, blockedByTP, changedOnDevice, notEffective)

	if expired {
		summary += " (weakening override expired)"
	}

	// Publish drift alerts to event bus (would need module manager access)
	// For now, we just return the summary

	return summary, nil
}

// applyFirewallRules handles the firewall.rules signed command action.
// It parses the firewall rules params, applies the rules via the settings engine,
// and reports per-rule results back to the server.
func applyFirewallRules(ctx context.Context, id *state.Identity, env signedcmd.Envelope) (string, error) {
	// Verify the envelope's tenant (ClientID) matches the agent's tenant.
	if env.ClientID != id.TenantID {
		return "", fmt.Errorf("tenant mismatch: envelope client_id %q does not match agent tenant_id %q", env.ClientID, id.TenantID)
	}
	// Verify the agent's device ID is in the envelope's targets.
	targetMatch := false
	for _, target := range env.Targets {
		if target == id.DeviceID {
			targetMatch = true
			break
		}
	}
	if !targetMatch {
		return "", fmt.Errorf("device mismatch: agent device_id %q not in envelope targets", id.DeviceID)
	}

	var params settings.FirewallRulesParams
	if err := json.Unmarshal(env.Params, &params); err != nil {
		return "", fmt.Errorf("invalid firewall.rules params: %w", err)
	}

	// Create settings engine
	engine := settings.NewEngine(nil, nil)
	engine.DeviceID = id.DeviceID

	// Convert to FirewallSettings with only the rules
	policy := settings.DesiredPolicyV2{
		Firewall: settings.FirewallSettings{
			Managed: true,
			Rules:   params.Rules,
		},
	}

	// Run reconciliation for firewall rules only
	statuses, _, _, _, err := engine.ReconcileV2(ctx, policy)
	if err != nil {
		return "", fmt.Errorf("firewall rules reconciliation failed: %w", err)
	}

	// Build summary detail
	applied := 0
	failed := 0
	for _, st := range statuses {
		if st.State == settings.StateApplied {
			applied++
		} else if st.State == settings.StateFailed {
			failed++
		}
	}

	summary := fmt.Sprintf("Firewall rules: %d applied, %d failed", applied, failed)
	return summary, nil
}

// executeDefenderScan triggers a Defender scan via the Tier 1 user pipe.
func executeDefenderScan(ctx context.Context, id *state.Identity, env signedcmd.Envelope, scanType string) (string, error) {
	opts := ipc.ClientOptions{
		ServiceName: "RuruAgent",
		Timeout:     5 * time.Second,
	}

	var ack ipc.ScanAck
	var err error
	switch scanType {
	case "quick":
		ack, err = ipc.TriggerQuickScan(opts)
	case "full":
		ack, err = ipc.TriggerFullScan(opts)
	default:
		return "", fmt.Errorf("unknown scan type %q", scanType)
	}
	if err != nil {
		return "", fmt.Errorf("trigger %s scan: %w", scanType, err)
	}
	return fmt.Sprintf("%s scan started (scan_id: %s)", scanType, ack.ScanID), nil
}

// DefenderQuarantineParams matches the signed command params for defender.quarantine.
type DefenderQuarantineParams struct {
	ThreatName   string `json:"threat_name"`
	ResourcePath string `json:"resource_path"`
	SHA256       string `json:"sha256"`
}

// executeDefenderQuarantine quarantines a file via the guard quarantine vault.
func executeDefenderQuarantine(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope) (string, error) {
	var params DefenderQuarantineParams
	if err := json.Unmarshal(env.Params, &params); err != nil {
		return "", fmt.Errorf("invalid quarantine params: %w", err)
	}

	// Validate ResourcePath and get the resolved canonical path.
	canonicalPath, err := validateQuarantinePath(params.ResourcePath)
	if err != nil {
		return "", fmt.Errorf("invalid resource path: %w", err)
	}

	vault := guard.NewQuarantineVault(filepath.Join(dataDir, "quarantine"), true)
	rec, err := vault.Quarantine(canonicalPath)
	if err != nil {
		return "", fmt.Errorf("quarantine failed: %w", err)
	}

	// Verify the SHA256 matches
	if !strings.EqualFold(rec.SHA256, params.SHA256) {
		_, _ = vault.Restore(rec.ID)
		return "", errors.New("quarantined file SHA256 mismatch")
	}

	return fmt.Sprintf("Quarantined file (id: %s, threat: %s)", rec.ID, params.ThreatName), nil
}

// NetIsolateParams matches the signed command params for net.isolate.
type NetIsolateParams struct {
	ServerEndpoints    []guard.ServerEndpoint `json:"server_endpoints"`
	AgentBinaryPath    string                 `json:"agent_binary_path,omitempty"`
	AllowDHCP          bool                   `json:"allow_dhcp"`
	CriticalAsset      bool                   `json:"critical_asset"`
	OfflineReleaseCode string                 `json:"offline_release_code,omitempty"`
}

const (
	maxServerEndpoints = 10
	maxAgentBinaryPath = 4096
)

// executeNetIsolate isolates the device from the network.
func executeNetIsolate(ctx context.Context, id *state.Identity, env signedcmd.Envelope) (string, error) {
	var params NetIsolateParams
	if err := json.Unmarshal(env.Params, &params); err != nil {
		return "", fmt.Errorf("invalid isolate params: %w", err)
	}

	if len(params.ServerEndpoints) == 0 {
		return "", errors.New("at least one server endpoint is required")
	}
	if len(params.ServerEndpoints) > maxServerEndpoints {
		return "", fmt.Errorf("too many server endpoints (max %d)", maxServerEndpoints)
	}
	if params.AgentBinaryPath != "" && len(params.AgentBinaryPath) > maxAgentBinaryPath {
		return "", fmt.Errorf("agent_binary_path exceeds %d characters", maxAgentBinaryPath)
	}

	// Validate ServerEndpoints against agent's known server addresses.
	// Extract host:port from the agent's configured server URLs (https://host:port).
	hostPorts := make([]string, 0, len(id.Servers))
	for _, srv := range id.Servers {
		u, err := url.Parse(srv)
		if err != nil {
			continue
		}
		hostPorts = append(hostPorts, u.Host)
	}
	if len(hostPorts) == 0 {
		return "", errors.New("no valid server addresses configured on agent")
	}
	knownEndpoints, err := guard.ResolveServerEndpoints(ctx, hostPorts, nil)
	if err != nil {
		return "", fmt.Errorf("resolve known server addresses: %w", err)
	}
	knownSet := make(map[string]struct{}, len(knownEndpoints))
	for _, ep := range knownEndpoints {
		knownSet[ep.String()] = struct{}{}
	}
	for _, provided := range params.ServerEndpoints {
		if _, ok := knownSet[provided.String()]; !ok {
			return "", errors.New("server endpoint not in allowed server list")
		}
	}

	isolator := guard.NewIsolator(guard.NewOSIsolationBackend())
	var offlineCode, offlineHash string
	if params.OfflineReleaseCode != "" {
		var err error
		offlineCode, offlineHash, err = guard.GenerateOfflineReleaseCode()
		if err != nil {
			return "", fmt.Errorf("offline code generation failed: %w", err)
		}
		// The code is shown to the admin once; we store the hash.
		// The admin must save the code for break-glass release.
	}

	// Always use the canonicalized path of the running agent, ignoring caller-supplied path.
	agentPath, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve agent binary path: %w", err)
	}
	agentPath, err = filepath.EvalSymlinks(agentPath)
	if err != nil {
		return "", fmt.Errorf("resolve agent binary symlinks: %w", err)
	}

	req := guard.IsolateRequest{
		ServerEndpoints:        params.ServerEndpoints,
		AgentBinaryPath:        agentPath,
		AllowDHCP:              params.AllowDHCP,
		CriticalAsset:          params.CriticalAsset,
		HumanApproved:          true, // Signed command implies human approval
		OfflineReleaseCodeHash: offlineHash,
	}

	status, err := isolator.Isolate(req)
	if err != nil {
		return "", fmt.Errorf("isolation failed: %w", err)
	}

	detail := fmt.Sprintf("Device isolated from network. Allowed servers: %d. DHCP allowed: %v", len(status.AllowedSrv), req.AllowDHCP)
	// Offline release code is never returned in command results to prevent secret persistence.
	if offlineCode != "" {
		detail += " (offline release code generated)"
	}
	return detail, nil
}

// executeNetRelease releases the device from network isolation.
func executeNetRelease(ctx context.Context, id *state.Identity, env signedcmd.Envelope) (string, error) {
	isolator := guard.NewIsolator(guard.NewOSIsolationBackend())
	_, err := isolator.Release()
	if err != nil {
		return "", fmt.Errorf("release failed: %w", err)
	}
	return "Network isolation released", nil
}

// WindowsUpdateInstallParams matches the signed command params for windows_update.install.
type WindowsUpdateInstallParams struct {
	KB                      string `json:"kb"`
	Title                   string `json:"title"`
	Severity                string `json:"severity"`
	Deadline                string `json:"deadline,omitempty"` // RFC3339 deadline
	RebootPolicy            string `json:"reboot_policy"`      // never, if_required, always
	RebootNoticeMinutes     int    `json:"reboot_notice_minutes"`
	RebootForceAfterMinutes int    `json:"reboot_force_after_minutes"`
}

const (
	maxKB       = 32
	maxTitle    = 512
	maxSeverity = 64
	maxDeadline = 64

	// KBFormatPattern is the strict regex pattern for valid KB identifiers.
	// Must be "KB" followed by one or more digits only.
	KBFormatPattern = `^KB\d+$`
)

// executeWindowsUpdateInstall installs a Windows Update via the Windows Update Agent (WUA) COM API.
func executeWindowsUpdateInstall(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope, statusCache *statusCache) (string, error) {
	var params WindowsUpdateInstallParams
	if err := json.Unmarshal(env.Params, &params); err != nil {
		return "", fmt.Errorf("invalid windows_update.install params: %w", err)
	}

	// Validate params
	if params.KB == "" {
		return "", errors.New("kb is required")
	}
	if len(params.KB) > maxKB {
		return "", fmt.Errorf("kb exceeds %d characters", maxKB)
	}
	if !isValidKBFormat(params.KB) {
		return "", errors.New("kb must match format KB followed by digits only (e.g., KB5048685)")
	}
	if len(params.Title) > maxTitle {
		return "", fmt.Errorf("title exceeds %d characters", maxTitle)
	}
	if len(params.Severity) > maxSeverity {
		return "", fmt.Errorf("severity exceeds %d characters", maxSeverity)
	}
	if len(params.Deadline) > maxDeadline {
		return "", fmt.Errorf("deadline exceeds %d characters", maxDeadline)
	}
	if params.RebootPolicy != "never" && params.RebootPolicy != "if_required" && params.RebootPolicy != "always" {
		return "", fmt.Errorf("invalid reboot_policy: %s", params.RebootPolicy)
	}

	// Check if update is already installed
	installed, err := isUpdateInstalled(params.KB)
	if err != nil {
		return "", fmt.Errorf("check installed: %w", err)
	}
	if installed {
		return fmt.Sprintf("Update %s already installed", params.KB), nil
	}

	// Download and install the update
	result, err := installWindowsUpdate(ctx, params.KB)
	if err != nil {
		return "", fmt.Errorf("install update: %w", err)
	}

	// Handle reboot if required
	if result.RebootRequired && params.RebootPolicy != "never" {
		if params.RebootPolicy == "always" || (params.RebootPolicy == "if_required" && result.RebootRequired) {
			err = scheduleReboot(ctx, params.RebootNoticeMinutes, params.RebootForceAfterMinutes)
			if err != nil {
				return fmt.Sprintf("%s (reboot scheduling failed: %v)", result.Message, err), nil
			}
			notifyTrayReboot(statusCache, params.RebootNoticeMinutes, params.RebootForceAfterMinutes)
			return fmt.Sprintf("%s (reboot scheduled)", result.Message), nil
		}
	}

	return result.Message, nil
}

// WindowsUpdateResult represents the result of a Windows Update installation.
type WindowsUpdateResult struct {
	Message        string
	RebootRequired bool
	UpdateID       string
}

// isValidKBFormat validates that a KB string matches the expected format: KB followed by digits only.
func isValidKBFormat(kb string) bool {
	matched, _ := regexp.MatchString(KBFormatPattern, kb)
	return matched
}

// escapePowerShellString escapes single quotes for safe use in PowerShell strings.
func escapePowerShellString(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}

// isUpdateInstalled checks if a specific KB is already installed.
func isUpdateInstalled(kb string) (bool, error) {
	if !isValidKBFormat(kb) {
		return false, errors.New("invalid kb format")
	}
	// Use PowerShell to check installed updates
	kbNum := escapePowerShellString(strings.TrimPrefix(kb, "KB"))
	psPath, err := agent.ResolveSystemBinary("powershell")
	if err != nil {
		return false, fmt.Errorf("resolve powershell path: %w", err)
	}
	// #nosec G204 -- powershell path resolved via systemBinary, kbNum is escaped and validated.
	cmd := exec.Command(psPath, "-NoProfile", "-Command",
		fmt.Sprintf(`Get-HotFix | Where-Object { $_.HotFixID -eq '%s' } | Select-Object -First 1`, kbNum))
	output, err := cmd.Output()
	if err != nil {
		// Non-zero exit means not found
		return false, nil
	}
	return len(bytes.TrimSpace(output)) > 0, nil
}

// installWindowsUpdate downloads and installs a specific Windows Update by KB.
func installWindowsUpdate(ctx context.Context, kb string) (WindowsUpdateResult, error) {
	if !isValidKBFormat(kb) {
		return WindowsUpdateResult{}, errors.New("invalid kb format")
	}
	// Use Windows Update Agent COM API via PowerShell
	kbNum := escapePowerShellString(strings.TrimPrefix(kb, "KB"))
	psScript := fmt.Sprintf(`
		$updateSession = New-Object -ComObject Microsoft.Update.Session
		$updateSearcher = $updateSession.CreateUpdateSearcher()
		$searchResult = $updateSearcher.Search("IsInstalled=0 and Type='Software' and KBArticleIDs='%s'")
		if ($searchResult.Updates.Count -eq 0) {
			Write-Output "UPDATE_NOT_FOUND"
			exit 0
		}
		$updateDownloader = $updateSession.CreateUpdateDownloader()
		$updateDownloader.Updates = $searchResult.Updates
		$downloadResult = $updateDownloader.Download()
		if ($downloadResult.ResultCode -ne 2) {
			Write-Output "DOWNLOAD_FAILED: $($downloadResult.ResultCode)"
			exit 1
		}
		$updateInstaller = $updateSession.CreateUpdateInstaller()
		$updateInstaller.Updates = $searchResult.Updates
		$installResult = $updateInstaller.Install()
		if ($installResult.ResultCode -eq 2) {
			$rebootRequired = $false
			foreach ($update in $searchResult.Updates) {
				if ($update.RebootRequired) { $rebootRequired = $true }
			}
			Write-Output ("SUCCESS:RebootRequired=" + $rebootRequired.ToString())
		} else {
			Write-Output ("INSTALL_FAILED:ResultCode=" + $installResult.ResultCode)
			exit 1
		}
	`, kbNum)

	psPath, err := agent.ResolveSystemBinary("powershell")
	if err != nil {
		return WindowsUpdateResult{}, fmt.Errorf("resolve powershell path: %w", err)
	}
	// #nosec G204 -- powershell path resolved via systemBinary, psScript is built from escaped kbNum.
	cmd := exec.CommandContext(ctx, psPath, "-NoProfile", "-Command", psScript)
	output, _ := cmd.CombinedOutput()
	outputStr := strings.TrimSpace(string(output))

	if strings.HasPrefix(outputStr, "SUCCESS") {
		rebootRequired := strings.Contains(outputStr, "RebootRequired=True")
		return WindowsUpdateResult{
			Message:        fmt.Sprintf("Installed update %s", kb),
			RebootRequired: rebootRequired,
			UpdateID:       kb,
		}, nil
	}
	if strings.HasPrefix(outputStr, "UPDATE_NOT_FOUND") {
		return WindowsUpdateResult{}, fmt.Errorf("update %s not found or already installed", kb)
	}
	return WindowsUpdateResult{}, fmt.Errorf("install failed: %s", outputStr)
}

// scheduleReboot schedules a system reboot with user notice.
func scheduleReboot(ctx context.Context, noticeMinutes, forceAfterMinutes int) error {
	const maxForceAfterMinutes = 10080 // 7 days
	if forceAfterMinutes < 0 || forceAfterMinutes > maxForceAfterMinutes {
		return fmt.Errorf("force_after_minutes must be between 0 and %d", maxForceAfterMinutes)
	}

	// Schedule the shutdown command
	var shutdownArgs []string
	if forceAfterMinutes > 0 {
		// Use /t for timeout in seconds
		shutdownArgs = []string{"/r", "/t", fmt.Sprintf("%d", forceAfterMinutes*60), "/c", fmt.Sprintf("Windows Update installation requires a reboot. The system will restart in %d minutes.", forceAfterMinutes)}
	} else {
		shutdownArgs = []string{"/r", "/t", "0", "/c", "Windows Update installation requires a reboot. Restarting now."}
	}

	sdPath, err := agent.ResolveSystemBinary("shutdown")
	if err != nil {
		return fmt.Errorf("resolve shutdown path: %w", err)
	}
	// #nosec G204 -- shutdown path resolved via systemBinary, args are built from validated integers.
	cmd := exec.CommandContext(ctx, sdPath, shutdownArgs...)
	return cmd.Run()
}

// notifyTrayReboot sends a reboot notification to the tray app via status cache.
func notifyTrayReboot(statusCache *statusCache, noticeMinutes, forceAfterMinutes int) {
	if statusCache == nil {
		return
	}
	message := fmt.Sprintf("A reboot is required to complete Windows Update installation. You have %d minutes to save your work.", noticeMinutes)
	issuedAt := time.Now().Format(time.RFC3339)
	statusCache.SetRebootNotice(&ipc.RebootNotice{
		NoticeMinutes:     noticeMinutes,
		ForceAfterMinutes: forceAfterMinutes,
		Message:           message,
		IssuedAt:          issuedAt,
	})
}

// SoftwareInstallParams matches the signed command params for software.install.
// The agent only installs packages from a manifest signed by the offline release key.
type SoftwareInstallParams struct {
	PackageID    string `json:"package_id"`    // e.g., "Microsoft.VSCode"
	Version      string `json:"version"`       // e.g., "1.85.0"
	ManifestJSON string `json:"manifest_json"` // base64-encoded software manifest JSON
	ManifestSig  string `json:"manifest_sig"`  // base64-encoded Ed25519 signature of manifest_json
}

const (
	maxPackageID     = 256
	maxVersion       = 64
	maxInstallerSize = 2 << 30 // 2 GB default cap for installer downloads
)

// executeSoftwareInstall installs a package from a manifest signed by the offline release key.
// The manifest pins the download URL host and SHA-256 of the installer. The agent verifies
// the manifest signature, downloads the installer, verifies its hash, then installs it.
func executeSoftwareInstall(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope) (string, error) {
	var params SoftwareInstallParams
	if err := json.Unmarshal(env.Params, &params); err != nil {
		return "", fmt.Errorf("invalid software.install params: %w", err)
	}

	if params.PackageID == "" || params.Version == "" || params.ManifestJSON == "" || params.ManifestSig == "" {
		return "", errors.New("package_id, version, manifest_json, and manifest_sig are required")
	}
	if len(params.PackageID) > maxPackageID {
		return "", fmt.Errorf("package_id exceeds %d characters", maxPackageID)
	}
	if len(params.Version) > maxVersion {
		return "", fmt.Errorf("version exceeds %d characters", maxVersion)
	}

	// Decode manifest and signature
	manifestBytes, err := base64.StdEncoding.DecodeString(params.ManifestJSON)
	if err != nil {
		return "", fmt.Errorf("invalid manifest_json base64: %w", err)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(params.ManifestSig)
	if err != nil {
		return "", fmt.Errorf("invalid manifest_sig base64: %w", err)
	}

	// Load persisted software manifest verifier state for anti-rollback and retired key checks
	store, err := signedcmd.OpenStateStore(dataDir)
	if err != nil {
		return "", fmt.Errorf("open signedcmd state store: %w", err)
	}
	verState := store.SoftwareManifestVerifierState()

	// Verify manifest using the embedded release keys
	keys := release.DefaultPinnedKeys()
	manifest, newVerState, err := release.VerifySoftwareManifest(manifestBytes, sigBytes, keys, verState, release.VerifyOptions{
		ServerTime:      time.Now().UTC(),
		BinaryBuildTime: time.Time{}, // not available here; server time is the anchor
	})
	if err != nil {
		return "", fmt.Errorf("manifest verification failed: %w", err)
	}

	// Persist updated verifier state (anti-rollback counter, retired keys)
	if err := store.UpdateSoftwareManifestVerifierState(newVerState); err != nil {
		return "", fmt.Errorf("persist software manifest verifier state: %w", err)
	}

	// Find the package in the manifest
	goos := runtime.GOOS
	goarch := runtime.GOARCH
	pkg, found := manifest.FindPackage(params.PackageID, params.Version, goos, goarch)
	if !found {
		return "", fmt.Errorf("package %s version %s for %s/%s not found in manifest", params.PackageID, params.Version, goos, goarch)
	}

	// Check if package is already installed with the same version
	installed, ver, err := isPackageInstalled(params.PackageID)
	if err == nil && installed && ver == params.Version {
		return fmt.Sprintf("Package %s version %s already installed", params.PackageID, params.Version), nil
	}

	// Parse and validate the download URL
	u, err := url.Parse(pkg.DownloadURL)
	if err != nil {
		return "", fmt.Errorf("invalid download URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", errors.New("download URL must use HTTPS")
	}
	ext := strings.ToLower(filepath.Ext(u.Path))
	if ext != ".msi" && ext != ".exe" {
		return "", fmt.Errorf("unsupported installer type: %s (only .msi and .exe allowed)", ext)
	}

	// Create installers directory with 0700 permissions
	installersDir := filepath.Join(dataDir, "installers")
	if err := os.MkdirAll(installersDir, 0700); err != nil {
		return "", fmt.Errorf("create installer directory: %w", err)
	}

	// Generate a unique filename with the validated extension
	installerName := fmt.Sprintf("installer-%d%s", time.Now().UnixNano(), ext)
	installerPath := filepath.Join(installersDir, installerName)

	if err := downloadFile(ctx, pkg.DownloadURL, installerPath, pkg.DownloadHost, maxInstallerSize); err != nil {
		_ = os.Remove(installerPath)
		return "", fmt.Errorf("download installer: %w", err)
	}

	// Verify installer SHA-256
	hash, err := sha256File(installerPath)
	if err != nil {
		_ = os.Remove(installerPath)
		return "", fmt.Errorf("hash installer: %w", err)
	}
	if !strings.EqualFold(hash, pkg.InstallerSHA256) {
		_ = os.Remove(installerPath)
		return "", fmt.Errorf("installer SHA-256 mismatch: expected %s, got %s", pkg.InstallerSHA256, hash)
	}

	// Install the package based on file extension
	if err := installPackage(ctx, installerPath); err != nil {
		_ = os.Remove(installerPath)
		return "", fmt.Errorf("install package: %w", err)
	}

	// Clean up installer
	_ = os.Remove(installerPath)

	// Verify installation
	installed, ver, err = isPackageInstalled(params.PackageID)
	if err != nil {
		return fmt.Sprintf("Install command completed but verification failed: %v", err), nil
	}
	if !installed {
		return "", fmt.Errorf("install command succeeded but package not found")
	}
	if ver != params.Version {
		return fmt.Sprintf("Installed version mismatch: expected %s, got %s", params.Version, ver), nil
	}

	return fmt.Sprintf("Installed %s version %s from %s", params.PackageID, params.Version, pkg.DownloadHost), nil
}

// downloadFile downloads a file from the given URL to the destination path.
// Uses a secure HTTP client with timeout, redirect validation, and size limit.
func downloadFile(ctx context.Context, urlStr, destPath string, downloadHost string, maxSize int64) error {
	// Validate destination path: must be absolute, clean, and not contain directory traversal.
	if !filepath.IsAbs(destPath) {
		return errors.New("destination path must be absolute")
	}
	cleanPath := filepath.Clean(destPath)
	if cleanPath != destPath {
		return errors.New("destination path contains directory traversal")
	}
	// Reconstruct path from validated components to break taint chain.
	safeDestPath := filepath.Join(filepath.Dir(cleanPath), filepath.Base(cleanPath))
	// Create HTTP client with timeout and redirect policy
	client := &http.Client{
		Timeout: 30 * time.Minute, // generous timeout for large downloads
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			// Only allow HTTPS redirects to the pinned download host
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("redirect to non-https scheme: %s", req.URL.Scheme)
			}
			if !strings.EqualFold(req.URL.Host, downloadHost) {
				return fmt.Errorf("redirect to different host: %s (expected %s)", req.URL.Host, downloadHost)
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, "GET", urlStr, nil)
	if err != nil {
		return err
	}

	// #nosec G107 -- URL comes from verified manifest signed by release key.
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	// Verify final response URL matches pinned host and uses HTTPS
	if !strings.EqualFold(resp.Request.URL.Scheme, "https") {
		return errors.New("final response URL scheme is not https")
	}
	if !strings.EqualFold(resp.Request.URL.Host, downloadHost) {
		return fmt.Errorf("final response URL host %s does not match pinned host %s", resp.Request.URL.Host, downloadHost)
	}

	// #nosec G304 -- safeDestPath is reconstructed from validated components in a locked-down installer directory.
	f, err := os.Create(safeDestPath)
	if err != nil {
		return err
	}
	// Limit download size to prevent resource exhaustion
	limitedReader := io.LimitReader(resp.Body, maxSize)
	written, err := io.Copy(f, limitedReader)
	closeErr := f.Close()
	if err != nil {
		_ = os.Remove(safeDestPath)
		return err
	}
	if closeErr != nil {
		_ = os.Remove(safeDestPath)
		return closeErr
	}
	// Check if we hit the size limit (io.Copy returns the number of bytes copied)
	if written >= maxSize {
		_ = os.Remove(safeDestPath)
		return fmt.Errorf("download exceeds maximum size of %d bytes", maxSize)
	}
	return nil
}

// sha256File computes the SHA-256 hash of a file.
func sha256File(path string) (string, error) {
	// Validate path: must be absolute, clean, and not contain directory traversal.
	if !filepath.IsAbs(path) {
		return "", errors.New("path must be absolute")
	}
	cleanPath := filepath.Clean(path)
	if cleanPath != path {
		return "", errors.New("path contains directory traversal")
	}
	// Reconstruct path from validated components to break taint chain.
	safePath := filepath.Join(filepath.Dir(cleanPath), filepath.Base(cleanPath))
	// #nosec G304 -- safePath is reconstructed from validated absolute path, no user input.
	f, err := os.Open(safePath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// installPackage installs a package based on its file extension.
func installPackage(ctx context.Context, path string) error {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".msi":
		msiPath, err := agent.ResolveSystemBinary("msiexec")
		if err != nil {
			return fmt.Errorf("resolve msiexec path: %w", err)
		}
		// #nosec G204 -- msiexec path resolved via systemBinary, path is verified installer.
		cmd := exec.CommandContext(ctx, msiPath, "/i", path, "/quiet", "/norestart")
		return cmd.Run()
	case ".exe":
		// #nosec G204 -- path is verified installer, args are silent install flags.
		cmd := exec.CommandContext(ctx, path, "/quiet", "/norestart")
		return cmd.Run()
	default:
		return fmt.Errorf("unsupported installer type: %s", ext)
	}
}

// SoftwareUninstallParams matches the signed command params for software.uninstall.
// Supports both the identity-only path (source="msi"|"winget", no command line)
// and the legacy catalogue path (package_id, version, uninstall_string).
type SoftwareUninstallParams struct {
	Source          string `json:"source,omitempty"`
	MSIProductCode  string `json:"msi_product_code,omitempty"`
	PackageID       string `json:"package_id,omitempty"`
	DisplayName     string `json:"display_name,omitempty"`
	Publisher       string `json:"publisher,omitempty"`
	Version         string `json:"version"`
	UninstallString string `json:"uninstall_string,omitempty"`
}

type softwareUninstallDeps struct {
	readRegistry       func() []inventory.RawUninstallEntry
	readSecurityCenter func() ([]string, error)
	resolveMSIExec     func() (string, error)
	resolveWinget      func() (string, error)
	runCommand         func(ctx context.Context, binary string, args ...string) ([]byte, error)
}

func defaultSoftwareUninstallDeps() softwareUninstallDeps {
	return softwareUninstallDeps{
		readRegistry:       inventory.ReadWindowsUninstallEntries,
		readSecurityCenter: inventory.QuerySecurityCenterProducts,
		resolveMSIExec: func() (string, error) {
			return agent.ResolveSystemBinary("msiexec")
		},
		resolveWinget: agent.ResolveWingetPath,
		runCommand: func(ctx context.Context, binary string, args ...string) ([]byte, error) {
			// #nosec G204 -- binary is resolved via ResolveSystemBinary/ResolveWingetPath and args are fixed and validated.
			return exec.CommandContext(ctx, binary, args...).CombinedOutput()
		},
	}
}

// packageIDPattern validates package IDs and versions: alphanumeric, dot, underscore, hyphen only.
var packageIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// msiGUIDPattern matches an MSI product code GUID in the uninstall string.
var msiGUIDPattern = regexp.MustCompile(`\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}`)

// extractMSIGUID extracts the product code GUID from an msiexec uninstall string.
// Returns the GUID without braces, or empty string if not found.
func extractMSIGUID(uninstallString string) string {
	match := msiGUIDPattern.FindString(uninstallString)
	if match == "" {
		return ""
	}
	return strings.Trim(match, "{}")
}

// executeSoftwareUninstall uninstalls a package on Windows.
func executeSoftwareUninstall(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope) (string, error) {
	return executeSoftwareUninstallWithDeps(ctx, id, dataDir, env, defaultSoftwareUninstallDeps())
}

func executeSoftwareUninstallWithDeps(
	ctx context.Context,
	_ *state.Identity,
	_ string,
	env signedcmd.Envelope,
	deps softwareUninstallDeps,
) (string, error) {
	var params SoftwareUninstallParams
	if err := json.Unmarshal(env.Params, &params); err != nil {
		return "", fmt.Errorf("invalid software.uninstall params: %w", err)
	}

	if src := strings.ToLower(strings.TrimSpace(params.Source)); src != "" {
		return executeIdentitySoftwareUninstall(ctx, params, src, deps)
	}

	if params.PackageID == "" || params.Version == "" || params.UninstallString == "" {
		return "", errors.New("package_id, version, and uninstall_string are required")
	}
	if len(params.PackageID) > maxPackageID {
		return "", fmt.Errorf("package_id exceeds %d characters", maxPackageID)
	}
	if len(params.Version) > maxVersion {
		return "", fmt.Errorf("version exceeds %d characters", maxVersion)
	}
	if !packageIDPattern.MatchString(params.PackageID) {
		return "", errors.New("package_id contains invalid characters")
	}
	if !packageIDPattern.MatchString(params.Version) {
		return "", errors.New("version contains invalid characters")
	}
	if len(params.UninstallString) > 4096 {
		return "", errors.New("uninstall_string exceeds 4096 characters")
	}
	var wscProducts []string
	if deps.readSecurityCenter != nil {
		if prods, err := deps.readSecurityCenter(); err == nil {
			wscProducts = prods
		}
	}
	if denied, reason := softwarepolicy.CheckUninstallDenied(softwarepolicy.ProgramIdentity{
		PackageID: params.PackageID,
	}, wscProducts); denied {
		return "", fmt.Errorf("uninstall refused: %s", reason)
	}

	// Check if package is installed
	installed, _, err := isPackageInstalled(params.PackageID)
	if err != nil {
		return "", fmt.Errorf("check installed: %w", err)
	}
	if !installed {
		return fmt.Sprintf("Package %s not installed", params.PackageID), nil
	}

	// Use the uninstall string (could be winget command or MSI GUID)
	// For winget: winget uninstall --id <package_id> --version <version> --disable-interactivity
	// For MSI: msiexec /x {GUID} /quiet /norestart
	var output []byte
	var runErr error
	if strings.HasPrefix(params.UninstallString, "winget") {
		args := []string{
			"uninstall",
			"--id", params.PackageID,
			"--version", params.Version,
			"--disable-interactivity",
		}
		wingetExe, err := deps.resolveWinget()
		if err != nil {
			return "", fmt.Errorf("resolve winget path: %w", err)
		}
		output, runErr = deps.runCommand(ctx, wingetExe, args...)
	} else if guid := extractMSIGUID(params.UninstallString); guid != "" {
		msiPath, err := deps.resolveMSIExec()
		if err != nil {
			return "", fmt.Errorf("resolve msiexec path: %w", err)
		}
		output, runErr = deps.runCommand(ctx, msiPath, "/x", guid, "/quiet", "/norestart")
	} else {
		return "", errors.New("uninstall_string must be a winget command or contain a valid MSI product code GUID")
	}
	outputStr := strings.TrimSpace(string(output))

	if runErr != nil {
		return "", fmt.Errorf("uninstall failed: %v\n%s", runErr, outputStr)
	}

	// Verify uninstallation
	installed, _, err = isPackageInstalled(params.PackageID)
	if err != nil || installed {
		return "", fmt.Errorf("uninstall command succeeded but package still installed or verification failed: %v", err)
	}

	return fmt.Sprintf("Uninstalled %s version %s", params.PackageID, params.Version), nil
}

func executeIdentitySoftwareUninstall(
	ctx context.Context,
	params SoftwareUninstallParams,
	src string,
	deps softwareUninstallDeps,
) (string, error) {
	if strings.TrimSpace(params.UninstallString) != "" {
		return "", errors.New("identity-only software.uninstall must not include uninstall_string")
	}
	if src != softwarepolicy.SourceMSI && src != softwarepolicy.SourceWinget {
		return "", fmt.Errorf("unsupported uninstall source %q: must be msi or winget", src)
	}
	displayName := strings.TrimSpace(params.DisplayName)
	publisher := strings.TrimSpace(params.Publisher)
	version := strings.TrimSpace(params.Version)
	if displayName == "" || len(displayName) > 256 {
		return "", errors.New("display_name is required (max 256 characters)")
	}
	if len(publisher) > 256 {
		return "", errors.New("publisher exceeds 256 characters")
	}
	if len(version) > maxVersion {
		return "", fmt.Errorf("version exceeds %d characters", maxVersion)
	}

	normGUID := ""
	pkgID := strings.TrimSpace(params.PackageID)
	if src == softwarepolicy.SourceMSI {
		var ok bool
		normGUID, ok = softwarepolicy.NormalizeMSIGUID(params.MSIProductCode)
		if !ok {
			return "", errors.New("msi_product_code must be a valid braced MSI GUID")
		}
	} else {
		if !softwarepolicy.IsValidWingetID(pkgID) {
			return "", errors.New("package_id must be a valid winget package ID")
		}
	}

	var wscProducts []string
	if deps.readSecurityCenter != nil {
		if prods, err := deps.readSecurityCenter(); err == nil {
			wscProducts = prods
		}
	}
	if denied, reason := softwarepolicy.CheckUninstallDenied(softwarepolicy.ProgramIdentity{
		DisplayName: displayName,
		Publisher:   publisher,
		PackageID:   pkgID,
	}, wscProducts); denied {
		return "", fmt.Errorf("uninstall refused: %s", reason)
	}

	if deps.readRegistry == nil {
		return "", errors.New("registry reader is not configured")
	}
	matched, found := findLocalUninstallMatch(deps.readRegistry(), src, normGUID, pkgID, displayName, publisher)
	if !found {
		return "", errors.New("uninstall refused: program not found in local Uninstall registry with matching display name and publisher")
	}
	if denied, reason := softwarepolicy.CheckUninstallDenied(softwarepolicy.ProgramIdentity{
		DisplayName:     matched.Name,
		Publisher:       matched.Publisher,
		PackageID:       pkgID,
		RegistryKey:     matched.RegistryKey,
		SystemComponent: matched.SystemComponent,
	}, wscProducts); denied {
		return "", fmt.Errorf("uninstall refused: %s", reason)
	}

	var (
		output []byte
		err    error
		label  string
	)
	if src == softwarepolicy.SourceMSI {
		msiPath, resolveErr := deps.resolveMSIExec()
		if resolveErr != nil {
			return "", fmt.Errorf("resolve msiexec path: %w", resolveErr)
		}
		output, err = deps.runCommand(ctx, msiPath, "/x", normGUID, "/qn", "/norestart")
		label = normGUID
	} else {
		wingetExe, resolveErr := deps.resolveWinget()
		if resolveErr != nil {
			return "", fmt.Errorf("resolve winget path: %w", resolveErr)
		}
		output, err = deps.runCommand(ctx, wingetExe, "uninstall", "--id", pkgID, "--exact", "--silent", "--disable-interactivity")
		label = pkgID
	}
	if err != nil && src == softwarepolicy.SourceMSI && strings.Contains(err.Error(), "exit status 1605") {
		// msiexec 1605: the product is not installed any more. The goal of the
		// command is met, so report success and let the next inventory scan
		// drop the stale entry.
		return fmt.Sprintf("%s was already uninstalled (%s)", displayName, label), nil
	}
	if err != nil {
		outputStr := strings.TrimSpace(string(output))
		if outputStr != "" {
			return "", fmt.Errorf("uninstall failed: %v\n%s", err, outputStr)
		}
		return "", fmt.Errorf("uninstall failed: %w", err)
	}
	return fmt.Sprintf("Uninstalled %s (%s)", displayName, label), nil
}

func findLocalUninstallMatch(
	entries []inventory.RawUninstallEntry,
	source, normGUID, pkgID, displayName, publisher string,
) (inventory.SoftwareItem, bool) {
	lowerPkg := strings.ToLower(pkgID)
	for _, raw := range entries {
		item, ok := inventory.ParseWindowsUninstallEntry(raw)
		if !ok {
			continue
		}
		if !strings.EqualFold(item.Name, displayName) {
			continue
		}
		if !strings.EqualFold(item.Publisher, publisher) {
			continue
		}
		if source == softwarepolicy.SourceMSI {
			if item.InstallSource != softwarepolicy.SourceMSI {
				continue
			}
			if !strings.EqualFold(item.MSIProductCode, normGUID) {
				continue
			}
			return item, true
		}
		// winget source: verify subkey or uninstall command references the exact package ID.
		if strings.EqualFold(strings.TrimSpace(raw.SubKey), pkgID) ||
			strings.Contains(strings.ToLower(raw.UninstallString), lowerPkg) ||
			strings.Contains(strings.ToLower(raw.QuietUninstallString), lowerPkg) {
			return item, true
		}
	}
	return inventory.SoftwareItem{}, false
}

// SoftwareUpgradeParams matches the signed command params for software.upgrade.
// NOTE: This action is rejected in this release. Software upgrades require the same
// signed manifest verification as installs (see software.install). Re-enable when
// the server provides signed software manifests for upgrades.
type SoftwareUpgradeParams struct {
	PackageID       string `json:"package_id"`
	Source          string `json:"source"`
	TargetVersion   string `json:"target_version"`
	InstallerSHA256 string `json:"installer_sha256"`
}

// executeSoftwareUpgrade is not implemented in this release.
// Software upgrades must use a signed manifest like software.install to verify
// supply-chain integrity. Reject the action until the server provides signed upgrade manifests.
func executeSoftwareUpgrade(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope) (string, error) {
	return "", errors.New("software.upgrade is not supported in this release; use software.install with a signed manifest for version changes")
}

// isPackageInstalled checks if a winget package is installed and returns its version.
// Uses winget list --format json for reliable parsing, falls back to PowerShell Get-Package.
func isPackageInstalled(packageID string) (bool, string, error) {
	// Validate packageID against strict allowlist
	if !packageIDPattern.MatchString(packageID) {
		return false, "", errors.New("package_id contains invalid characters")
	}

	// Try winget with JSON output first (winget v1.6+)
	args := []string{"list", "--id", packageID, "--disable-interactivity", "--format", "json"}
	wingetExe, err := agent.ResolveWingetPath()
	if err != nil {
		return false, "", fmt.Errorf("resolve winget path: %w", err)
	}
	// #nosec G204 -- winget path resolved via ResolveWingetPath, args are validated packageID.
	cmd := exec.Command(wingetExe, args...)
	output, err := cmd.CombinedOutput()
	outputStr := strings.TrimSpace(string(output))

	if err == nil && outputStr != "" {
		// Parse JSON output
		var results []struct {
			ID      string `json:"Id"`
			Name    string `json:"Name"`
			Version string `json:"Version"`
			Source  string `json:"Source"`
		}
		if jsonErr := json.Unmarshal([]byte(outputStr), &results); jsonErr == nil {
			for _, r := range results {
				if r.ID == packageID {
					return true, r.Version, nil
				}
			}
			return false, "", nil
		}
		// If JSON parsing fails, fall through to PowerShell
	}

	// Fallback: use PowerShell Get-Package for structured output
	// Use single quotes around the name and escape single quotes inside
	escapedName := escapePowerShellString(packageID)
	psScript := fmt.Sprintf(`Get-Package -Name '%s' -ErrorAction SilentlyContinue | Select-Object -First 1 -Property Name, Version | ConvertTo-Json`, escapedName)
	psPath, err := agent.ResolveSystemBinary("powershell")
	if err != nil {
		return false, "", fmt.Errorf("resolve powershell path: %w", err)
	}
	// #nosec G204 -- powershell path resolved via systemBinary, psScript uses escaped packageID.
	cmd = exec.Command(psPath, "-NoProfile", "-Command", psScript)
	output, err = cmd.CombinedOutput()
	outputStr = strings.TrimSpace(string(output))

	if err == nil && outputStr != "" && outputStr != "null" {
		var pkg struct {
			Name    string `json:"Name"`
			Version string `json:"Version"`
		}
		if jsonErr := json.Unmarshal([]byte(outputStr), &pkg); jsonErr == nil && pkg.Name != "" {
			return true, pkg.Version, nil
		}
	}

	// Last resort: try winget without JSON (legacy format)
	args = []string{"list", "--id", packageID, "--disable-interactivity"}
	wingetExe, err = agent.ResolveWingetPath()
	if err != nil {
		return false, "", fmt.Errorf("resolve winget path: %w", err)
	}
	// #nosec G204 -- winget path resolved via ResolveWingetPath, args are validated packageID.
	cmd = exec.Command(wingetExe, args...)
	output, err = cmd.CombinedOutput()
	outputStr = strings.TrimSpace(string(output))

	if err != nil {
		return false, "", nil
	}

	lines := strings.Split(outputStr, "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[1] == packageID {
			return true, fields[2], nil
		}
	}
	return false, "", nil
}

// validateQuarantinePath ensures the path is within allowed scan locations.
// This prevents path traversal attacks where an attacker could quarantine
// arbitrary system files by providing paths like C:\Windows\System32\drivers\etc\hosts.
// Returns the resolved canonical path on success.
func validateQuarantinePath(path string) (string, error) {
	return guard.ResolveAndValidatePath(path)
}

// ScriptRunParams matches the signed command params for script.run.
type ScriptRunParams struct {
	ScriptID      string         `json:"script_id"`
	Version       int            `json:"version"`
	Params        map[string]any `json:"params"`
	Content       string         `json:"content"`
	ContentSHA256 string         `json:"content_sha256"`
	ScriptType    string         `json:"script_type"`
}

// executeScriptRun executes a script from the script library.
// The script content is provided in the signed command and verified via SHA256.
func executeScriptRun(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope) (string, error) {
	var params ScriptRunParams
	if err := json.Unmarshal(env.Params, &params); err != nil {
		return "", fmt.Errorf("invalid script.run params: %w", err)
	}

	if params.ScriptID == "" {
		return "", errors.New("script_id is required")
	}
	if params.Version < 1 {
		return "", errors.New("version must be >= 1")
	}
	if params.Content == "" {
		return "", errors.New("script content is required")
	}
	if params.ContentSHA256 == "" {
		return "", errors.New("content_sha256 is required")
	}
	if len(params.ContentSHA256) != 64 {
		return "", errors.New("content_sha256 must be 64 hex characters")
	}
	if params.ScriptType != "powershell" && params.ScriptType != "bash" && params.ScriptType != "cmd" {
		return "", errors.New("script_type must be powershell, bash, or cmd")
	}

	// Verify content hash matches
	hash := sha256.Sum256([]byte(params.Content))
	expectedHash := hex.EncodeToString(hash[:])
	if !strings.EqualFold(params.ContentSHA256, expectedHash) {
		return "", errors.New("script content hash mismatch")
	}

	// Derive execution timeout from command expiry (max 5 minutes)
	execCtx := ctx
	if expiresAt, err := time.Parse(time.RFC3339, env.ExpiresAt); err == nil {
		timeout := time.Until(expiresAt)
		if timeout > 5*time.Minute {
			timeout = 5 * time.Minute
		}
		if timeout > 0 {
			var cancel context.CancelFunc
			execCtx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
	}

	if params.ScriptType == "powershell" {
		return executePowerShellScript(execCtx, dataDir, params.Content)
	} else if params.ScriptType == "cmd" {
		return executeCmdScript(execCtx, dataDir, params.Content)
	} else if params.ScriptType == "bash" {
		return executeBashScript(execCtx, dataDir, params.Content)
	}
	return "", fmt.Errorf("unsupported script type: %s", params.ScriptType)
}

const (
	maxScriptOutputStdout = 100 * 1024 // 100 KB
	maxScriptOutputStderr = 100 * 1024 // 100 KB
)

// executePowerShellScript executes a PowerShell script and returns the output.
// The script comes from a signed command verified by the agent.
// Output is limited to prevent memory exhaustion.
// Uses a temporary file with -File for reliable multi-line script execution.
func executePowerShellScript(ctx context.Context, dataDir, script string) (string, error) {
	// Create scripts directory with 0700 permissions
	scriptsDir := filepath.Join(dataDir, "scripts")
	if err := os.MkdirAll(scriptsDir, 0700); err != nil {
		return "", fmt.Errorf("create scripts directory: %w", err)
	}

	// Generate a safe filename using crypto random to avoid taint from os.CreateTemp.
	randBytes := make([]byte, 16)
	if _, err := rand.Read(randBytes); err != nil {
		return "", fmt.Errorf("generate random filename: %w", err)
	}
	scriptName := fmt.Sprintf("ruru-script-%x.ps1", randBytes)
	scriptPath := filepath.Join(scriptsDir, scriptName)

	// Write script to the generated path.
	// #nosec G304 -- scriptPath is generated with crypto/rand in a locked-down directory, no user input.
	tmpFile, err := os.OpenFile(scriptPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return "", fmt.Errorf("create script file: %w", err)
	}
	defer os.Remove(scriptPath)

	if _, err := tmpFile.WriteString(script); err != nil {
		_ = tmpFile.Close()
		return "", fmt.Errorf("write script: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return "", fmt.Errorf("close temp file: %w", err)
	}

	// Use absolute path to system PowerShell
	psPath, err := agent.ResolveSystemBinary("powershell")
	if err != nil {
		return "", fmt.Errorf("resolve powershell path: %w", err)
	}
	// #nosec G204,G702 -- scriptPath is generated with crypto/rand in a locked-down directory, psPath is absolute system binary, script content from signed command.
	cmd := exec.CommandContext(ctx, psPath, "-NoProfile", "-NonInteractive", "-File", scriptPath)
	return runCommandWithOutputLimit(ctx, cmd)
}

// executeCmdScript executes a CMD script and returns the output.
// The script comes from a signed command verified by the agent.
// Output is limited to prevent memory exhaustion.
// Uses a temporary file for reliable multi-line script execution.
func executeCmdScript(ctx context.Context, dataDir, script string) (string, error) {
	// Create scripts directory with 0700 permissions
	scriptsDir := filepath.Join(dataDir, "scripts")
	if err := os.MkdirAll(scriptsDir, 0700); err != nil {
		return "", fmt.Errorf("create scripts directory: %w", err)
	}

	// Generate a safe filename using crypto random to avoid taint from os.CreateTemp.
	randBytes := make([]byte, 16)
	if _, err := rand.Read(randBytes); err != nil {
		return "", fmt.Errorf("generate random filename: %w", err)
	}
	scriptName := fmt.Sprintf("ruru-script-%x.bat", randBytes)
	scriptPath := filepath.Join(scriptsDir, scriptName)

	// Write script to the generated path.
	// #nosec G304 -- scriptPath is generated with crypto/rand in a locked-down directory, no user input.
	tmpFile, err := os.OpenFile(scriptPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return "", fmt.Errorf("create script file: %w", err)
	}
	defer os.Remove(scriptPath)

	if _, err := tmpFile.WriteString(script); err != nil {
		_ = tmpFile.Close()
		return "", fmt.Errorf("write script: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return "", fmt.Errorf("close temp file: %w", err)
	}

	// Use absolute path to system cmd.exe
	cmdPath, err := agent.ResolveSystemBinary("cmd")
	if err != nil {
		return "", fmt.Errorf("resolve cmd path: %w", err)
	}
	// #nosec G204,G702 -- scriptPath is generated with crypto/rand in a locked-down directory, cmdPath is absolute system binary, script content from signed command.
	cmd := exec.CommandContext(ctx, cmdPath, "/c", scriptPath)
	return runCommandWithOutputLimit(ctx, cmd)
}

// executeBashScript executes a Bash script and returns the output.
// The script comes from a signed command verified by the agent.
// Output is limited to prevent memory exhaustion.
func executeBashScript(ctx context.Context, dataDir, script string) (string, error) {
	// Create scripts directory with 0700 permissions
	scriptsDir := filepath.Join(dataDir, "scripts")
	if err := os.MkdirAll(scriptsDir, 0700); err != nil {
		return "", fmt.Errorf("create scripts directory: %w", err)
	}

	// Generate a safe filename using crypto random to avoid taint from os.CreateTemp.
	randBytes := make([]byte, 16)
	if _, err := rand.Read(randBytes); err != nil {
		return "", fmt.Errorf("generate random filename: %w", err)
	}
	scriptName := fmt.Sprintf("ruru-script-%x.sh", randBytes)
	scriptPath := filepath.Join(scriptsDir, scriptName)

	// Write script to the generated path.
	// #nosec G304 -- scriptPath is generated with crypto/rand in a locked-down directory, no user input.
	tmpFile, err := os.OpenFile(scriptPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return "", fmt.Errorf("create script file: %w", err)
	}
	defer os.Remove(scriptPath)

	if _, err := tmpFile.WriteString(script); err != nil {
		_ = tmpFile.Close()
		return "", fmt.Errorf("write script: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return "", fmt.Errorf("close temp file: %w", err)
	}

	// Make executable (script must be executable to run)
	// #nosec G302 -- temporary script file created by us, needs execute permission to run via bash.
	if err := os.Chmod(scriptPath, 0700); err != nil {
		return "", fmt.Errorf("chmod: %w", err)
	}

	// Use absolute path to system bash
	bashPath := "/bin/bash"
	// #nosec G204,G702 -- scriptPath is generated with crypto/rand in a locked-down directory, bashPath is absolute system binary, script content from signed command.
	cmd := exec.CommandContext(ctx, bashPath, scriptPath)
	return runCommandWithOutputLimit(ctx, cmd)
}

// runCommandWithOutputLimit executes a command with stdout/stderr size limits.
// Reads stdout and stderr concurrently to avoid deadlocks when pipes fill up.
// Drains excess bytes to io.Discard after reaching the limit.
func runCommandWithOutputLimit(ctx context.Context, cmd *exec.Cmd) (string, error) {
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return "", fmt.Errorf("stdout pipe: %w", err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return "", fmt.Errorf("stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start command: %w", err)
	}

	// Read stdout and stderr concurrently with limits
	var stdoutBuf, stderrBuf []byte
	var stdoutErr, stderrErr error
	stdoutDone := make(chan struct{})
	stderrDone := make(chan struct{})

	go func() {
		defer close(stdoutDone)
		limited := io.LimitReader(stdoutPipe, maxScriptOutputStdout)
		stdoutBuf, stdoutErr = io.ReadAll(limited)
		// Drain any remaining bytes to avoid deadlock
		if _, err := io.Copy(io.Discard, stdoutPipe); err != nil {
			if stdoutErr == nil {
				stdoutErr = fmt.Errorf("drain stdout: %w", err)
			}
		}
	}()

	go func() {
		defer close(stderrDone)
		limited := io.LimitReader(stderrPipe, maxScriptOutputStderr)
		stderrBuf, stderrErr = io.ReadAll(limited)
		// Drain any remaining bytes to avoid deadlock
		if _, err := io.Copy(io.Discard, stderrPipe); err != nil {
			if stderrErr == nil {
				stderrErr = fmt.Errorf("drain stderr: %w", err)
			}
		}
	}()

	// Wait for both readers to finish
	<-stdoutDone
	<-stderrDone

	if err := cmd.Wait(); err != nil {
		outputStr := strings.TrimSpace(string(stdoutBuf))
		errStr := strings.TrimSpace(string(stderrBuf))
		combined := outputStr
		if errStr != "" {
			if combined != "" {
				combined += "\n"
			}
			combined += errStr
		}
		return "", fmt.Errorf("command failed: %v\n%s", err, combined)
	}

	if stdoutErr != nil {
		return "", fmt.Errorf("read stdout: %w", stdoutErr)
	}
	if stderrErr != nil {
		return "", fmt.Errorf("read stderr: %w", stderrErr)
	}

	outputStr := strings.TrimSpace(string(stdoutBuf))
	errStr := strings.TrimSpace(string(stderrBuf))
	if errStr != "" {
		if outputStr != "" {
			outputStr += "\n"
		}
		outputStr += errStr
	}
	return outputStr, nil
}

// ShadowCopyRestoreParams matches the signed command params for shadow_copy.restore.
type ShadowCopyRestoreParams struct {
	ShadowCopyID string                 `json:"shadow_copy_id"`
	ProcessGUID  string                 `json:"process_guid"`
	ProcessName  string                 `json:"process_name"`
	Files        []shadow.FileToRestore `json:"files"`
	ApprovedAt   string                 `json:"approved_at"` // RFC3339 timestamp, proves step-up approval
}

const (
	maxShadowCopyIDLen = 256
	maxProcessGUIDLen  = 128
	maxProcessNameLen  = 256
	maxFilePathLen     = 4096
	maxFilesPerRestore = 1000
)

// vssGUIDPattern matches a VSS shadow copy GUID in the format {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}
var vssGUIDPattern = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)

// executeShadowCopyRestore restores files from a shadow copy on a best effort basis.
func executeShadowCopyRestore(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope) (string, error) {
	var params ShadowCopyRestoreParams
	if err := json.Unmarshal(env.Params, &params); err != nil {
		return "", fmt.Errorf("invalid shadow_copy.restore params: %w", err)
	}

	if params.ShadowCopyID == "" {
		return "", errors.New("shadow_copy_id is required")
	}
	if len(params.ShadowCopyID) > maxShadowCopyIDLen {
		return "", errors.New("shadow_copy_id too long")
	}
	if !vssGUIDPattern.MatchString(params.ShadowCopyID) {
		return "", errors.New("shadow_copy_id must be a valid VSS GUID")
	}
	if params.ProcessGUID == "" {
		return "", errors.New("process_guid is required")
	}
	if len(params.ProcessGUID) > maxProcessGUIDLen {
		return "", errors.New("process_guid too long")
	}
	if params.ProcessName == "" {
		return "", errors.New("process_name is required")
	}
	if len(params.ProcessName) > maxProcessNameLen {
		return "", errors.New("process_name too long")
	}
	if len(params.Files) == 0 {
		return "", errors.New("at least one file to restore is required")
	}
	if len(params.Files) > maxFilesPerRestore {
		return "", errors.New("too many files")
	}
	for _, f := range params.Files {
		if len(f.Path) > maxFilePathLen {
			return "", errors.New("file path too long")
		}
		// Validate each file path and its parent directory against allowed roots
		// to prevent path traversal, junction/symlink attacks, and overwriting arbitrary OS files.
		if _, err := guard.ResolveAndValidatePath(f.Path); err != nil {
			return "", fmt.Errorf("invalid file path %q: %w", f.Path, err)
		}
		parentDir := filepath.Dir(f.Path)
		if parentDir != "." && parentDir != "" {
			if _, err := guard.ResolveAndValidatePath(parentDir); err != nil {
				return "", fmt.Errorf("invalid parent directory %q: %w", parentDir, err)
			}
		}
	}

	// Verify step-up approval was completed.
	// The server must only create the signed command for shadow_copy.restore
	// after the ransomware restore request has been approved (which requires
	// WebAuthn step-up). The approved_at field in the signed command params
	// carries the approval timestamp as proof. The agent validates this field
	// is present and a valid RFC3339 timestamp.
	if params.ApprovedAt == "" {
		return "", errors.New("missing approved_at: step-up approval required")
	}
	if _, err := time.Parse(time.RFC3339, params.ApprovedAt); err != nil {
		return "", errors.New("approved_at must be a valid RFC3339 timestamp")
	}

	// Get the shadow copy path from VSS
	vssBackend := shadow.NewVSSBackend()
	shadowCopyPath, err := vssBackend.GetShadowCopyPath(params.ShadowCopyID)
	if err != nil {
		return "", fmt.Errorf("get shadow copy path: %w", err)
	}

	// Create restore request
	request := &shadow.RansomwareRestoreRequest{
		ID:             env.CommandID,
		TenantID:       id.TenantID,
		DeviceID:       id.DeviceID,
		ShadowCopyID:   params.ShadowCopyID,
		ProcessGUID:    params.ProcessGUID,
		ProcessName:    params.ProcessName,
		FilesToRestore: params.Files,
	}

	// Execute restore (no destRoot = restore to original paths)
	mgr := shadow.NewManager(vssBackend)
	results, err := mgr.RestoreFiles(ctx, request, shadowCopyPath, "")
	if err != nil {
		return "", fmt.Errorf("restore failed: %w", err)
	}

	// Build summary
	restored := 0
	failed := 0
	notInShadow := 0
	for _, r := range results {
		switch r.Status {
		case shadow.FileRestoreStatusRestored:
			restored++
		case shadow.FileRestoreStatusFailed:
			failed++
		case shadow.FileRestoreStatusNotInShadow:
			notInShadow++
		}
	}

	detail := fmt.Sprintf("Shadow copy restore: %d restored, %d failed, %d not in shadow copy", restored, failed, notInShadow)
	if failed > 0 {
		return detail, fmt.Errorf("%d files failed to restore", failed)
	}
	return detail, nil
}

// DiagBundleParams matches the signed command params for diag.bundle.
type DiagBundleParams struct {
	Upload bool `json:"upload,omitempty"`
}

// executeDiagBundle collects a diagnostic bundle and optionally uploads it to the server.
func executeDiagBundle(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope, client commandClient) (string, error) {
	var params DiagBundleParams
	if err := json.Unmarshal(env.Params, &params); err != nil {
		return "", fmt.Errorf("invalid diag.bundle params: %w", err)
	}

	diag, err := collectDiagnostics(dataDir)
	if err != nil {
		return "", fmt.Errorf("collect diagnostics: %w", err)
	}

	// Create zip in memory
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	jsonData, err := json.MarshalIndent(diag, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal diag: %w", err)
	}
	redactedJSON, _ := res.RedactCommandLine(string(jsonData))
	if err := addZipEntry(zw, "diag.json", []byte(redactedJSON)); err != nil {
		return "", fmt.Errorf("add diag.json: %w", err)
	}

	buildInfo := getBuildInfo()
	buildJSON, _ := json.MarshalIndent(buildInfo, "", "  ")
	if err := addZipEntry(zw, "build.json", buildJSON); err != nil {
		return "", fmt.Errorf("add build.json: %w", err)
	}

	if err := zw.Close(); err != nil {
		return "", fmt.Errorf("close zip: %w", err)
	}

	zipData := buf.Bytes()

	if params.Upload && client != nil {
		// Upload to server for this device using the commandClient interface
		if err := client.UploadDiagBundle(ctx, id.DeviceID, zipData); err != nil {
			return fmt.Sprintf("Diagnostic bundle created (%d bytes), upload failed: %v", len(zipData), err), nil
		}
		return fmt.Sprintf("Diagnostic bundle created and uploaded (%d bytes)", len(zipData)), nil
	}

	// Write to local file in dataDir
	ts := time.Now().UTC().Format("20060102-150405")
	outPath := filepath.Join(dataDir, fmt.Sprintf("ruru-diag-%s.zip", ts))
	if err := os.WriteFile(outPath, zipData, 0600); err != nil {
		return "", fmt.Errorf("write local bundle: %w", err)
	}
	return fmt.Sprintf("Diagnostic bundle written to %s (%d bytes)", outPath, len(zipData)), nil
}

// executeRemoteSessionStart parses a verified remote.session.start command and
// hands it to the agent's remote desktop manager. Signature, expiry, and replay
// checks have already been enforced by signedcmd.Verify before this runs.
func executeRemoteSessionStart(env signedcmd.Envelope, launcher func(signedcmd.RemoteSessionStartParams) error) (string, error) {
	if launcher == nil {
		return "", errors.New("remote desktop session launcher is not configured")
	}
	var params signedcmd.RemoteSessionStartParams
	if err := json.Unmarshal(env.Params, &params); err != nil {
		return "", fmt.Errorf("invalid remote.session.start params: %w", err)
	}
	if err := launcher(params); err != nil {
		return "", err
	}
	return "Remote desktop session started", nil
}

// isFeatureEnabledForAction checks if the feature flag required for the given action is enabled.
func isFeatureEnabledForAction(action string, flags report.FeatureFlags) bool {
	switch action {
	case signedcmd.ActionSoftwareInstall, signedcmd.ActionSoftwareUninstall, signedcmd.ActionSoftwareUpgrade:
		return flags.SoftwareInstall
	case signedcmd.ActionShadowCopyRestore:
		return flags.RansomwareRestore
	case signedcmd.ActionPolicyApply:
		// policy.apply is allowed by default. The agent will gate application control
		// settings inside applyPolicy based on the application_control flag.
		return true
	case signedcmd.ActionScriptRun:
		// These can be used for software install or other preview features
		// Allow them but the server enforces feature flags
		return true
	default:
		// Actions not tied to a feature flag are always allowed
		return true
	}
}
