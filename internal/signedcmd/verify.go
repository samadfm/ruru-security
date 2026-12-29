// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/softwarepolicy"
)

// DeviceContext describes the local endpoint verifying a signed command.
type DeviceContext struct {
	DeviceID        string
	ClientID        string
	IsServerRole    bool
	IsCriticalInfra bool
	// ScriptApproved is true only when the exact script hash carries a second
	// admin approval. Until approval exists every script counts as ad hoc.
	ScriptApproved bool
}

// TamperAlert is emitted whenever a command fails cryptographic, scope, replay,
// clock, or policy verification on the agent (B-017 section 2).
type TamperAlert struct {
	CommandID string
	Action    string
	Stage     string
	Reason    string
}

// VerifiedCommand is returned only after every ordered check succeeds.
type VerifiedCommand struct {
	Envelope      Envelope
	SignerAdminID []string
	ExpiresAt     time.Time
}

// DefenderQuarantineParams specifies the threat to quarantine.
type DefenderQuarantineParams struct {
	ThreatName   string `json:"threat_name"`
	ResourcePath string `json:"resource_path"`
	SHA256       string `json:"sha256"`
}

const (
	maxThreatName   = 256
	maxResourcePath = 4096
)

// Validate implements parameter validation for defender.quarantine.
func (p *DefenderQuarantineParams) Validate() error {
	if strings.TrimSpace(p.ThreatName) == "" {
		return errors.New("threat_name is required")
	}
	if len(p.ThreatName) > maxThreatName {
		return fmt.Errorf("threat_name exceeds %d characters", maxThreatName)
	}
	if strings.TrimSpace(p.ResourcePath) == "" {
		return errors.New("resource_path is required")
	}
	if len(p.ResourcePath) > maxResourcePath {
		return fmt.Errorf("resource_path exceeds %d characters", maxResourcePath)
	}
	if len(p.SHA256) != 64 {
		return errors.New("sha256 must be 64 hex characters")
	}
	for _, c := range p.SHA256 {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return errors.New("sha256 must be lowercase hex")
		}
	}
	return nil
}

// SoftwareInstallParams specifies the winget package to install.
type SoftwareInstallParams struct {
	PackageID       string `json:"package_id"`       // e.g., "Microsoft.VSCode"
	Source          string `json:"source"`           // "winget" or "msstore"
	Version         string `json:"version"`          // pinned version
	InstallerSHA256 string `json:"installer_sha256"` // SHA-256 of the installer
}

const (
	maxPackageID       = 256
	maxVersion         = 128
	maxUninstallString = 4096
)

// Validate implements parameter validation for software.install.
func (p *SoftwareInstallParams) Validate() error {
	if strings.TrimSpace(p.PackageID) == "" {
		return errors.New("package_id is required")
	}
	if len(p.PackageID) > maxPackageID {
		return fmt.Errorf("package_id exceeds %d characters", maxPackageID)
	}
	if strings.TrimSpace(p.Source) == "" {
		return errors.New("source is required")
	}
	if p.Source != "winget" && p.Source != "msstore" {
		return errors.New("source must be winget or msstore")
	}
	if strings.TrimSpace(p.Version) == "" {
		return errors.New("version is required")
	}
	if len(p.Version) > maxVersion {
		return fmt.Errorf("version exceeds %d characters", maxVersion)
	}
	if len(p.InstallerSHA256) != 64 {
		return errors.New("installer_sha256 must be 64 hex characters")
	}
	for _, c := range p.InstallerSHA256 {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return errors.New("installer_sha256 must be lowercase hex")
		}
	}
	return nil
}

// SoftwareUninstallParams specifies the installed software to uninstall.
// Supports both the identity-only format (source="msi"|"winget", no command line)
// and the legacy catalogue format (package_id, version, uninstall_string).
type SoftwareUninstallParams struct {
	Source          string `json:"source,omitempty"`           // "msi" or "winget"
	MSIProductCode  string `json:"msi_product_code,omitempty"` // strict braced GUID for source="msi"
	PackageID       string `json:"package_id,omitempty"`       // winget package ID
	DisplayName     string `json:"display_name,omitempty"`     // exact display name
	Publisher       string `json:"publisher,omitempty"`        // exact publisher
	Version         string `json:"version"`                    // installed version
	UninstallString string `json:"uninstall_string,omitempty"` // legacy catalogue path only
}

// Validate implements parameter validation for software.uninstall.
func (p *SoftwareUninstallParams) Validate() error {
	if src := strings.TrimSpace(p.Source); src != "" {
		if strings.TrimSpace(p.UninstallString) != "" {
			return errors.New("uninstall_string must not be set when source is specified")
		}
		if strings.TrimSpace(p.DisplayName) == "" || len(p.DisplayName) > 256 {
			return errors.New("display_name is required (max 256 characters)")
		}
		if len(p.Publisher) > 256 {
			return errors.New("publisher exceeds 256 characters")
		}
		if len(p.Version) > maxVersion {
			return fmt.Errorf("version exceeds %d characters", maxVersion)
		}
		switch src {
		case softwarepolicy.SourceMSI:
			if !softwarepolicy.IsValidMSIGUID(strings.TrimSpace(p.MSIProductCode)) {
				return errors.New("msi_product_code must be a valid braced MSI GUID")
			}
		case softwarepolicy.SourceWinget:
			if !softwarepolicy.IsValidWingetID(strings.TrimSpace(p.PackageID)) {
				return errors.New("package_id must be a valid winget package ID")
			}
		default:
			return errors.New("source must be msi or winget")
		}
		return nil
	}
	if strings.TrimSpace(p.PackageID) == "" {
		return errors.New("package_id is required")
	}
	if len(p.PackageID) > maxPackageID {
		return fmt.Errorf("package_id exceeds %d characters", maxPackageID)
	}
	if strings.TrimSpace(p.Version) == "" {
		return errors.New("version is required")
	}
	if len(p.Version) > maxVersion {
		return fmt.Errorf("version exceeds %d characters", maxVersion)
	}
	if strings.TrimSpace(p.UninstallString) == "" {
		return errors.New("uninstall_string is required")
	}
	if len(p.UninstallString) > maxUninstallString {
		return fmt.Errorf("uninstall_string exceeds %d characters", maxUninstallString)
	}
	return nil
}

// ScriptRunParams specifies the script library entry to run.
type ScriptRunParams struct {
	ScriptID string         `json:"script_id"` // UUID of script_library entry
	Version  int            `json:"version"`   // script_versions.version
	Params   map[string]any `json:"params"`    // JSON object for script parameters
}

const (
	maxScriptIDLen      = 36       // UUID
	maxScriptParamBytes = 64 << 10 // 64 KiB for params JSON
)

// Validate implements parameter validation for script.run.
func (p *ScriptRunParams) Validate() error {
	if strings.TrimSpace(p.ScriptID) == "" {
		return errors.New("script_id is required")
	}
	if len(p.ScriptID) > maxScriptIDLen {
		return fmt.Errorf("script_id exceeds %d characters", maxScriptIDLen)
	}
	if p.Version < 1 {
		return errors.New("version must be >= 1")
	}
	if p.Params == nil {
		p.Params = map[string]any{}
	}
	// Validate params JSON size
	paramsJSON, err := json.Marshal(p.Params)
	if err != nil {
		return fmt.Errorf("params must be valid JSON: %w", err)
	}
	if len(paramsJSON) > maxScriptParamBytes {
		return fmt.Errorf("params exceeds %d KiB", maxScriptParamBytes/1024)
	}
	return nil
}

// ProcessKillDenylist lists protected OS and security processes that no
// signature count can override (B-017 R2.6).
var ProcessKillDenylist = map[string]bool{
	"system":                     true,
	"smss.exe":                   true,
	"csrss.exe":                  true,
	"wininit.exe":                true,
	"services.exe":               true,
	"lsass.exe":                  true,
	"winlogon.exe":               true,
	"msmpeng.exe":                true,
	"nissrv.exe":                 true,
	"mpdefendercorerservice.exe": true,
	"mpdefendercoreService.exe":  true,
	"mpdefendercoreservice.exe":  true,
	"ruru-agent.exe":             true,
	"ruru-agent-updater.exe":     true,
	"ruru-tray.exe":              true,
	"ruru-server.exe":            true,
	"svchost.exe":                true,
	"lsaiso.exe":                 true,
	"dwm.exe":                    true,
	"sihost.exe":                 true,
	"fontdrvhost.exe":            true,
	"securityhealthservice.exe":  true,
	"mssense.exe":                true,
	"ctfmon.exe":                 true,
	"explorer.exe":               true,
	"lsm.exe":                    true,
	"spoolsv.exe":                true,
}

// ServiceRestartDenylist holds lower case service names that a signed command may never restart (B-017 R2.6).
var ServiceRestartDenylist = map[string]bool{
	"ruruagent": true, "ruruagentupdater": true, "windefend": true, "wdnissvc": true, "mdcoresvc": true,
	"mpssvc": true, "bfe": true, "rpcss": true, "dcomlaunch": true, "lsm": true, "samss": true,
	"eventlog": true, "sense": true, "wscsvc": true, "securityhealthservice": true, "termservice": true,
}

// RequiredSignatures computes the minimum number of distinct admin signatures
// required by B-017 section 4 and R2.6.
func RequiredSignatures(env Envelope, dev DeviceContext) int {
	if len(env.Targets) > 5 {
		return 2
	}
	switch env.Action {
	case ActionScriptRun, ActionQuarantineRestore, ActionSoftwareInstall, ActionSoftwareUninstall, ActionSoftwareUpgrade:
		return 2
	case ActionNetIsolate, ActionProcessKill:
		if dev.IsServerRole || dev.IsCriticalInfra {
			return 2
		}
	}
	return 1
}

// SingleAdminDelay is the signed safety window for risky commands in a tenant
// that has only 1 admin. The window sits inside the envelope (not_before), so a
// compromised server cannot shorten it, and it gives the owner time to cancel.
const SingleAdminDelay = 15 * time.Minute

// riskyAction reports the actions that run code or change software on devices.
func riskyAction(action string) bool {
	switch action {
	case ActionScriptRun, ActionQuarantineRestore, ActionSoftwareInstall, ActionSoftwareUninstall, ActionSoftwareUpgrade,
		ActionShadowCopyRestore, ActionFirewallRules, ActionDefenderQuarantine, ActionServiceRestart, ActionWindowsUpdateInstall:
		return true
	}
	return false
}

// RequiredSignaturesPolicy applies the tiered signature policy. adminCount is the
// number of distinct admins with a pinned passkey in the tenant: 2 or more is
// multi admin mode, 1 is single admin mode. The count is never taken from the
// server alone: the agent derives it from its pinned roots. With no admins the
// result fails closed (2 signatures, which nothing can satisfy).
func RequiredSignaturesPolicy(env Envelope, dev DeviceContext, adminCount int) (signatures int, delay time.Duration) {
	if adminCount <= 0 {
		return 2, 0
	}
	bulk := len(env.Targets) > 5 && env.Action != ActionPolicyApply
	server := dev.IsServerRole || dev.IsCriticalInfra
	adHocScript := env.Action == ActionScriptRun && !dev.ScriptApproved
	serverSensitive := server && (riskyAction(env.Action) || env.Action == ActionNetIsolate || env.Action == ActionProcessKill)

	if adminCount == 1 {
		if bulk || serverSensitive || adHocScript {
			return 1, SingleAdminDelay
		}
		return 1, 0
	}
	// Multi admin mode.
	if len(env.Targets) > 5 || serverSensitive || adHocScript || env.Action == ActionSoftwareUninstall || env.Action == ActionPolicyApply {
		return 2, 0
	}
	return 1, 0
}

// TrustedAdminCount counts the distinct admins behind the pinned root keys.
func TrustedAdminCount(trust TrustStore) int {
	seen := make(map[string]bool, len(trust.Roots))
	keys := make(map[string]bool, len(trust.Roots))
	for _, r := range trust.Roots {
		if keys[r.KeyID] {
			continue
		}
		keys[r.KeyID] = true
		id := r.AdminID
		if id == "" {
			id = r.KeyID
		}
		seen[id] = true
	}
	return len(seen)
}

// Verify runs the strict ordered B-017 verification pipeline before any side
// effect occurs on the agent. On failure it returns both an error and a
// TamperAlert describing which check failed.
func Verify(env Envelope, dev DeviceContext, trust TrustStore, store *StateStore, now time.Time) (*VerifiedCommand, *TamperAlert, error) {
	fail := func(stage string, err error) (*VerifiedCommand, *TamperAlert, error) {
		return nil, &TamperAlert{
			CommandID: env.CommandID,
			Action:    env.Action,
			Stage:     stage,
			Reason:    err.Error(),
		}, err
	}

	// 1. Pinned root authenticators required.
	if len(trust.Roots) == 0 {
		return fail("trust", errors.New("agent has no pinned root authenticators; signed fixes require a fresh install"))
	}

	// 2. Envelope schema validation.
	if err := ValidateEnvelope(env); err != nil {
		return fail("envelope", err)
	}

	// 3. Installation, Client, and explicit Target device check.
	if !strings.EqualFold(env.InstallationID, trust.InstallationID) {
		return fail("scope", errors.New("installation_id does not match agent enrollment"))
	}
	if !strings.EqualFold(env.ClientID, dev.ClientID) {
		return fail("scope", errors.New("client_id does not match agent enrollment"))
	}
	targeted := false
	for _, t := range env.Targets {
		if strings.EqualFold(t, dev.DeviceID) {
			targeted = true
			break
		}
	}
	if !targeted {
		return fail("target", errors.New("device_id is not in command targets"))
	}

	// 4. Clock window and R2.7 monotonic clock guard.
	issuedAt, notBefore, expiresAt, err := env.ParseEnvelopeTimestamps()
	if err != nil {
		return fail("clock", err)
	}
	// A command with a signed delay never gets the clock skew allowance: the owner
	// was told it runs at not_before, so it must not run earlier.
	if notBefore.After(issuedAt) && now.UTC().Before(notBefore.UTC()) {
		return fail("clock", errors.New("clock: delayed command not yet due"))
	}
	snap := store.Snapshot()
	if err := CheckClockWindow(now, snap.LastTrustedUTC, notBefore, expiresAt); err != nil {
		return fail("clock", err)
	}

	// 5. Replay protection.
	if store.HasExecuted(env.CommandID) {
		return fail("replay", errors.New("command_id already executed"))
	}

	// 6. R2.9 CRL freshness check (must have been fetched within 7 days).
	if err := CheckCRLFreshness(snap.CRLFetchedAt, now); err != nil {
		return fail("crl", err)
	}

	// 7. Hardcoded R2.6 process.kill denylist (no signature count can override).
	if env.Action == ActionProcessKill {
		var p struct {
			ProcessName string `json:"process_name"`
		}
		if err := json.Unmarshal(env.Params, &p); err != nil || strings.TrimSpace(p.ProcessName) == "" {
			return fail("params", errors.New("process.kill requires process_name"))
		}
		if ProcessKillDenylist[strings.ToLower(strings.TrimSpace(p.ProcessName))] {
			return fail("policy", fmt.Errorf("process %q is protected by hardcoded denylist", p.ProcessName))
		}
	}

	// 7b. Defender quarantine parameter validation.
	if env.Action == ActionDefenderQuarantine {
		var qp DefenderQuarantineParams
		if err := json.Unmarshal(env.Params, &qp); err != nil {
			return fail("params", fmt.Errorf("defender.quarantine requires valid params: %w", err))
		}
		if err := qp.Validate(); err != nil {
			return fail("params", err)
		}
	}

	// 7c. Software install parameter validation.
	if env.Action == ActionSoftwareInstall {
		var sp SoftwareInstallParams
		if err := json.Unmarshal(env.Params, &sp); err != nil {
			return fail("params", fmt.Errorf("software.install requires valid params: %w", err))
		}
		if err := sp.Validate(); err != nil {
			return fail("params", err)
		}
	}

	// 7d. Software uninstall parameter validation.
	if env.Action == ActionSoftwareUninstall {
		var sup SoftwareUninstallParams
		if err := json.Unmarshal(env.Params, &sup); err != nil {
			return fail("params", fmt.Errorf("software.uninstall requires valid params: %w", err))
		}
		if err := sup.Validate(); err != nil {
			return fail("params", err)
		}
	}

	// 7e. Script run parameter validation.
	if env.Action == ActionScriptRun {
		var srp ScriptRunParams
		if err := json.Unmarshal(env.Params, &srp); err != nil {
			return fail("params", fmt.Errorf("script.run requires valid params: %w", err))
		}
		if err := srp.Validate(); err != nil {
			return fail("params", err)
		}
	}

	// 8. Cryptographic WebAuthn signature verification and distinct signer count.
	if len(env.Signatures) == 0 {
		return fail("signature", errors.New("no signatures attached"))
	}
	challenge, err := env.SigningChallenge()
	if err != nil {
		return fail("envelope", err)
	}

	required, delay := RequiredSignaturesPolicy(env, dev, TrustedAdminCount(trust))
	if delay > 0 {
		issued, notBefore, _, terr := env.ParseEnvelopeTimestamps()
		if terr != nil {
			return fail("envelope", terr)
		}
		if notBefore.Sub(issued) < delay {
			return fail("delay", fmt.Errorf("action needs a signed delay of %s before it may run", delay))
		}
	}
	distinctAdmins := make(map[string]bool, len(env.Signatures))
	signers := make([]string, 0, len(env.Signatures))
	pendingCounts := make(map[string]uint32, len(env.Signatures))

	for i, sig := range env.Signatures {
		var (
			pub          crypto.PublicKey
			adminID      string
			delegationID string
		)
		if sig.Delegation == nil {
			rootAuth, rpub, ok := trust.FindRoot(sig.KeyID)
			if !ok {
				return fail("signature", fmt.Errorf("signature %d key %q is not a pinned root authenticator", i, sig.KeyID))
			}
			pub = rpub
			adminID = rootAuth.AdminID
		} else {
			del := *sig.Delegation
			delegationID = del.DelegationID
			if del.RootSignature == nil {
				return fail("delegation", fmt.Errorf("signature %d delegation missing root_signature", i))
			}
			if store.IsRevoked(del.RootSignature.KeyID, del.DelegationID) {
				return fail("crl", fmt.Errorf("signature %d delegation or root key is revoked", i))
			}
			if del.KeyID != sig.KeyID {
				return fail("signature", fmt.Errorf("signature %d key_id does not match delegation key_id", i))
			}
			if !DelegationAllows(del, env.ClientID, env.Action) {
				return fail("delegation", fmt.Errorf("signature %d delegation does not permit client/action", i))
			}
			prevRootSC := snap.SignCounts[del.RootSignature.KeyID]
			dpub, newRootSC, derr := VerifyDelegation(del, trust, now, prevRootSC)
			if derr != nil {
				return fail("delegation", fmt.Errorf("signature %d: %w", i, derr))
			}
			if newRootSC > pendingCounts[del.RootSignature.KeyID] {
				pendingCounts[del.RootSignature.KeyID] = newRootSC
			}
			pub = dpub
			adminID = del.AdminID
		}

		if store.IsRevoked(sig.KeyID, delegationID) {
			return fail("crl", fmt.Errorf("signature %d key %q is revoked", i, sig.KeyID))
		}
		prevSC := snap.SignCounts[sig.KeyID]
		if pendingCounts[sig.KeyID] > prevSC {
			prevSC = pendingCounts[sig.KeyID]
		}
		newSC, verr := VerifyWebAuthnAssertion(sig, pub, challenge, trust.WebAuthn, prevSC)
		if verr != nil {
			return fail("signature", fmt.Errorf("signature %d invalid: %w", i, verr))
		}
		if newSC > pendingCounts[sig.KeyID] {
			pendingCounts[sig.KeyID] = newSC
		}
		if adminID == "" {
			adminID = sig.KeyID
		}
		if !distinctAdmins[adminID] {
			distinctAdmins[adminID] = true
			signers = append(signers, adminID)
		}
	}

	if len(distinctAdmins) < required {
		return fail("approval", fmt.Errorf("action requires %d distinct admin signatures, got %d", required, len(distinctAdmins)))
	}

	// Persist monotonic signCounts only after full verification succeeds.
	for kid, sc := range pendingCounts {
		if err := store.UpdateSignCount(kid, sc); err != nil {
			return fail("state", err)
		}
	}

	return &VerifiedCommand{
		Envelope:      env,
		SignerAdminID: signers,
		ExpiresAt:     expiresAt,
	}, nil, nil
}
