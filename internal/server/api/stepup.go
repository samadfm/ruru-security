// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/oidc"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// Step-up action identifiers for all trust-boundary changes.
const (
	StepUpActionTokenCreate             = "token.create"
	StepUpActionDisableApproval         = "client.disable_require_approval"
	StepUpActionDeviceApprove           = "device.approve"
	StepUpActionOwnerKeyApprove         = "device.owner_key_approve"
	StepUpActionDeviceRevoke            = "device.revoke"
	StepUpActionTeamInvite              = "team.invite"
	StepUpActionTeamRoleChange          = "team.role_change"
	StepUpActionTeamDisableAdmin        = "team.disable"
	StepUpActionOwnerPasswordReset      = "team.password_reset"
	StepUpActionOIDCConfig              = "settings.oidc"
	StepUpActionOIDCDelete              = "settings.oidc.delete"
	StepUpActionSMTPConfig              = "settings.smtp"
	StepUpActionSetPassword             = "account.set_password"
	StepUpActionRemoveCredential        = "account.remove_credential"
	StepUpActionRegenRecovery           = "account.regenerate_recovery"
	StepUpActionReleaseUpload           = "release.upload"
	StepUpActionRootRegister            = "commands.root_register"
	StepUpActionServerAddresses         = "settings.server_addresses"
	StepUpActionHealthExemptionCreate   = "health.exempt.create"
	StepUpActionUSBExceptionCreate      = "usb.exception.create"
	StepUpActionFirewallRuleCreate      = "firewall.rule.create"
	StepUpActionFirewallRuleUpdate      = "firewall.rule.update"
	StepUpActionFirewallRuleDelete      = "firewall.rule.delete"
	StepUpActionFirewallProfileUpdate   = "firewall.profile.update"
	StepUpActionWebPolicyUpdate         = "web.policy.update"
	StepUpActionWebAccessRequestApprove = "web.request.approve"
	StepUpActionWebAccessRequestDecline = "web.request.decline"
	StepUpActionUpdateRingCreate        = "update.ring.create"
	StepUpActionUpdateRingUpdate        = "update.ring.update"
	StepUpActionUpdateRingDelete        = "update.ring.delete"
	StepUpActionMaintenanceWindowCreate = "update.window.create"
	StepUpActionMaintenanceWindowUpdate = "update.window.update"
	StepUpActionMaintenanceWindowDelete = "update.window.delete"
	StepUpActionBitLockerKeyReveal      = "bitlocker.key.reveal"
	StepUpActionBitLockerDisable        = "bitlocker.disable"
	// White label branding
	StepUpActionMSPBrandingUpdate = "branding.msp.update"
	StepUpActionMSPLogoUpload     = "branding.msp.logo_upload"
	StepUpActionMSPLogoDelete     = "branding.msp.logo_delete"
	StepUpActionClientLogoUpload  = "branding.client.logo_upload"
	StepUpActionClientLogoDelete  = "branding.client.logo_delete"
	// B-058 Shadow copy ransomware restore
	StepUpActionShadowCopyRestore = "shadow_copy.restore"
	// B-064 Exposure API key management
	StepUpActionExposureConnectorCreate = "exposure.connector.create"
	StepUpActionExposureConnectorUpdate = "exposure.connector.update"
	StepUpActionExposureConnectorDelete = "exposure.connector.delete"
	// TASK 024: Email connector management (read-only mail security posture)
	StepUpActionEmailConnectorCreate = "email.connector.create"
	StepUpActionEmailConnectorUpdate = "email.connector.update"
	StepUpActionEmailConnectorDelete = "email.connector.delete"
	StepUpActionSiteDelete           = "site.delete"
	StepUpActionEmailConnectorTest   = "email.connector.test"
	// Vault browser extension deployment
	StepUpActionVaultExtension = "settings.vault_extension"
	// Feature flags (installation level, owner only with step-up)
	StepUpActionFeatureFlagVault              = "feature_flag.vault"
	StepUpActionFeatureFlagRansomwareRestore  = "feature_flag.ransomware_restore"
	StepUpActionFeatureFlagSoftwareInstall    = "feature_flag.software_install"
	StepUpActionFeatureFlagApplicationControl = "feature_flag.application_control"
	StepUpActionFeatureFlagMacAgentEnrollment = "feature_flag.mac_agent_enrollment"
	StepUpActionFeatureFlagHomeSignup         = "feature_flag.home_signup"
	// Client vault CVK rotation (requires step-up)
	StepUpActionCVKRotation = "vault.client.cvk_rotate"
	// Client vault member add/remove (requires step-up)
	StepUpActionClientVaultMemberAdd    = "vault.client.member_add"
	StepUpActionClientVaultMemberRemove = "vault.client.member_remove"
	// Pwned password settings (installation level, owner only with step-up)
	StepUpActionPwnedPasswordSettings = "settings.pwned_passwords" // #nosec G101 - action name constant, not a credential
	// Policy assignment and override (B-055, T-126)
	StepUpActionPolicyAssign         = "policy.assign"
	StepUpActionPolicyOverrideSet    = "policy.override.set"
	StepUpActionPolicyOverrideDelete = "policy.override.delete"
	StepUpActionScriptRun            = "script.run"
	StepUpActionRemoteUnattended     = "remote.session.unattended"
	StepUpActionDeviceRemoteSession  = "device.remote_session"
	StepUpActionRemoteRelayUpdate    = "remote.relay.update"
	// RMM remote background tools: destructive actions require passkey step-up.
	StepUpActionProcessKill    = "process.kill"
	StepUpActionServiceRestart = "service.restart"
	// Home customer portal device actions (residential families, no client scope).
	// These bind to the signed-in Home customer's tenant rather than a Client.
	StepUpActionHomeWindowsUpdateInstall = "home.windows_update.install"
	StepUpActionHomeSoftwareUninstall    = "home.software.uninstall"
)

// Versioned canonical step-up target structs (v1). Handlers compute these on the
// server, verify the WebAuthn assertion against them, and execute strictly from
// the verified struct fields with zero body re-parsing.

type stepUpTokenCreateV1 struct {
	ClientID        string   `json:"client_id"`
	Label           string   `json:"label"`
	MaxUses         int      `json:"max_uses"`
	TTLHours        int      `json:"ttl_hours"`
	RequireApproval bool     `json:"require_approval"`
	Servers         []string `json:"servers,omitempty"`
}

type stepUpDisableApprovalV1 struct {
	ClientID        string `json:"client_id"`
	RequireApproval bool   `json:"require_approval"`
}

type stepUpRemoteUnattendedV1 struct {
	ClientID string `json:"client_id"`
	DeviceID string `json:"device_id"`
	Mode     string `json:"mode"`
}

type stepUpDeviceRemoteSessionV1 struct {
	ClientID string `json:"client_id"`
	DeviceID string `json:"device_id"`
	Mode     string `json:"mode"`
}

type stepUpRemoteRelayUpdateV1 struct {
	ClientID             string `json:"client_id"`
	RelayHost            string `json:"relay_host"`
	RelayPublicKeySHA256 string `json:"relay_public_key_sha256"`
}

type stepUpSiteDeleteV1 struct {
	ClientID string `json:"client_id"`
	SiteID   string `json:"site_id"`
}

// stepUpRootRegisterV1 binds the passkey approval to the exact key being pinned as a root.
type stepUpRootRegisterV1 struct {
	KeyID         string `json:"key_id"`
	PublicKeySPKI string `json:"public_key_spki"`
}

type stepUpReleaseUploadV1 struct {
	BundleSHA256 string `json:"bundle_sha256"`
}

type stepUpServerAddressesV1 struct {
	PublicName      string   `json:"public_name"`
	PublicAgentPort int      `json:"public_agent_port"`
	ExtraNames      []string `json:"extra_names,omitempty"`
	ConfirmBareIP   bool     `json:"confirm_bare_ip,omitempty"`
}

type stepUpDeviceActionV1 struct {
	ClientID string `json:"client_id"`
	DeviceID string `json:"device_id"`
}

type stepUpTeamInviteV1 struct {
	Email         string   `json:"email"`
	Role          string   `json:"role"`
	TenantIDs     []string `json:"tenant_ids,omitempty"`
	ConsoleAccess *bool    `json:"console_access,omitempty"`
}

type stepUpRoleChangeV1 struct {
	TargetAdminID string   `json:"target_admin_id"`
	Role          string   `json:"role"`
	TenantIDs     []string `json:"tenant_ids,omitempty"`
}

type stepUpDisableAdminV1 struct {
	TargetAdminID string `json:"target_admin_id"`
}

type stepUpOwnerPasswordResetV1 struct {
	TargetAdminID string `json:"target_admin_id"`
}

type stepUpHealthExemptionCreateV1 struct {
	ClientID    string `json:"client_id"`
	DeviceID    string `json:"device_id,omitempty"`
	RuleID      string `json:"rule_id"`
	ExpiresDays int    `json:"expires_days"`
}

type stepUpUSBExceptionCreateV1 struct {
	ClientID    string `json:"client_id"`
	DeviceID    string `json:"device_id,omitempty"`
	Mode        string `json:"mode"`
	ExpiresDays int    `json:"expires_days"`
}

type stepUpFirewallRuleCreateV1 struct {
	ClientID  string `json:"client_id"`
	DeviceID  string `json:"device_id"`
	Profile   string `json:"profile"`
	Direction string `json:"direction"`
	Action    string `json:"action"`
	Name      string `json:"name"`
}

type stepUpFirewallRuleUpdateV1 struct {
	ClientID  string `json:"client_id"`
	DeviceID  string `json:"device_id"`
	RuleID    string `json:"rule_id"`
	Profile   string `json:"profile,omitempty"`
	Direction string `json:"direction,omitempty"`
	Action    string `json:"action,omitempty"`
	Name      string `json:"name,omitempty"`
}

type stepUpFirewallRuleDeleteV1 struct {
	ClientID string `json:"client_id"`
	DeviceID string `json:"device_id"`
	RuleID   string `json:"rule_id"`
}

type stepUpFirewallProfileUpdateV1 struct {
	ClientID        string `json:"client_id"`
	DeviceID        string `json:"device_id"`
	Profile         string `json:"profile"`
	Enabled         bool   `json:"enabled"`
	DefaultInbound  string `json:"default_inbound"`
	DefaultOutbound string `json:"default_outbound"`
}

type stepUpWebPolicyUpdateV1 struct {
	ClientID string `json:"client_id"`
	DeviceID string `json:"device_id,omitempty"`
	Scope    string `json:"scope"`
	Mode     string `json:"mode"`
	Version  int64  `json:"version"`
}

type stepUpWebAccessRequestApproveV1 struct {
	ClientID    string `json:"client_id"`
	RequestID   string `json:"request_id"`
	Scope       string `json:"scope"`
	ExpiresDays int    `json:"expires_days"`
}

type stepUpWebAccessRequestDeclineV1 struct {
	ClientID  string `json:"client_id"`
	RequestID string `json:"request_id"`
}

type stepUpOIDCConfigV1 struct {
	Scope               string   `json:"scope"`
	ClientID            string   `json:"client_id,omitempty"`
	Preset              string   `json:"preset,omitempty"`
	Name                string   `json:"name,omitempty"`
	Issuer              string   `json:"issuer"`
	ClientAppID         string   `json:"client_app_id"`
	ClientSecretSHA256  string   `json:"client_secret_sha256,omitempty"` // lowercase hex SHA-256 of trimmed client_secret
	Scopes              string   `json:"scopes,omitempty"`
	AllowedEntraTenants []string `json:"allowed_entra_tenants,omitempty"`
	RequiredGoogleHD    string   `json:"required_google_hd,omitempty"`
	AllowLANHost        string   `json:"allow_lan_host,omitempty"`
	Enabled             *bool    `json:"enabled,omitempty"`
}

type stepUpOIDCDeleteV1 struct {
	Scope    string `json:"scope"`
	ClientID string `json:"client_id,omitempty"`
}

type stepUpSMTPConfigV1 struct {
	Preset      string `json:"preset,omitempty"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	TLSMode     string `json:"tls_mode"`
	Username    string `json:"username,omitempty"`
	FromName    string `json:"from_name,omitempty"`
	FromAddress string `json:"from_address"`
}

type stepUpAccountAdminV1 struct {
	AdminID string `json:"admin_id"`
}

type stepUpRemoveCredentialV1 struct {
	AdminID      string `json:"admin_id"`
	Kind         string `json:"kind"` // "passkey" or "totp"
	CredentialID string `json:"credential_id,omitempty"`
}

type stepUpUpdateRingCreateV1 struct {
	ClientID    string   `json:"client_id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	OrderIndex  int      `json:"order_index"`
	SiteID      string   `json:"site_id,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	DeviceIDs   []string `json:"device_ids,omitempty"`
}

type stepUpUpdateRingUpdateV1 struct {
	ClientID    string   `json:"client_id"`
	RingID      string   `json:"ring_id"`
	Name        string   `json:"name,omitempty"`
	Description string   `json:"description,omitempty"`
	OrderIndex  int      `json:"order_index,omitempty"`
	SiteID      string   `json:"site_id,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	DeviceIDs   []string `json:"device_ids,omitempty"`
}

type stepUpUpdateRingDeleteV1 struct {
	ClientID string `json:"client_id"`
	RingID   string `json:"ring_id"`
}

type stepUpMaintenanceWindowCreateV1 struct {
	ClientID                string `json:"client_id"`
	Name                    string `json:"name"`
	Description             string `json:"description"`
	ScheduleType            string `json:"schedule_type"`
	WeeklyDays              []int  `json:"weekly_days,omitempty"`
	WindowStartUTC          string `json:"window_start_utc"`
	WindowEndUTC            string `json:"window_end_utc"`
	CronExpression          string `json:"cron_expression,omitempty"`
	RebootPolicy            string `json:"reboot_policy"`
	RebootNoticeMinutes     int    `json:"reboot_notice_minutes"`
	RebootForceAfterMinutes int    `json:"reboot_force_after_minutes"`
	DeadlineDays            int    `json:"deadline_days"`
	RingID                  string `json:"ring_id,omitempty"`
	Enabled                 bool   `json:"enabled"`
}

type stepUpMaintenanceWindowUpdateV1 struct {
	ClientID                string `json:"client_id"`
	WindowID                string `json:"window_id"`
	Name                    string `json:"name,omitempty"`
	Description             string `json:"description,omitempty"`
	ScheduleType            string `json:"schedule_type,omitempty"`
	WeeklyDays              []int  `json:"weekly_days,omitempty"`
	WindowStartUTC          string `json:"window_start_utc,omitempty"`
	WindowEndUTC            string `json:"window_end_utc,omitempty"`
	CronExpression          string `json:"cron_expression,omitempty"`
	RebootPolicy            string `json:"reboot_policy,omitempty"`
	RebootNoticeMinutes     int    `json:"reboot_notice_minutes,omitempty"`
	RebootForceAfterMinutes int    `json:"reboot_force_after_minutes,omitempty"`
	DeadlineDays            int    `json:"deadline_days,omitempty"`
	RingID                  string `json:"ring_id,omitempty"`
	Enabled                 *bool  `json:"enabled,omitempty"`
}

type stepUpMaintenanceWindowDeleteV1 struct {
	ClientID string `json:"client_id"`
	WindowID string `json:"window_id"`
}

type stepUpBitLockerKeyRevealV1 struct {
	ClientID string `json:"client_id"`
	KeyID    string `json:"key_id"`
	DeviceID string `json:"device_id"`
	Mount    string `json:"mount"`
}

type stepUpBitLockerDisableV1 struct {
	ClientID string `json:"client_id"`
	DeviceID string `json:"device_id"`
	Mount    string `json:"mount"`
}

// B-058 Shadow copy ransomware restore step-up target
type stepUpShadowCopyRestoreV1 struct {
	ClientID  string `json:"client_id"`
	RequestID string `json:"request_id"`
}

// B-064 Exposure API key management step-up targets
type stepUpExposureConnectorCreateV1 struct {
	ClientID      string `json:"client_id"`
	ConnectorType string `json:"connector_type"`
	Name          string `json:"name"`
}

type stepUpExposureConnectorUpdateV1 struct {
	ClientID      string `json:"client_id"`
	ConnectorID   string `json:"connector_id"`
	ConnectorType string `json:"connector_type"`
	HasAPIKey     bool   `json:"has_api_key"`
}

type stepUpExposureConnectorDeleteV1 struct {
	ClientID    string `json:"client_id"`
	ConnectorID string `json:"connector_id"`
}

// TASK 024: Email connector step-up targets (v1).
type stepUpEmailConnectorCreateV1 struct {
	TenantID      string `json:"tenant_id"`
	ConnectorType string `json:"connector_type"`
	Name          string `json:"name"`
}

type stepUpEmailConnectorUpdateV1 struct {
	TenantID      string `json:"tenant_id"`
	ConnectorID   string `json:"connector_id"`
	ConnectorType string `json:"connector_type"`
	HasSecret     bool   `json:"has_secret"`
}

type stepUpEmailConnectorDeleteV1 struct {
	TenantID    string `json:"tenant_id"`
	ConnectorID string `json:"connector_id"`
}

type stepUpEmailConnectorTestV1 struct {
	TenantID    string `json:"tenant_id"`
	ConnectorID string `json:"connector_id"`
}

// Feature flag step-up targets (installation level, no client_id)
type stepUpFeatureFlagV1 struct {
	Flag    string `json:"flag"`    // vault, ransomware_restore, software_install, application_control, mac_agent_enrollment
	Enabled bool   `json:"enabled"` // true to enable, false to disable
}

// Pwned password settings step-up target (installation level, no client_id)
type stepUpPwnedPasswordSettingsV1 struct {
	Mode       string `json:"mode"`        // "online", "offline", "off"
	FilterPath string `json:"filter_path"` // local filter file path (offline mode)
}

// White label branding step-up targets
type stepUpMSPBrandingUpdateV1 struct {
	Name   string `json:"name"`
	Colour string `json:"colour"`
}

type stepUpMSPLogoUploadV1 struct {
	LogoSHA256 string `json:"logo_sha256"`
}

type stepUpClientLogoActionV1 struct {
	ClientID   string `json:"client_id"`
	LogoSHA256 string `json:"logo_sha256,omitempty"` // required for upload, empty for delete
}

type stepUpClientVaultMemberAddV1 struct {
	ClientVaultID string `json:"client_vault_id"`
	UserID        string `json:"user_id"`
}

func (t stepUpClientVaultMemberAddV1) CanonicalJSON() ([]byte, error) {
	return json.Marshal(t)
}

type stepUpClientVaultMemberRemoveV1 struct {
	ClientVaultID string `json:"client_vault_id"`
	RemovedUserID string `json:"removed_user_id"`
}

func (t stepUpClientVaultMemberRemoveV1) CanonicalJSON() ([]byte, error) {
	return json.Marshal(t)
}

// Policy assignment step-up target (v1): assigns a template to a client.
// Binds the sorted list of active device IDs via SHA-256 so the approval covers the exact device set.
type stepUpPolicyAssignV1 struct {
	ClientID        string `json:"client_id"`
	TemplateID      string `json:"template_id"`
	TemplateVersion int64  `json:"template_version"`
	DeviceIDsSHA256 string `json:"device_ids_sha256"` // SHA-256 hex of sorted active device IDs
}

// Policy override set step-up target (v1): overrides template for a single device.
type stepUpPolicyOverrideSetV1 struct {
	ClientID        string `json:"client_id"`
	DeviceID        string `json:"device_id"`
	TemplateID      string `json:"template_id"`
	TemplateVersion int64  `json:"template_version"`
}

// Policy override delete step-up target (v1): removes device policy override.
type stepUpPolicyOverrideDeleteV1 struct {
	ClientID string `json:"client_id"`
	DeviceID string `json:"device_id"`
}

func normalizeDeviceID(id string) (string, error) {
	s := strings.TrimSpace(strings.ToLower(id))
	if s == "" {
		return "", errors.New("empty device id")
	}
	if !isUUIDLiteral(s) {
		return "", errors.New("device id must be a valid uuid")
	}
	return s, nil
}

func normalizeSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if s := strings.TrimSpace(v); s != "" {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func normalizeStepUpTargets(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, errors.New("at least one target device is required")
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		s := strings.TrimSpace(strings.ToLower(v))
		if s == "" {
			return nil, errors.New("empty target device id")
		}
		if !isUUIDLiteral(s) {
			return nil, errors.New("target device id must be a valid uuid")
		}
		if _, ok := seen[s]; ok {
			return nil, errors.New("duplicate target device id")
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out, nil
}

func canonicalTokenTarget(clientID, label string, maxUses, ttlHours int, requireApproval bool, servers []string) stepUpTokenCreateV1 {
	return stepUpTokenCreateV1{
		ClientID:        strings.TrimSpace(clientID),
		Label:           strings.TrimSpace(label),
		MaxUses:         maxUses,
		TTLHours:        ttlHours,
		RequireApproval: requireApproval,
		Servers:         normalizeSortedStrings(servers),
	}
}

func canonicalInviteTarget(email, role string, tenantIDs []string, consoleAccess *bool) stepUpTeamInviteV1 {
	var ca *bool
	if consoleAccess != nil {
		v := *consoleAccess
		ca = &v
	}
	return stepUpTeamInviteV1{
		Email:         strings.ToLower(strings.TrimSpace(email)),
		Role:          strings.TrimSpace(role),
		TenantIDs:     normalizeSortedStrings(tenantIDs),
		ConsoleAccess: ca,
	}
}

func canonicalRoleTarget(targetAdminID, role string, tenantIDs []string) stepUpRoleChangeV1 {
	return stepUpRoleChangeV1{
		TargetAdminID: strings.TrimSpace(targetAdminID),
		Role:          strings.TrimSpace(role),
		TenantIDs:     normalizeSortedStrings(tenantIDs),
	}
}

func canonicalSMTPTarget(cfg SMTPSettings) stepUpSMTPConfigV1 {
	return stepUpSMTPConfigV1{
		Preset:      strings.TrimSpace(cfg.Preset),
		Host:        strings.ToLower(strings.TrimSpace(cfg.Host)),
		Port:        cfg.Port,
		TLSMode:     strings.ToLower(strings.TrimSpace(cfg.TLSMode)),
		Username:    strings.TrimSpace(cfg.Username),
		FromName:    strings.TrimSpace(cfg.FromName),
		FromAddress: strings.ToLower(strings.TrimSpace(cfg.FromAddress)),
	}
}

func decodeStrictRaw(raw json.RawMessage, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

// stepUpHomeWindowsUpdateInstallV1 is the canonical step-up target for a Home
// customer requesting a Windows Update install on their own device.
type stepUpHomeWindowsUpdateInstallV1 struct {
	TenantID    string   `json:"tenant_id"`
	DeviceID    string   `json:"device_id"`
	KB          string   `json:"kb"`
	TargetCount int      `json:"target_count"`
	TargetIDs   []string `json:"target_ids"`
}

// stepUpHomeSoftwareUninstallV1 is the canonical step-up target for a Home
// customer requesting removal of an app from their own device.
type stepUpHomeSoftwareUninstallV1 struct {
	TenantID    string   `json:"tenant_id"`
	DeviceID    string   `json:"device_id"`
	PackageID   string   `json:"package_id"`
	Version     string   `json:"version"`
	TargetCount int      `json:"target_count"`
	TargetIDs   []string `json:"target_ids"`
}

// stepUpProcessKillV1 is the canonical step-up target for process.kill. It binds
// the exact process name and target device set so neither can be swapped after
// the admin approves.
type stepUpProcessKillV1 struct {
	ClientID    string   `json:"client_id"`
	ProcessName string   `json:"process_name"`
	TargetCount int      `json:"target_count"`
	TargetIDs   []string `json:"target_ids"`
}

// stepUpServiceRestartV1 is the canonical step-up target for service.restart.
type stepUpServiceRestartV1 struct {
	ClientID    string   `json:"client_id"`
	ServiceName string   `json:"service_name"`
	TargetCount int      `json:"target_count"`
	TargetIDs   []string `json:"target_ids"`
}

// buildServerStepUpTarget parses rawPayload on the server into the versioned
// canonical struct for actionType so clients can never supply an arbitrary
// target hash.
func buildServerStepUpTarget(actionType string, rawPayload json.RawMessage) (any, error) {
	switch strings.TrimSpace(actionType) {
	case StepUpActionTokenCreate:
		var p stepUpTokenCreateV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil || p.ClientID == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return canonicalTokenTarget(p.ClientID, p.Label, p.MaxUses, p.TTLHours, p.RequireApproval, p.Servers), nil
	case StepUpActionDisableApproval:
		var p stepUpDisableApprovalV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil || p.ClientID == "" || p.RequireApproval {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpDisableApprovalV1{ClientID: strings.TrimSpace(p.ClientID), RequireApproval: false}, nil
	case StepUpActionDeviceApprove, StepUpActionOwnerKeyApprove, StepUpActionDeviceRevoke:
		var p stepUpDeviceActionV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil || p.ClientID == "" || p.DeviceID == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpDeviceActionV1{ClientID: strings.TrimSpace(p.ClientID), DeviceID: strings.TrimSpace(p.DeviceID)}, nil
	case StepUpActionTeamInvite:
		var p stepUpTeamInviteV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil || p.Email == "" || p.Role == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return canonicalInviteTarget(p.Email, p.Role, p.TenantIDs, p.ConsoleAccess), nil
	case StepUpActionTeamRoleChange:
		var p stepUpRoleChangeV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil || p.TargetAdminID == "" || p.Role == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return canonicalRoleTarget(p.TargetAdminID, p.Role, p.TenantIDs), nil
	case StepUpActionTeamDisableAdmin:
		var p stepUpDisableAdminV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil || p.TargetAdminID == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpDisableAdminV1{TargetAdminID: strings.TrimSpace(p.TargetAdminID)}, nil
	case StepUpActionOwnerPasswordReset:
		var p stepUpOwnerPasswordResetV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil || strings.TrimSpace(p.TargetAdminID) == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpOwnerPasswordResetV1{TargetAdminID: strings.TrimSpace(p.TargetAdminID)}, nil
	case StepUpActionHealthExemptionCreate:
		var p stepUpHealthExemptionCreateV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		rid := strings.TrimSpace(p.RuleID)
		if cid == "" || rid == "" || p.ExpiresDays < 1 || p.ExpiresDays > healthExemptionMaxDays {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpHealthExemptionCreateV1{
			ClientID:    cid,
			DeviceID:    strings.TrimSpace(p.DeviceID),
			RuleID:      rid,
			ExpiresDays: p.ExpiresDays,
		}, nil
	case StepUpActionUSBExceptionCreate:
		var p stepUpUSBExceptionCreateV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		mode := strings.TrimSpace(p.Mode)
		if cid == "" || (mode != "allow" && mode != "read_only") || p.ExpiresDays < 1 || p.ExpiresDays > usbExceptionMaxDays {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpUSBExceptionCreateV1{
			ClientID:    cid,
			DeviceID:    strings.TrimSpace(p.DeviceID),
			Mode:        mode,
			ExpiresDays: p.ExpiresDays,
		}, nil
	case StepUpActionOIDCConfig:
		var p stepUpOIDCConfigV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil || p.Issuer == "" || p.ClientAppID == "" {
			return nil, auth.ErrStepUpMismatch
		}
		p.Scope = strings.ToLower(strings.TrimSpace(p.Scope))
		p.ClientID = strings.TrimSpace(p.ClientID)
		p.Preset = strings.ToLower(strings.TrimSpace(p.Preset))
		p.Name = strings.TrimSpace(p.Name)
		p.Issuer = strings.TrimSpace(p.Issuer)
		p.ClientAppID = strings.TrimSpace(p.ClientAppID)
		p.ClientSecretSHA256 = strings.ToLower(strings.TrimSpace(p.ClientSecretSHA256))
		if p.ClientSecretSHA256 != "" && len(p.ClientSecretSHA256) != 64 {
			return nil, auth.ErrStepUpMismatch
		}
		for _, c := range p.ClientSecretSHA256 {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return nil, auth.ErrStepUpMismatch
			}
		}
		p.Scopes = strings.TrimSpace(p.Scopes)
		p.AllowedEntraTenants = normalizeSortedStrings(p.AllowedEntraTenants)
		p.RequiredGoogleHD = strings.ToLower(strings.TrimSpace(p.RequiredGoogleHD))
		p.AllowLANHost = strings.ToLower(strings.TrimSpace(p.AllowLANHost))
		return p, nil
	case StepUpActionOIDCDelete:
		var p stepUpOIDCDeleteV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		p.Scope = strings.ToLower(strings.TrimSpace(p.Scope))
		p.ClientID = strings.TrimSpace(p.ClientID)
		if p.Scope != "installation" && (p.Scope != "client" || p.ClientID == "") {
			return nil, auth.ErrStepUpMismatch
		}
		return p, nil
	case StepUpActionSMTPConfig:
		var p SMTPSettings
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		p = applySMTPPresetDefaults(p)
		return canonicalSMTPTarget(p), nil
	case StepUpActionSetPassword, StepUpActionRegenRecovery:
		var p stepUpAccountAdminV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil || strings.TrimSpace(p.AdminID) == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpAccountAdminV1{AdminID: strings.TrimSpace(p.AdminID)}, nil
	case StepUpActionRemoveCredential:
		var p stepUpRemoveCredentialV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil || strings.TrimSpace(p.AdminID) == "" {
			return nil, auth.ErrStepUpMismatch
		}
		kind := strings.ToLower(strings.TrimSpace(p.Kind))
		if kind != "passkey" && kind != "totp" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpRemoveCredentialV1{
			AdminID:      strings.TrimSpace(p.AdminID),
			Kind:         kind,
			CredentialID: strings.TrimSpace(p.CredentialID),
		}, nil
	case StepUpActionRootRegister:
		var p stepUpRootRegisterV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		keyID, spki := strings.TrimSpace(p.KeyID), strings.TrimSpace(p.PublicKeySPKI)
		if keyID == "" || spki == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpRootRegisterV1{KeyID: keyID, PublicKeySPKI: spki}, nil
	case StepUpActionReleaseUpload:
		var p stepUpReleaseUploadV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		sha := strings.ToLower(strings.TrimSpace(p.BundleSHA256))
		if len(sha) != 64 {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpReleaseUploadV1{BundleSHA256: sha}, nil
	case StepUpActionServerAddresses:
		var p stepUpServerAddressesV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		port := p.PublicAgentPort
		if port == 0 {
			port = 8443
		}
		if port < 1 || port > 65535 {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpServerAddressesV1{
			PublicName:      strings.ToLower(strings.TrimSpace(p.PublicName)),
			PublicAgentPort: port,
			ExtraNames:      normalizeSortedStrings(p.ExtraNames),
			ConfirmBareIP:   p.ConfirmBareIP,
		}, nil
	case StepUpActionFirewallRuleCreate:
		var p stepUpFirewallRuleCreateV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		did := strings.TrimSpace(p.DeviceID)
		profile := strings.TrimSpace(p.Profile)
		direction := strings.TrimSpace(p.Direction)
		action := strings.TrimSpace(p.Action)
		name := strings.TrimSpace(p.Name)
		if cid == "" || did == "" || (profile != "domain" && profile != "private" && profile != "public") || (direction != "inbound" && direction != "outbound") || (action != "allow" && action != "block") || name == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpFirewallRuleCreateV1{
			ClientID:  cid,
			DeviceID:  did,
			Profile:   profile,
			Direction: direction,
			Action:    action,
			Name:      name,
		}, nil
	case StepUpActionFirewallProfileUpdate:
		var p stepUpFirewallProfileUpdateV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		did := strings.TrimSpace(p.DeviceID)
		profile := strings.TrimSpace(p.Profile)
		if cid == "" || did == "" || (profile != "domain" && profile != "private" && profile != "public") || (p.DefaultInbound != "allow" && p.DefaultInbound != "block") || (p.DefaultOutbound != "allow" && p.DefaultOutbound != "block") {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpFirewallProfileUpdateV1{
			ClientID:        cid,
			DeviceID:        did,
			Profile:         profile,
			Enabled:         p.Enabled,
			DefaultInbound:  p.DefaultInbound,
			DefaultOutbound: p.DefaultOutbound,
		}, nil
	case StepUpActionFirewallRuleUpdate:
		var p stepUpFirewallRuleUpdateV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		did := strings.TrimSpace(p.DeviceID)
		rid := strings.TrimSpace(p.RuleID)
		profile := strings.TrimSpace(p.Profile)
		direction := strings.TrimSpace(p.Direction)
		action := strings.TrimSpace(p.Action)
		name := strings.TrimSpace(p.Name)
		if cid == "" || did == "" || rid == "" {
			return nil, auth.ErrStepUpMismatch
		}
		if profile != "" && profile != "domain" && profile != "private" && profile != "public" {
			return nil, auth.ErrStepUpMismatch
		}
		if direction != "" && direction != "inbound" && direction != "outbound" {
			return nil, auth.ErrStepUpMismatch
		}
		if action != "" && action != "allow" && action != "block" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpFirewallRuleUpdateV1{
			ClientID:  cid,
			DeviceID:  did,
			RuleID:    rid,
			Profile:   profile,
			Direction: direction,
			Action:    action,
			Name:      name,
		}, nil
	case StepUpActionFirewallRuleDelete:
		var p stepUpFirewallRuleDeleteV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		did := strings.TrimSpace(p.DeviceID)
		rid := strings.TrimSpace(p.RuleID)
		if cid == "" || did == "" || rid == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpFirewallRuleDeleteV1{
			ClientID: cid,
			DeviceID: did,
			RuleID:   rid,
		}, nil
	case StepUpActionWebPolicyUpdate:
		var p stepUpWebPolicyUpdateV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		scope := strings.TrimSpace(p.Scope)
		mode := strings.TrimSpace(p.Mode)
		if cid == "" || (scope != "client" && scope != "device") || (mode != "off" && mode != "audit" && mode != "block") {
			return nil, auth.ErrStepUpMismatch
		}
		if scope == "device" && strings.TrimSpace(p.DeviceID) == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpWebPolicyUpdateV1{
			ClientID: cid,
			DeviceID: strings.TrimSpace(p.DeviceID),
			Scope:    scope,
			Mode:     mode,
			Version:  p.Version,
		}, nil
	case StepUpActionWebAccessRequestApprove:
		var p stepUpWebAccessRequestApproveV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		reqID := strings.TrimSpace(p.RequestID)
		scope := strings.TrimSpace(p.Scope)
		if cid == "" || reqID == "" || (scope != "device" && scope != "client") || p.ExpiresDays < 0 || p.ExpiresDays > 365 {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpWebAccessRequestApproveV1{
			ClientID:    cid,
			RequestID:   reqID,
			Scope:       scope,
			ExpiresDays: p.ExpiresDays,
		}, nil
	case StepUpActionWebAccessRequestDecline:
		var p stepUpWebAccessRequestDeclineV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		reqID := strings.TrimSpace(p.RequestID)
		if cid == "" || reqID == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpWebAccessRequestDeclineV1{
			ClientID:  cid,
			RequestID: reqID,
		}, nil
	case StepUpActionUpdateRingCreate:
		var p stepUpUpdateRingCreateV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		name := strings.TrimSpace(p.Name)
		if cid == "" || name == "" || len(name) > 64 || p.OrderIndex < 0 {
			return nil, auth.ErrStepUpMismatch
		}
		if p.SiteID != "" && !isUUIDLiteral(p.SiteID) {
			return nil, auth.ErrStepUpMismatch
		}
		for _, d := range p.DeviceIDs {
			if !isUUIDLiteral(d) {
				return nil, auth.ErrStepUpMismatch
			}
		}
		return stepUpUpdateRingCreateV1{
			ClientID:    cid,
			Name:        name,
			Description: clip(strings.TrimSpace(p.Description), 512),
			OrderIndex:  p.OrderIndex,
			SiteID:      strings.TrimSpace(p.SiteID),
			Tags:        p.Tags,
			DeviceIDs:   p.DeviceIDs,
		}, nil
	case StepUpActionUpdateRingUpdate:
		var p stepUpUpdateRingUpdateV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		rid := strings.TrimSpace(p.RingID)
		if cid == "" || rid == "" {
			return nil, auth.ErrStepUpMismatch
		}
		if p.SiteID != "" && !isUUIDLiteral(p.SiteID) {
			return nil, auth.ErrStepUpMismatch
		}
		for _, d := range p.DeviceIDs {
			if !isUUIDLiteral(d) {
				return nil, auth.ErrStepUpMismatch
			}
		}
		if p.Name != "" && len(p.Name) > 64 {
			return nil, auth.ErrStepUpMismatch
		}
		if p.OrderIndex < 0 {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpUpdateRingUpdateV1{
			ClientID:    cid,
			RingID:      rid,
			Name:        strings.TrimSpace(p.Name),
			Description: clip(strings.TrimSpace(p.Description), 512),
			OrderIndex:  p.OrderIndex,
			SiteID:      strings.TrimSpace(p.SiteID),
			Tags:        p.Tags,
			DeviceIDs:   p.DeviceIDs,
		}, nil
	case StepUpActionUpdateRingDelete:
		var p stepUpUpdateRingDeleteV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		rid := strings.TrimSpace(p.RingID)
		if cid == "" || rid == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpUpdateRingDeleteV1{ClientID: cid, RingID: rid}, nil
	case StepUpActionMaintenanceWindowCreate:
		var p stepUpMaintenanceWindowCreateV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		name := strings.TrimSpace(p.Name)
		if cid == "" || name == "" || len(name) > 64 {
			return nil, auth.ErrStepUpMismatch
		}
		if p.ScheduleType != "weekly" && p.ScheduleType != "cron" {
			return nil, auth.ErrStepUpMismatch
		}
		if p.RebootPolicy != "never" && p.RebootPolicy != "if_required" && p.RebootPolicy != "always" {
			return nil, auth.ErrStepUpMismatch
		}
		if p.RebootNoticeMinutes < 0 || p.RebootNoticeMinutes > 1440 {
			return nil, auth.ErrStepUpMismatch
		}
		if p.RebootForceAfterMinutes < 0 || p.RebootForceAfterMinutes > 10080 {
			return nil, auth.ErrStepUpMismatch
		}
		if p.DeadlineDays < 0 || p.DeadlineDays > 365 {
			return nil, auth.ErrStepUpMismatch
		}
		if p.RingID != "" && !isUUIDLiteral(p.RingID) {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpMaintenanceWindowCreateV1{
			ClientID:                cid,
			Name:                    name,
			Description:             clip(strings.TrimSpace(p.Description), 512),
			ScheduleType:            p.ScheduleType,
			WeeklyDays:              p.WeeklyDays,
			WindowStartUTC:          strings.TrimSpace(p.WindowStartUTC),
			WindowEndUTC:            strings.TrimSpace(p.WindowEndUTC),
			CronExpression:          strings.TrimSpace(p.CronExpression),
			RebootPolicy:            p.RebootPolicy,
			RebootNoticeMinutes:     p.RebootNoticeMinutes,
			RebootForceAfterMinutes: p.RebootForceAfterMinutes,
			DeadlineDays:            p.DeadlineDays,
			RingID:                  strings.TrimSpace(p.RingID),
			Enabled:                 p.Enabled,
		}, nil
	case StepUpActionMaintenanceWindowUpdate:
		var p stepUpMaintenanceWindowUpdateV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		wid := strings.TrimSpace(p.WindowID)
		if cid == "" || wid == "" {
			return nil, auth.ErrStepUpMismatch
		}
		if p.ScheduleType != "" && p.ScheduleType != "weekly" && p.ScheduleType != "cron" {
			return nil, auth.ErrStepUpMismatch
		}
		if p.RebootPolicy != "" && p.RebootPolicy != "never" && p.RebootPolicy != "if_required" && p.RebootPolicy != "always" {
			return nil, auth.ErrStepUpMismatch
		}
		if p.RebootNoticeMinutes < 0 || p.RebootNoticeMinutes > 1440 {
			return nil, auth.ErrStepUpMismatch
		}
		if p.RebootForceAfterMinutes < 0 || p.RebootForceAfterMinutes > 10080 {
			return nil, auth.ErrStepUpMismatch
		}
		if p.DeadlineDays < 0 || p.DeadlineDays > 365 {
			return nil, auth.ErrStepUpMismatch
		}
		if p.RingID != "" && !isUUIDLiteral(p.RingID) {
			return nil, auth.ErrStepUpMismatch
		}
		if p.Name != "" && len(p.Name) > 64 {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpMaintenanceWindowUpdateV1{
			ClientID:                cid,
			WindowID:                wid,
			Name:                    strings.TrimSpace(p.Name),
			Description:             clip(strings.TrimSpace(p.Description), 512),
			ScheduleType:            p.ScheduleType,
			WeeklyDays:              p.WeeklyDays,
			WindowStartUTC:          strings.TrimSpace(p.WindowStartUTC),
			WindowEndUTC:            strings.TrimSpace(p.WindowEndUTC),
			CronExpression:          strings.TrimSpace(p.CronExpression),
			RebootPolicy:            p.RebootPolicy,
			RebootNoticeMinutes:     p.RebootNoticeMinutes,
			RebootForceAfterMinutes: p.RebootForceAfterMinutes,
			DeadlineDays:            p.DeadlineDays,
			RingID:                  strings.TrimSpace(p.RingID),
			Enabled:                 p.Enabled,
		}, nil
	case StepUpActionMaintenanceWindowDelete:
		var p stepUpMaintenanceWindowDeleteV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		wid := strings.TrimSpace(p.WindowID)
		if cid == "" || wid == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpMaintenanceWindowDeleteV1{ClientID: cid, WindowID: wid}, nil
	case StepUpActionBitLockerKeyReveal:
		var p stepUpBitLockerKeyRevealV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		kid := strings.TrimSpace(p.KeyID)
		did := strings.TrimSpace(p.DeviceID)
		mnt := strings.TrimSpace(p.Mount)
		if cid == "" || kid == "" || did == "" || mnt == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpBitLockerKeyRevealV1{ClientID: cid, KeyID: kid, DeviceID: did, Mount: mnt}, nil
	case StepUpActionBitLockerDisable:
		var p stepUpBitLockerDisableV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		did := strings.TrimSpace(p.DeviceID)
		mnt := strings.ToUpper(strings.TrimSpace(p.Mount))
		if cid == "" || did == "" || len(mnt) != 2 || mnt[0] < 'A' || mnt[0] > 'Z' || mnt[1] != ':' {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpBitLockerDisableV1{ClientID: cid, DeviceID: did, Mount: mnt}, nil

	// White label branding
	case StepUpActionMSPBrandingUpdate:
		var p stepUpMSPBrandingUpdateV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		name := strings.TrimSpace(p.Name)
		if name != "" && utf8.RuneCountInString(name) > 128 {
			return nil, auth.ErrStepUpMismatch
		}
		colour := strings.TrimSpace(p.Colour)
		if colour != "" {
			if len(colour) != 7 || colour[0] != '#' {
				return nil, auth.ErrStepUpMismatch
			}
			for i := 1; i < 7; i++ {
				c := colour[i]
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
					return nil, auth.ErrStepUpMismatch
				}
			}
		}
		return stepUpMSPBrandingUpdateV1{Name: name, Colour: colour}, nil
	case StepUpActionMSPLogoUpload:
		var p stepUpMSPLogoUploadV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		logoSHA256 := strings.ToLower(strings.TrimSpace(p.LogoSHA256))
		if logoSHA256 == "" || len(logoSHA256) != 64 {
			return nil, auth.ErrStepUpMismatch
		}
		for _, c := range logoSHA256 {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return nil, auth.ErrStepUpMismatch
			}
		}
		return stepUpMSPLogoUploadV1{LogoSHA256: logoSHA256}, nil
	case StepUpActionMSPLogoDelete:
		return struct{}{}, nil
	case StepUpActionClientLogoUpload:
		var p stepUpClientLogoActionV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		if cid == "" {
			return nil, auth.ErrStepUpMismatch
		}
		logoSHA256 := strings.ToLower(strings.TrimSpace(p.LogoSHA256))
		if logoSHA256 == "" || len(logoSHA256) != 64 {
			return nil, auth.ErrStepUpMismatch
		}
		for _, c := range logoSHA256 {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return nil, auth.ErrStepUpMismatch
			}
		}
		return stepUpClientLogoActionV1{ClientID: cid, LogoSHA256: logoSHA256}, nil
	case StepUpActionClientLogoDelete:
		var p stepUpClientLogoActionV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		if cid == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpClientLogoActionV1{ClientID: cid}, nil
	case StepUpActionShadowCopyRestore:
		var p stepUpShadowCopyRestoreV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		rid := strings.TrimSpace(p.RequestID)
		if cid == "" || rid == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpShadowCopyRestoreV1{ClientID: cid, RequestID: rid}, nil
	case StepUpActionSoftwareInstall:
		var p stepUpSoftwareInstallV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		pkgID := strings.TrimSpace(p.PackageID)
		src := strings.TrimSpace(p.Source)
		ver := strings.TrimSpace(p.Version)
		if cid == "" || pkgID == "" || src == "" || ver == "" || p.TargetCount < 1 {
			return nil, auth.ErrStepUpMismatch
		}
		if src != "winget" && src != "msstore" {
			return nil, auth.ErrStepUpMismatch
		}
		targetIDs, err := normalizeStepUpTargets(p.TargetIDs)
		if err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		if len(targetIDs) != p.TargetCount {
			return nil, auth.ErrStepUpMismatch
		}
		sha := strings.ToLower(strings.TrimSpace(p.InstallerSHA256))
		if len(sha) != 64 {
			return nil, auth.ErrStepUpMismatch
		}
		for _, c := range sha {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return nil, auth.ErrStepUpMismatch
			}
		}
		return stepUpSoftwareInstallV1{
			ClientID: cid, PackageID: pkgID, Source: src, Version: ver, InstallerSHA256: sha,
			TargetCount: p.TargetCount,
			TargetIDs:   targetIDs,
		}, nil
	case StepUpActionSoftwareUninstall:
		var p stepUpSoftwareUninstallV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		pkgID := strings.TrimSpace(p.PackageID)
		ver := strings.TrimSpace(p.Version)
		if cid == "" || pkgID == "" || ver == "" || p.TargetCount < 1 {
			return nil, auth.ErrStepUpMismatch
		}
		targetIDs, err := normalizeStepUpTargets(p.TargetIDs)
		if err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		if len(targetIDs) != p.TargetCount {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpSoftwareUninstallV1{
			ClientID:    cid,
			PackageID:   pkgID,
			Version:     ver,
			TargetCount: p.TargetCount,
			TargetIDs:   targetIDs,
		}, nil
	case StepUpActionExposureConnectorCreate:
		var p stepUpExposureConnectorCreateV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		ctype := strings.TrimSpace(p.ConnectorType)
		name := strings.TrimSpace(p.Name)
		if cid == "" || (ctype != "hibp" && ctype != "hudsonrock") || name == "" || len(name) > 64 {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpExposureConnectorCreateV1{ClientID: cid, ConnectorType: ctype, Name: name}, nil
	case StepUpActionExposureConnectorUpdate:
		var p stepUpExposureConnectorUpdateV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		connID := strings.TrimSpace(p.ConnectorID)
		ctype := strings.TrimSpace(p.ConnectorType)
		if cid == "" || connID == "" || !isUUIDLiteral(connID) || (ctype != "" && ctype != "hibp" && ctype != "hudsonrock") {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpExposureConnectorUpdateV1{ClientID: cid, ConnectorID: connID, ConnectorType: ctype, HasAPIKey: p.HasAPIKey}, nil
	case StepUpActionExposureConnectorDelete:
		var p stepUpExposureConnectorDeleteV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		connID := strings.TrimSpace(p.ConnectorID)
		if cid == "" || connID == "" || !isUUIDLiteral(connID) {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpExposureConnectorDeleteV1{ClientID: cid, ConnectorID: connID}, nil
	case StepUpActionEmailConnectorCreate:
		var p stepUpEmailConnectorCreateV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		tid := strings.TrimSpace(p.TenantID)
		ctype := strings.TrimSpace(p.ConnectorType)
		name := strings.TrimSpace(p.Name)
		if tid == "" || !isUUIDLiteral(tid) || (ctype != "microsoft365" && ctype != "cpanel") || name == "" || len(name) > 64 {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpEmailConnectorCreateV1{TenantID: tid, ConnectorType: ctype, Name: name}, nil
	case StepUpActionEmailConnectorUpdate:
		var p stepUpEmailConnectorUpdateV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		tid := strings.TrimSpace(p.TenantID)
		connID := strings.TrimSpace(p.ConnectorID)
		ctype := strings.TrimSpace(p.ConnectorType)
		if tid == "" || !isUUIDLiteral(tid) || connID == "" || !isUUIDLiteral(connID) || (ctype != "" && ctype != "microsoft365" && ctype != "cpanel") {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpEmailConnectorUpdateV1{TenantID: tid, ConnectorID: connID, ConnectorType: ctype, HasSecret: p.HasSecret}, nil
	case StepUpActionEmailConnectorDelete:
		var p stepUpEmailConnectorDeleteV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		tid := strings.TrimSpace(p.TenantID)
		connID := strings.TrimSpace(p.ConnectorID)
		if tid == "" || !isUUIDLiteral(tid) || connID == "" || !isUUIDLiteral(connID) {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpEmailConnectorDeleteV1{TenantID: tid, ConnectorID: connID}, nil
	case StepUpActionSiteDelete:
		var p stepUpSiteDeleteV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		sid := strings.TrimSpace(p.SiteID)
		if cid == "" || !isUUIDLiteral(cid) || sid == "" || !isUUIDLiteral(sid) {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpSiteDeleteV1{ClientID: cid, SiteID: sid}, nil
	case StepUpActionEmailConnectorTest:
		var p stepUpEmailConnectorTestV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		tid := strings.TrimSpace(p.TenantID)
		connID := strings.TrimSpace(p.ConnectorID)
		if tid == "" || !isUUIDLiteral(tid) || connID == "" || !isUUIDLiteral(connID) {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpEmailConnectorTestV1{TenantID: tid, ConnectorID: connID}, nil
	case StepUpActionFeatureFlagVault,
		StepUpActionFeatureFlagRansomwareRestore,
		StepUpActionFeatureFlagSoftwareInstall,
		StepUpActionFeatureFlagApplicationControl,
		StepUpActionFeatureFlagMacAgentEnrollment,
		StepUpActionFeatureFlagHomeSignup:
		var p stepUpFeatureFlagV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		flag := strings.TrimSpace(p.Flag)
		validFlags := map[string]bool{
			"vault":                true,
			"ransomware_restore":   true,
			"software_install":     true,
			"application_control":  true,
			"mac_agent_enrollment": true,
			"home_signup":          true,
		}
		if !validFlags[flag] {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpFeatureFlagV1{Flag: flag, Enabled: p.Enabled}, nil
	case StepUpActionPwnedPasswordSettings:
		var p stepUpPwnedPasswordSettingsV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		mode := strings.ToLower(strings.TrimSpace(p.Mode))
		if mode != "online" && mode != "offline" && mode != "off" {
			return nil, auth.ErrStepUpMismatch
		}
		if mode == "offline" && strings.TrimSpace(p.FilterPath) == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpPwnedPasswordSettingsV1{Mode: mode, FilterPath: strings.TrimSpace(p.FilterPath)}, nil
	case StepUpActionClientVaultMemberAdd:
		var p stepUpClientVaultMemberAddV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil || p.ClientVaultID == "" || p.UserID == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpClientVaultMemberAddV1{
			ClientVaultID: strings.TrimSpace(p.ClientVaultID),
			UserID:        strings.TrimSpace(p.UserID),
		}, nil
	case StepUpActionClientVaultMemberRemove:
		var p stepUpClientVaultMemberRemoveV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil || p.ClientVaultID == "" || p.RemovedUserID == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpClientVaultMemberRemoveV1{
			ClientVaultID: strings.TrimSpace(p.ClientVaultID),
			RemovedUserID: strings.TrimSpace(p.RemovedUserID),
		}, nil
	case StepUpActionPolicyAssign:
		var p stepUpPolicyAssignV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		tid := strings.TrimSpace(p.TemplateID)
		sha := strings.ToLower(strings.TrimSpace(p.DeviceIDsSHA256))
		if cid == "" || tid == "" || p.TemplateVersion < 1 || len(sha) != 64 {
			return nil, auth.ErrStepUpMismatch
		}
		for _, c := range sha {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return nil, auth.ErrStepUpMismatch
			}
		}
		return stepUpPolicyAssignV1{
			ClientID:        cid,
			TemplateID:      tid,
			TemplateVersion: p.TemplateVersion,
			DeviceIDsSHA256: sha,
		}, nil
	case StepUpActionPolicyOverrideSet:
		var p stepUpPolicyOverrideSetV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		did, err := normalizeDeviceID(p.DeviceID)
		if err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		tid := strings.TrimSpace(p.TemplateID)
		if cid == "" || tid == "" || p.TemplateVersion < 1 {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpPolicyOverrideSetV1{
			ClientID:        cid,
			DeviceID:        did,
			TemplateID:      tid,
			TemplateVersion: p.TemplateVersion,
		}, nil
	case StepUpActionPolicyOverrideDelete:
		var p stepUpPolicyOverrideDeleteV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		did, err := normalizeDeviceID(p.DeviceID)
		if err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		if cid == "" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpPolicyOverrideDeleteV1{
			ClientID: cid,
			DeviceID: did,
		}, nil

	case StepUpActionScriptRun:
		return buildScriptRunStepUpTarget(rawPayload)
	case StepUpActionProcessKill:
		return buildProcessKillStepUpTarget(rawPayload)
	case StepUpActionServiceRestart:
		return buildServiceRestartStepUpTarget(rawPayload)
	case StepUpActionWindowsUpdateInstall:
		return buildWindowsUpdateInstallStepUpTarget(rawPayload)
	case StepUpActionUpdateApproval:
		var p stepUpUpdateApprovalV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		kb := strings.ToUpper(strings.TrimSpace(p.KB))
		decision := strings.ToLower(strings.TrimSpace(p.Decision))
		cid := strings.TrimSpace(p.ClientID)
		if cid == "" || !isValidKBFormat(kb) || (decision != "pending" && decision != "approved" && decision != "declined") {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpUpdateApprovalV1{ClientID: cid, KB: kb, Decision: decision}, nil
	case StepUpActionRemoteUnattended:
		var p stepUpRemoteUnattendedV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		did, err := normalizeDeviceID(p.DeviceID)
		if err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		mode := strings.TrimSpace(p.Mode)
		if cid == "" || mode != "unattended" {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpRemoteUnattendedV1{
			ClientID: cid,
			DeviceID: did,
			Mode:     mode,
		}, nil
	case StepUpActionDeviceRemoteSession:
		var p stepUpDeviceRemoteSessionV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		did, err := normalizeDeviceID(p.DeviceID)
		if err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		mode := strings.TrimSpace(p.Mode)
		if cid == "" || (mode != "attended" && mode != "unattended") {
			return nil, auth.ErrStepUpMismatch
		}
		return stepUpDeviceRemoteSessionV1{
			ClientID: cid,
			DeviceID: did,
			Mode:     mode,
		}, nil
	case StepUpActionRemoteRelayUpdate:
		var p stepUpRemoteRelayUpdateV1
		if err := decodeStrictRaw(rawPayload, &p); err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		cid := strings.TrimSpace(p.ClientID)
		relayHost, err := ValidateRemoteRelayHost(p.RelayHost)
		if cid == "" || err != nil {
			return nil, auth.ErrStepUpMismatch
		}
		keySHA := strings.ToLower(strings.TrimSpace(p.RelayPublicKeySHA256))
		if len(keySHA) != 64 {
			return nil, auth.ErrStepUpMismatch
		}
		for _, c := range keySHA {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return nil, auth.ErrStepUpMismatch
			}
		}
		return stepUpRemoteRelayUpdateV1{
			ClientID:             cid,
			RelayHost:            relayHost,
			RelayPublicKeySHA256: keySHA,
		}, nil
	case StepUpActionHomeWindowsUpdateInstall:
		return buildHomeWindowsUpdateInstallStepUpTarget(rawPayload)
	case StepUpActionHomeSoftwareUninstall:
		return buildHomeSoftwareUninstallStepUpTarget(rawPayload)
	default:
		return nil, auth.ErrStepUpMismatch
	}
}

func buildWindowsUpdateInstallStepUpTarget(rawPayload json.RawMessage) (any, error) {
	var p stepUpWindowsUpdateInstallV1
	if err := decodeStrictRaw(rawPayload, &p); err != nil {
		return nil, auth.ErrStepUpMismatch
	}
	cid := strings.TrimSpace(p.ClientID)
	did := strings.TrimSpace(p.DeviceID)
	kb := strings.TrimSpace(strings.ToUpper(p.KB))
	if cid == "" || did == "" || kb == "" || !isValidKBFormat(kb) || p.TargetCount < 1 {
		return nil, auth.ErrStepUpMismatch
	}
	targetIDs, err := normalizeStepUpTargets(p.TargetIDs)
	if err != nil {
		return nil, auth.ErrStepUpMismatch
	}
	if len(targetIDs) != p.TargetCount {
		return nil, auth.ErrStepUpMismatch
	}
	return stepUpWindowsUpdateInstallV1{
		ClientID:    cid,
		DeviceID:    did,
		KB:          kb,
		Title:       strings.TrimSpace(p.Title),
		Severity:    strings.TrimSpace(p.Severity),
		TargetCount: p.TargetCount,
		TargetIDs:   targetIDs,
	}, nil
}

func buildHomeWindowsUpdateInstallStepUpTarget(rawPayload json.RawMessage) (any, error) {
	var p stepUpHomeWindowsUpdateInstallV1
	if err := decodeStrictRaw(rawPayload, &p); err != nil {
		return nil, auth.ErrStepUpMismatch
	}
	tid := strings.TrimSpace(p.TenantID)
	did := strings.TrimSpace(p.DeviceID)
	kb := strings.TrimSpace(strings.ToUpper(p.KB))
	if tid == "" || did == "" || kb == "" || !isValidKBFormat(kb) || p.TargetCount < 1 {
		return nil, auth.ErrStepUpMismatch
	}
	targetIDs, err := normalizeStepUpTargets(p.TargetIDs)
	if err != nil {
		return nil, auth.ErrStepUpMismatch
	}
	if len(targetIDs) != p.TargetCount {
		return nil, auth.ErrStepUpMismatch
	}
	return stepUpHomeWindowsUpdateInstallV1{
		TenantID:    tid,
		DeviceID:    did,
		KB:          kb,
		TargetCount: p.TargetCount,
		TargetIDs:   targetIDs,
	}, nil
}

func buildHomeSoftwareUninstallStepUpTarget(rawPayload json.RawMessage) (any, error) {
	var p stepUpHomeSoftwareUninstallV1
	if err := decodeStrictRaw(rawPayload, &p); err != nil {
		return nil, auth.ErrStepUpMismatch
	}
	tid := strings.TrimSpace(p.TenantID)
	did := strings.TrimSpace(p.DeviceID)
	pkgID := strings.TrimSpace(p.PackageID)
	ver := strings.TrimSpace(p.Version)
	if tid == "" || did == "" || pkgID == "" || ver == "" || p.TargetCount < 1 {
		return nil, auth.ErrStepUpMismatch
	}
	if !softwarePackageIDPattern.MatchString(pkgID) || !softwareVersionPattern.MatchString(ver) {
		return nil, auth.ErrStepUpMismatch
	}
	targetIDs, err := normalizeStepUpTargets(p.TargetIDs)
	if err != nil {
		return nil, auth.ErrStepUpMismatch
	}
	if len(targetIDs) != p.TargetCount {
		return nil, auth.ErrStepUpMismatch
	}
	return stepUpHomeSoftwareUninstallV1{
		TenantID:    tid,
		DeviceID:    did,
		PackageID:   pkgID,
		Version:     ver,
		TargetCount: p.TargetCount,
		TargetIDs:   targetIDs,
	}, nil
}

func buildProcessKillStepUpTarget(rawPayload json.RawMessage) (any, error) {
	var p stepUpProcessKillV1
	if err := decodeStrictRaw(rawPayload, &p); err != nil {
		return nil, auth.ErrStepUpMismatch
	}
	cid := strings.TrimSpace(p.ClientID)
	pn := strings.TrimSpace(p.ProcessName)
	if cid == "" || pn == "" || len(pn) > 200 || p.TargetCount < 1 {
		return nil, auth.ErrStepUpMismatch
	}
	// Hardcoded protected process names (B-017 R2.6). Never killable by signed
	// command, regardless of signature count.
	lower := strings.ToLower(pn)
	if signedcmd.ProcessKillDenylist[lower] {
		return nil, auth.ErrStepUpMismatch
	}
	targetIDs, err := normalizeStepUpTargets(p.TargetIDs)
	if err != nil || len(targetIDs) != p.TargetCount {
		return nil, auth.ErrStepUpMismatch
	}
	return stepUpProcessKillV1{
		ClientID:    cid,
		ProcessName: pn,
		TargetCount: p.TargetCount,
		TargetIDs:   targetIDs,
	}, nil
}

func buildServiceRestartStepUpTarget(rawPayload json.RawMessage) (any, error) {
	var p stepUpServiceRestartV1
	if err := decodeStrictRaw(rawPayload, &p); err != nil {
		return nil, auth.ErrStepUpMismatch
	}
	cid := strings.TrimSpace(p.ClientID)
	sn := strings.TrimSpace(p.ServiceName)
	if cid == "" || sn == "" || len(sn) > 200 || p.TargetCount < 1 {
		return nil, auth.ErrStepUpMismatch
	}
	if strings.ContainsAny(sn, "*?[]/\\") || signedcmd.ServiceRestartDenylist[strings.ToLower(sn)] {
		return nil, auth.ErrStepUpMismatch
	}
	targetIDs, err := normalizeStepUpTargets(p.TargetIDs)
	if err != nil || len(targetIDs) != p.TargetCount {
		return nil, auth.ErrStepUpMismatch
	}
	return stepUpServiceRestartV1{
		ClientID:    cid,
		ServiceName: sn,
		TargetCount: p.TargetCount,
		TargetIDs:   targetIDs,
	}, nil
}

func applySMTPPresetDefaults(cfg SMTPSettings) SMTPSettings {
	for _, p := range BuiltinSMTPPresets() {
		if p.ID == cfg.Preset && p.Host != "" {
			if cfg.Host == "" {
				cfg.Host = p.Host
			}
			if cfg.Port == 0 {
				cfg.Port = p.Port
			}
			if cfg.TLSMode == "" {
				cfg.TLSMode = p.TLSMode
			}
		}
	}
	return cfg
}

// requireActionStepUp enforces action-bound WebAuthn step-up on every trust
// boundary change using the server-built canonical target struct and immutable
// session UUID.
func (s *Server) requireActionStepUp(w http.ResponseWriter, r *http.Request, actionType string, target any, proof *auth.ActionStepUpProof) bool {
	sess, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return false
	}
	if proof == nil || strings.TrimSpace(proof.StepUpID) == "" {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":       "step_up_required",
			"code":        "step_up_required",
			"action_type": actionType,
		})
		return false
	}
	if err := s.deps.Auth.VerifyActionStepUpTarget(r.Context(), proof.StepUpID, adm.ID, sess.ID, actionType, 1, target, proof.Assertion); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":       "step_up_verification_failed",
			"code":        "step_up_failed",
			"action_type": actionType,
		})
		return false
	}
	return true
}

func (s *Server) handleStepUpBeginV2(w http.ResponseWriter, r *http.Request) {
	sess, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var body struct {
		ActionType string          `json:"action_type"`
		Payload    json.RawMessage `json:"payload"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid step-up request")
		return
	}
	target, err := buildServerStepUpTarget(body.ActionType, body.Payload)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid step-up action or target payload")
		return
	}
	id, ch, _, err := s.deps.Auth.BeginActionStepUpTarget(r.Context(), adm.ID, sess.ID, body.ActionType, 1, target)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Name the admin's own sign in passkeys so the browser offers only those.
	// A remote action passkey can live in the same password manager and would
	// otherwise be offered here, and choosing it fails the step up.
	allow := make([]string, 0, len(adm.Passkeys))
	for _, k := range adm.Passkeys {
		allow = append(allow, base64.RawURLEncoding.EncodeToString(k.CredentialID))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"stepup_id":         id,
		"challenge":         base64.RawURLEncoding.EncodeToString(ch),
		"allow_credentials": allow,
	})
}

func (s *Server) handleUpdateAdminRole(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var body struct {
		Role      string                  `json:"role"`
		TenantIDs []string                `json:"tenant_ids,omitempty"`
		StepUp    *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid role change payload")
		return
	}
	target := canonicalRoleTarget(r.PathValue("adminID"), body.Role, body.TenantIDs)
	if !s.requireActionStepUp(w, r, StepUpActionTeamRoleChange, target, body.StepUp) {
		return
	}
	// Execute strictly from the verified canonical target struct.
	if err := s.deps.Auth.UpdateAdminRole(r.Context(), adm.ID, target.TargetAdminID, auth.Role(target.Role), target.TenantIDs); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"admin_id":   target.TargetAdminID,
		"role":       target.Role,
		"tenant_ids": target.TenantIDs,
	})
}

func defaultOIDCProviderName(preset, issuer string) string {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "entra":
		return "Microsoft Entra ID"
	case "google":
		return "Google Workspace"
	case "okta":
		return "Okta"
	}
	if u, err := url.Parse(strings.TrimSpace(issuer)); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return "OpenID Connect"
}

// handleOIDCStart and handleOIDCCallback are intentionally disabled until the B-093 design (discovery, safe HTTP client, bound provider) is implemented.
// The earlier draft used a raw HTTP client and Keycloak only paths. Sign in with SSO is not offered until it is done properly.
func (s *Server) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusBadRequest, "SSO sign in is not available in this build yet")
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusBadRequest, "SSO sign in is not available in this build yet")
}

func (s *Server) handleGetOIDCProviders(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	allProviders, err := s.deps.Store.ListOIDCProviders(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load OIDC SSO settings")
		return
	}
	var installation *OIDCProviderSettings
	clients := make([]OIDCProviderSettings, 0)
	for _, p := range allProviders {
		p.ClientSecret = "" // defensive: never expose client secrets on read
		if p.Scope == "installation" {
			if adm.IsMSPAdmin() && installation == nil {
				cp := p
				installation = &cp
			}
			continue
		}
		if p.Scope == "client" && p.ClientID != "" && adm.CanAccessTenant(p.ClientID) {
			clients = append(clients, p)
		}
	}
	callbackURL := strings.TrimRight(strings.TrimSpace(s.deps.CanonicalOrigin), "/") + auth.OIDCCallbackPath
	writeJSON(w, http.StatusOK, map[string]any{
		"callback_url":            callbackURL,
		"can_manage_installation": adm.IsMSPAdmin(),
		"installation":            installation,
		"clients":                 clients,
	})
}

func (s *Server) handleSaveOIDCProvider(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var body struct {
		Scope               string                  `json:"scope"`
		ClientID            string                  `json:"client_id,omitempty"`
		Preset              string                  `json:"preset,omitempty"`
		Name                string                  `json:"name,omitempty"`
		Issuer              string                  `json:"issuer"`
		ClientAppID         string                  `json:"client_app_id"`
		ClientSecret        string                  `json:"client_secret,omitempty"`
		Scopes              string                  `json:"scopes,omitempty"`
		AllowedEntraTenants []string                `json:"allowed_entra_tenants,omitempty"`
		RequiredGoogleHD    string                  `json:"required_google_hd,omitempty"`
		AllowLANHost        string                  `json:"allow_lan_host,omitempty"`
		Enabled             *bool                   `json:"enabled,omitempty"`
		StepUp              *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid OIDC provider payload")
		return
	}
	// Compute client_secret SHA-256 for step-up binding
	clientSecretTrimmed := strings.TrimSpace(body.ClientSecret)
	var clientSecretSHA256 string
	if clientSecretTrimmed != "" {
		hash := sha256.Sum256([]byte(clientSecretTrimmed))
		clientSecretSHA256 = hex.EncodeToString(hash[:])
	}

	target := stepUpOIDCConfigV1{
		Scope:               strings.ToLower(strings.TrimSpace(body.Scope)),
		ClientID:            strings.TrimSpace(body.ClientID),
		Preset:              strings.ToLower(strings.TrimSpace(body.Preset)),
		Name:                strings.TrimSpace(body.Name),
		Issuer:              strings.TrimSpace(body.Issuer),
		ClientAppID:         strings.TrimSpace(body.ClientAppID),
		ClientSecretSHA256:  clientSecretSHA256,
		Scopes:              strings.TrimSpace(body.Scopes),
		AllowedEntraTenants: normalizeSortedStrings(body.AllowedEntraTenants),
		RequiredGoogleHD:    strings.ToLower(strings.TrimSpace(body.RequiredGoogleHD)),
		AllowLANHost:        strings.ToLower(strings.TrimSpace(body.AllowLANHost)),
		Enabled:             body.Enabled,
	}
	// Reject viewers before any scope check, step-up, or store access.
	if target.Scope == "client" {
		r.SetPathValue("clientID", target.ClientID)
	}
	if !requireWriteRole(w, r) {
		return
	}
	if target.Scope == "installation" {
		if !adm.IsMSPAdmin() || target.ClientID != "" {
			writeError(w, http.StatusForbidden, "installation OIDC config requires MSP admin scope")
			return
		}
	} else if target.Scope == "client" {
		if target.ClientID == "" || !adm.CanWriteTenant(target.ClientID) {
			writeError(w, http.StatusForbidden, "client OIDC config access denied")
			return
		}
	} else {
		writeError(w, http.StatusBadRequest, "scope must be installation or client")
		return
	}
	if target.ClientAppID == "" || len(target.ClientAppID) > 256 {
		writeError(w, http.StatusBadRequest, "client_app_id is required (max 256 characters)")
		return
	}
	if err := oidc.ValidateProviderIssuer(target.Issuer, target.AllowedEntraTenants); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.requireActionStepUp(w, r, StepUpActionOIDCConfig, target, body.StepUp) {
		return
	}
	enabled := true
	if target.Enabled != nil {
		enabled = *target.Enabled
	}
	name := target.Name
	if name == "" {
		name = defaultOIDCProviderName(target.Preset, target.Issuer)
	}
	scopes := target.Scopes
	if scopes == "" {
		scopes = "openid email profile"
	}
	// Execute strictly from verified target struct (ClientSecret is write-only and encrypted at rest).
	saved, err := s.deps.Store.SaveOIDCProvider(r.Context(), OIDCProviderSettings{
		Scope:               target.Scope,
		ClientID:            target.ClientID,
		Preset:              target.Preset,
		Name:                name,
		Issuer:              target.Issuer,
		ClientAppID:         target.ClientAppID,
		ClientSecret:        strings.TrimSpace(body.ClientSecret),
		Scopes:              scopes,
		AllowedEntraTenants: target.AllowedEntraTenants,
		RequiredGoogleHD:    target.RequiredGoogleHD,
		AllowLANHost:        target.AllowLANHost,
		Enabled:             enabled,
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to save OIDC provider settings")
		return
	}
	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: target.ClientID,
		Actor:    adm.ID,
		Action:   "oidc_provider.save",
		Target:   name,
		Details: map[string]string{
			"scope":              target.Scope,
			"preset":             target.Preset,
			"enabled":            fmt.Sprintf("%v", enabled),
			"credential_present": fmt.Sprintf("%v", clientSecretTrimmed != ""),
		},
	})
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteOIDCProvider(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var body struct {
		Scope    string                  `json:"scope"`
		ClientID string                  `json:"client_id,omitempty"`
		StepUp   *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid OIDC delete payload")
		return
	}
	target := stepUpOIDCDeleteV1{
		Scope:    strings.ToLower(strings.TrimSpace(body.Scope)),
		ClientID: strings.TrimSpace(body.ClientID),
	}
	// Reject viewers before any scope check, step-up, or store access.
	if target.Scope == "client" {
		r.SetPathValue("clientID", target.ClientID)
	}
	if !requireWriteRole(w, r) {
		return
	}
	if target.Scope == "installation" {
		if !adm.IsMSPAdmin() || target.ClientID != "" {
			writeError(w, http.StatusForbidden, "installation OIDC config requires MSP admin scope")
			return
		}
	} else if target.Scope == "client" {
		if target.ClientID == "" || !adm.CanWriteTenant(target.ClientID) {
			writeError(w, http.StatusForbidden, "client OIDC config access denied")
			return
		}
	} else {
		writeError(w, http.StatusBadRequest, "scope must be installation or client")
		return
	}
	if !s.requireActionStepUp(w, r, StepUpActionOIDCDelete, target, body.StepUp) {
		return
	}
	if err := s.deps.Store.DeleteOIDCProvider(r.Context(), target.Scope, target.ClientID); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "OIDC provider not configured")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete OIDC provider settings")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":   true,
		"scope":     target.Scope,
		"client_id": target.ClientID,
	})
}
