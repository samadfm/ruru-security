// SPDX-License-Identifier: AGPL-3.0-only
package settings

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
)

// ModuleName is the canonical name registered with internal/agent/modules.Manager.
const ModuleName = "settings"

// Weakening override duration bounds per ADR-029.
const (
	DefaultWeakeningDuration = 24 * time.Hour
	MaxWeakeningDuration     = 72 * time.Hour
)

// Windows DeviceInstall / RemovableStorage class GUIDs used for ADR-029 USB control
// (never disabling USBSTOR).
const (
	ClassGUIDDiskDrive = "{53f56307-b6bf-11d0-94f2-00a0c91efb8b}"
	ClassGUIDWPD       = "{eec5ad98-8080-425f-922a-dabf3de3f69a}"
	ClassGUIDWPDVolume = "{6ac27878-a6fa-4155-ba85-f98f491d4f33}"
	ClassGUIDRemovable = "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"
)

// Exclusion reason max length (arbitrary but reasonable bound for registry storage if ever persisted).
const MaxExclusionReasonLength = 256

// ASR Rule GUIDs per Microsoft Defender ASR reference and B-055 design.
// #nosec G101 -- These are Microsoft-defined ASR rule GUIDs (public constants), not secrets.
const (
	ASRGuidLSASSCredentialTheft    = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2" // Block credential stealing from LSASS
	ASRGuidVulnerableSignedDrivers = "56a863a9-875e-4185-98a7-b882c64b5ce5" // Block abuse of exploited vulnerable signed drivers
	ASRGuidWMIEventSubscription    = "e6db77e5-3df2-4cf1-b95a-636979351e5b" // Block persistence through WMI event subscription
	ASRGuidEmailExecutableContent  = "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550" // Block executable content from email client and webmail
	ASRGuidOfficeChildProcesses    = "d4f940ab-401b-4efc-aadc-ad5f3c50688a" // Block Office apps creating child processes
)

// BuiltInASRGuids returns the list of ASR rule GUIDs that Ruru manages.
func BuiltInASRGuids() []string {
	return []string{
		ASRGuidLSASSCredentialTheft,
		ASRGuidVulnerableSignedDrivers,
		ASRGuidWMIEventSubscription,
		ASRGuidEmailExecutableContent,
		ASRGuidOfficeChildProcesses,
	}
}

// Sentinel errors returned by the settings engine and native registry store.
var (
	ErrUnsupportedPlatform = errors.New("native Windows settings store is only supported on Windows")
	ErrRegistrySymlink     = errors.New("refused to follow registry symbolic link")
	ErrNotFound            = errors.New("registry value not found")
	ErrWeakeningRefused    = errors.New("setting weakens hardcoded security floor without valid 2-admin timed approval")
)

// DesiredPolicy defines the admin-configured desired state for managed Windows settings.
type DesiredPolicy struct {
	Defender   DefenderSettings   `json:"defender"`
	Firewall   FirewallSettings   `json:"firewall"`
	UAC        UACSettings        `json:"uac"`
	SMBv1      SMBv1Settings      `json:"smbv1"`
	USB        USBSettings        `json:"usb"`
	AppControl AppControlSettings `json:"app_control"`

	// WeakeningApproval optionally authorises a time-bounded weakening override
	// verified by 2 distinct admins (ADR-029).
	WeakeningApproval *WeakeningApproval `json:"weakening_approval,omitempty"`
}

// DefenderSettings controls Microsoft Defender preferences (excluding Tamper Protection,
// which is read-only per Microsoft design).
type DefenderSettings struct {
	Managed            bool     `json:"managed"`
	RealTimeProtection bool     `json:"real_time_protection"`
	BehaviorMonitoring bool     `json:"behavior_monitoring"`
	PUABlocking        bool     `json:"pua_blocking"`
	NetworkProtection  bool     `json:"network_protection"`
	Exclusions         []string `json:"exclusions,omitempty"`
}

// FirewallProfileState represents the state of a single firewall profile.
type FirewallProfileState struct {
	Enabled         bool   `json:"enabled"`
	DefaultInbound  string `json:"default_inbound"`  // "allow" or "block"
	DefaultOutbound string `json:"default_outbound"` // "allow" or "block"
}

// FirewallRule represents a single firewall rule managed by Ruru.
type FirewallRule struct {
	ID             string `json:"id"`
	Profile        string `json:"profile"`   // "domain", "private", "public"
	Direction      string `json:"direction"` // "inbound", "outbound"
	Action         string `json:"action"`    // "allow", "block"
	Name           string `json:"name"`
	Description    string `json:"description,omitempty"`
	LocalAddress   string `json:"local_address,omitempty"`
	RemoteAddress  string `json:"remote_address,omitempty"`
	Protocol       string `json:"protocol"` // "tcp", "udp", "any", "icmpv4", "icmpv6"
	LocalPort      string `json:"local_port,omitempty"`
	RemotePort     string `json:"remote_port,omitempty"`
	InterfaceTypes string `json:"interface_types,omitempty"` // "lan", "wireless", "ras", "any"
	Enabled        bool   `json:"enabled"`
	RuruOwned      bool   `json:"ruru_owned"`
}

// FirewallSettings controls Windows Firewall profile state and rules.
type FirewallSettings struct {
	Managed bool                 `json:"managed"`
	Domain  FirewallProfileState `json:"domain"`
	Private FirewallProfileState `json:"private"`
	Public  FirewallProfileState `json:"public"`
	Rules   []FirewallRule       `json:"rules,omitempty"`
}

// UACSettings controls Windows User Account Control level.
type UACSettings struct {
	Managed bool   `json:"managed"`
	Level   string `json:"level"` // "prompting_secure_desktop", "prompting", "never_notify", "disabled"
}

// SMBv1Settings controls legacy SMBv1 client and server state.
type SMBv1Settings struct {
	Managed  bool `json:"managed"`
	Disabled bool `json:"disabled"`
}

// USBSettings controls removable storage and WPD blocking via DeviceInstall restrictions.
type USBSettings struct {
	Managed bool   `json:"managed"`
	Mode    string `json:"mode"` // "allow", "read_only", "block"
}

// WeakeningApproval carries hardware WebAuthn assertions authorising a
// time-bounded weakening override for one specific device and setting (ADR-029).
//
// Security invariant: verified state and approver identities can
// NEVER be deserialized from JSON; they are populated exclusively by
// VerifyWeakeningApproval calling internal/approval.VerifyQuorumAdmins.
type WeakeningApproval struct {
	ApprovalID   string               `json:"approval_id"`
	DeviceID     string               `json:"device_id"`
	SettingKey   string               `json:"setting_key"`
	DesiredValue any                  `json:"desired_value"`
	IssuedBy     string               `json:"issued_by"`
	IssuedAt     time.Time            `json:"issued_at"`
	ExpiresAt    time.Time            `json:"expires_at"`
	Reason       string               `json:"reason"`
	Assertions   []approval.Assertion `json:"assertions"`

	// Unexported, json:"-" fields set only after cryptographic WebAuthn quorum verification.
	verified       bool     `json:"-"`
	verifiedAdmins []string `json:"-"`
}

// IsVerified reports whether this approval passed cryptographic WebAuthn quorum verification.
func (w *WeakeningApproval) IsVerified() bool {
	return w != nil && w.verified
}

// VerifiedAdmins returns a copy of the cryptographically verified admin IDs.
func (w *WeakeningApproval) VerifiedAdmins() []string {
	if w == nil || !w.verified {
		return nil
	}
	return append([]string(nil), w.verifiedAdmins...)
}

// SettingStatus records desired vs actual state and repair outcome for 1 setting.
type SettingStatus struct {
	Key           string    `json:"key"`
	Area          string    `json:"area"`
	Desired       any       `json:"desired"`
	ActualBefore  any       `json:"actual_before"`
	ActualAfter   any       `json:"actual_after"`
	Drifted       bool      `json:"drifted"`
	Repaired      bool      `json:"repaired"`
	TamperBlocked bool      `json:"tamper_blocked,omitempty"`
	FloorClamped  bool      `json:"floor_clamped,omitempty"`
	Error         string    `json:"error,omitempty"`
	CheckedAt     time.Time `json:"checked_at"`
}

// DriftAlert is published onto the agent EventBus when drift is detected,
// repaired, blocked by Tamper Protection, or reverted on override expiry.
type DriftAlert struct {
	Key       string    `json:"key"`
	Area      string    `json:"area"`
	Action    string    `json:"action"` // "drift_repaired", "drift_blocked", "floor_refused", "override_expired"
	Desired   any       `json:"desired"`
	Observed  any       `json:"observed"`
	Detail    string    `json:"detail"`
	Timestamp time.Time `json:"timestamp"`
}

// USBEnforcementEvent represents a USB control enforcement action that should be reported as a detection.
type USBEnforcementEvent struct {
	Action        string    `json:"action"` // "blocked", "restricted"
	Mode          string    `json:"mode"`   // "block", "read_only"
	Detail        string    `json:"detail"`
	Timestamp     time.Time `json:"timestamp"`
	ExceptionID   string    `json:"exception_id,omitempty"`
	ExceptionMode string    `json:"exception_mode,omitempty"`
}

// ReconcileResult summarises one desired-state check and repair cycle.
type ReconcileResult struct {
	CheckedAt            time.Time             `json:"checked_at"`
	TamperProtected      bool                  `json:"tamper_protected"`
	OverrideExpired      bool                  `json:"override_expired,omitempty"`
	Statuses             []SettingStatus       `json:"statuses"`
	Alerts               []DriftAlert          `json:"alerts,omitempty"`
	USBEnforcementEvents []USBEnforcementEvent `json:"usb_enforcement_events,omitempty"`
}

// RegStore abstracts safe, non-reparse HKLM Windows Registry reads and writes.
type RegStore interface {
	ReadDWORD(path, name string) (uint32, bool, error)
	WriteDWORD(path, name string, value uint32) error
	WriteString(path, name, value string) error
	DeleteValue(path, name string) error
	ReadString(path, name string) (string, bool, error)
	ReadStrings(path string) ([]string, error)
}

// SettingState represents the effective state of a managed setting on the device.
type SettingState string

const (
	StateApplied                   SettingState = "applied"
	StatePending                   SettingState = "pending"
	StateNotEffective              SettingState = "not_effective"
	StateManagedByGroupPolicy      SettingState = "managed_by_group_policy"
	StateManagedByIntune           SettingState = "managed_by_intune"
	StateBlockedByTamperProtection SettingState = "blocked_by_tamper_protection"
	StateChangedOnDevice           SettingState = "changed_on_device"
	StateFailed                    SettingState = "failed"
)

// SettingStatusV2 extends SettingStatus with the detailed state and ownership info.
type SettingStatusV2 struct {
	SettingStatus
	State              SettingState `json:"state"`
	OwnedByGP          bool         `json:"owned_by_gp,omitempty"`
	OwnedByIntune      bool         `json:"owned_by_intune,omitempty"`
	EffectiveValue     any          `json:"effective_value,omitempty"`
	NotEffectiveReason string       `json:"not_effective_reason,omitempty"`
}

// ASRRuleState represents the state of an Attack Surface Reduction rule.
type ASRRuleState string

const (
	ASROff   ASRRuleState = "off"
	ASRAudit ASRRuleState = "audit"
	ASRBlock ASRRuleState = "block"
)

// ControlledFolderAccessState represents the state of Controlled Folder Access.
type ControlledFolderAccessState string

const (
	CFAOff   ControlledFolderAccessState = "off"
	CFAAudit ControlledFolderAccessState = "audit"
	CFABlock ControlledFolderAccessState = "block"
)

// CloudBlockLevel represents the Microsoft Defender cloud protection level.
type CloudBlockLevel string

const (
	CloudBlockDefault       CloudBlockLevel = "default"
	CloudBlockHigh          CloudBlockLevel = "high"
	CloudBlockHighPlus      CloudBlockLevel = "high_plus"
	CloudBlockZeroTolerance CloudBlockLevel = "zero_tolerance"
)

// CloudProtectionLevel represents the Microsoft Defender MAPS membership level.
type CloudProtectionLevel string

const (
	CloudProtectionOff      CloudProtectionLevel = "off"
	CloudProtectionBasic    CloudProtectionLevel = "basic"
	CloudProtectionAdvanced CloudProtectionLevel = "advanced"
)

// SampleSubmissionLevel represents the Microsoft Defender automatic sample submission level.
type SampleSubmissionLevel string

const (
	SampleSubmissionSafe   SampleSubmissionLevel = "safe"   // Send safe samples only (0)
	SampleSubmissionAlways SampleSubmissionLevel = "always" // Send all samples (1)
	SampleSubmissionNever  SampleSubmissionLevel = "never"  // Never send samples (2)
)

// ScanSchedule represents a scheduled scan configuration.
type ScanSchedule struct {
	Type      string `json:"type"`                  // "quick" or "full"
	Frequency string `json:"frequency"`             // "daily" or "weekly"
	Time      string `json:"time"`                  // "HH:MM" in local time
	DayOfWeek *int   `json:"day_of_week,omitempty"` // 0=Sunday, 1=Monday, ..., 6=Saturday (only for weekly)
}

// ExclusionConfig represents Defender exclusions with reason and expiry.
type ExclusionConfig struct {
	Paths      []ExclusionEntry `json:"paths"`
	Extensions []ExclusionEntry `json:"extensions"`
	Processes  []ExclusionEntry `json:"processes"`
}

// ExclusionEntry is a single exclusion with reason and expiry (max 90 days).
type ExclusionEntry struct {
	Value     string    `json:"value"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

// AgentSettings controls the Ruru agent UI and update behavior.
// Pointers allow distinguishing between "not set" (nil) and explicit false/empty.
type AgentSettings struct {
	TrayVisible     *bool   `json:"tray_visible,omitempty"`
	ScanPermissions *string `json:"scan_permissions,omitempty"` // "admin_only", "all_users"
	UpdateChannel   *string `json:"update_channel,omitempty"`   // "stable", "canary"
}

// AppControlMode represents the application control enforcement mode.
type AppControlMode string

const (
	AppControlOff     AppControlMode = "off"
	AppControlAudit   AppControlMode = "audit"
	AppControlEnforce AppControlMode = "enforce"
)

// AppControlAllowListEntry represents a single allow list entry.
type AppControlAllowListEntry struct {
	Type         string `json:"type"`          // "publisher", "path", "hash"
	Value        string `json:"value"`         // certificate thumbprint, path, or SHA-256
	FriendlyName string `json:"friendly_name"` // human readable name
}

// AppControlSettings holds the application control configuration.
type AppControlSettings struct {
	Managed         bool                       `json:"managed"`
	Mode            AppControlMode             `json:"mode"`                 // off, audit, enforce
	AuditPeriodDays int                        `json:"audit_period_days"`    // minimum days in audit before enforce
	AllowList       []AppControlAllowListEntry `json:"allow_list,omitempty"` // publisher, path, hash allow rules
}

// ASRSettings holds the ASR rule states (keyed by GUID).
type ASRSettings map[string]ASRRuleState

// VaultSettings controls the Ruru browser extension deployment via enterprise policy.
type VaultSettings struct {
	Managed           bool   `json:"managed"`
	DeployExtension   bool   `json:"deploy_extension"`
	ChromeExtensionID string `json:"chrome_extension_id,omitempty"`
	EdgeExtensionID   string `json:"edge_extension_id,omitempty"`
}

// DesiredPolicyV2 is the full policy template schema matching B-055.
type DesiredPolicyV2 struct {
	Defender          DefenderSettingsV2 `json:"defender"`
	Firewall          FirewallSettings   `json:"firewall"`
	ASR               ASRSettings        `json:"asr"`
	Exclusions        ExclusionConfig    `json:"exclusions"`
	Agent             AgentSettings      `json:"agent"`
	USB               USBSettings        `json:"usb"`
	AppControl        AppControlSettings `json:"app_control"`
	Vault             VaultSettings      `json:"vault"`
	WeakeningApproval *WeakeningApproval `json:"weakening_approval,omitempty"`
}

// DefenderSettingsV2 extends DefenderSettings with B-055 fields.
type DefenderSettingsV2 struct {
	Managed                          bool                        `json:"managed"`
	RealTimeProtection               bool                        `json:"real_time_protection"`
	BehaviorMonitoring               bool                        `json:"behavior_monitoring"`
	PUABlocking                      bool                        `json:"pua_blocking"`
	NetworkProtection                bool                        `json:"network_protection"`
	CloudBlockLevel                  CloudBlockLevel             `json:"cloud_block_level"`
	CloudProtection                  CloudProtectionLevel        `json:"cloud_protection"`                     // MAPS membership: off, basic, advanced
	AutomaticSampleSubmission        SampleSubmissionLevel       `json:"automatic_sample_submission"`          // Sample submission: safe, always, never
	SmartScreenEnabled               bool                        `json:"smart_screen_enabled"`                 // Edge SmartScreen
	PreventSmartScreenPromptOverride bool                        `json:"prevent_smart_screen_prompt_override"` // Prevent override for files
	EnableSmartScreenInShell         bool                        `json:"enable_smart_screen_in_shell"`         // SmartScreen for apps
	Exclusions                       []string                    `json:"exclusions,omitempty"`                 // legacy simple exclusions
	ScheduledScan                    *ScanSchedule               `json:"scheduled_scan,omitempty"`
	SignatureUpdateIntervalHours     int                         `json:"signature_update_interval_hours"`
	ControlledFolderAccess           ControlledFolderAccessState `json:"controlled_folder_access"`
}

// OwnershipInfo records whether a setting is managed by Group Policy or Intune.
type OwnershipInfo struct {
	OwnedByGP      bool
	OwnedByIntune  bool
	EffectiveValue any
}

// PolicyApplyParams is the params JSON for the policy.apply signed command action.
type PolicyApplyParams struct {
	TemplateID      string          `json:"template_id"`
	TemplateVersion int64           `json:"template_version"`
	Policy          json.RawMessage `json:"policy"`
}

// FirewallRulesParams is the params JSON for the firewall.rules signed command action.
type FirewallRulesParams struct {
	Rules []FirewallRule `json:"rules"`
}
