// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/release"
	"github.com/ruru-security/ruru/internal/server/auth"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// Sentinel errors returned by Store operations.
var (
	ErrNotFound          = errors.New("api: resource not found")
	ErrInvalidTransition = errors.New("api: invalid resource state transition")
	ErrInvalidState      = errors.New("api: invalid resource state")
	ErrConflict          = errors.New("api: resource conflict")
	ErrSiteNotEmpty      = errors.New("api: site has assigned devices")
)

// maxDiagBundlesPerDevice is the maximum number of diagnostic bundles to retain per device.
const maxDiagBundlesPerDevice = 5

// shortNameRegex validates the DNS-label format for Client short_name.
// Must be 3-63 chars, lowercase alphanumeric + hyphen, not starting/ending with hyphen.
// Defined in pgstore.go to avoid duplication.

// PersonalVaultHeader represents a personal password vault header (B-060).
type PersonalVaultHeader struct {
	ID                   string          `json:"id"`
	TenantID             string          `json:"tenant_id"`
	UserID               string          `json:"user_id"`
	DeviceKeyID          string          `json:"device_key_id"`
	Argon2Params         json.RawMessage `json:"argon2_params"`
	MasterKeySalt        []byte          `json:"master_key_salt"`
	RecoverySalt         []byte          `json:"recovery_salt"`
	VEKNonce             []byte          `json:"vek_nonce"`
	WrappedVEK           []byte          `json:"wrapped_vek"`
	RecoveryWrappedVEK   []byte          `json:"recovery_wrapped_vek,omitempty"`
	WrappedX25519PrivKey []byte          `json:"wrapped_x25519_privkey,omitempty"`
	X25519WrapNonce      []byte          `json:"x25519_wrap_nonce,omitempty"`
	SyncVersion          int64           `json:"sync_version"`
	ItemCount            int             `json:"item_count"`
	CreatedAt            time.Time       `json:"created_at"`
	UpdatedAt            time.Time       `json:"updated_at"`
}

// ClientVaultHeader represents a shared Client vault header (B-060).
type ClientVaultHeader struct {
	ID            string          `json:"id"`
	TenantID      string          `json:"tenant_id"`
	ClientID      string          `json:"client_id"`
	CVKNonce      []byte          `json:"cvk_nonce"`
	WrappedCVK    []byte          `json:"wrapped_cvk"`
	WrappedCVKs   json.RawMessage `json:"wrapped_cvks"`
	SyncVersion   int64           `json:"sync_version"`
	MemberCount   int             `json:"member_count"`
	LastRotatedBy string          `json:"last_rotated_by,omitempty"`
	LastRotatedAt *time.Time      `json:"last_rotated_at,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

// ClientVaultMember represents a member of a Client vault (B-060 extension).
type ClientVaultMember struct {
	ID            string     `json:"id"`
	TenantID      string     `json:"tenant_id"`
	ClientVaultID string     `json:"client_vault_id"`
	UserID        string     `json:"user_id"`
	X25519PubKey  []byte     `json:"x25519_pubkey"`
	WrappedCVK    []byte     `json:"wrapped_cvk"`
	CVKWrapNonce  []byte     `json:"cvk_wrap_nonce"`
	AddedBy       string     `json:"added_by"`
	AddedAt       time.Time  `json:"added_at"`
	RemovedAt     *time.Time `json:"removed_at,omitempty"`
	RemovedBy     string     `json:"removed_by,omitempty"`
}

// ClientVaultCVKRotation represents a CVK rotation audit record (B-060 extension).
type ClientVaultCVKRotation struct {
	ID                   string    `json:"id"`
	TenantID             string    `json:"tenant_id"`
	ClientVaultID        string    `json:"client_vault_id"`
	RotatedBy            string    `json:"rotated_by"`
	RotatedAt            time.Time `json:"rotated_at"`
	RemovedUserID        string    `json:"removed_user_id,omitempty"`
	PreviousSyncVersion  int64     `json:"previous_sync_version"`
	NewSyncVersion       int64     `json:"new_sync_version"`
	ReencryptedItemCount int       `json:"reencrypted_item_count"`
	MemberCount          int       `json:"member_count"`
}

// VaultHeader represents a password vault header (B-060) - legacy combined type for backward compatibility.
type VaultHeader struct {
	ID                 string          `json:"id"`
	TenantID           string          `json:"tenant_id"`
	UserID             string          `json:"user_id"`
	ClientID           string          `json:"client_id,omitempty"`
	DeviceKeyID        string          `json:"device_key_id"`
	Argon2Params       json.RawMessage `json:"argon2_params"`
	MasterKeySalt      []byte          `json:"master_key_salt"`
	VEKNonce           []byte          `json:"vek_nonce"`
	WrappedVEK         []byte          `json:"wrapped_vek"`
	RecoveryWrappedVEK []byte          `json:"recovery_wrapped_vek,omitempty"`
	WrappedCVKs        json.RawMessage `json:"wrapped_cvks"`
	SyncVersion        int64           `json:"sync_version"`
	ItemCount          int             `json:"item_count"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
	VaultFormatVersion int             `json:"vault_format_version"`
}

// VaultItem represents an encrypted vault item (B-060).
// Title is stored inside the encrypted ItemData payload (ciphertext) for zero knowledge.
type VaultItem struct {
	ID            string     `json:"id"`
	TenantID      string     `json:"tenant_id"`
	ClientID      string     `json:"client_id"`
	VaultHeaderID string     `json:"vault_header_id"`
	UserID        string     `json:"user_id"`
	Type          string     `json:"type"`
	Ciphertext    []byte     `json:"ciphertext"`
	Nonce         []byte     `json:"nonce"`
	WrappedKey    []byte     `json:"wrapped_key"`
	AADVersion    int        `json:"aad_version"`
	SyncVersion   int64      `json:"sync_version"`
	DeletedAt     *time.Time `json:"deleted_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// ScriptLibraryRecord represents a script library entry (B-065).
type ScriptLibraryRecord struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	ScriptType  string    `json:"script_type"` // "powershell" or "bash"
	IsBuiltin   bool      `json:"is_builtin"`
	CreatedBy   string    `json:"created_by"`
	CreatedByID string    `json:"created_by_id,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// ScriptVersionRecord represents an immutable version of a script (B-065).
type ScriptVersionRecord struct {
	ID            string          `json:"id"`
	ScriptID      string          `json:"script_id"`
	TenantID      string          `json:"tenant_id"`
	Version       int             `json:"version"`
	Content       string          `json:"content"`
	ContentSHA256 string          `json:"content_sha256"`
	ParamsSchema  json.RawMessage `json:"params_schema"`
	CreatedBy     string          `json:"created_by"`
	CreatedByID   string          `json:"created_by_id,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
}

// ScriptExecutionRecord represents a script execution on a device (B-065).
type ScriptExecutionRecord struct {
	ID            string          `json:"id"`
	TenantID      string          `json:"tenant_id"`
	ScriptID      string          `json:"script_id"`
	ScriptVersion int             `json:"script_version"`
	DeviceID      string          `json:"device_id"`
	CommandID     string          `json:"command_id"`
	ParamsJSON    json.RawMessage `json:"params_json"`
	Status        string          `json:"status"`
	ExitCode      *int            `json:"exit_code,omitempty"`
	Stdout        string          `json:"stdout,omitempty"`
	Stderr        string          `json:"stderr,omitempty"`
	StartedAt     *time.Time      `json:"started_at,omitempty"`
	CompletedAt   *time.Time      `json:"completed_at,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
}

// BuiltinScriptCatalogueRecord represents a built-in script catalogue entry (T-098).
// These are installation-scoped, read-only scripts provided by Ruru.
type BuiltinScriptCatalogueRecord struct {
	ID            string          `json:"id"`
	Name          string          `json:"name"`
	Description   string          `json:"description"`
	ScriptType    string          `json:"script_type"` // "powershell" or "bash"
	Content       string          `json:"content"`
	ContentSHA256 string          `json:"content_sha256"`
	ParamsSchema  json.RawMessage `json:"params_schema"`
	Version       int             `json:"version"`
	CreatedBy     string          `json:"created_by"`
	CreatedAt     time.Time       `json:"created_at"`
}

// BuiltinScriptVersionRecord represents an immutable version of a built-in script (T-098).
type BuiltinScriptVersionRecord struct {
	ID            string          `json:"id"`
	CatalogueID   string          `json:"catalogue_id"`
	Version       int             `json:"version"`
	Content       string          `json:"content"`
	ContentSHA256 string          `json:"content_sha256"`
	ParamsSchema  json.RawMessage `json:"params_schema"`
	CreatedBy     string          `json:"created_by"`
	CreatedAt     time.Time       `json:"created_at"`
}

// MonitorKind identifies the type of monitor check.
type MonitorKind string

const (
	MonitorKindOffline       MonitorKind = "offline"
	MonitorKindDisk          MonitorKind = "disk"
	MonitorKindCPU           MonitorKind = "cpu"
	MonitorKindMemory        MonitorKind = "memory"
	MonitorKindService       MonitorKind = "service"
	MonitorKindFailedSignIns MonitorKind = "failed_signins"
	MonitorKindDefender      MonitorKind = "defender"
)

// MonitorTemplate defines a reusable set of monitors per policy template.
type MonitorTemplate struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	IsBuiltin   bool      `json:"is_builtin"`
	CreatedBy   string    `json:"created_by"`
	CreatedByID string    `json:"created_by_id,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	Version     int       `json:"version"`
}

// TemplateMonitor defines one monitor check within a template.
type TemplateMonitor struct {
	ID                   string      `json:"id"`
	TenantID             string      `json:"tenant_id"`
	TemplateID           string      `json:"template_id"`
	Kind                 MonitorKind `json:"kind"`
	Label                string      `json:"label"`
	OfflineMinutes       *int        `json:"offline_minutes,omitempty"`
	OfflineGraceMinutes  *int        `json:"offline_grace_minutes,omitempty"`
	DiskMount            string      `json:"disk_mount,omitempty"`
	DiskFreePct          *int        `json:"disk_free_pct,omitempty"`
	CPUPct               *int        `json:"cpu_pct,omitempty"`
	CPUDurationMin       *int        `json:"cpu_duration_min,omitempty"`
	MemoryPct            *int        `json:"memory_pct,omitempty"`
	MemoryDurationMin    *int        `json:"memory_duration_min,omitempty"`
	ServiceName          string      `json:"service_name,omitempty"`
	FailedSignInsCount   *int        `json:"failed_signins_count,omitempty"`
	FailedSignInsWindowM *int        `json:"failed_signins_window_m,omitempty"`
	Severity             string      `json:"severity"`
	Enabled              bool        `json:"enabled"`
	CreatedAt            time.Time   `json:"created_at"`
	UpdatedAt            time.Time   `json:"updated_at"`
	Version              int         `json:"version"`
}

// NotificationChannelType identifies the notification delivery channel.
type NotificationChannelType string

const (
	NotificationChannelEmail       NotificationChannelType = "email"
	NotificationChannelTeams       NotificationChannelType = "teams"
	NotificationChannelSlack       NotificationChannelType = "slack"
	NotificationChannelWebhook     NotificationChannelType = "webhook"
	NotificationChannelHaloPSA     NotificationChannelType = "halopsa"
	NotificationChannelConnectWise NotificationChannelType = "connectwise"
	NotificationChannelAutotask    NotificationChannelType = "autotask"
)

// NotificationChannel defines where alerts are routed.
type NotificationChannel struct {
	ID            string                  `json:"id"`
	TenantID      string                  `json:"tenant_id"`
	ChannelType   NotificationChannelType `json:"channel_type"`
	Name          string                  `json:"name"`
	WebhookURLEnc string                  `json:"webhook_url_enc,omitempty"`
	PSAConfigEnc  string                  `json:"psa_config_enc,omitempty"`
	HMACSecretEnc string                  `json:"hmac_secret_enc,omitempty"`
	Enabled       bool                    `json:"enabled"`
	CreatedBy     string                  `json:"created_by"`
	CreatedByID   string                  `json:"created_by_id,omitempty"`
	CreatedAt     time.Time               `json:"created_at"`
	UpdatedAt     time.Time               `json:"updated_at"`
	Version       int                     `json:"version"`
}

// AlertRule routes monitor triggers to notification channels per Client.
type AlertRule struct {
	ID                 string    `json:"id"`
	TenantID           string    `json:"tenant_id"`
	MonitorTemplateID  string    `json:"monitor_template_id"`
	TemplateVersion    int       `json:"template_version"`
	Name               string    `json:"name"`
	Description        string    `json:"description"`
	MonitorKinds       []string  `json:"monitor_kinds"`
	MinSeverity        string    `json:"min_severity"`
	ChannelIDs         []string  `json:"channel_ids"`
	EmailRecipientIDs  []string  `json:"email_recipient_ids"`
	QuietStartUTC      *string   `json:"quiet_start_utc,omitempty"`
	QuietEndUTC        *string   `json:"quiet_end_utc,omitempty"`
	AutoResolveMinutes int       `json:"auto_resolve_minutes"`
	CooldownMinutes    int       `json:"cooldown_minutes"`
	Enabled            bool      `json:"enabled"`
	CreatedBy          string    `json:"created_by"`
	CreatedByID        string    `json:"created_by_id,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
	Version            int       `json:"version"`
}

// AlertRuleMatch tracks a firing or resolved alert rule match per device.
type AlertRuleMatch struct {
	ID                  string     `json:"id"`
	TenantID            string     `json:"tenant_id"`
	AlertRuleID         string     `json:"alert_rule_id"`
	DeviceID            string     `json:"device_id"`
	MonitorKind         string     `json:"monitor_kind"`
	Fingerprint         string     `json:"fingerprint"`
	Status              string     `json:"status"`
	FirstFiredAt        time.Time  `json:"first_fired_at"`
	LastFiredAt         time.Time  `json:"last_fired_at"`
	ResolvedAt          *time.Time `json:"resolved_at,omitempty"`
	NotifiedAt          *time.Time `json:"notified_at,omitempty"`
	FireCount           int        `json:"fire_count"`
	FlapCount           int        `json:"flap_count"`
	FlapWindowStart     *time.Time `json:"flap_window_start,omitempty"`
	FlapSuppressedUntil *time.Time `json:"flap_suppressed_until,omitempty"`
	LastState           string     `json:"last_state,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
}

// NotificationDelivery logs every outbound notification attempt.
type NotificationDelivery struct {
	ID             string    `json:"id"`
	TenantID       string    `json:"tenant_id"`
	AlertRuleID    string    `json:"alert_rule_id"`
	ChannelID      string    `json:"channel_id"`
	MatchID        string    `json:"match_id"`
	ChannelType    string    `json:"channel_type"`
	Status         string    `json:"status"`
	ErrorMessage   string    `json:"error_message"`
	ResponseStatus int       `json:"response_status"`
	ResponseBody   string    `json:"response_body"`
	SentAt         time.Time `json:"sent_at"`
}

// Store abstracts Server state persistence (Clients, Tokens, Devices, Policies,
// Alerts, SMTP settings, and Setup status) and directly implements
// internal/server/enroll.Store so port 8443 enrollment shares live state.
type Store interface {
	serverenroll.Store

	IsSetupDone(ctx context.Context) (bool, error)
	MarkSetupDone(ctx context.Context) error
	GetInstallationMeta(ctx context.Context) (name string, serverAddrs []string, chromeExtID string, edgeExtID string, err error)
	SetInstallationMeta(ctx context.Context, name string, serverAddrs []string, chromeExtID string, edgeExtID string) error

	GetPwnedPasswordSettings(ctx context.Context) (PwnedPasswordSettings, error)
	SetPwnedPasswordSettings(ctx context.Context, s PwnedPasswordSettings, updatedBy string) error

	GetFeatureFlags(ctx context.Context) (FeatureFlags, error)
	SetFeatureFlag(ctx context.Context, flag string, enabled bool, updatedBy string) (FeatureFlags, error)

	// ListTenantIDs returns all tenant IDs in the installation.
	// Used by background tasks that need to iterate over all tenants.
	ListTenantIDs(ctx context.Context) ([]string, error)

	ListClients(ctx context.Context) ([]Client, error)
	GetClient(ctx context.Context, clientID string) (Client, error)
	GetClientByShortName(ctx context.Context, shortName string) (Client, error)
	// GetHomeCustomerByShortName looks up a Home edition tenant by short_name without requiring MSP scope.
	// Used for the public Home customer portal at /h/{shortName}.
	GetHomeCustomerByShortName(ctx context.Context, shortName string) (Client, error)
	CreateClient(ctx context.Context, c Client) (Client, error)
	UpdateClient(ctx context.Context, c Client) (Client, error)

	// B-062 Home customers (Home edition tenants).
	ListHomeCustomers(ctx context.Context) ([]HomeCustomer, error)
	GetHomeCustomer(ctx context.Context, customerID string) (HomeCustomer, error)
	UpdateHomeCustomer(ctx context.Context, c HomeCustomer) (HomeCustomer, error)
	// CreateHomeCustomer creates a Home edition tenant (family) for an MSP admin.
	CreateHomeCustomer(ctx context.Context, c HomeCustomer) (HomeCustomer, error)
	// CheckHomeSignupRateLimit checks if a sign-up attempt from the given IP/email is allowed.
	CheckHomeSignupRateLimit(ctx context.Context, ip netip.Addr, email string) (bool, error)
	// RecordHomeSignupAttempt records a sign-up attempt for rate limiting (test helper).
	RecordHomeSignupAttempt(ctx context.Context, ip netip.Addr, email, tenantID string) error
	// CreatePendingHomeCustomer creates a Home edition tenant with email_verified=false for the public sign-up flow.
	CreatePendingHomeCustomer(ctx context.Context, ip netip.Addr, email, familyName, country, verificationToken string, expiresAt time.Time) (string, error)
	// VerifyHomeCustomerEmail verifies the email token and activates the Home customer.
	VerifyHomeCustomerEmail(ctx context.Context, token string) (string, error)

	// GetHomeSignupOIDCProviders returns OIDC providers available for Home sign-up (installation-scoped + Google/Microsoft).
	GetHomeSignupOIDCProviders(ctx context.Context) ([]OIDCProviderSettings, error)
	// CreateHomeCustomerWithPassword creates a Home edition tenant with email+password (verified) and passkey/TOTP.
	CreateHomeCustomerWithPassword(ctx context.Context, ip netip.Addr, email, familyName, country, passwordHash, verificationToken string, expiresAt time.Time, passkey approval.Key, totpSecret []byte, totpLastStep int) (string, error)
	// VerifyHomeCustomerEmailAndActivate verifies email and activates the tenant, seeding builtin templates.
	VerifyHomeCustomerEmailAndActivate(ctx context.Context, token string) (string, error)
	// GetAdminByOIDCSubjectKey retrieves an admin by their OIDC subject key.
	GetAdminByOIDCSubjectKey(ctx context.Context, subjectKey string) (*auth.Admin, error)
	// GetInviteByTokenHash retrieves an invite by its token hash.
	GetInviteByTokenHash(ctx context.Context, tokenHash []byte) (*auth.Invite, error)

	// B-062 Home customer authentication (Critical #1 fix).
	// GetHomeCustomerAuth retrieves authentication credentials for a Home customer tenant by tenant ID.
	GetHomeCustomerAuth(ctx context.Context, tenantID string) (HomeCustomerAuth, error)
	// GetHomeCustomerAuthByEmail retrieves authentication credentials for a Home customer tenant by email.
	GetHomeCustomerAuthByEmail(ctx context.Context, email string) (HomeCustomerAuth, error)
	// CreateHomeCustomerAuth creates authentication record for a Home customer.
	CreateHomeCustomerAuth(ctx context.Context, auth HomeCustomerAuth) error
	// UpdateHomeCustomerAuth updates authentication credentials for a Home customer.
	UpdateHomeCustomerAuth(ctx context.Context, auth HomeCustomerAuth) error
	// AdvanceHomeCustomerTOTPStep advances the TOTP step counter for a Home customer.
	AdvanceHomeCustomerTOTPStep(ctx context.Context, tenantID string, step int) error
	// CreateHomeCustomerSession creates a new session for a Home customer.
	CreateHomeCustomerSession(ctx context.Context, sess HomeCustomerSession) error
	// GetHomeCustomerSessionByTokenHash retrieves a session by its token hash.
	GetHomeCustomerSessionByTokenHash(ctx context.Context, tokenHash []byte) (HomeCustomerSession, error)
	// TouchHomeCustomerSession updates the last_seen_at timestamp for a session.
	TouchHomeCustomerSession(ctx context.Context, tokenHash []byte, now time.Time) error
	// RevokeHomeCustomerSession revokes a session by token hash.
	RevokeHomeCustomerSession(ctx context.Context, tokenHash []byte) error
	// RevokeAllHomeCustomerSessions revokes all sessions for a tenant.
	RevokeAllHomeCustomerSessions(ctx context.Context, tenantID string) error
	// CheckEmailVerificationRateLimit checks if email verification attempt is allowed.
	CheckEmailVerificationRateLimit(ctx context.Context, ip netip.Addr, tokenHash []byte) (bool, error)
	// RecordEmailVerificationAttempt records an email verification attempt.
	RecordEmailVerificationAttempt(ctx context.Context, ip netip.Addr, tokenHash []byte) error
	// GenerateUniqueShortName generates a unique short_name for a Home tenant.
	GenerateUniqueShortName(ctx context.Context, name string) (string, error)

	// Consent records
	CreateConsentRecord(ctx context.Context, rec ConsentRecord) (ConsentRecord, error)
	ListConsentRecords(ctx context.Context, tenantID string) ([]ConsentRecord, error)

	// Kids profiles
	CreateKidsProfile(ctx context.Context, p KidsProfile) (KidsProfile, error)
	GetKidsProfile(ctx context.Context, tenantID, profileID string) (KidsProfile, error)
	ListKidsProfiles(ctx context.Context, tenantID, deviceID string) ([]KidsProfile, error)
	UpdateKidsProfile(ctx context.Context, p KidsProfile) (KidsProfile, error)
	DeleteKidsProfile(ctx context.Context, tenantID, profileID string) error

	// Data export requests
	CreateDataExportRequest(ctx context.Context, req DataExportRequest) (DataExportRequest, error)
	GetDataExportRequest(ctx context.Context, tenantID, requestID string) (DataExportRequest, error)
	ListDataExportRequests(ctx context.Context, tenantID string) ([]DataExportRequest, error)
	UpdateDataExportRequest(ctx context.Context, req DataExportRequest) (DataExportRequest, error)
	GenerateDataExport(ctx context.Context, tenantID string) ([]byte, error)

	// Account deletion requests
	CreateAccountDeletionRequest(ctx context.Context, req AccountDeletionRequest) (AccountDeletionRequest, error)
	GetAccountDeletionRequest(ctx context.Context, tenantID, requestID string) (AccountDeletionRequest, error)
	GetAccountDeletionRequestByToken(ctx context.Context, tokenHash [32]byte) (AccountDeletionRequest, error)
	// ConfirmAccountDeletionRequestByToken confirms a pending request from the emailed link.
	// It is the only write allowed without a signed in session; the tenant comes from the token.
	ConfirmAccountDeletionRequestByToken(ctx context.Context, tokenHash [32]byte, scheduledErasureAt time.Time) (AccountDeletionRequest, error)
	ListAccountDeletionRequests(ctx context.Context, tenantID string) ([]AccountDeletionRequest, error)
	UpdateAccountDeletionRequest(ctx context.Context, req AccountDeletionRequest) (AccountDeletionRequest, error)

	// Retention jobs
	RecordRetentionJobRun(ctx context.Context, run RetentionJobRun) (RetentionJobRun, error)
	ListRetentionJobRuns(ctx context.Context, jobName string, limit int) ([]RetentionJobRun, error)

	// Privacy settings
	GetTenantPrivacySettings(ctx context.Context, tenantID string) (TenantPrivacySettings, error)
	UpdateTenantPrivacySettings(ctx context.Context, tenantID string, settings TenantPrivacySettings) (TenantPrivacySettings, error)

	ListTokens(ctx context.Context, tenantID string) ([]EnrollmentToken, error)
	CreateToken(ctx context.Context, tenantID, label string, maxUses int, ttl time.Duration, requireApproval bool) (plain string, tok EnrollmentToken, err error)
	RevokeToken(ctx context.Context, tenantID, tokenID string) (EnrollmentToken, error)
	IsEnrollmentTokenActive(ctx context.Context, tokenID string) (bool, error)
	CreateInstallShortCode(ctx context.Context, tenantID, tokenID, kind string, ttl time.Duration, createdBy string) (code string, rec InstallShortCode, err error)
	RedeemInstallShortCode(ctx context.Context, codeHash [32]byte, at time.Time) (RedeemedShortCode, error)

	ListDevices(ctx context.Context, tenantID string) ([]Device, error)
	GetDevice(ctx context.Context, tenantID, deviceID string) (Device, error)
	UpsertDevice(ctx context.Context, d Device) error
	UpdateDeviceModules(ctx context.Context, tenantID, deviceID string, modules map[string]bool) (Device, error)
	ApprovePendingDevice(ctx context.Context, tenantID, deviceID string) (Device, error)
	SetDeviceStatus(ctx context.Context, tenantID, deviceID, status string) (Device, error)

	GetPolicy(ctx context.Context, tenantID string) (Policy, error)
	SavePolicy(ctx context.Context, p Policy) (Policy, error)

	ListAlerts(ctx context.Context, tenantID string) ([]Alert, error)
	AddAlert(ctx context.Context, a Alert) (Alert, error)
	AddAgentAlert(ctx context.Context, a Alert) (Alert, error)
	AckAlert(ctx context.Context, tenantID, alertID string) (Alert, error)

	GetSMTPSettings(ctx context.Context) (SMTPSettings, string, error)
	SaveSMTPSettings(ctx context.Context, s SMTPSettings) (SMTPSettings, error)

	ListOIDCProviders(ctx context.Context) ([]OIDCProviderSettings, error)
	AppendAudit(ctx context.Context, e AuditEntry) error
	ListAudit(ctx context.Context, q AuditQuery) ([]AuditEntry, error)
	ListDeviceDetections(ctx context.Context, clientID string, limit int) ([]DeviceDetection, error)
	SaveOIDCProvider(ctx context.Context, cfg OIDCProviderSettings) (OIDCProviderSettings, error)
	DeleteOIDCProvider(ctx context.Context, scope, clientID string) error

	ListScoreHistory(ctx context.Context, tenantID string, days int) ([]ScoreHistoryPoint, error)
	ListScoreHistoryInRange(ctx context.Context, tenantID string, start, end time.Time) ([]ScoreHistoryPoint, error)

	SaveAgentRelease(ctx context.Context, rec AgentRelease, manifestJSON, manifestSig []byte, storagePath string, uploadedBy string) (AgentRelease, error)
	GetAgentRelease(ctx context.Context, releaseID string) (AgentRelease, error)
	ListAgentReleases(ctx context.Context) ([]AgentRelease, error)
	GetReleaseVerifierState(ctx context.Context) (release.VerifierState, error)
	GetClientRolloutPolicy(ctx context.Context, clientID string) (ClientRolloutPolicy, error)
	SaveClientRolloutPolicy(ctx context.Context, p ClientRolloutPolicy, updatedBy string) (ClientRolloutPolicy, error)
	PauseAgentRelease(ctx context.Context, releaseID string) error

	// B-017 signed remote commands, root authenticators, delegations, and CRLs.
	RegisterRootAuthenticator(ctx context.Context, root signedcmd.RootAuthenticator) error
	ListRootAuthenticators(ctx context.Context) ([]signedcmd.RootAuthenticator, error)
	SaveCommandDelegation(ctx context.Context, rec signedcmd.DelegationRecord) error
	ListCommandDelegations(ctx context.Context) ([]signedcmd.DelegationRecord, error)
	CreateSignedCommand(ctx context.Context, rec SignedCommandRecord) (SignedCommandRecord, error)
	GetSignedCommand(ctx context.Context, clientID, commandID string) (SignedCommandRecord, error)
	AddCommandSignature(ctx context.Context, clientID, commandID string, sig signedcmd.Signature) (SignedCommandRecord, error)
	CancelSignedCommand(ctx context.Context, clientID, commandID string) (SignedCommandRecord, error)
	ListSignedCommands(ctx context.Context, clientID string, limit int) ([]SignedCommandRecord, error)
	ListRMMCommandResults(ctx context.Context, clientID, deviceID string, limit int) ([]CommandResultRecord, error)
	ListPendingDeviceCommands(ctx context.Context, clientID, deviceID string, now time.Time) ([]signedcmd.Envelope, error)
	RecordCommandResult(ctx context.Context, res CommandResultRecord) error
	PublishCommandCRL(ctx context.Context, crl signedcmd.RevocationList, now time.Time) (CommandRevocationRecord, error)
	GetLatestCommandCRL(ctx context.Context) (*CommandRevocationRecord, error)

	// B-053 time-bounded health risk exemptions (never alter posture score).
	CreateHealthExemption(ctx context.Context, rec HealthExemption) (HealthExemption, error)
	ListHealthExemptions(ctx context.Context, clientID string, now time.Time) ([]HealthExemption, error)
	RevokeHealthExemption(ctx context.Context, clientID, exemptionID, revokedBy string, at time.Time) (HealthExemption, error)

	// B-034 time-bounded USB/removable storage exceptions.
	CreateUSBException(ctx context.Context, rec USBException) (USBException, error)
	ListUSBExceptions(ctx context.Context, clientID string, now time.Time) ([]USBException, error)
	RevokeUSBException(ctx context.Context, clientID, exceptionID, revokedBy string, at time.Time) (USBException, error)

	// B-035 firewall profiles and rules per device.
	ListFirewallRules(ctx context.Context, clientID, deviceID string, limit, offset int) ([]FirewallRuleRecord, error)
	CreateFirewallRule(ctx context.Context, rec FirewallRuleRecord) (FirewallRuleRecord, error)
	UpdateFirewallRule(ctx context.Context, rec FirewallRuleRecord) (FirewallRuleRecord, error)
	DeleteFirewallRule(ctx context.Context, clientID, deviceID, ruleID string) error
	ListFirewallProfiles(ctx context.Context, clientID, deviceID string, limit, offset int) ([]FirewallProfileRecord, error)
	UpsertFirewallProfile(ctx context.Context, rec FirewallProfileRecord) (FirewallProfileRecord, error)
	FirewallProfileExists(ctx context.Context, clientID, deviceID, profile string) (bool, error)

	// B-056 sites per Client and nullable site_id on devices.
	ListClientSites(ctx context.Context, clientID string) ([]ClientSite, error)
	CreateClientSite(ctx context.Context, clientID, name string) (ClientSite, error)
	RenameClientSite(ctx context.Context, clientID, siteID, name string) (ClientSite, error)
	DeleteClientSite(ctx context.Context, clientID, siteID string) error
	AssignDeviceSite(ctx context.Context, clientID, deviceID, siteID string) (Device, error)

	// MSP-only internal notes per Client (separate table, never accessible to Client roles).
	GetClientMSPNotes(ctx context.Context, clientID string) (ClientMSPNotes, error)
	SaveClientMSPNotes(ctx context.Context, clientID, notes, updatedBy string, at time.Time) (ClientMSPNotes, error)

	// Per-Client alert and report recipients (docs/design/B-056-client-workspace.md section 3).
	ListClientRecipients(ctx context.Context, clientID string) ([]ClientRecipient, error)
	CreateClientRecipient(ctx context.Context, rec ClientRecipient) (ClientRecipient, error)
	UpdateClientRecipient(ctx context.Context, rec ClientRecipient) (ClientRecipient, error)
	DeleteClientRecipient(ctx context.Context, clientID, recipientID string) error

	// Per-Client email display name and Reply-To on the MSP mail server (docs/design/B-056-client-workspace.md section 4).
	GetClientEmailSettings(ctx context.Context, clientID string) (ClientEmailSettings, error)
	SaveClientEmailSettings(ctx context.Context, clientID, displayName, replyTo string, at time.Time) (ClientEmailSettings, error)

	// B-055 policy templates with versions, per-Client assignment, device override.
	ListPolicyTemplates(ctx context.Context) ([]PolicyTemplate, error)
	GetPolicyTemplate(ctx context.Context, templateID string) (PolicyTemplate, error)
	CreatePolicyTemplate(ctx context.Context, t PolicyTemplate, settings json.RawMessage, createdBy string) (PolicyTemplate, error)
	UpdatePolicyTemplate(ctx context.Context, t PolicyTemplate, settings json.RawMessage, changeSummary, updatedBy string) (PolicyTemplate, error)
	DeletePolicyTemplate(ctx context.Context, templateID string) error
	ListPolicyTemplateVersions(ctx context.Context, templateID string) ([]PolicyTemplateVersion, error)
	GetPolicyTemplateVersion(ctx context.Context, templateID string, version int64) (PolicyTemplateVersion, error)
	// SeedBuiltinTemplatesForTenant creates the five built-in policy templates for a tenant.
	SeedBuiltinTemplatesForTenant(ctx context.Context, tenantID string) error
	// EnsureBuiltinPolicyTemplates seeds the five built-in policy templates for all existing tenants
	// using the first registered tenant as the source. Built-in templates are global by ID and
	// visible to every tenant through is_builtin. Called once at server startup after migrations.
	EnsureBuiltinPolicyTemplates(ctx context.Context) error

	// Client policy assignment (one per Client).
	GetClientPolicyAssignment(ctx context.Context, clientID string) (ClientPolicyAssignment, error)
	SetClientPolicyAssignment(ctx context.Context, clientID, templateID string, templateVersion int64, assignedBy string) (ClientPolicyAssignment, error)

	// Device policy override (optional per device).
	GetDevicePolicyOverride(ctx context.Context, deviceID string) (DevicePolicyOverride, error)
	SetDevicePolicyOverride(ctx context.Context, deviceID, templateID string, templateVersion int64, assignedBy string) (DevicePolicyOverride, error)
	DeleteDevicePolicyOverride(ctx context.Context, deviceID string) error

	// Effective policy for a device (resolves Client assignment then device override).
	GetEffectivePolicyForDevice(ctx context.Context, tenantID, deviceID string) (PolicyTemplateVersion, error)

	// Application control with WDAC supplemental policies.
	GetAppControlSettings(ctx context.Context, templateID string) (AppControlSettingsRecord, error)
	UpdateAppControlSettings(ctx context.Context, templateID string, settings AppControlSettingsRecord, changeSummary, updatedBy string) (AppControlSettingsRecord, error)
	ListAppControlAllowList(ctx context.Context, templateID string) ([]AppControlAllowListRecord, error)
	AddAppControlAllowListEntry(ctx context.Context, templateID string, entry AppControlAllowListEntry, createdBy string) (AppControlAllowListRecord, error)
	DeleteAppControlAllowListEntry(ctx context.Context, templateID, entryID string) error
	ListAppControlAuditEvents(ctx context.Context, clientID, templateID, deviceID string, limit int) ([]AppControlAuditEventRecord, error)
	ListDeviceAppControlState(ctx context.Context, clientID string) ([]DeviceAppControlStateRecord, error)
	GetTemplateTenantID(ctx context.Context, templateID string) (string, error)

	// B-024 Windows Update approval, rings, maintenance windows, and device update status.
	ListUpdateApprovals(ctx context.Context, clientID string) ([]UpdateApprovalRecord, error)
	SetUpdateApproval(ctx context.Context, rec UpdateApprovalRecord) (UpdateApprovalRecord, error)
	ListUpdateRings(ctx context.Context, clientID string) ([]UpdateRingRecord, error)
	CreateUpdateRing(ctx context.Context, rec UpdateRingRecord) (UpdateRingRecord, error)
	UpdateUpdateRing(ctx context.Context, rec UpdateRingRecord) (UpdateRingRecord, error)
	DeleteUpdateRing(ctx context.Context, clientID, ringID string) error
	ListMaintenanceWindows(ctx context.Context, clientID string) ([]MaintenanceWindowRecord, error)
	CreateMaintenanceWindow(ctx context.Context, rec MaintenanceWindowRecord) (MaintenanceWindowRecord, error)
	UpdateMaintenanceWindow(ctx context.Context, rec MaintenanceWindowRecord) (MaintenanceWindowRecord, error)
	DeleteMaintenanceWindow(ctx context.Context, clientID, windowID string) error
	ListDeviceUpdateStatus(ctx context.Context, clientID string, filter DeviceUpdateStatusFilter) ([]DeviceUpdateStatusRecord, error)
	UpdateDeviceUpdateStatus(ctx context.Context, rec DeviceUpdateStatusRecord) (DeviceUpdateStatusRecord, error)
	GetDeviceRingAssignment(ctx context.Context, clientID, deviceID string) (DeviceRingAssignmentRecord, error)
	SetDeviceRingAssignment(ctx context.Context, rec DeviceRingAssignmentRecord) (DeviceRingAssignmentRecord, error)
	ListDeviceRingAssignments(ctx context.Context, clientID string) ([]DeviceRingAssignmentRecord, error)
	RecalculateDeviceRingAssignments(ctx context.Context, clientID string) (int, error)

	// Software catalogue (winget packages with pinned sources/hashes).
	ListSoftwareCatalogue(ctx context.Context, tenantID string) ([]SoftwareCatalogueEntry, error)
	GetSoftwareCatalogueEntry(ctx context.Context, entryID string) (SoftwareCatalogueEntry, error)
	CreateSoftwareCatalogueEntry(ctx context.Context, entry SoftwareCatalogueEntry, createdBy string) (SoftwareCatalogueEntry, error)
	UpdateSoftwareCatalogueEntry(ctx context.Context, entry SoftwareCatalogueEntry, updatedBy string) (SoftwareCatalogueEntry, error)
	DeleteSoftwareCatalogueEntry(ctx context.Context, entryID string) error

	// Per-Client allowed catalogue entries.
	ListClientSoftwareCatalogue(ctx context.Context, clientID string) ([]ClientSoftwareCatalogueEntry, error)
	AddClientSoftwareCatalogueEntry(ctx context.Context, clientID, catalogueID, allowedBy string) (ClientSoftwareCatalogueEntry, error)
	RemoveClientSoftwareCatalogueEntry(ctx context.Context, clientID, entryID string) error

	// Software command results (detailed).
	RecordSoftwareCommandResult(ctx context.Context, res SoftwareCommandResult) error
	ListSoftwareCommandResults(ctx context.Context, clientID, deviceID string, limit int) ([]SoftwareCommandResult, error)

	// Third party app vulnerability management (OSV database).
	GetOSVSnapshot(ctx context.Context, tenantID string) (*CVESnapshotInfo, error)
	StoreOSVSnapshot(ctx context.Context, tenantID, snapshotVersion, snapshotSHA256 string, entryCount int) error
	GetDeviceCVEMatches(ctx context.Context, tenantID, deviceID, severityFilter string, exploitedOnly bool) ([]DeviceCVEMatch, error)
	GetClientCVESummary(ctx context.Context, tenantID, clientID, severityFilter string, exploitedOnly bool) ([]ClientCVESummary, error)
	GetFleetCVESummary(ctx context.Context, tenantID string, severityFilter string, exploitedOnly bool, clientIDs []string) ([]ClientCVESummary, error)
	GetCVEAffectedDevices(ctx context.Context, tenantID, clientID, cveID string) ([]DeviceCVEMatch, error)

	// B-036 B-043 Web filtering policies per Client and per device.
	GetWebPolicy(ctx context.Context, clientID, deviceID string) (WebPolicy, error)
	UpsertWebPolicy(ctx context.Context, rec WebPolicy) (WebPolicy, error)
	ListWebPolicies(ctx context.Context, clientID string) ([]WebPolicy, error)
	GetTenantEdition(ctx context.Context, tenantID string) (string, error)

	// B-036 B-043 Web access requests from devices.
	ListWebAccessRequests(ctx context.Context, clientID string, statusFilter string, now time.Time, limit int, offset int) ([]WebAccessRequest, error)
	CreateWebAccessRequest(ctx context.Context, rec WebAccessRequest) (WebAccessRequest, error)
	UpdateWebAccessRequest(ctx context.Context, clientID, requestID, status, decidedBy, scope string, expiresAt *time.Time) (WebAccessRequest, error)

	// Reports
	ListReportTemplates(ctx context.Context, clientID string) ([]ReportTemplate, error)
	CreateReportTemplate(ctx context.Context, t ReportTemplate) (ReportTemplate, error)
	CreateGeneratedReport(ctx context.Context, r GeneratedReport) (GeneratedReport, error)
	UpdateGeneratedReport(ctx context.Context, r GeneratedReport) (GeneratedReport, error)
	ListGeneratedReports(ctx context.Context, clientID string, limit int) ([]GeneratedReport, error)

	// Monthly compliance report settings and snapshots
	GetMonthlyReportSettings(ctx context.Context, clientID string) (MonthlyReportSettings, error)
	UpsertMonthlyReportSettings(ctx context.Context, s MonthlyReportSettings) (MonthlyReportSettings, error)
	CreateMonthlyReportSnapshot(ctx context.Context, s MonthlyReportSnapshot) (MonthlyReportSnapshot, error)
	ListMonthlyReportSnapshots(ctx context.Context, clientID string, limit int) ([]MonthlyReportSnapshot, error)
	GetMonthlyReportSnapshot(ctx context.Context, clientID, snapshotID string) (MonthlyReportSnapshot, error)
	CreateMonthlyReportDeliveryLog(ctx context.Context, log MonthlyReportDeliveryLog) (MonthlyReportDeliveryLog, error)
	ListMonthlyReportDeliveryLog(ctx context.Context, clientID, snapshotID string) ([]MonthlyReportDeliveryLog, error)

	// B-064 External exposure monitoring
	ListClientDomains(ctx context.Context, clientID string) ([]ClientDomain, error)
	GetClientDomain(ctx context.Context, clientID, domainID string) (ClientDomain, error)
	CreateClientDomain(ctx context.Context, d ClientDomain) (ClientDomain, error)
	UpdateClientDomain(ctx context.Context, d ClientDomain) (ClientDomain, error)
	DeleteClientDomain(ctx context.Context, clientID, domainID string) error
	UpdateClientDomainVerification(ctx context.Context, clientID, domainID, status, verifiedBy string) (ClientDomain, error)
	UpdateClientDomainLastCheck(ctx context.Context, clientID, domainID string) error

	ListDomainCheckResults(ctx context.Context, clientID, domainID string) ([]DomainCheckResult, error)
	CreateDomainCheckResult(ctx context.Context, r DomainCheckResult) (DomainCheckResult, error)
	GetLatestDomainCheckResult(ctx context.Context, clientID, domainID string, checkType string) (DomainCheckResult, error)
	UpdateDomainCheckResult(ctx context.Context, r DomainCheckResult) (DomainCheckResult, error)

	ListExternalBreachConnectors(ctx context.Context, clientID string) ([]ExternalBreachConnector, error)
	GetExternalBreachConnector(ctx context.Context, clientID, connectorID string) (ExternalBreachConnector, error)
	CreateExternalBreachConnector(ctx context.Context, c ExternalBreachConnector) (ExternalBreachConnector, error)
	UpdateExternalBreachConnector(ctx context.Context, c ExternalBreachConnector) (ExternalBreachConnector, error)
	DeleteExternalBreachConnector(ctx context.Context, clientID, connectorID string) error

	ListEmailConnectors(ctx context.Context, tenantID string) ([]EmailConnector, error)
	GetEmailConnector(ctx context.Context, tenantID, connectorID string) (EmailConnector, error)
	CreateEmailConnector(ctx context.Context, c EmailConnector) (EmailConnector, error)
	UpdateEmailConnector(ctx context.Context, c EmailConnector) (EmailConnector, error)
	DeleteEmailConnector(ctx context.Context, tenantID, connectorID string) error

	ListExposureAlerts(ctx context.Context, clientID string, includeAcknowledged bool, limit int) ([]ExposureAlert, error)
	CreateExposureAlert(ctx context.Context, a ExposureAlert) (ExposureAlert, error)
	AcknowledgeExposureAlert(ctx context.Context, clientID, alertID, adminID string) error

	// Usage export (per Client per month for MSP billing)
	ListUsageExports(ctx context.Context, clientID string, limit int) ([]UsageExport, error)
	UpsertUsageExport(ctx context.Context, u UsageExport) (UsageExport, error)
	GetUsageExportForPSA(ctx context.Context, clientID string, year, month int) (UsageExport, error)

	// SMTP password for email delivery
	GetSMTPPassword(ctx context.Context) (string, error)

	// Detections and patches for reports
	ListDetections(ctx context.Context, clientID string, periodStart, periodEnd time.Time) ([]DetectionReportItem, error)
	ListPatches(ctx context.Context, clientID string) ([]PatchReportItem, error)

	// B-060 Password Vault - Personal Vaults
	ListPersonalVaultHeaders(ctx context.Context, tenantID, userID string) ([]PersonalVaultHeader, error)
	ListAllPersonalVaultHeaders(ctx context.Context, userID string) ([]PersonalVaultHeader, error)
	CreatePersonalVaultHeader(ctx context.Context, h PersonalVaultHeader) (PersonalVaultHeader, error)
	GetPersonalVaultHeader(ctx context.Context, tenantID, vaultHeaderID, userID string) (PersonalVaultHeader, error)
	GetPersonalVaultHeaderByID(ctx context.Context, userID, vaultHeaderID string) (PersonalVaultHeader, error)

	// B-060 Password Vault - Client Vaults
	ListClientVaultHeaders(ctx context.Context, tenantID string) ([]ClientVaultHeader, error)
	CreateClientVaultHeader(ctx context.Context, h ClientVaultHeader) (ClientVaultHeader, error)
	GetClientVaultHeader(ctx context.Context, tenantID, vaultHeaderID string) (ClientVaultHeader, error)
	GetClientVaultHeaderByID(ctx context.Context, userID, vaultHeaderID string) (ClientVaultHeader, error)

	// B-060 Password Vault - Items (shared)
	ListVaultItems(ctx context.Context, tenantID, vaultHeaderID, userID string) ([]VaultItem, error)
	ListVaultItemsAll(ctx context.Context, tenantID, vaultHeaderID, userID string, includeDeleted bool) ([]VaultItem, error)
	CreateVaultItem(ctx context.Context, tenantID string, item VaultItem) (VaultItem, error)
	UpdateVaultItem(ctx context.Context, tenantID string, item VaultItem) (VaultItem, error)
	DeleteVaultItem(ctx context.Context, tenantID, vaultHeaderID, itemID, userID string) (VaultItem, error)
	PurgeVaultItem(ctx context.Context, tenantID, vaultHeaderID, itemID, userID, vaultType string) error
	SyncVault(ctx context.Context, tenantID, vaultHeaderID, userID string, vaultType string, sinceVersion int64, items []VaultItem, personalHeader *PersonalVaultHeader, clientHeader *ClientVaultHeader) ([]VaultItem, *PersonalVaultHeader, *ClientVaultHeader, int64, error)
	AuditRecoveryUse(ctx context.Context, tenantID, vaultHeaderID, userID string) error
	RotatePersonalVaultKeys(ctx context.Context, tenantID, vaultHeaderID, userID string,
		newMasterKeySalt, newRecoverySalt, newVEKNonce, newWrappedVEK []byte,
		newRecoveryWrappedVEK, newWrappedX25519PrivKey, newX25519WrapNonce []byte,
		reencryptedItems []VaultItem) (*PersonalVaultHeader, []VaultItem, int64, error)
	RotateClientVaultCVK(ctx context.Context, tenantID, vaultHeaderID, userID string,
		newCVKNonce, newWrappedCVK []byte,
		newWrappedCVKs json.RawMessage,
		reencryptedItems []VaultItem) (*ClientVaultHeader, []VaultItem, int64, error)

	// B-060 Password Vault - Client Vault Members
	ListClientVaultMembers(ctx context.Context, tenantID, clientVaultID string) ([]ClientVaultMember, error)
	AddClientVaultMember(ctx context.Context, tenantID, clientVaultID, userID, addedBy string, x25519PubKey, wrappedCVK, cvkWrapNonce []byte) (ClientVaultMember, error)
	RemoveClientVaultMember(ctx context.Context, tenantID, clientVaultID, userID, removedBy string) (ClientVaultMember, error)
	GetClientVaultMember(ctx context.Context, tenantID, clientVaultID, userID string) (ClientVaultMember, error)

	// B-060 Password Vault - CVK Rotation Audit
	ListClientVaultCVKRotations(ctx context.Context, tenantID, clientVaultID string) ([]ClientVaultCVKRotation, error)
	CreateClientVaultCVKRotation(ctx context.Context, r ClientVaultCVKRotation) (ClientVaultCVKRotation, error)
	UpdateClientVaultHeaderRotation(ctx context.Context, tenantID, clientVaultID, userID string, rotatedAt time.Time) error

	// User X25519 public key
	UpdateUserX25519PubKey(ctx context.Context, userID string, pubKey []byte) error
	GetUserX25519PubKey(ctx context.Context, userID string) ([]byte, error)

	// Device monitoring templates and alert routing.
	ListMonitorTemplates(ctx context.Context, tenantIDs []string) ([]MonitorTemplate, error)
	GetMonitorTemplate(ctx context.Context, tenantIDs []string, templateID string) (MonitorTemplate, error)
	CreateMonitorTemplate(ctx context.Context, t MonitorTemplate, createdBy string, createdByID string) (MonitorTemplate, error)
	UpdateMonitorTemplate(ctx context.Context, t MonitorTemplate, updatedBy string) (MonitorTemplate, error)
	DeleteMonitorTemplate(ctx context.Context, templateID string) error
	ListTemplateMonitors(ctx context.Context, templateID string) ([]TemplateMonitor, error)
	CreateTemplateMonitor(ctx context.Context, m TemplateMonitor) (TemplateMonitor, error)
	UpdateTemplateMonitor(ctx context.Context, m TemplateMonitor) (TemplateMonitor, error)
	DeleteTemplateMonitor(ctx context.Context, templateID, monitorID string) error
	SeedBuiltinMonitorTemplates(ctx context.Context, tenantID string) error

	ListNotificationChannels(ctx context.Context, clientID string) ([]NotificationChannel, error)
	CreateNotificationChannel(ctx context.Context, c NotificationChannel, createdBy string, createdByID string) (NotificationChannel, error)
	UpdateNotificationChannel(ctx context.Context, c NotificationChannel, updatedBy string) (NotificationChannel, error)
	DeleteNotificationChannel(ctx context.Context, clientID, channelID string) error
	GetNotificationChannel(ctx context.Context, clientID, channelID string) (NotificationChannel, error)
	CountTestNotifications(ctx context.Context, clientID string, since time.Time) (int, error)
	TestNotificationChannel(ctx context.Context, clientID, channelID string) (bool, string, error)

	ListAlertRules(ctx context.Context, clientID string) ([]AlertRule, error)
	CreateAlertRule(ctx context.Context, r AlertRule, createdBy string, createdByID string) (AlertRule, error)
	UpdateAlertRule(ctx context.Context, r AlertRule, updatedBy string) (AlertRule, error)
	DeleteAlertRule(ctx context.Context, clientID, ruleID string) error

	CreateAlertRuleMatch(ctx context.Context, m AlertRuleMatch) (AlertRuleMatch, error)
	GetAlertRuleMatch(ctx context.Context, clientID, ruleID, deviceID, fingerprint string) (AlertRuleMatch, error)
	UpdateAlertRuleMatch(ctx context.Context, m AlertRuleMatch) (AlertRuleMatch, error)
	ListAlertRuleMatches(ctx context.Context, clientID string, status string, limit int) ([]AlertRuleMatch, error)
	ListNotificationDeliveries(ctx context.Context, clientID string, limit int) ([]NotificationDelivery, error)
	CreateNotificationDelivery(ctx context.Context, d NotificationDelivery) (NotificationDelivery, error)

	// B-065 Script library (MSP-scoped).
	ListScriptLibrary(ctx context.Context) ([]ScriptLibraryRecord, error)
	ListScriptLibraryForTenants(ctx context.Context, tenantIDs []string) ([]ScriptLibraryRecord, error)
	CreateScriptLibrary(ctx context.Context, rec ScriptLibraryRecord) (ScriptLibraryRecord, error)
	GetScriptLibrary(ctx context.Context, scriptID string) (ScriptLibraryRecord, error)
	UpdateScriptLibrary(ctx context.Context, scriptID, name, description string) (ScriptLibraryRecord, error)
	DeleteScriptLibrary(ctx context.Context, scriptID string) error
	ListScriptVersions(ctx context.Context, scriptID string) ([]ScriptVersionRecord, error)
	ListScriptVersionsForTenant(ctx context.Context, scriptID string, tenantID string) ([]ScriptVersionRecord, error)
	CreateScriptVersion(ctx context.Context, rec ScriptVersionRecord) (ScriptVersionRecord, error)
	GetScriptVersion(ctx context.Context, scriptID string, version int) (ScriptVersionRecord, error)
	ListClientScriptLibrary(ctx context.Context, clientID string) ([]ScriptLibraryRecord, error)

	// T-098 Built-in script catalogue (installation-scoped, read-only).
	ListBuiltinScriptCatalogue(ctx context.Context) ([]BuiltinScriptCatalogueRecord, error)
	GetBuiltinScriptCatalogue(ctx context.Context, catalogueID string) (BuiltinScriptCatalogueRecord, error)
	ListBuiltinScriptVersions(ctx context.Context, catalogueID string) ([]BuiltinScriptVersionRecord, error)
	GetBuiltinScriptVersion(ctx context.Context, catalogueID string, version int) (BuiltinScriptVersionRecord, error)

	// B-065 Script execution (Client-scoped).
	RecordScriptExecution(ctx context.Context, rec ScriptExecutionRecord) error
	ListScriptExecutions(ctx context.Context, clientID string, limit int) ([]ScriptExecutionRecord, error)
	ListDeviceScriptExecutions(ctx context.Context, clientID, deviceID string, limit int) ([]ScriptExecutionRecord, error)

	// Diagnostic bundles (B-059).
	SaveDiagBundle(ctx context.Context, tenantID, deviceID string, data []byte) error

	// Support bundle (B-059).
	GetMigrationVersion(ctx context.Context) (string, error)

	// BitLocker drive status, recovery key escrow, and enforcement.
	UpsertBitLockerDriveStatus(ctx context.Context, rec BitLockerDriveStatus) error
	ListBitLockerDriveStatus(ctx context.Context, clientID, deviceID string) ([]BitLockerDriveStatus, error)
	CreateBitLockerRecoveryKey(ctx context.Context, rec BitLockerRecoveryKey) (BitLockerRecoveryKey, error)
	EscrowBitLockerKey(ctx context.Context, tenantID, deviceID, mount, keyID, recoveryPassword string) error
	OpenBitLockerRecoveryKey(ctx context.Context, rec BitLockerRecoveryKey) (string, error)
	GetBitLockerRecoveryKey(ctx context.Context, clientID, keyID string) (BitLockerRecoveryKey, error)
	ListBitLockerRecoveryKeys(ctx context.Context, clientID, deviceID string) ([]BitLockerRecoveryKey, error)
	CreateBitLockerKeyAccessAudit(ctx context.Context, rec BitLockerKeyAccessAudit) (BitLockerKeyAccessAudit, error)
	ListBitLockerKeyAccessAudit(ctx context.Context, clientID, keyID string) ([]BitLockerKeyAccessAudit, error)

	// White label branding.
	GetMSPBranding(ctx context.Context) (MSPBranding, error)
	SaveMSPBranding(ctx context.Context, b MSPBranding, updatedBy string) (MSPBranding, error)
	GetClientBranding(ctx context.Context, clientID string) (ClientBranding, error)
	SaveClientBranding(ctx context.Context, clientID string, b ClientBranding, updatedBy string) (ClientBranding, error)
	DeleteMSPLogo(ctx context.Context) error
	DeleteClientLogo(ctx context.Context, clientID string) error

	ListShadowCopySchedules(ctx context.Context, clientID string) ([]ShadowCopyScheduleRecord, error)
	CreateShadowCopySchedule(ctx context.Context, clientID string, req ShadowCopyScheduleCreateRequest) (ShadowCopyScheduleRecord, error)
	GetShadowCopySchedule(ctx context.Context, clientID, scheduleID string) (ShadowCopyScheduleRecord, error)
	UpdateShadowCopySchedule(ctx context.Context, clientID, scheduleID string, req ShadowCopyScheduleUpdateRequest) (ShadowCopyScheduleRecord, error)
	DeleteShadowCopySchedule(ctx context.Context, clientID, scheduleID string) error
	ListShadowCopies(ctx context.Context, clientID, deviceID string, limit int) ([]ShadowCopyRecord, error)
	GetShadowCopy(ctx context.Context, clientID, copyID string) (ShadowCopyRecord, error)
	CreateRansomwareRestoreRequest(ctx context.Context, clientID string, req RansomwareRestoreCreateRequest, deviceID, requestedBy string) (RansomwareRestoreRequestRecord, error)
	ListRansomwareRestoreRequests(ctx context.Context, clientID string, limit int) ([]RansomwareRestoreRequestRecord, error)
	GetRansomwareRestoreRequest(ctx context.Context, clientID, requestID string) (RansomwareRestoreRequestRecord, error)
	ApproveRansomwareRestoreRequest(ctx context.Context, clientID, requestID, approvedBy string) (RansomwareRestoreRequestRecord, error)
	ListRansomwareRestoreResults(ctx context.Context, clientID, requestID string) ([]RansomwareRestoreResultRecord, error)

	// B-100 Remote sessions & self-hosted relay settings
	SetDeviceRemoteOTP(ctx context.Context, clientID, deviceID, otp string, expiresAt time.Time) error
	VerifyAndConsumeDeviceRemoteOTP(ctx context.Context, clientID, deviceID, otp string, now time.Time) (bool, error)
	CreateRemoteSession(ctx context.Context, sess RemoteSession) (RemoteSession, error)
	ListRemoteSessions(ctx context.Context, clientID, deviceID string, limit int) ([]RemoteSession, error)
	EndRemoteSession(ctx context.Context, clientID, sessionID, endReason string, endedAt time.Time) (RemoteSession, error)

	// B-102 Device performance metrics & live monitoring
	InsertDeviceMetrics(ctx context.Context, tenantID, deviceID string, samples []DeviceMetricSample) error
	ListDeviceMetrics(ctx context.Context, tenantID, deviceID, resolution string, since time.Time, limit int) ([]DeviceMetricSample, error)
	GetLatestDeviceMetric(ctx context.Context, tenantID, deviceID string) (*DeviceMetricSample, error)
	ListFleetLatestMetrics(ctx context.Context, tenantIDs []string, siteID, groupID string) (FleetMonitoringResponse, error)
	FindDeviceTenant(ctx context.Context, tenantIDs []string, deviceID string) (string, error)
	SetDeviceMetricsLiveUntil(ctx context.Context, tenantID, deviceID string, liveUntil time.Time) error
	GetDeviceMetricsLiveUntil(ctx context.Context, tenantID, deviceID string) (time.Time, error)
	RollupAndPruneDeviceMetrics(ctx context.Context, now time.Time) (rolledUp int, pruned30s int, pruned5m int, err error)
}

// MemStore is a thread-safe in-memory implementation of Store used for tests
// and single-binary trial startup before PostgreSQL is connected.
type MemStore struct {
	mu                sync.RWMutex
	setupDone         bool
	installationName  string
	serverAddrs       []string
	chromeExtensionID string
	edgeExtensionID   string

	clients                 map[string]Client
	tokensByID              map[string]EnrollmentToken
	tokensByHash            map[[32]byte]string
	shortCodesByHash        map[[32]byte]memShortCode
	releasesByID            map[string]AgentRelease
	rolloutPolicies         map[string]ClientRolloutPolicy
	devices                 map[string]map[string]Device // tenantID -> deviceID -> Device
	policies                map[string]Policy            // tenantID -> Policy
	alerts                  map[string]map[string]Alert  // tenantID -> alertID -> Alert
	scoreHistory            []memScoreSample
	audit                   []AuditEntry
	auditSeq                int64
	smtp                    SMTPSettings
	smtpPassword            string
	oidcProviders           map[string]OIDCProviderSettings // key: "installation" or "client:<tenantID>"
	oidcSecrets             map[string]string               // key: "installation" or "client:<tenantID>"
	rootAuths               map[string]signedcmd.RootAuthenticator
	cmdDelegations          map[string]signedcmd.DelegationRecord
	signedCommands          map[string]SignedCommandRecord
	cmdResults              map[string]map[string]CommandResultRecord
	latestCRL               *CommandRevocationRecord
	healthExemptions        map[string]HealthExemption
	usbExceptions           map[string]USBException
	clientSites             map[string]map[string]ClientSite           // tenantID -> siteID -> ClientSite
	clientMSPNotes          map[string]ClientMSPNotes                  // tenantID -> ClientMSPNotes
	clientRecipients        map[string]map[string]ClientRecipient      // tenantID -> recipientID -> ClientRecipient
	clientEmailSettings     map[string]ClientEmailSettings             // tenantID -> ClientEmailSettings
	policyTemplates         map[string]PolicyTemplate                  // tenantID -> templateID -> PolicyTemplate
	policyTemplateVersions  map[string]map[int64]PolicyTemplateVersion // templateID -> version -> PolicyTemplateVersion
	clientPolicyAssignments map[string]ClientPolicyAssignment          // clientID -> ClientPolicyAssignment
	devicePolicyOverrides   map[string]DevicePolicyOverride            // deviceID -> DevicePolicyOverride
	firewallRules           map[string]FirewallRuleRecord              // key: clientID:deviceID:ruleID -> FirewallRuleRecord
	deviceMetrics           map[string][]DeviceMetricSample            // key: tenantID:deviceID -> chronological samples
	deviceMetricsLiveUntil  map[string]time.Time                       // key: tenantID:deviceID -> live expiry
	firewallProfiles        map[string]FirewallProfileRecord           // key: clientID:deviceID:profile -> FirewallProfileRecord
	webPolicies             map[string]WebPolicy                       // key: clientID|deviceID -> WebPolicy
	webAccessRequests       map[string]WebAccessRequest                // requestID -> WebAccessRequest
	reportTemplates         map[string]map[string]ReportTemplate       // tenantID -> templateID -> ReportTemplate
	generatedReports        map[string]map[string]GeneratedReport      // tenantID -> reportID -> GeneratedReport
	usageExports            map[string]map[string]UsageExport          // tenantID -> exportID -> UsageExport

	// Monthly compliance report
	monthlyReportSettings    map[string]MonthlyReportSettings               // tenantID -> MonthlyReportSettings
	monthlyReportSnapshots   map[string]map[string]MonthlyReportSnapshot    // tenantID -> snapshotID -> MonthlyReportSnapshot
	monthlyReportDeliveryLog map[string]map[string]MonthlyReportDeliveryLog // tenantID -> logID -> MonthlyReportDeliveryLog

	// B-064 External exposure monitoring
	clientDomains            map[string]map[string]ClientDomain            // tenantID -> domainID -> ClientDomain
	domainCheckResults       map[string]map[string]DomainCheckResult       // tenantID -> checkID -> DomainCheckResult
	externalBreachConnectors map[string]map[string]ExternalBreachConnector // tenantID -> connectorID -> ExternalBreachConnector
	emailConnectors          map[string]map[string]EmailConnector          // tenantID -> connectorID -> EmailConnector
	exposureAlerts           map[string]map[string]ExposureAlert           // tenantID -> alertID -> ExposureAlert

	// B-060 Password Vault
	personalVaultHeaders    map[string]PersonalVaultHeader    // vaultHeaderID -> PersonalVaultHeader
	clientVaultHeaders      map[string]ClientVaultHeader      // vaultHeaderID -> ClientVaultHeader
	clientVaultMembers      map[string]ClientVaultMember      // clientVaultID:userID -> ClientVaultMember
	clientVaultCVKRotations map[string]ClientVaultCVKRotation // rotationID -> ClientVaultCVKRotation
	vaultHeaders            map[string]VaultHeader            // legacy combined vaultHeaderID -> VaultHeader
	vaultItems              map[string]map[string]VaultItem   // vaultHeaderID -> itemID -> VaultItem
	userX25519PubKeys       map[string][]byte                 // userID -> X25519 public key

	// Software catalogue
	softwareCatalogue       map[string]SoftwareCatalogueEntry                  // installation-scoped, key: entryID
	clientSoftwareCatalogue map[string]map[string]ClientSoftwareCatalogueEntry // clientID -> entryID -> ClientSoftwareCatalogueEntry

	// B-062 Home customer sign-up rate limiting
	homeSignupAttempts []memHomeSignupAttempt

	// B-062 Home customer authentication
	homeCustomerAuth                map[string]memHomeCustomerAuth
	homeCustomerSessions            map[string]memHomeCustomerSession
	homeCustomerSessionsByTokenHash map[string]memHomeCustomerSession
	emailVerificationAttempts       []memEmailVerificationAttempt

	// Device monitoring and alerting
	monitorTemplates       map[string]MonitorTemplate                 // tenantID -> templateID -> MonitorTemplate
	templateMonitors       map[string]map[string]TemplateMonitor      // templateID -> monitorID -> TemplateMonitor
	notificationChannels   map[string]map[string]NotificationChannel  // tenantID -> channelID -> NotificationChannel
	alertRules             map[string]map[string]AlertRule            // tenantID -> ruleID -> AlertRule
	alertRuleMatches       map[string]map[string]AlertRuleMatch       // tenantID -> matchID -> AlertRuleMatch
	notificationDeliveries map[string]map[string]NotificationDelivery // tenantID -> deliveryID -> NotificationDelivery

	// B-065 Script library
	scriptLibrary    map[string]*memScriptLibrary   // scriptID -> memScriptLibrary
	scriptExecutions map[string]*memScriptExecution // executionID -> memScriptExecution

	// T-098 Built-in script catalogue (installation-scoped)
	builtinScriptCatalogue map[string]BuiltinScriptCatalogueRecord       // catalogueID -> BuiltinScriptCatalogueRecord
	builtinScriptVersions  map[string]map[int]BuiltinScriptVersionRecord // catalogueID -> version -> BuiltinScriptVersionRecord

	// BitLocker
	bitlockerDriveStatus    map[string]BitLockerDriveStatus    // clientID:deviceID:mount -> BitLockerDriveStatus
	bitlockerRecoveryKeys   map[string]BitLockerRecoveryKey    // clientID:deviceID:mount:keyID -> BitLockerRecoveryKey
	bitlockerKeyAccessAudit map[string]BitLockerKeyAccessAudit // clientID:keyID:auditID -> BitLockerKeyAccessAudit

	shadowCopySchedules       map[string]ShadowCopyScheduleRecord        // clientID:scheduleID -> ShadowCopyScheduleRecord
	shadowCopies              map[string]ShadowCopyRecord                // clientID:deviceID:copyID -> ShadowCopyRecord
	ransomwareRestoreRequests map[string]RansomwareRestoreRequestRecord  // clientID:requestID -> RansomwareRestoreRequestRecord
	ransomwareRestoreResults  map[string][]RansomwareRestoreResultRecord // requestID -> []RansomwareRestoreResultRecord

	// Diagnostic bundles
	diagBundles map[string][]DiagBundle // tenantID:deviceID -> []DiagBundle

	// Home onboarding, privacy, retention
	adminPasskeys           map[string][]approval.Key                    // adminID -> []approval.Key
	consentRecords          map[string][]ConsentRecord                   // tenantID -> []ConsentRecord
	kidsProfiles            map[string]map[string]KidsProfile            // tenantID -> profileID -> KidsProfile
	dataExportRequests      map[string]map[string]DataExportRequest      // tenantID -> requestID -> DataExportRequest
	accountDeletionRequests map[string]map[string]AccountDeletionRequest // tenantID -> requestID -> AccountDeletionRequest
	retentionJobRuns        []RetentionJobRun

	// Feature flags (installation level)
	featureFlags FeatureFlags

	// Pwned password settings
	pwnedPasswordMode       string
	pwnedPasswordFilterPath string
	pwnedPasswordUpdatedAt  string
	pwnedPasswordUpdatedBy  string

	// B-100 Remote sessions
	remoteOTPs     map[string]memRemoteOTP  // clientID:deviceID -> memRemoteOTP
	remoteSessions map[string]RemoteSession // sessionID -> RemoteSession
}

type memRemoteOTP struct {
	hash      [32]byte
	failures  int
	expiresAt time.Time
}

type memHomeSignupAttempt struct {
	IPAddress netip.Addr
	Email     string
	TenantID  string
	CreatedAt time.Time
}

type memHomeCustomerAuth struct {
	TenantID       string
	Email          string
	PasswordHash   string
	Passkeys       []approval.Key
	TOTPSecretEnc  []byte
	TOTPLastStep   int
	SessionVersion int
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

type memHomeCustomerSession struct {
	ID              string
	TenantID        string
	TokenHash       []byte
	CSRFSecret      []byte
	CreatedAt       time.Time
	LastSeenAt      time.Time
	ExpiresAt       time.Time
	FreshWebAuthnAt time.Time
	SourceIP        netip.Addr
	Revoked         bool
}

type memEmailVerificationAttempt struct {
	IPAddress netip.Addr
	TokenHash []byte
	CreatedAt time.Time
}

type memScoreSample struct {
	tenantID   string
	deviceID   string
	score      int
	recordedAt time.Time
}

// NewMemStore returns a ready-to-use MemStore.
func NewMemStore() *MemStore {
	ms := &MemStore{
		installationName:        "Ruru Server",
		serverAddrs:             []string{"https://127.0.0.1:8443"},
		clients:                 make(map[string]Client),
		tokensByID:              make(map[string]EnrollmentToken),
		tokensByHash:            make(map[[32]byte]string),
		devices:                 make(map[string]map[string]Device),
		policies:                make(map[string]Policy),
		alerts:                  make(map[string]map[string]Alert),
		oidcProviders:           make(map[string]OIDCProviderSettings),
		oidcSecrets:             make(map[string]string),
		policyTemplates:         make(map[string]PolicyTemplate),
		policyTemplateVersions:  make(map[string]map[int64]PolicyTemplateVersion),
		clientPolicyAssignments: make(map[string]ClientPolicyAssignment),
		devicePolicyOverrides:   make(map[string]DevicePolicyOverride),
		webPolicies:             make(map[string]WebPolicy),
		webAccessRequests:       make(map[string]WebAccessRequest),
		reportTemplates:         make(map[string]map[string]ReportTemplate),
		generatedReports:        make(map[string]map[string]GeneratedReport),
		usageExports:            make(map[string]map[string]UsageExport),

		// Monthly compliance report
		monthlyReportSettings:    make(map[string]MonthlyReportSettings),
		monthlyReportSnapshots:   make(map[string]map[string]MonthlyReportSnapshot),
		monthlyReportDeliveryLog: make(map[string]map[string]MonthlyReportDeliveryLog),

		personalVaultHeaders:    make(map[string]PersonalVaultHeader),
		clientVaultHeaders:      make(map[string]ClientVaultHeader),
		vaultHeaders:            make(map[string]VaultHeader),
		vaultItems:              make(map[string]map[string]VaultItem),
		userX25519PubKeys:       make(map[string][]byte),
		softwareCatalogue:       make(map[string]SoftwareCatalogueEntry),
		clientSoftwareCatalogue: make(map[string]map[string]ClientSoftwareCatalogueEntry),
		homeSignupAttempts:      make([]memHomeSignupAttempt, 0),
		monitorTemplates:        make(map[string]MonitorTemplate),
		templateMonitors:        make(map[string]map[string]TemplateMonitor),
		notificationChannels:    make(map[string]map[string]NotificationChannel),
		alertRules:              make(map[string]map[string]AlertRule),
		alertRuleMatches:        make(map[string]map[string]AlertRuleMatch),
		notificationDeliveries:  make(map[string]map[string]NotificationDelivery),
		scriptLibrary:           make(map[string]*memScriptLibrary),
		scriptExecutions:        make(map[string]*memScriptExecution),

		shadowCopySchedules:       make(map[string]ShadowCopyScheduleRecord),
		shadowCopies:              make(map[string]ShadowCopyRecord),
		ransomwareRestoreRequests: make(map[string]RansomwareRestoreRequestRecord),
		ransomwareRestoreResults:  make(map[string][]RansomwareRestoreResultRecord),
		diagBundles:               make(map[string][]DiagBundle),

		// Home onboarding, privacy, retention
		adminPasskeys:           make(map[string][]approval.Key),
		consentRecords:          make(map[string][]ConsentRecord),
		kidsProfiles:            make(map[string]map[string]KidsProfile),
		dataExportRequests:      make(map[string]map[string]DataExportRequest),
		accountDeletionRequests: make(map[string]map[string]AccountDeletionRequest),
		retentionJobRuns:        make([]RetentionJobRun, 0),

		// Feature flags (installation level) - enabled for testing, disabled in production via migration
		featureFlags: FeatureFlags{
			Vault:              true,
			RansomwareRestore:  true,
			SoftwareInstall:    true,
			ApplicationControl: true,
			MacAgentEnrollment: true,
			UpdatedAt:          time.Time{},
			UpdatedBy:          "",
		},

		emailConnectors: make(map[string]map[string]EmailConnector),

		// B-062 Home customer authentication
		homeCustomerAuth:                make(map[string]memHomeCustomerAuth),
		homeCustomerSessions:            make(map[string]memHomeCustomerSession),
		homeCustomerSessionsByTokenHash: make(map[string]memHomeCustomerSession),
		emailVerificationAttempts:       make([]memEmailVerificationAttempt, 0),
	}
	// Seed built-in templates (same across all tenants in MemStore for simplicity)
	for _, bt := range BuiltinPolicyTemplates() {
		ms.policyTemplates[bt.ID] = bt
		if ms.policyTemplateVersions[bt.ID] == nil {
			ms.policyTemplateVersions[bt.ID] = make(map[int64]PolicyTemplateVersion)
		}
		settings := DefaultPolicyTemplateSettings(bt.ID)
		ms.policyTemplateVersions[bt.ID][1] = PolicyTemplateVersion{
			ID:            bt.ID + "-v1",
			TemplateID:    bt.ID,
			TenantID:      "",
			Version:       1,
			Settings:      settings,
			Diff:          json.RawMessage(`{}`),
			ChangeSummary: "Initial built-in template",
			CreatedAt:     bt.CreatedAt,
		}
	}
	// Seed built-in scripts
	ms.seedBuiltinScripts()
	return ms
}

// seedBuiltinScripts adds the default built-in scripts to the script library.
func (m *MemStore) seedBuiltinScripts() {
	now := time.Now().UTC()
	builtinScripts := []ScriptLibraryRecord{
		{
			ID:          "00000000-0000-0000-0000-000000000001",
			TenantID:    "",
			Name:        "Clear Temporary Files",
			Description: "Removes temporary files from %TEMP% and Windows\\Temp to free disk space.",
			ScriptType:  "powershell",
			IsBuiltin:   true,
			CreatedBy:   "system",
			CreatedAt:   now,
		},
		{
			ID:          "00000000-0000-0000-0000-000000000002",
			TenantID:    "",
			Name:        "Restart Print Spooler",
			Description: "Restarts the Windows Print Spooler service to clear stuck print jobs.",
			ScriptType:  "powershell",
			IsBuiltin:   true,
			CreatedBy:   "system",
			CreatedAt:   now,
		},
		{
			ID:          "00000000-0000-0000-0000-000000000003",
			TenantID:    "",
			Name:        "Flush DNS Cache",
			Description: "Flushes the DNS resolver cache on the device.",
			ScriptType:  "powershell",
			IsBuiltin:   true,
			CreatedBy:   "system",
			CreatedAt:   now,
		},
		{
			ID:          "00000000-0000-0000-0000-000000000004",
			TenantID:    "",
			Name:        "Collect System Logs",
			Description: "Collects Windows Event Logs (System, Application, Security) for troubleshooting.",
			ScriptType:  "powershell",
			IsBuiltin:   true,
			CreatedBy:   "system",
			CreatedAt:   now,
		},
	}
	for _, s := range builtinScripts {
		m.scriptLibrary[s.ID] = &memScriptLibrary{
			ScriptLibraryRecord: s,
			Versions:            make(map[int]*memScriptVersion),
		}
		// Add version 1 for each built-in script
		var content string
		switch s.ID {
		case "00000000-0000-0000-0000-000000000001":
			content = `# Clear Temporary Files
Remove-Item -Path "$env:TEMP\*" -Force -Recurse -ErrorAction SilentlyContinue
Remove-Item -Path "C:\Windows\Temp\*" -Force -Recurse -ErrorAction SilentlyContinue
Write-Host "Temporary files cleared."
`
		case "00000000-0000-0000-0000-000000000002":
			content = `# Restart Print Spooler
$service = Get-Service -Name "Spooler" -ErrorAction SilentlyContinue
if ($null -eq $service) {
    Write-Error "Print Spooler service not found."
    exit 1
}
if ($service.Status -eq "Running") {
    Restart-Service -Name "Spooler" -Force
    Write-Host "Print Spooler restarted."
} else {
    Start-Service -Name "Spooler"
    Write-Host "Print Spooler started."
}
`
		case "00000000-0000-0000-0000-000000000003":
			content = `# Flush DNS Cache
ipconfig /flushdns
Write-Host "DNS cache flushed."
`
		case "00000000-0000-0000-0000-000000000004":
			content = `# Collect System Logs
$outputDir = "$env:TEMP\RuruLogs_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
New-Item -ItemType Directory -Path $outputDir -Force | Out-Null
wevtutil epl System "$outputDir\System.evtx"
wevtutil epl Application "$outputDir\Application.evtx"
wevtutil epl Security "$outputDir\Security.evtx" 2>$null
Write-Host "Logs collected to $outputDir"
`
		}
		hash := sha256.Sum256([]byte(content))
		m.scriptLibrary[s.ID].Versions[1] = &memScriptVersion{
			ScriptVersionRecord: ScriptVersionRecord{
				ID:            s.ID + "-v1",
				ScriptID:      s.ID,
				TenantID:      "",
				Version:       1,
				Content:       content,
				ContentSHA256: hex.EncodeToString(hash[:]),
				ParamsSchema:  json.RawMessage(`{}`),
				CreatedBy:     "system",
				CreatedAt:     now,
			},
		}
	}
}

func (m *MemStore) IsSetupDone(context.Context) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.setupDone, nil
}

func (m *MemStore) MarkSetupDone(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.setupDone = true
	return nil
}

func (m *MemStore) GetInstallationMeta(context.Context) (string, []string, string, string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.installationName, append([]string(nil), m.serverAddrs...), m.chromeExtensionID, m.edgeExtensionID, nil
}

func (m *MemStore) SetInstallationMeta(_ context.Context, name string, serverAddrs []string, chromeExtID string, edgeExtID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.TrimSpace(name) != "" {
		m.installationName = strings.TrimSpace(name)
	}
	if len(serverAddrs) > 0 {
		m.serverAddrs = append([]string(nil), serverAddrs...)
	}
	if chromeExtID != "" {
		m.chromeExtensionID = chromeExtID
	}
	if edgeExtID != "" {
		m.edgeExtensionID = edgeExtID
	}
	return nil
}

func (m *MemStore) GetPwnedPasswordSettings(_ context.Context) (PwnedPasswordSettings, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.pwnedPasswordMode == "" {
		m.pwnedPasswordMode = "online"
	}
	return PwnedPasswordSettings{
		Mode:       m.pwnedPasswordMode,
		FilterPath: m.pwnedPasswordFilterPath,
		UpdatedAt:  m.pwnedPasswordUpdatedAt,
		UpdatedBy:  m.pwnedPasswordUpdatedBy,
	}, nil
}

func (m *MemStore) SetPwnedPasswordSettings(_ context.Context, settings PwnedPasswordSettings, updatedBy string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pwnedPasswordMode = settings.Mode
	m.pwnedPasswordFilterPath = settings.FilterPath
	m.pwnedPasswordUpdatedAt = time.Now().UTC().Format(time.RFC3339)
	m.pwnedPasswordUpdatedBy = updatedBy
	return nil
}

func (m *MemStore) ListTenantIDs(_ context.Context) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ids := make([]string, 0, len(m.clients))
	for id := range m.clients {
		ids = append(ids, id)
	}
	return ids, nil
}

func (m *MemStore) GetFeatureFlags(_ context.Context) (FeatureFlags, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	f := m.featureFlags
	f.UpdatedAt = time.Time{}
	f.UpdatedBy = ""
	return f, nil
}

func (m *MemStore) SetFeatureFlag(_ context.Context, flag string, enabled bool, updatedBy string) (FeatureFlags, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch flag {
	case "vault":
		m.featureFlags.Vault = enabled
	case "ransomware_restore":
		m.featureFlags.RansomwareRestore = enabled
	case "software_install":
		m.featureFlags.SoftwareInstall = enabled
	case "application_control":
		m.featureFlags.ApplicationControl = enabled
	case "mac_agent_enrollment":
		m.featureFlags.MacAgentEnrollment = enabled
	case "home_signup":
		m.featureFlags.HomeSignup = enabled
	default:
		return FeatureFlags{}, errors.New("invalid feature flag")
	}
	m.featureFlags.UpdatedAt = time.Now().UTC()
	m.featureFlags.UpdatedBy = updatedBy
	f := m.featureFlags
	return f, nil
}

func (m *MemStore) ListClients(context.Context) ([]Client, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Client, 0, len(m.clients))
	for _, c := range m.clients {
		out = append(out, m.enrichClientLocked(c))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsSelf != out[j].IsSelf {
			return out[i].IsSelf
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (m *MemStore) GetClient(ctx context.Context, clientID string) (Client, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	// Check tenant access if admin is in context
	if _, adm, ok := auth.PrincipalFromContext(ctx); ok {
		if !adm.CanAccessTenant(clientID) {
			return Client{}, ErrNotFound
		}
	}

	c, ok := m.clients[clientID]
	if !ok {
		return Client{}, ErrNotFound
	}
	return m.enrichClientLocked(c), nil
}

func (m *MemStore) GetClientByShortName(_ context.Context, shortName string) (Client, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	shortName = strings.TrimSpace(strings.ToLower(shortName))
	if shortName == "" || len(shortName) > 63 || !shortNameRegex.MatchString(shortName) {
		return Client{}, ErrNotFound
	}
	for _, c := range m.clients {
		if c.ShortName == shortName {
			return m.enrichClientLocked(c), nil
		}
	}
	return Client{}, ErrNotFound
}

func (m *MemStore) GetHomeCustomerByShortName(_ context.Context, shortName string) (Client, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	shortName = strings.TrimSpace(strings.ToLower(shortName))
	if shortName == "" || len(shortName) > 63 || !shortNameRegex.MatchString(shortName) {
		return Client{}, ErrNotFound
	}
	for _, c := range m.clients {
		if c.ShortName == shortName && c.Edition == "home" {
			return m.enrichClientLocked(c), nil
		}
	}
	return Client{}, ErrNotFound
}

func (m *MemStore) CheckHomeSignupRateLimit(_ context.Context, ip netip.Addr, email string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now()
	ipCount := 0
	emailCount := 0
	for _, attempt := range m.homeSignupAttempts {
		if attempt.IPAddress.Compare(ip) == 0 && attempt.CreatedAt.After(now.Add(-time.Hour)) {
			ipCount++
		}
		if strings.EqualFold(attempt.Email, email) && attempt.CreatedAt.After(now.Add(-24*time.Hour)) {
			emailCount++
		}
	}
	return ipCount < 5 && emailCount < 3, nil
}

func (m *MemStore) RecordHomeSignupAttempt(_ context.Context, ip netip.Addr, email, tenantID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.homeSignupAttempts = append(m.homeSignupAttempts, memHomeSignupAttempt{
		IPAddress: ip,
		Email:     email,
		TenantID:  tenantID,
		CreatedAt: time.Now(),
	})
	return nil
}

func (m *MemStore) CreatePendingHomeCustomer(_ context.Context, ip netip.Addr, email, familyName, country, verificationToken string, expiresAt time.Time) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, err := newUUIDv4()
	if err != nil {
		return "", err
	}
	defaultModules := DefaultRecommendedModules()
	countryArg := normalizeTenantCountry(country)
	countryStr := ""
	if countryArg != nil {
		countryStr = countryArg.(string)
	}
	now := time.Now()
	c := Client{
		ID:                         id,
		Name:                       familyName,
		Country:                    countryStr,
		ContactEmail:               email,
		Edition:                    "home",
		Plan:                       "home",
		DefaultModules:             defaultModules,
		EmailVerified:              false,
		EmailVerificationToken:     verificationToken,
		EmailVerificationExpiresAt: &expiresAt,
		EmailVerificationSentAt:    &now,
		LicenceStatus:              "trial",
		CreatedAt:                  now,
	}
	m.clients[id] = cloneClient(c)
	m.homeSignupAttempts = append(m.homeSignupAttempts, memHomeSignupAttempt{
		IPAddress: ip,
		Email:     email,
		TenantID:  id,
		CreatedAt: now,
	})
	return id, nil
}

func (m *MemStore) VerifyHomeCustomerEmail(_ context.Context, token string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for id, c := range m.clients {
		if c.Edition == "home" && c.EmailVerificationToken == token {
			if c.EmailVerificationExpiresAt != nil && c.EmailVerificationExpiresAt.After(now) {
				c.EmailVerified = true
				c.EmailVerificationToken = ""
				c.EmailVerificationExpiresAt = nil
				c.ShortName = generateShortName(c.Name)
				m.clients[id] = cloneClient(c)
				return id, nil
			}
			return "", ErrNotFound
		}
	}
	return "", ErrNotFound
}

// B-062 Home customers (MemStore implementation).
func (m *MemStore) ListHomeCustomers(_ context.Context) ([]HomeCustomer, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []HomeCustomer
	for _, c := range m.clients {
		if c.Edition == "home" {
			out = append(out, m.enrichHomeCustomerLocked(c))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *MemStore) GetHomeCustomer(_ context.Context, customerID string) (HomeCustomer, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.clients[customerID]
	if !ok || c.Edition != "home" {
		return HomeCustomer{}, ErrNotFound
	}
	return m.enrichHomeCustomerLocked(c), nil
}

func (m *MemStore) UpdateHomeCustomer(_ context.Context, hc HomeCustomer) (HomeCustomer, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[hc.ID]
	if !ok || c.Edition != "home" {
		return HomeCustomer{}, ErrNotFound
	}
	c.SupportNotes = hc.SupportNotes
	c.LicenceStatus = hc.LicenceStatus
	c.LicenceExpiresAt = hc.LicenceExpiresAt
	c.SubscriptionProvider = hc.SubscriptionProvider
	m.clients[hc.ID] = cloneClient(c)
	return m.enrichHomeCustomerLocked(c), nil
}

func (m *MemStore) CreateHomeCustomer(_ context.Context, c HomeCustomer) (HomeCustomer, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, err := newUUIDv4()
	if err != nil {
		return HomeCustomer{}, err
	}
	defaultModules := DefaultRecommendedModules()
	countryStr := ""
	if countryArg := normalizeTenantCountry(c.Country); countryArg != nil {
		countryStr = countryArg.(string)
	}
	licenceStatus := strings.TrimSpace(c.LicenceStatus)
	if licenceStatus == "" {
		licenceStatus = "trial"
	}
	now := m.now()
	client := Client{
		ID:             id,
		Name:           strings.TrimSpace(c.Name),
		Country:        countryStr,
		ContactEmail:   strings.TrimSpace(c.ContactEmail),
		Edition:        "home",
		Plan:           "home",
		DefaultModules: defaultModules,
		EmailVerified:  true,
		LicenceStatus:  licenceStatus,
		CreatedAt:      now,
	}
	m.clients[id] = cloneClient(client)
	return m.enrichHomeCustomerLocked(client), nil
}

// Home sign-up with password + OIDC
func (m *MemStore) GetHomeSignupOIDCProviders(_ context.Context) ([]OIDCProviderSettings, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var providers []OIDCProviderSettings
	for _, p := range m.oidcProviders {
		if p.Scope == "installation" && p.Enabled {
			cp := p
			cp.ClientSecret = ""
			providers = append(providers, cp)
		}
	}
	sort.Slice(providers, func(i, j int) bool { return providers[i].Name < providers[j].Name })
	return providers, nil
}

func (m *MemStore) CreateHomeCustomerWithPassword(_ context.Context, ip netip.Addr, email, familyName, country, passwordHash, verificationToken string, expiresAt time.Time, passkey approval.Key, totpSecret []byte, totpLastStep int) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, err := newUUIDv4()
	if err != nil {
		return "", err
	}
	defaultModules := DefaultRecommendedModules()
	countryArg := normalizeTenantCountry(country).(string)

	c := Client{
		ID:                         id,
		Name:                       familyName,
		Country:                    countryArg,
		ContactEmail:               email,
		Edition:                    "home",
		Plan:                       "home",
		DefaultModules:             defaultModules,
		EmailVerified:              false,
		EmailVerificationToken:     verificationToken,
		EmailVerificationExpiresAt: &expiresAt,
		EmailVerificationSentAt:    ptrTime(m.now()),
		LicenceStatus:              "trial",
		PasswordHash:               passwordHash,
		TOTPSecretEnc:              totpSecret,
		TOTPLastStep:               totpLastStep,
		CreatedAt:                  m.now(),
	}
	m.clients[id] = cloneClient(c)

	// Store passkey
	if m.adminPasskeys == nil {
		m.adminPasskeys = make(map[string][]approval.Key)
	}
	m.adminPasskeys[id] = []approval.Key{passkey}

	// Record sign-up attempt
	if m.homeSignupAttempts == nil {
		m.homeSignupAttempts = make([]memHomeSignupAttempt, 0)
	}
	m.homeSignupAttempts = append(m.homeSignupAttempts, memHomeSignupAttempt{
		IPAddress: ip,
		Email:     email,
		TenantID:  id,
		CreatedAt: m.now(),
	})
	return id, nil
}

func (m *MemStore) VerifyHomeCustomerEmailAndActivate(_ context.Context, token string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, c := range m.clients {
		if c.Edition == "home" && c.EmailVerificationToken == token && !c.EmailVerified {
			if c.EmailVerificationExpiresAt != nil && c.EmailVerificationExpiresAt.After(m.now()) {
				c.EmailVerified = true
				c.EmailVerificationToken = ""
				c.EmailVerificationExpiresAt = nil
				c.ShortName = generateShortName(c.Name)
				m.clients[id] = cloneClient(c)
				return id, nil
			}
		}
	}
	return "", ErrNotFound
}

func (m *MemStore) GetHomeCustomerAuth(_ context.Context, tenantID string) (HomeCustomerAuth, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	auth, ok := m.homeCustomerAuth[tenantID]
	if !ok {
		return HomeCustomerAuth{}, ErrNotFound
	}
	return HomeCustomerAuth(auth), nil
}

func (m *MemStore) GetHomeCustomerAuthByEmail(_ context.Context, email string) (HomeCustomerAuth, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	lowerEmail := strings.ToLower(strings.TrimSpace(email))
	for _, auth := range m.homeCustomerAuth {
		if strings.EqualFold(auth.Email, lowerEmail) {
			return HomeCustomerAuth(auth), nil
		}
	}
	return HomeCustomerAuth{}, ErrNotFound
}

func (m *MemStore) GetAdminByOIDCSubjectKey(_ context.Context, subjectKey string) (*auth.Admin, error) {
	return nil, auth.ErrAdminNotFound
}

func (m *MemStore) GetInviteByTokenHash(_ context.Context, tokenHash []byte) (*auth.Invite, error) {
	return nil, auth.ErrInvalidInvite
}

func (m *MemStore) CreateHomeCustomerAuth(_ context.Context, auth HomeCustomerAuth) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.homeCustomerAuth[auth.TenantID] = memHomeCustomerAuth(auth)
	return nil
}

func (m *MemStore) UpdateHomeCustomerAuth(_ context.Context, auth HomeCustomerAuth) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.homeCustomerAuth[auth.TenantID]; !ok {
		return ErrNotFound
	}
	m.homeCustomerAuth[auth.TenantID] = memHomeCustomerAuth(auth)
	return nil
}

func (m *MemStore) AdvanceHomeCustomerTOTPStep(_ context.Context, tenantID string, step int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if auth, ok := m.homeCustomerAuth[tenantID]; ok {
		if auth.TOTPLastStep < step {
			auth.TOTPLastStep = step
			m.homeCustomerAuth[tenantID] = auth
		}
		return nil
	}
	return ErrNotFound
}

func (m *MemStore) CreateHomeCustomerSession(_ context.Context, sess HomeCustomerSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	tokenHashKey := base64.StdEncoding.EncodeToString(sess.TokenHash)
	m.homeCustomerSessions[sess.ID] = memHomeCustomerSession(sess)
	m.homeCustomerSessionsByTokenHash[tokenHashKey] = m.homeCustomerSessions[sess.ID]
	return nil
}

func (m *MemStore) GetHomeCustomerSessionByTokenHash(_ context.Context, tokenHash []byte) (HomeCustomerSession, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	tokenHashKey := base64.StdEncoding.EncodeToString(tokenHash)
	sess, ok := m.homeCustomerSessionsByTokenHash[tokenHashKey]
	if !ok {
		return HomeCustomerSession{}, ErrNotFound
	}
	return HomeCustomerSession(sess), nil
}

func (m *MemStore) TouchHomeCustomerSession(_ context.Context, tokenHash []byte, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	tokenHashKey := base64.StdEncoding.EncodeToString(tokenHash)
	sess, ok := m.homeCustomerSessionsByTokenHash[tokenHashKey]
	if !ok {
		return ErrNotFound
	}
	sess.LastSeenAt = now
	m.homeCustomerSessions[sess.ID] = sess
	m.homeCustomerSessionsByTokenHash[tokenHashKey] = sess
	return nil
}

func (m *MemStore) RevokeHomeCustomerSession(_ context.Context, tokenHash []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	tokenHashKey := base64.StdEncoding.EncodeToString(tokenHash)
	sess, ok := m.homeCustomerSessionsByTokenHash[tokenHashKey]
	if !ok {
		return ErrNotFound
	}
	sess.Revoked = true
	m.homeCustomerSessions[sess.ID] = sess
	m.homeCustomerSessionsByTokenHash[tokenHashKey] = sess
	return nil
}

func (m *MemStore) RevokeAllHomeCustomerSessions(_ context.Context, tenantID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, sess := range m.homeCustomerSessions {
		if sess.TenantID == tenantID {
			sess.Revoked = true
			m.homeCustomerSessions[id] = sess
			tokenHashKey := base64.StdEncoding.EncodeToString(sess.TokenHash)
			m.homeCustomerSessionsByTokenHash[tokenHashKey] = sess
		}
	}
	return nil
}

func (m *MemStore) CheckEmailVerificationRateLimit(_ context.Context, ip netip.Addr, tokenHash []byte) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := m.now()
	ipCount := 0
	tokenCount := 0
	for _, a := range m.emailVerificationAttempts {
		if a.IPAddress == ip && a.CreatedAt.After(now.Add(-time.Hour)) {
			ipCount++
		}
		if bytes.Equal(a.TokenHash, tokenHash) {
			tokenCount++
		}
	}
	if ipCount >= 10 {
		return false, nil
	}
	if tokenCount >= 3 {
		return false, nil
	}
	return true, nil
}

func (m *MemStore) RecordEmailVerificationAttempt(_ context.Context, ip netip.Addr, tokenHash []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.emailVerificationAttempts = append(m.emailVerificationAttempts, memEmailVerificationAttempt{
		IPAddress: ip,
		TokenHash: append([]byte(nil), tokenHash...),
		CreatedAt: m.now(),
	})
	return nil
}

func (m *MemStore) GenerateUniqueShortName(_ context.Context, name string) (string, error) {
	return generateShortName(name), nil
}

// Consent records
func (m *MemStore) CreateConsentRecord(_ context.Context, rec ConsentRecord) (ConsentRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.consentRecords == nil {
		m.consentRecords = make(map[string][]ConsentRecord)
	}
	m.consentRecords[rec.TenantID] = append(m.consentRecords[rec.TenantID], rec)
	return rec, nil
}

func (m *MemStore) ListConsentRecords(_ context.Context, tenantID string) ([]ConsentRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.consentRecords == nil {
		return []ConsentRecord{}, nil
	}
	records := m.consentRecords[tenantID]
	out := make([]ConsentRecord, len(records))
	copy(out, records)
	sort.Slice(out, func(i, j int) bool { return out[i].AcceptedAt.After(out[j].AcceptedAt) })
	return out, nil
}

// Kids profiles
func (m *MemStore) CreateKidsProfile(_ context.Context, p KidsProfile) (KidsProfile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.kidsProfiles == nil {
		m.kidsProfiles = make(map[string]map[string]KidsProfile) // tenantID -> profileID -> KidsProfile
	}
	if m.kidsProfiles[p.TenantID] == nil {
		m.kidsProfiles[p.TenantID] = make(map[string]KidsProfile)
	}
	m.kidsProfiles[p.TenantID][p.ID] = p
	return p, nil
}

func (m *MemStore) GetKidsProfile(_ context.Context, tenantID, profileID string) (KidsProfile, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.kidsProfiles == nil {
		return KidsProfile{}, ErrNotFound
	}
	p, ok := m.kidsProfiles[tenantID][profileID]
	if !ok {
		return KidsProfile{}, ErrNotFound
	}
	return p, nil
}

func (m *MemStore) ListKidsProfiles(_ context.Context, tenantID, deviceID string) ([]KidsProfile, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.kidsProfiles == nil {
		return []KidsProfile{}, nil
	}
	var out []KidsProfile
	for _, p := range m.kidsProfiles[tenantID] {
		if p.DeviceID == deviceID {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DisplayName < out[j].DisplayName })
	return out, nil
}

func (m *MemStore) UpdateKidsProfile(_ context.Context, p KidsProfile) (KidsProfile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.kidsProfiles == nil || m.kidsProfiles[p.TenantID] == nil {
		return KidsProfile{}, ErrNotFound
	}
	p.UpdatedAt = time.Now().UTC()
	m.kidsProfiles[p.TenantID][p.ID] = p
	return p, nil
}

func (m *MemStore) DeleteKidsProfile(_ context.Context, tenantID, profileID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.kidsProfiles == nil || m.kidsProfiles[tenantID] == nil {
		return ErrNotFound
	}
	if _, ok := m.kidsProfiles[tenantID][profileID]; !ok {
		return ErrNotFound
	}
	delete(m.kidsProfiles[tenantID], profileID)
	return nil
}

// Data export requests
func (m *MemStore) CreateDataExportRequest(_ context.Context, req DataExportRequest) (DataExportRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dataExportRequests == nil {
		m.dataExportRequests = make(map[string]map[string]DataExportRequest)
	}
	if m.dataExportRequests[req.TenantID] == nil {
		m.dataExportRequests[req.TenantID] = make(map[string]DataExportRequest)
	}
	m.dataExportRequests[req.TenantID][req.ID] = req
	return req, nil
}

func (m *MemStore) GetDataExportRequest(_ context.Context, tenantID, requestID string) (DataExportRequest, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.dataExportRequests == nil || m.dataExportRequests[tenantID] == nil {
		return DataExportRequest{}, ErrNotFound
	}
	req, ok := m.dataExportRequests[tenantID][requestID]
	if !ok {
		return DataExportRequest{}, ErrNotFound
	}
	return req, nil
}

func (m *MemStore) ListDataExportRequests(_ context.Context, tenantID string) ([]DataExportRequest, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.dataExportRequests == nil || m.dataExportRequests[tenantID] == nil {
		return []DataExportRequest{}, nil
	}
	var out []DataExportRequest
	for _, req := range m.dataExportRequests[tenantID] {
		out = append(out, req)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemStore) UpdateDataExportRequest(_ context.Context, req DataExportRequest) (DataExportRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dataExportRequests == nil || m.dataExportRequests[req.TenantID] == nil {
		return DataExportRequest{}, ErrNotFound
	}
	m.dataExportRequests[req.TenantID][req.ID] = req
	return req, nil
}

func (m *MemStore) GenerateDataExport(_ context.Context, tenantID string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	type exportData struct {
		Tenant         Client          `json:"tenant"`
		Devices        []Device        `json:"devices"`
		KidsProfiles   []KidsProfile   `json:"kids_profiles"`
		WebPolicies    []WebPolicy     `json:"web_policies"`
		ConsentRecords []ConsentRecord `json:"consent_records"`
	}

	var data exportData

	// Get tenant from clients map
	if m.clients != nil {
		if t, ok := m.clients[tenantID]; ok {
			data.Tenant = t
		}
	}
	// Get devices
	if m.devices != nil {
		for _, d := range m.devices[tenantID] {
			data.Devices = append(data.Devices, d)
		}
	}
	// Get kids profiles
	if m.kidsProfiles != nil {
		for _, k := range m.kidsProfiles[tenantID] {
			data.KidsProfiles = append(data.KidsProfiles, k)
		}
	}
	// Get web policies (keyed by tenantID)
	if m.webPolicies != nil {
		if w, ok := m.webPolicies[tenantID]; ok {
			data.WebPolicies = append(data.WebPolicies, w)
		}
	}
	// Get consent records
	if m.consentRecords != nil {
		data.ConsentRecords = append(data.ConsentRecords, m.consentRecords[tenantID]...)
	}

	return json.Marshal(data)
}

// Account deletion requests
func (m *MemStore) CreateAccountDeletionRequest(_ context.Context, req AccountDeletionRequest) (AccountDeletionRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.accountDeletionRequests == nil {
		m.accountDeletionRequests = make(map[string]map[string]AccountDeletionRequest)
	}
	if m.accountDeletionRequests[req.TenantID] == nil {
		m.accountDeletionRequests[req.TenantID] = make(map[string]AccountDeletionRequest)
	}
	m.accountDeletionRequests[req.TenantID][req.ID] = req
	return req, nil
}

func (m *MemStore) GetAccountDeletionRequest(_ context.Context, tenantID, requestID string) (AccountDeletionRequest, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.accountDeletionRequests == nil || m.accountDeletionRequests[tenantID] == nil {
		return AccountDeletionRequest{}, ErrNotFound
	}
	req, ok := m.accountDeletionRequests[tenantID][requestID]
	if !ok {
		return AccountDeletionRequest{}, ErrNotFound
	}
	return req, nil
}

func (m *MemStore) GetAccountDeletionRequestByToken(_ context.Context, tokenHash [32]byte) (AccountDeletionRequest, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.accountDeletionRequests == nil {
		return AccountDeletionRequest{}, ErrNotFound
	}
	hashStr := hex.EncodeToString(tokenHash[:])
	for _, tenantReqs := range m.accountDeletionRequests {
		for _, req := range tenantReqs {
			if hex.EncodeToString(req.ConfirmationTokenHash) == hashStr {
				return req, nil
			}
		}
	}
	return AccountDeletionRequest{}, ErrNotFound
}

func (m *MemStore) ListAccountDeletionRequests(_ context.Context, tenantID string) ([]AccountDeletionRequest, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.accountDeletionRequests == nil || m.accountDeletionRequests[tenantID] == nil {
		return []AccountDeletionRequest{}, nil
	}
	out := make([]AccountDeletionRequest, 0, len(m.accountDeletionRequests[tenantID]))
	for _, req := range m.accountDeletionRequests[tenantID] {
		out = append(out, req)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemStore) ConfirmAccountDeletionRequestByToken(_ context.Context, tokenHash [32]byte, scheduledErasureAt time.Time) (AccountDeletionRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	hashStr := hex.EncodeToString(tokenHash[:])
	for _, tenantReqs := range m.accountDeletionRequests {
		for id, req := range tenantReqs {
			if hex.EncodeToString(req.ConfirmationTokenHash) == hashStr {
				if req.Status != "pending" {
					return AccountDeletionRequest{}, ErrNotFound
				}
				req.Status = "confirmed"
				req.ScheduledErasureAt = scheduledErasureAt
				tenantReqs[id] = req
				return req, nil
			}
		}
	}
	return AccountDeletionRequest{}, ErrNotFound
}

func (m *MemStore) UpdateAccountDeletionRequest(_ context.Context, req AccountDeletionRequest) (AccountDeletionRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.accountDeletionRequests == nil || m.accountDeletionRequests[req.TenantID] == nil {
		return AccountDeletionRequest{}, ErrNotFound
	}
	m.accountDeletionRequests[req.TenantID][req.ID] = req
	return req, nil
}

// Retention jobs
func (m *MemStore) RecordRetentionJobRun(_ context.Context, run RetentionJobRun) (RetentionJobRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.retentionJobRuns == nil {
		m.retentionJobRuns = make([]RetentionJobRun, 0)
	}
	m.retentionJobRuns = append(m.retentionJobRuns, run)
	return run, nil
}

func (m *MemStore) ListRetentionJobRuns(_ context.Context, jobName string, limit int) ([]RetentionJobRun, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.retentionJobRuns == nil {
		return []RetentionJobRun{}, nil
	}
	var out []RetentionJobRun
	for _, r := range m.retentionJobRuns {
		if r.JobName == jobName {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// Privacy settings
func (m *MemStore) GetTenantPrivacySettings(_ context.Context, tenantID string) (TenantPrivacySettings, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.clients[tenantID]
	if !ok {
		return TenantPrivacySettings{}, ErrNotFound
	}
	return TenantPrivacySettings{
		DataCollection:    json.RawMessage(c.PrivacyDataCollection),
		DataSharing:       json.RawMessage(c.PrivacyDataSharing),
		RetentionOverride: json.RawMessage(c.PrivacyRetentionOverride),
		LastReviewedAt:    c.LastPrivacyReviewAt,
	}, nil
}

func (m *MemStore) UpdateTenantPrivacySettings(_ context.Context, tenantID string, settings TenantPrivacySettings) (TenantPrivacySettings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[tenantID]
	if !ok {
		return TenantPrivacySettings{}, ErrNotFound
	}
	c.PrivacyDataCollection = []byte(settings.DataCollection)
	c.PrivacyDataSharing = []byte(settings.DataSharing)
	c.PrivacyRetentionOverride = []byte(settings.RetentionOverride)
	now := m.now()
	c.LastPrivacyReviewAt = &now
	m.clients[tenantID] = cloneClient(c)
	return m.GetTenantPrivacySettings(context.Background(), tenantID)
}

func (m *MemStore) enrichHomeCustomerLocked(c Client) HomeCustomer {
	devices := m.devices[c.ID]
	deviceCount := 0
	onlineCount := 0
	postureSum := 0
	measuredCount := 0
	var lastSeen time.Time
	for _, d := range devices {
		if d.Status != "revoked" {
			deviceCount++
			if d.Online {
				onlineCount++
			}
			if d.PostureMeasured {
				postureSum += d.PostureScore
				measuredCount++
			}
			if !d.LastSeen.IsZero() && (lastSeen.IsZero() || d.LastSeen.After(lastSeen)) {
				lastSeen = d.LastSeen
			}
		}
	}
	postureScore := 0
	if measuredCount > 0 {
		postureScore = postureSum / measuredCount
	}
	alerts := m.alerts[c.ID]
	var openAlerts []Alert
	for _, a := range alerts {
		if !a.Acknowledged {
			openAlerts = append(openAlerts, a)
		}
	}
	sort.Slice(openAlerts, func(i, j int) bool { return openAlerts[i].CreatedAt.After(openAlerts[j].CreatedAt) })
	if len(openAlerts) > 10 {
		openAlerts = openAlerts[:10]
	}
	return HomeCustomer{
		ID:                   c.ID,
		Name:                 c.Name,
		Country:              c.Country,
		ContactEmail:         c.ContactEmail,
		DeviceCount:          deviceCount,
		OnlineCount:          onlineCount,
		PostureScore:         postureScore,
		MeasuredDeviceCount:  measuredCount,
		LastSeen:             lastSeen,
		LicenceStatus:        c.LicenceStatus,
		LicenceExpiresAt:     c.LicenceExpiresAt,
		SubscriptionProvider: c.SubscriptionProvider,
		SupportNotes:         c.SupportNotes,
		Alerts:               openAlerts,
		CreatedAt:            c.CreatedAt,
	}
}

func (m *MemStore) CreateClient(_ context.Context, c Client) (Client, error) {
	if c.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return Client{}, err
		}
		c.ID = id
	}
	if c.Plan == "" {
		c.Plan = "Community"
	}
	if len(c.DefaultModules) == 0 {
		c.DefaultModules = DefaultRecommendedModules()
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.clients[c.ID] = cloneClient(c)
	m.seedInitialAlertRecipientLocked(c)
	if _, ok := m.policies[c.ID]; !ok {
		m.policies[c.ID] = Policy{
			ID:        "pol-" + c.ID[:8],
			TenantID:  c.ID,
			Name:      "Recommended Protection",
			Template:  "recommended",
			Modules:   cloneBoolMap(c.DefaultModules),
			UpdatedAt: c.CreatedAt,
		}
	}
	return m.enrichClientLocked(c), nil
}

// CreateClientForTest creates a client for testing with the exact fields provided.
// Use only in tests.
func (m *MemStore) CreateClientForTest(_ context.Context, c *Client) error {
	if c.ID == "" {
		return errors.New("test client must have ID")
	}
	if c.Plan == "" {
		c.Plan = "Community"
	}
	if len(c.DefaultModules) == 0 {
		c.DefaultModules = DefaultRecommendedModules()
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.clients[c.ID] = cloneClient(*c)
	m.seedInitialAlertRecipientLocked(*c)
	if _, ok := m.policies[c.ID]; !ok {
		m.policies[c.ID] = Policy{
			ID:        "pol-" + c.ID[:8],
			TenantID:  c.ID,
			Name:      "Recommended Protection",
			Template:  "recommended",
			Modules:   cloneBoolMap(c.DefaultModules),
			UpdatedAt: c.CreatedAt,
		}
	}
	return nil
}

func (m *MemStore) UpdateClient(_ context.Context, c Client) (Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.clients[c.ID]
	if !ok {
		return Client{}, ErrNotFound
	}
	if strings.TrimSpace(c.Name) != "" {
		cur.Name = strings.TrimSpace(c.Name)
	}
	cur.LegalName = strings.TrimSpace(c.LegalName)
	cur.Country = strings.TrimSpace(c.Country)
	cur.NZBN = strings.TrimSpace(c.NZBN)
	cur.Industry = strings.TrimSpace(c.Industry)
	cur.Website = strings.TrimSpace(c.Website)
	cur.Address = strings.TrimSpace(c.Address)
	cur.Phone = strings.TrimSpace(c.Phone)
	if strings.TrimSpace(c.Timezone) != "" {
		cur.Timezone = strings.TrimSpace(c.Timezone)
	}
	cur.Contacts = c.Contacts
	cur.ContactPerson = strings.TrimSpace(c.ContactPerson)
	cur.ContactEmail = strings.TrimSpace(c.ContactEmail)
	cur.SupportEmail = strings.TrimSpace(c.SupportEmail)
	cur.AlertEmail = strings.TrimSpace(c.AlertEmail)
	if strings.TrimSpace(c.Plan) != "" {
		cur.Plan = strings.TrimSpace(c.Plan)
	}
	cur.DeviceLimit = c.DeviceLimit
	cur.StartDate = strings.TrimSpace(c.StartDate)
	if c.Tags != nil {
		cur.Tags = append([]string{}, c.Tags...)
	}
	if len(c.DefaultModules) > 0 {
		cur.DefaultModules = cloneBoolMap(c.DefaultModules)
	}
	cur.RemoteUnattendedAllowed = c.RemoteUnattendedAllowed
	syncClientPrimaryContact(&cur)
	m.clients[c.ID] = cur
	return m.enrichClientLocked(cur), nil
}

func (m *MemStore) ListTokens(_ context.Context, tenantID string) ([]EnrollmentToken, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []EnrollmentToken
	for _, t := range m.tokensByID {
		if t.TenantID == tenantID {
			t.fillComputed()
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemStore) RevokeToken(_ context.Context, tenantID, tokenID string) (EnrollmentToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.tokensByID[tokenID]
	if !ok || tok.TenantID != tenantID {
		return EnrollmentToken{}, ErrNotFound
	}
	tok.Revoked = true
	tok.fillComputed()
	m.tokensByID[tokenID] = tok
	return tok, nil
}

// IsEnrollmentTokenActive reports whether tokenID exists, is not revoked, and has not expired (A1).
func (m *MemStore) IsEnrollmentTokenActive(_ context.Context, tokenID string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	tok, ok := m.tokensByID[strings.TrimSpace(tokenID)]
	if !ok {
		return false, nil
	}
	if tok.Revoked || time.Now().UTC().After(tok.ExpiresAt) {
		return false, nil
	}
	return true, nil
}

// SiteTokenStore is an optional extension of Store that binds an enrollment
// token to a specific Site within the tenant (ADR-048).
type SiteTokenStore interface {
	CreateTokenWithSite(ctx context.Context, tenantID, label, siteID string, maxUses int, ttl time.Duration, requireApproval bool) (plain string, record EnrollmentToken, err error)
}

func (m *MemStore) CreateToken(ctx context.Context, tenantID, label string, maxUses int, ttl time.Duration, requireApproval bool) (string, EnrollmentToken, error) {
	return m.CreateTokenWithSite(ctx, tenantID, label, "", maxUses, ttl, requireApproval)
}

func (m *MemStore) CreateTokenWithSite(_ context.Context, tenantID, label, siteID string, maxUses int, ttl time.Duration, requireApproval bool) (string, EnrollmentToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[tenantID]; !ok {
		return "", EnrollmentToken{}, ErrNotFound
	}
	trimmedSite := strings.TrimSpace(siteID)
	if trimmedSite != "" {
		if m.clientSites == nil || m.clientSites[tenantID] == nil {
			return "", EnrollmentToken{}, ErrNotFound
		}
		if _, ok := m.clientSites[tenantID][trimmedSite]; !ok {
			return "", EnrollmentToken{}, ErrNotFound
		}
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", EnrollmentToken{}, err
	}
	plain := base64.RawURLEncoding.EncodeToString(raw)
	id, err := newUUIDv4()
	if err != nil {
		return "", EnrollmentToken{}, err
	}
	if maxUses <= 0 {
		maxUses = 25
	}
	if ttl <= 0 {
		ttl = 7 * 24 * time.Hour
	}
	now := time.Now().UTC()
	tok := EnrollmentToken{
		ID:              id,
		TenantID:        tenantID,
		SiteID:          trimmedSite,
		Label:           strings.TrimSpace(label),
		TokenHash:       serverenroll.HashToken(plain),
		MaxUses:         maxUses,
		RequireApproval: requireApproval,
		ExpiresAt:       now.Add(ttl),
		CreatedAt:       now,
	}
	tok.fillComputed()
	m.tokensByID[tok.ID] = tok
	m.tokensByHash[tok.TokenHash] = tok.ID
	return plain, tok, nil
}

// ConsumeToken implements internal/server/enroll.Store atomically.
func (m *MemStore) ConsumeToken(_ context.Context, tokenHash [32]byte, now time.Time) (serverenroll.TokenGrant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.tokensByHash[tokenHash]
	if !ok {
		return serverenroll.TokenGrant{}, serverenroll.ErrToken
	}
	tok := m.tokensByID[id]
	if tok.Revoked || now.After(tok.ExpiresAt) || tok.Uses >= tok.MaxUses {
		return serverenroll.TokenGrant{}, serverenroll.ErrToken
	}
	tok.Uses++
	m.tokensByID[id] = tok
	return serverenroll.TokenGrant{
		TenantID:        tok.TenantID,
		SiteID:          tok.SiteID,
		RequireApproval: tok.RequireApproval,
	}, nil
}

// MaxPendingDevicesPerClient caps unapproved pending devices per Client.
const MaxPendingDevicesPerClient = 50

// CreateDevice implements internal/server/enroll.Store, turning all Client
// default modules ON for the newly enrolled device per ADR-034 point 4.
func (m *MemStore) CreateDevice(ctx context.Context, d serverenroll.NewDevice) error {
	_, err := m.CreateDeviceWithStatus(ctx, d)
	return err
}

// CreateDeviceWithStatus implements internal/server/enroll.DeviceStatusStore.
// Enrollments beyond a Client's configured device_limit are placed in pending
// approval and raise an alert instead of failing silently (docs/design/B-056-client-workspace.md section 2).
func (m *MemStore) CreateDeviceWithStatus(_ context.Context, d serverenroll.NewDevice) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[d.TenantID]
	if !ok {
		return "", ErrNotFound
	}
	if m.devices[d.TenantID] == nil {
		m.devices[d.TenantID] = make(map[string]Device)
	}
	nonRevokedCount := 0
	pendingCount := 0
	for _, existing := range m.devices[d.TenantID] {
		if existing.Status != "revoked" {
			nonRevokedCount++
		}
		if existing.Status == "pending" {
			pendingCount++
		}
	}
	limitExceeded := c.DeviceLimit > 0 && nonRevokedCount >= c.DeviceLimit
	status := d.Status
	if limitExceeded {
		status = "pending"
	}
	now := time.Now().UTC()
	if status == "pending" && pendingCount >= MaxPendingDevicesPerClient {
		if m.alerts[d.TenantID] == nil {
			m.alerts[d.TenantID] = make(map[string]Alert)
		}
		if alertID, err := newUUIDv4(); err == nil {
			m.alerts[d.TenantID][alertID] = Alert{
				ID:        alertID,
				TenantID:  d.TenantID,
				Severity:  "high",
				Category:  "enrollment_flood",
				Title:     "Pending device enrollment cap reached",
				Detail:    fmt.Sprintf("Client reached %d pending devices; additional pending enrollments are throttled.", MaxPendingDevicesPerClient),
				CreatedAt: now,
			}
		}
		return "", serverenroll.ErrPendingCapReached
	}
	// Resolve site_id: use token's site if valid for this tenant, otherwise attach to Default Site.
	resolvedSiteID, resolvedSiteName, err := m.ensureDefaultOrTargetSiteLocked(d.TenantID, d.SiteID, now)
	if err != nil {
		return "", err
	}
	m.devices[d.TenantID][d.DeviceID] = Device{
		ID:           d.DeviceID,
		TenantID:     d.TenantID,
		SiteID:       resolvedSiteID,
		SiteName:     resolvedSiteName,
		Hostname:     d.Hostname,
		Status:       status,
		Online:       status == "active",
		LastSeen:     now,
		PostureScore: 0,
		Modules:      cloneBoolMap(c.DefaultModules),
		CertSerial:   d.Serial,
		CertNotAfter: d.NotAfter,
	}
	if limitExceeded {
		if m.alerts[d.TenantID] == nil {
			m.alerts[d.TenantID] = make(map[string]Alert)
		}
		if alertID, err := newUUIDv4(); err == nil {
			hostLabel := strings.TrimSpace(d.Hostname)
			if hostLabel == "" {
				hostLabel = d.DeviceID
			}
			m.alerts[d.TenantID][alertID] = Alert{
				ID:         alertID,
				TenantID:   d.TenantID,
				DeviceID:   d.DeviceID,
				DeviceName: hostLabel,
				Severity:   "high",
				Category:   "device_limit",
				Title:      "Device limit reached: new device awaiting approval",
				Detail:     fmt.Sprintf("Client %s has reached its device limit of %d (%d enrolled). %s was placed in Pending approval.", c.Name, c.DeviceLimit, nonRevokedCount, hostLabel),
				CreatedAt:  now,
			}
		}
	}
	return status, nil
}

func (m *MemStore) ListDevices(_ context.Context, tenantID string) ([]Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	devMap := m.devices[tenantID]
	out := make([]Device, 0, len(devMap))
	for _, d := range devMap {
		out = append(out, m.enrichDeviceSiteLocked(d))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hostname < out[j].Hostname })
	return out, nil
}

func (m *MemStore) GetDevice(_ context.Context, tenantID, deviceID string) (Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	d, ok := m.devices[tenantID][deviceID]
	if !ok {
		return Device{}, ErrNotFound
	}
	return m.enrichDeviceSiteLocked(d), nil
}

func (m *MemStore) UpsertDevice(_ context.Context, d Device) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[d.TenantID]; !ok {
		return ErrNotFound
	}
	if m.devices[d.TenantID] == nil {
		m.devices[d.TenantID] = make(map[string]Device)
	}
	if cur, exists := m.devices[d.TenantID][d.ID]; exists && d.SiteID == "" {
		d.SiteID = cur.SiteID
		d.SiteName = cur.SiteName
	}
	if len(d.Modules) == 0 {
		d.Modules = cloneBoolMap(m.clients[d.TenantID].DefaultModules)
	}
	m.devices[d.TenantID][d.ID] = m.enrichDeviceSiteLocked(d)
	m.scoreHistory = append(m.scoreHistory, memScoreSample{
		tenantID:   d.TenantID,
		deviceID:   d.ID,
		score:      d.PostureScore,
		recordedAt: time.Now().UTC(),
	})
	if len(m.scoreHistory) > 2000 {
		m.scoreHistory = m.scoreHistory[len(m.scoreHistory)-2000:]
	}
	return nil
}

func (m *MemStore) ListScoreHistory(_ context.Context, tenantID string, days int) ([]ScoreHistoryPoint, error) {
	if days <= 0 || days > 90 {
		days = 14
	}
	cutoff := time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour)
	m.mu.RLock()
	defer m.mu.RUnlock()
	type bucket struct {
		ts    time.Time
		sum   int
		count int
	}
	byHour := make(map[int64]*bucket)
	for _, s := range m.scoreHistory {
		if s.recordedAt.Before(cutoff) {
			continue
		}
		if tenantID != "" && s.tenantID != tenantID {
			continue
		}
		hr := s.recordedAt.Truncate(time.Hour)
		k := hr.Unix()
		b, ok := byHour[k]
		if !ok {
			b = &bucket{ts: hr}
			byHour[k] = b
		}
		b.sum += s.score
		b.count++
	}
	out := make([]ScoreHistoryPoint, 0, len(byHour))
	for _, b := range byHour {
		out = append(out, ScoreHistoryPoint{
			RecordedAt:   b.ts,
			AverageScore: b.sum / b.count,
			DeviceCount:  b.count,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RecordedAt.Before(out[j].RecordedAt) })
	return out, nil
}

func (m *MemStore) ListScoreHistoryInRange(_ context.Context, tenantID string, start, end time.Time) ([]ScoreHistoryPoint, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	type bucket struct {
		ts    time.Time
		sum   int
		count int
	}
	byHour := make(map[int64]*bucket)
	for _, s := range m.scoreHistory {
		if s.recordedAt.Before(start) || s.recordedAt.After(end) {
			continue
		}
		if tenantID != "" && s.tenantID != tenantID {
			continue
		}
		hr := s.recordedAt.Truncate(time.Hour)
		k := hr.Unix()
		b, ok := byHour[k]
		if !ok {
			b = &bucket{ts: hr}
			byHour[k] = b
		}
		b.sum += s.score
		b.count++
	}
	out := make([]ScoreHistoryPoint, 0, len(byHour))
	for _, b := range byHour {
		out = append(out, ScoreHistoryPoint{
			RecordedAt:   b.ts,
			AverageScore: b.sum / b.count,
			DeviceCount:  b.count,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RecordedAt.Before(out[j].RecordedAt) })
	return out, nil
}

func (m *MemStore) UpdateDeviceModules(_ context.Context, tenantID, deviceID string, modules map[string]bool) (Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[tenantID][deviceID]
	if !ok {
		return Device{}, ErrNotFound
	}
	known := DefaultRecommendedModules()
	if len(d.Modules) == 0 {
		d.Modules = cloneBoolMap(known)
	}
	for k, v := range modules {
		if _, allowed := known[k]; allowed {
			d.Modules[k] = v
		}
	}
	m.devices[tenantID][deviceID] = d
	return cloneDevice(d), nil
}

// ApprovePendingDevice moves ONLY a pending device to active; revoked or already
// active devices return ErrInvalidTransition (HTTP 409).
func (m *MemStore) ApprovePendingDevice(_ context.Context, tenantID, deviceID string) (Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[tenantID][deviceID]
	if !ok {
		return Device{}, ErrNotFound
	}
	if d.Status != "pending" {
		return Device{}, ErrInvalidTransition
	}
	d.Status = "active"
	m.devices[tenantID][deviceID] = d
	return cloneDevice(d), nil
}

func (m *MemStore) SetDeviceStatus(_ context.Context, tenantID, deviceID, status string) (Device, error) {
	if status != "active" && status != "revoked" && status != "isolated" {
		return Device{}, fmt.Errorf("invalid device status %q", status)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[tenantID][deviceID]
	if !ok {
		return Device{}, ErrNotFound
	}
	d.Status = status
	if status == "revoked" {
		d.Online = false
	}
	m.devices[tenantID][deviceID] = d
	return cloneDevice(d), nil
}

func (m *MemStore) GetPolicy(_ context.Context, tenantID string) (Policy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.policies[tenantID]
	if !ok {
		return Policy{}, ErrNotFound
	}
	p.Modules = cloneBoolMap(p.Modules)
	return p, nil
}

func (m *MemStore) SavePolicy(_ context.Context, p Policy) (Policy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[p.TenantID]; !ok {
		return Policy{}, ErrNotFound
	}
	p.UpdatedAt = time.Now().UTC()
	p.Modules = cloneBoolMap(p.Modules)
	m.policies[p.TenantID] = p
	return p, nil
}

func (m *MemStore) ListAlerts(_ context.Context, tenantID string) ([]Alert, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	aMap := m.alerts[tenantID]
	out := make([]Alert, 0, len(aMap))
	for _, a := range aMap {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemStore) AddAlert(_ context.Context, a Alert) (Alert, error) {
	if a.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return Alert{}, err
		}
		a.ID = id
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.alerts[a.TenantID] == nil {
		m.alerts[a.TenantID] = make(map[string]Alert)
	}
	m.alerts[a.TenantID][a.ID] = a
	return a, nil
}

// AddAgentAlert refreshes a matching device alert seen within the prior 24 hours.
func (m *MemStore) AddAgentAlert(_ context.Context, a Alert) (Alert, error) {
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.alerts[a.TenantID] == nil {
		m.alerts[a.TenantID] = make(map[string]Alert)
	}
	for id, old := range m.alerts[a.TenantID] {
		if old.DeviceID == a.DeviceID && old.Category == a.Category && old.Title == a.Title &&
			!old.CreatedAt.Before(a.CreatedAt.Add(-24*time.Hour)) {
			a.ID = id
			m.alerts[a.TenantID][id] = a
			return a, nil
		}
	}
	id, err := newUUIDv4()
	if err != nil {
		return Alert{}, err
	}
	a.ID = id
	m.alerts[a.TenantID][id] = a
	return a, nil
}

func (m *MemStore) AckAlert(_ context.Context, tenantID, alertID string) (Alert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.alerts[tenantID][alertID]
	if !ok {
		return Alert{}, ErrNotFound
	}
	a.Acknowledged = true
	m.alerts[tenantID][alertID] = a
	return a, nil
}

func (m *MemStore) GetSMTPSettings(context.Context) (SMTPSettings, string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.smtp
	s.Password = "" // never expose password on read
	s.HasPassword = m.smtpPassword != ""
	return s, m.smtpPassword, nil
}

func (m *MemStore) SaveSMTPSettings(_ context.Context, s SMTPSettings) (SMTPSettings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.Password != "" {
		m.smtpPassword = s.Password
	}
	s.Password = ""
	s.Configured = s.Host != "" && s.Port > 0 && s.FromAddress != ""
	s.HasPassword = m.smtpPassword != ""
	m.smtp = s
	return s, nil
}

func oidcProviderKey(scope, clientID string) string {
	if scope == "client" {
		return "client:" + strings.TrimSpace(clientID)
	}
	return "installation"
}

func (m *MemStore) ListOIDCProviders(_ context.Context) ([]OIDCProviderSettings, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]OIDCProviderSettings, 0, len(m.oidcProviders))
	for k, cfg := range m.oidcProviders {
		cp := cfg
		cp.ClientSecret = "" // never expose plaintext secret on read
		cp.HasClientSecret = m.oidcSecrets[k] != ""
		cp.AllowedEntraTenants = append([]string(nil), cfg.AllowedEntraTenants...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Scope != out[j].Scope {
			return out[i].Scope == "installation"
		}
		return out[i].ClientID < out[j].ClientID
	})
	return out, nil
}

func (m *MemStore) SaveOIDCProvider(_ context.Context, cfg OIDCProviderSettings) (OIDCProviderSettings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.oidcProviders == nil {
		m.oidcProviders = make(map[string]OIDCProviderSettings)
		m.oidcSecrets = make(map[string]string)
	}
	scope := strings.ToLower(strings.TrimSpace(cfg.Scope))
	clientID := strings.TrimSpace(cfg.ClientID)
	if scope == "client" {
		if _, ok := m.clients[clientID]; !ok {
			return OIDCProviderSettings{}, ErrNotFound
		}
	} else {
		scope = "installation"
		clientID = ""
	}
	key := oidcProviderKey(scope, clientID)
	existing, exists := m.oidcProviders[key]
	if cfg.ClientSecret != "" {
		m.oidcSecrets[key] = cfg.ClientSecret
	}
	id := existing.ID
	if !exists || id == "" {
		var err error
		if id, err = newUUIDv4(); err != nil {
			return OIDCProviderSettings{}, err
		}
	}
	scopes := strings.TrimSpace(cfg.Scopes)
	if scopes == "" {
		scopes = "openid email profile"
	}
	saved := OIDCProviderSettings{
		ID:                  id,
		Scope:               scope,
		ClientID:            clientID,
		Preset:              strings.ToLower(strings.TrimSpace(cfg.Preset)),
		Name:                strings.TrimSpace(cfg.Name),
		Issuer:              strings.TrimSpace(cfg.Issuer),
		ClientAppID:         strings.TrimSpace(cfg.ClientAppID),
		HasClientSecret:     m.oidcSecrets[key] != "",
		Scopes:              scopes,
		AllowedEntraTenants: append([]string(nil), cfg.AllowedEntraTenants...),
		RequiredGoogleHD:    strings.ToLower(strings.TrimSpace(cfg.RequiredGoogleHD)),
		AllowLANHost:        strings.ToLower(strings.TrimSpace(cfg.AllowLANHost)),
		Enabled:             cfg.Enabled,
		Configured:          true,
		UpdatedAt:           time.Now().UTC(),
	}
	m.oidcProviders[key] = saved
	return saved, nil
}

// CreateOIDCProviderForTest creates an OIDC provider for testing with the exact fields provided.
// Use only in tests.
func (m *MemStore) CreateOIDCProviderForTest(_ context.Context, cfg OIDCProviderSettings) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.oidcProviders == nil {
		m.oidcProviders = make(map[string]OIDCProviderSettings)
		m.oidcSecrets = make(map[string]string)
	}
	scope := strings.ToLower(strings.TrimSpace(cfg.Scope))
	clientID := strings.TrimSpace(cfg.ClientID)
	if scope == "client" {
		if _, ok := m.clients[clientID]; !ok {
			return ErrNotFound
		}
	} else {
		scope = "installation"
		clientID = ""
	}
	key := oidcProviderKey(scope, clientID)
	if cfg.ID == "" {
		return errors.New("test provider must have ID")
	}
	if cfg.ClientSecret != "" {
		m.oidcSecrets[key] = cfg.ClientSecret
	}
	scopes := strings.TrimSpace(cfg.Scopes)
	if scopes == "" {
		scopes = "openid email profile"
	}
	saved := OIDCProviderSettings{
		ID:                  cfg.ID,
		Scope:               scope,
		ClientID:            clientID,
		Preset:              strings.ToLower(strings.TrimSpace(cfg.Preset)),
		Name:                strings.TrimSpace(cfg.Name),
		Issuer:              strings.TrimSpace(cfg.Issuer),
		ClientAppID:         strings.TrimSpace(cfg.ClientAppID),
		HasClientSecret:     m.oidcSecrets[key] != "",
		Scopes:              scopes,
		AllowedEntraTenants: append([]string(nil), cfg.AllowedEntraTenants...),
		RequiredGoogleHD:    strings.ToLower(strings.TrimSpace(cfg.RequiredGoogleHD)),
		AllowLANHost:        strings.ToLower(strings.TrimSpace(cfg.AllowLANHost)),
		Enabled:             cfg.Enabled,
		Configured:          true,
		UpdatedAt:           cfg.UpdatedAt,
	}
	if saved.UpdatedAt.IsZero() {
		saved.UpdatedAt = time.Now().UTC()
	}
	m.oidcProviders[key] = saved
	return nil
}

func (m *MemStore) DeleteOIDCProvider(_ context.Context, scope, clientID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := oidcProviderKey(strings.ToLower(strings.TrimSpace(scope)), clientID)
	if _, ok := m.oidcProviders[key]; !ok {
		return ErrNotFound
	}
	delete(m.oidcProviders, key)
	delete(m.oidcSecrets, key)
	return nil
}

func (m *MemStore) enrichClientLocked(c Client) Client {
	out := cloneClient(c)
	devs := m.devices[c.ID]
	out.DeviceCount = len(devs)
	scoreSum := 0
	for _, d := range devs {
		if d.Online {
			out.OnlineCount++
		}
		measured := d.PostureMeasured || len(d.PostureChecks) > 0 || !strings.Contains(strings.ToLower(d.OSName), "linux")
		if measured {
			scoreSum += d.PostureScore
			out.MeasuredDeviceCount++
		}
	}
	if out.MeasuredDeviceCount > 0 {
		out.PostureScore = scoreSum / out.MeasuredDeviceCount
	}
	return out
}

func cloneClient(c Client) Client {
	c.DefaultModules = cloneBoolMap(c.DefaultModules)
	if c.Tags != nil {
		c.Tags = append([]string{}, c.Tags...)
	} else {
		c.Tags = []string{}
	}
	syncClientPrimaryContact(&c)
	return c
}

func cloneDevice(d Device) Device {
	d.Modules = cloneBoolMap(d.Modules)
	d.PhysicalLANIPs = append([]string(nil), d.PhysicalLANIPs...)
	d.Disks = append([]DiskSummary(nil), d.Disks...)
	d.Software = append([]SoftwareSummary(nil), d.Software...)
	return d
}

func cloneBoolMap(m map[string]bool) map[string]bool {
	if len(m) == 0 {
		return map[string]bool{}
	}
	out := make(map[string]bool, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// --- B-055 Policy Templates (MemStore) ---

func (m *MemStore) ListPolicyTemplates(_ context.Context) ([]PolicyTemplate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]PolicyTemplate, 0, len(m.policyTemplates))
	for _, t := range m.policyTemplates {
		cp := t
		if v, ok := m.policyTemplateVersions[t.ID][t.Version]; ok {
			cp.Settings = v.Settings
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsBuiltin != out[j].IsBuiltin {
			return out[i].IsBuiltin
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (m *MemStore) GetPolicyTemplate(_ context.Context, templateID string) (PolicyTemplate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.policyTemplates[templateID]
	if !ok {
		return PolicyTemplate{}, ErrNotFound
	}
	cp := t
	if v, ok := m.policyTemplateVersions[t.ID][t.Version]; ok {
		cp.Settings = v.Settings
	}
	return cp, nil
}

func (m *MemStore) CreatePolicyTemplate(_ context.Context, t PolicyTemplate, settings json.RawMessage, createdBy string) (PolicyTemplate, error) {
	if t.IsBuiltin {
		return PolicyTemplate{}, fmt.Errorf("cannot create builtin template")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if t.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return PolicyTemplate{}, err
		}
		t.ID = id
	}
	if _, exists := m.policyTemplates[t.ID]; exists {
		return PolicyTemplate{}, ErrConflict
	}
	now := time.Now().UTC()
	t.TenantID = ""
	t.CreatedBy = createdBy
	t.CreatedAt = now
	t.UpdatedAt = now
	t.Version = 1
	m.policyTemplates[t.ID] = t

	if m.policyTemplateVersions[t.ID] == nil {
		m.policyTemplateVersions[t.ID] = make(map[int64]PolicyTemplateVersion)
	}
	m.policyTemplateVersions[t.ID][1] = PolicyTemplateVersion{
		ID:            t.ID + "-v1",
		TemplateID:    t.ID,
		TenantID:      "",
		Version:       1,
		Settings:      settings,
		Diff:          json.RawMessage(`{}`),
		ChangeSummary: "Initial version",
		CreatedBy:     createdBy,
		CreatedAt:     now,
	}
	return t, nil
}

func (m *MemStore) UpdatePolicyTemplate(_ context.Context, t PolicyTemplate, settings json.RawMessage, changeSummary, updatedBy string) (PolicyTemplate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.policyTemplates[t.ID]
	if !ok {
		return PolicyTemplate{}, ErrNotFound
	}
	if existing.IsBuiltin {
		return PolicyTemplate{}, fmt.Errorf("builtin templates are read-only")
	}
	if strings.TrimSpace(changeSummary) == "" {
		return PolicyTemplate{}, fmt.Errorf("change_summary is required")
	}
	now := time.Now().UTC()
	newVersion := existing.Version + 1

	// Compute diff (simple JSON diff for now)
	var oldSettings, newSettings map[string]any
	_ = json.Unmarshal(existing.Settings, &oldSettings)
	_ = json.Unmarshal(settings, &newSettings)
	diff := computeJSONDiff(oldSettings, newSettings)
	diffRaw, _ := json.Marshal(diff)

	existing.Name = strings.TrimSpace(t.Name)
	existing.Description = strings.TrimSpace(t.Description)
	existing.UpdatedAt = now
	existing.Version = newVersion
	existing.Settings = settings
	m.policyTemplates[t.ID] = existing

	if m.policyTemplateVersions[t.ID] == nil {
		m.policyTemplateVersions[t.ID] = make(map[int64]PolicyTemplateVersion)
	}
	m.policyTemplateVersions[t.ID][newVersion] = PolicyTemplateVersion{
		ID:            fmt.Sprintf("%s-v%d", t.ID, newVersion),
		TemplateID:    t.ID,
		TenantID:      "",
		Version:       newVersion,
		Settings:      settings,
		Diff:          diffRaw,
		ChangeSummary: changeSummary,
		CreatedBy:     updatedBy,
		CreatedAt:     now,
	}
	return existing, nil
}

func (m *MemStore) DeletePolicyTemplate(_ context.Context, templateID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.policyTemplates[templateID]
	if !ok {
		return ErrNotFound
	}
	if t.IsBuiltin {
		return fmt.Errorf("builtin templates cannot be deleted")
	}
	delete(m.policyTemplates, templateID)
	delete(m.policyTemplateVersions, templateID)
	return nil
}

func (m *MemStore) ListPolicyTemplateVersions(_ context.Context, templateID string) ([]PolicyTemplateVersion, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	versions := m.policyTemplateVersions[templateID]
	if versions == nil {
		return nil, ErrNotFound
	}
	out := make([]PolicyTemplateVersion, 0, len(versions))
	for _, v := range versions {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version > out[j].Version })
	return out, nil
}

func (m *MemStore) GetPolicyTemplateVersion(_ context.Context, templateID string, version int64) (PolicyTemplateVersion, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	versions := m.policyTemplateVersions[templateID]
	if versions == nil {
		return PolicyTemplateVersion{}, ErrNotFound
	}
	v, ok := versions[version]
	if !ok {
		return PolicyTemplateVersion{}, ErrNotFound
	}
	return v, nil
}

func (m *MemStore) SeedBuiltinTemplatesForTenant(_ context.Context, tenantID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	builtin := BuiltinPolicyTemplates()
	for _, t := range builtin {
		if _, exists := m.policyTemplates[t.ID]; exists {
			continue
		}
		t.TenantID = ""
		settings := DefaultPolicyTemplateSettings(t.ID)
		m.policyTemplates[t.ID] = t
		if m.policyTemplateVersions[t.ID] == nil {
			m.policyTemplateVersions[t.ID] = make(map[int64]PolicyTemplateVersion)
		}
		m.policyTemplateVersions[t.ID][1] = PolicyTemplateVersion{
			ID:            t.ID + "-v1",
			TemplateID:    t.ID,
			TenantID:      "",
			Version:       1,
			Settings:      settings,
			Diff:          json.RawMessage(`{}`),
			ChangeSummary: "Initial builtin template",
			CreatedBy:     "system",
			CreatedAt:     now,
		}
	}
	return nil
}

func (m *MemStore) EnsureBuiltinPolicyTemplates(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	builtin := BuiltinPolicyTemplates()
	for _, t := range builtin {
		if _, exists := m.policyTemplates[t.ID]; exists {
			continue
		}
		t.TenantID = ""
		settings := DefaultPolicyTemplateSettings(t.ID)
		m.policyTemplates[t.ID] = t
		if m.policyTemplateVersions[t.ID] == nil {
			m.policyTemplateVersions[t.ID] = make(map[int64]PolicyTemplateVersion)
		}
		m.policyTemplateVersions[t.ID][1] = PolicyTemplateVersion{
			ID:            t.ID + "-v1",
			TemplateID:    t.ID,
			TenantID:      "",
			Version:       1,
			Settings:      settings,
			Diff:          json.RawMessage(`{}`),
			ChangeSummary: "Initial builtin template",
			CreatedBy:     "system",
			CreatedAt:     now,
		}
	}
	return nil
}

func (m *MemStore) GetClientPolicyAssignment(_ context.Context, clientID string) (ClientPolicyAssignment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.clientPolicyAssignments[clientID]
	if !ok {
		return ClientPolicyAssignment{}, ErrNotFound
	}
	return a, nil
}

func (m *MemStore) SetClientPolicyAssignment(_ context.Context, clientID, templateID string, templateVersion int64, assignedBy string) (ClientPolicyAssignment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.policyTemplates[templateID]; !ok {
		return ClientPolicyAssignment{}, ErrNotFound
	}
	if _, ok := m.policyTemplateVersions[templateID][templateVersion]; !ok {
		return ClientPolicyAssignment{}, fmt.Errorf("template version %d not found", templateVersion)
	}
	now := time.Now().UTC()
	a := ClientPolicyAssignment{
		ClientID:        clientID,
		TenantID:        "",
		TemplateID:      templateID,
		TemplateVersion: templateVersion,
		AssignedBy:      assignedBy,
		AssignedAt:      now,
	}
	m.clientPolicyAssignments[clientID] = a
	return a, nil
}

func (m *MemStore) GetDevicePolicyOverride(_ context.Context, deviceID string) (DevicePolicyOverride, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	o, ok := m.devicePolicyOverrides[deviceID]
	if !ok {
		return DevicePolicyOverride{}, ErrNotFound
	}
	return o, nil
}

func (m *MemStore) SetDevicePolicyOverride(_ context.Context, deviceID, templateID string, templateVersion int64, assignedBy string) (DevicePolicyOverride, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.policyTemplates[templateID]; !ok {
		return DevicePolicyOverride{}, ErrNotFound
	}
	if _, ok := m.policyTemplateVersions[templateID][templateVersion]; !ok {
		return DevicePolicyOverride{}, fmt.Errorf("template version %d not found", templateVersion)
	}
	now := time.Now().UTC()
	o := DevicePolicyOverride{
		DeviceID:        deviceID,
		TenantID:        "",
		TemplateID:      templateID,
		TemplateVersion: templateVersion,
		AssignedBy:      assignedBy,
		AssignedAt:      now,
	}
	m.devicePolicyOverrides[deviceID] = o
	return o, nil
}

func (m *MemStore) DeleteDevicePolicyOverride(_ context.Context, deviceID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.devicePolicyOverrides[deviceID]; !ok {
		return ErrNotFound
	}
	delete(m.devicePolicyOverrides, deviceID)
	return nil
}

func (m *MemStore) GetEffectivePolicyForDevice(_ context.Context, tenantID, deviceID string) (PolicyTemplateVersion, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	// First check device override
	if override, ok := m.devicePolicyOverrides[deviceID]; ok {
		if v, ok := m.policyTemplateVersions[override.TemplateID][override.TemplateVersion]; ok {
			return v, nil
		}
	}

	// Then check client assignment
	// Need to find the client for this device
	var clientID string
	for _, d := range m.devices[tenantID] {
		if d.ID == deviceID {
			clientID = tenantID
			break
		}
	}
	if clientID != "" {
		if assign, ok := m.clientPolicyAssignments[clientID]; ok {
			if v, ok := m.policyTemplateVersions[assign.TemplateID][assign.TemplateVersion]; ok {
				return v, nil
			}
		}
	}

	// Fall back to built-in Ruru Recommended v1
	if v, ok := m.policyTemplateVersions["11111111-1111-4111-8111-111111111111"][1]; ok {
		return v, nil
	}

	return PolicyTemplateVersion{}, ErrNotFound
}

// --- B-059 Application control (MemStore) ---

func (m *MemStore) GetAppControlSettings(_ context.Context, templateID string) (AppControlSettingsRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	// Not implemented in MemStore
	return AppControlSettingsRecord{}, ErrNotFound
}

func (m *MemStore) GetTemplateTenantID(_ context.Context, templateID string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if t, ok := m.policyTemplates[templateID]; ok {
		return t.TenantID, nil
	}
	return "", ErrNotFound
}

func (m *MemStore) UpdateAppControlSettings(_ context.Context, templateID string, settings AppControlSettingsRecord, changeSummary, updatedBy string) (AppControlSettingsRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Not implemented in MemStore
	return settings, nil
}

func (m *MemStore) ListAppControlAllowList(_ context.Context, templateID string) ([]AppControlAllowListRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return []AppControlAllowListRecord{}, nil
}

func (m *MemStore) AddAppControlAllowListEntry(_ context.Context, templateID string, entry AppControlAllowListEntry, createdBy string) (AppControlAllowListRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return AppControlAllowListRecord{}, nil
}

func (m *MemStore) DeleteAppControlAllowListEntry(_ context.Context, templateID, entryID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return nil
}

func (m *MemStore) ListAppControlAuditEvents(_ context.Context, clientID, templateID, deviceID string, limit int) ([]AppControlAuditEventRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return []AppControlAuditEventRecord{}, nil
}

func (m *MemStore) ListDeviceAppControlState(_ context.Context, clientID string) ([]DeviceAppControlStateRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return []DeviceAppControlStateRecord{}, nil
}

// --- B-024 Windows Update (MemStore) ---

func (m *MemStore) ListUpdateApprovals(_ context.Context, clientID string) ([]UpdateApprovalRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return []UpdateApprovalRecord{}, nil
}

func (m *MemStore) SetUpdateApproval(_ context.Context, rec UpdateApprovalRecord) (UpdateApprovalRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return rec, nil
}

func (m *MemStore) ListUpdateRings(_ context.Context, clientID string) ([]UpdateRingRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return []UpdateRingRecord{}, nil
}

func (m *MemStore) CreateUpdateRing(_ context.Context, rec UpdateRingRecord) (UpdateRingRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return rec, nil
}

func (m *MemStore) UpdateUpdateRing(_ context.Context, rec UpdateRingRecord) (UpdateRingRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return rec, nil
}

func (m *MemStore) DeleteUpdateRing(_ context.Context, clientID, ringID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return nil
}

func (m *MemStore) ListMaintenanceWindows(_ context.Context, clientID string) ([]MaintenanceWindowRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return []MaintenanceWindowRecord{}, nil
}

func (m *MemStore) CreateMaintenanceWindow(_ context.Context, rec MaintenanceWindowRecord) (MaintenanceWindowRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return rec, nil
}

func (m *MemStore) UpdateMaintenanceWindow(_ context.Context, rec MaintenanceWindowRecord) (MaintenanceWindowRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return rec, nil
}

func (m *MemStore) DeleteMaintenanceWindow(_ context.Context, clientID, windowID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return nil
}

func (m *MemStore) ListDeviceUpdateStatus(_ context.Context, clientID string, filter DeviceUpdateStatusFilter) ([]DeviceUpdateStatusRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return []DeviceUpdateStatusRecord{}, nil
}

func (m *MemStore) UpdateDeviceUpdateStatus(_ context.Context, rec DeviceUpdateStatusRecord) (DeviceUpdateStatusRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return rec, nil
}

func (m *MemStore) GetDeviceRingAssignment(_ context.Context, clientID, deviceID string) (DeviceRingAssignmentRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return DeviceRingAssignmentRecord{}, nil
}

func (m *MemStore) SetDeviceRingAssignment(_ context.Context, rec DeviceRingAssignmentRecord) (DeviceRingAssignmentRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return rec, nil
}

func (m *MemStore) ListDeviceRingAssignments(_ context.Context, clientID string) ([]DeviceRingAssignmentRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return []DeviceRingAssignmentRecord{}, nil
}

func (m *MemStore) RecalculateDeviceRingAssignments(_ context.Context, clientID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return 0, nil
}

// --- Software catalogue (MemStore) ---

func (m *MemStore) ListSoftwareCatalogue(_ context.Context, tenantID string) ([]SoftwareCatalogueEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]SoftwareCatalogueEntry, 0, len(m.softwareCatalogue))
	for _, e := range m.softwareCatalogue {
		out = append(out, e)
	}
	return out, nil
}

func (m *MemStore) GetSoftwareCatalogueEntry(_ context.Context, entryID string) (SoftwareCatalogueEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	e, ok := m.softwareCatalogue[entryID]
	if !ok {
		return SoftwareCatalogueEntry{}, ErrNotFound
	}
	return e, nil
}

func (m *MemStore) CreateSoftwareCatalogueEntry(_ context.Context, entry SoftwareCatalogueEntry, createdBy string) (SoftwareCatalogueEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if entry.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return SoftwareCatalogueEntry{}, err
		}
		entry.ID = id
	}
	m.softwareCatalogue[entry.ID] = entry
	return entry, nil
}

func (m *MemStore) UpdateSoftwareCatalogueEntry(_ context.Context, entry SoftwareCatalogueEntry, updatedBy string) (SoftwareCatalogueEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.softwareCatalogue[entry.ID]; !ok {
		return SoftwareCatalogueEntry{}, ErrNotFound
	}
	m.softwareCatalogue[entry.ID] = entry
	return entry, nil
}

func (m *MemStore) DeleteSoftwareCatalogueEntry(_ context.Context, entryID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.softwareCatalogue[entryID]; !ok {
		return ErrNotFound
	}
	delete(m.softwareCatalogue, entryID)
	return nil
}

func (m *MemStore) ListClientSoftwareCatalogue(_ context.Context, clientID string) ([]ClientSoftwareCatalogueEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	entries, ok := m.clientSoftwareCatalogue[clientID]
	if !ok {
		return []ClientSoftwareCatalogueEntry{}, nil
	}
	out := make([]ClientSoftwareCatalogueEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, e)
	}
	return out, nil
}

func (m *MemStore) AddClientSoftwareCatalogueEntry(_ context.Context, clientID, catalogueID, allowedBy string) (ClientSoftwareCatalogueEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.softwareCatalogue[catalogueID]; !ok {
		return ClientSoftwareCatalogueEntry{}, ErrNotFound
	}
	if m.clientSoftwareCatalogue[clientID] == nil {
		m.clientSoftwareCatalogue[clientID] = make(map[string]ClientSoftwareCatalogueEntry)
	}
	now := time.Now().UTC()
	entry := ClientSoftwareCatalogueEntry{
		ID:          newUUIDv4Must(),
		TenantID:    clientID,
		ClientID:    clientID,
		CatalogueID: catalogueID,
		AllowedBy:   allowedBy,
		AllowedAt:   now,
	}
	m.clientSoftwareCatalogue[clientID][entry.ID] = entry
	return entry, nil
}

func newUUIDv4Must() string {
	id, err := newUUIDv4()
	if err != nil {
		panic("uuid: " + err.Error())
	}
	return id
}

func (m *MemStore) RemoveClientSoftwareCatalogueEntry(_ context.Context, clientID, entryID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	entries, ok := m.clientSoftwareCatalogue[clientID]
	if !ok {
		return ErrNotFound
	}
	if _, ok := entries[entryID]; !ok {
		return ErrNotFound
	}
	delete(entries, entryID)
	return nil
}

func (m *MemStore) RecordSoftwareCommandResult(_ context.Context, res SoftwareCommandResult) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return nil
}

func (m *MemStore) ListSoftwareCommandResults(_ context.Context, clientID, deviceID string, limit int) ([]SoftwareCommandResult, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return []SoftwareCommandResult{}, nil
}

// Reports (MemStore)

func (m *MemStore) ListReportTemplates(_ context.Context, clientID string) ([]ReportTemplate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return nil, ErrNotFound
	}
	var out []ReportTemplate
	for _, t := range m.reportTemplates[clientID] {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemStore) CreateReportTemplate(_ context.Context, t ReportTemplate) (ReportTemplate, error) {
	if t.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return ReportTemplate{}, err
		}
		t.ID = id
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	t.UpdatedAt = t.CreatedAt
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.reportTemplates == nil {
		m.reportTemplates = make(map[string]map[string]ReportTemplate)
	}
	if m.reportTemplates[t.ClientID] == nil {
		m.reportTemplates[t.ClientID] = make(map[string]ReportTemplate)
	}
	m.reportTemplates[t.ClientID][t.ID] = t
	return t, nil
}

func (m *MemStore) CreateGeneratedReport(_ context.Context, r GeneratedReport) (GeneratedReport, error) {
	if r.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return GeneratedReport{}, err
		}
		r.ID = id
	}
	if r.GeneratedAt.IsZero() {
		r.GeneratedAt = time.Now().UTC()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.generatedReports == nil {
		m.generatedReports = make(map[string]map[string]GeneratedReport)
	}
	if m.generatedReports[r.ClientID] == nil {
		m.generatedReports[r.ClientID] = make(map[string]GeneratedReport)
	}
	m.generatedReports[r.ClientID][r.ID] = r
	return r, nil
}

func (m *MemStore) UpdateGeneratedReport(_ context.Context, r GeneratedReport) (GeneratedReport, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.generatedReports == nil || m.generatedReports[r.ClientID] == nil {
		return GeneratedReport{}, ErrNotFound
	}
	if _, ok := m.generatedReports[r.ClientID][r.ID]; !ok {
		return GeneratedReport{}, ErrNotFound
	}
	m.generatedReports[r.ClientID][r.ID] = r
	return r, nil
}

func (m *MemStore) ListGeneratedReports(_ context.Context, clientID string, limit int) ([]GeneratedReport, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return nil, ErrNotFound
	}
	if limit <= 0 {
		limit = 50
	}
	var out []GeneratedReport
	for _, r := range m.generatedReports[clientID] {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GeneratedAt.After(out[j].GeneratedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// Monthly compliance report settings and snapshots - MemStore

func (m *MemStore) GetMonthlyReportSettings(_ context.Context, clientID string) (MonthlyReportSettings, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return MonthlyReportSettings{}, ErrNotFound
	}
	if s, ok := m.monthlyReportSettings[clientID]; ok {
		return s, nil
	}
	return MonthlyReportSettings{
		ClientID:    clientID,
		Enabled:     false,
		DayOfMonth:  1,
		DetailLevel: "executive",
	}, nil
}

func (m *MemStore) UpsertMonthlyReportSettings(_ context.Context, s MonthlyReportSettings) (MonthlyReportSettings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[s.ClientID]; !ok {
		return MonthlyReportSettings{}, ErrNotFound
	}
	if s.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return MonthlyReportSettings{}, err
		}
		s.ID = id
	}
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}
	s.UpdatedAt = time.Now().UTC()
	if m.monthlyReportSettings == nil {
		m.monthlyReportSettings = make(map[string]MonthlyReportSettings)
	}
	m.monthlyReportSettings[s.ClientID] = s
	return s, nil
}

func (m *MemStore) CreateMonthlyReportSnapshot(_ context.Context, s MonthlyReportSnapshot) (MonthlyReportSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[s.ClientID]; !ok {
		return MonthlyReportSnapshot{}, ErrNotFound
	}
	if s.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return MonthlyReportSnapshot{}, err
		}
		s.ID = id
	}
	if s.GeneratedAt.IsZero() {
		s.GeneratedAt = time.Now().UTC()
	}
	if s.SignedAt.IsZero() {
		s.SignedAt = time.Now().UTC()
	}
	if m.monthlyReportSnapshots == nil {
		m.monthlyReportSnapshots = make(map[string]map[string]MonthlyReportSnapshot)
	}
	if m.monthlyReportSnapshots[s.ClientID] == nil {
		m.monthlyReportSnapshots[s.ClientID] = make(map[string]MonthlyReportSnapshot)
	}
	m.monthlyReportSnapshots[s.ClientID][s.ID] = s
	return s, nil
}

func (m *MemStore) ListMonthlyReportSnapshots(_ context.Context, clientID string, limit int) ([]MonthlyReportSnapshot, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return nil, ErrNotFound
	}
	if limit <= 0 {
		limit = 50
	}
	var out []MonthlyReportSnapshot
	for _, s := range m.monthlyReportSnapshots[clientID] {
		// Exclude PDF data from list view
		sCopy := s
		sCopy.PDFData = nil
		out = append(out, sCopy)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GeneratedAt.After(out[j].GeneratedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemStore) GetMonthlyReportSnapshot(_ context.Context, clientID, snapshotID string) (MonthlyReportSnapshot, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return MonthlyReportSnapshot{}, ErrNotFound
	}
	if s, ok := m.monthlyReportSnapshots[clientID][snapshotID]; ok {
		return s, nil
	}
	return MonthlyReportSnapshot{}, ErrNotFound
}

func (m *MemStore) CreateMonthlyReportDeliveryLog(_ context.Context, l MonthlyReportDeliveryLog) (MonthlyReportDeliveryLog, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[l.ClientID]; !ok {
		return MonthlyReportDeliveryLog{}, ErrNotFound
	}
	if l.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return MonthlyReportDeliveryLog{}, err
		}
		l.ID = id
	}
	if l.AttemptedAt.IsZero() {
		l.AttemptedAt = time.Now().UTC()
	}
	if m.monthlyReportDeliveryLog == nil {
		m.monthlyReportDeliveryLog = make(map[string]map[string]MonthlyReportDeliveryLog)
	}
	if m.monthlyReportDeliveryLog[l.ClientID] == nil {
		m.monthlyReportDeliveryLog[l.ClientID] = make(map[string]MonthlyReportDeliveryLog)
	}
	m.monthlyReportDeliveryLog[l.ClientID][l.ID] = l
	return l, nil
}

func (m *MemStore) ListMonthlyReportDeliveryLog(_ context.Context, clientID, snapshotID string) ([]MonthlyReportDeliveryLog, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return nil, ErrNotFound
	}
	var out []MonthlyReportDeliveryLog
	for _, l := range m.monthlyReportDeliveryLog[clientID] {
		if l.SnapshotID == snapshotID {
			out = append(out, l)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AttemptedAt.After(out[j].AttemptedAt) })
	return out, nil
}

func (m *MemStore) ListUsageExports(_ context.Context, clientID string, limit int) ([]UsageExport, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return nil, ErrNotFound
	}
	if limit <= 0 {
		limit = 50
	}
	var out []UsageExport
	for _, u := range m.usageExports[clientID] {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PeriodYear != out[j].PeriodYear {
			return out[i].PeriodYear > out[j].PeriodYear
		}
		return out[i].PeriodMonth > out[j].PeriodMonth
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemStore) UpsertUsageExport(_ context.Context, u UsageExport) (UsageExport, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[u.ClientID]; !ok {
		return UsageExport{}, ErrNotFound
	}
	if u.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return UsageExport{}, err
		}
		u.ID = id
	}
	if m.usageExports == nil {
		m.usageExports = make(map[string]map[string]UsageExport)
	}
	if m.usageExports[u.ClientID] == nil {
		m.usageExports[u.ClientID] = make(map[string]UsageExport)
	}
	// Upsert by (tenant_id, period_year, period_month)
	for id, existing := range m.usageExports[u.ClientID] {
		if existing.PeriodYear == u.PeriodYear && existing.PeriodMonth == u.PeriodMonth {
			u.ID = id
			m.usageExports[u.ClientID][id] = u
			return u, nil
		}
	}
	m.usageExports[u.ClientID][u.ID] = u
	return u, nil
}

func (m *MemStore) GetUsageExportForPSA(_ context.Context, clientID string, year, month int) (UsageExport, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return UsageExport{}, ErrNotFound
	}
	for _, u := range m.usageExports[clientID] {
		if u.PeriodYear == year && u.PeriodMonth == month {
			return u, nil
		}
	}
	return UsageExport{}, ErrNotFound
}

func (m *MemStore) GetSMTPPassword(context.Context) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.smtpPassword, nil
}

func (m *MemStore) ListDetections(_ context.Context, clientID string, periodStart, periodEnd time.Time) ([]DetectionReportItem, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	// Not implemented in MemStore
	return []DetectionReportItem{}, nil
}

func (m *MemStore) ListPatches(_ context.Context, clientID string) ([]PatchReportItem, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	// Not implemented in MemStore
	return []PatchReportItem{}, nil
}

// B-060 Password Vault (MemStore) - Personal Vaults

func (m *MemStore) ListPersonalVaultHeaders(_ context.Context, tenantID, userID string) ([]PersonalVaultHeader, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.personalVaultHeaders == nil {
		return []PersonalVaultHeader{}, nil
	}
	var out []PersonalVaultHeader
	for _, h := range m.personalVaultHeaders {
		if h.UserID == userID && h.TenantID == tenantID {
			itemCount := 0
			if m.vaultItems != nil && m.vaultItems[h.ID] != nil {
				for _, item := range m.vaultItems[h.ID] {
					if item.UserID == userID && item.TenantID == tenantID && item.DeletedAt == nil {
						itemCount++
					}
				}
			}
			h2 := h
			h2.ItemCount = itemCount
			out = append(out, h2)
		}
	}
	return out, nil
}

func (m *MemStore) ListAllPersonalVaultHeaders(_ context.Context, userID string) ([]PersonalVaultHeader, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.personalVaultHeaders == nil {
		return []PersonalVaultHeader{}, nil
	}
	var out []PersonalVaultHeader
	for _, h := range m.personalVaultHeaders {
		if h.UserID == userID {
			itemCount := 0
			if m.vaultItems != nil && m.vaultItems[h.ID] != nil {
				for _, item := range m.vaultItems[h.ID] {
					if item.UserID == userID && item.DeletedAt == nil {
						itemCount++
					}
				}
			}
			h2 := h
			h2.ItemCount = itemCount
			out = append(out, h2)
		}
	}
	return out, nil
}

func (m *MemStore) CreatePersonalVaultHeader(_ context.Context, h PersonalVaultHeader) (PersonalVaultHeader, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.personalVaultHeaders == nil {
		m.personalVaultHeaders = make(map[string]PersonalVaultHeader)
	}
	if _, exists := m.personalVaultHeaders[h.ID]; exists {
		return PersonalVaultHeader{}, ErrConflict
	}
	m.personalVaultHeaders[h.ID] = h
	return h, nil
}

func (m *MemStore) GetPersonalVaultHeader(_ context.Context, tenantID, vaultHeaderID, userID string) (PersonalVaultHeader, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.personalVaultHeaders == nil {
		return PersonalVaultHeader{}, ErrNotFound
	}
	h, ok := m.personalVaultHeaders[vaultHeaderID]
	if !ok || h.UserID != userID || h.TenantID != tenantID {
		return PersonalVaultHeader{}, ErrNotFound
	}
	return h, nil
}

func (m *MemStore) GetPersonalVaultHeaderByID(_ context.Context, userID, vaultHeaderID string) (PersonalVaultHeader, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.personalVaultHeaders == nil {
		return PersonalVaultHeader{}, ErrNotFound
	}
	h, ok := m.personalVaultHeaders[vaultHeaderID]
	if !ok || h.UserID != userID {
		return PersonalVaultHeader{}, ErrNotFound
	}
	return h, nil
}

// B-060 Password Vault (MemStore) - Client Vaults

func (m *MemStore) ListClientVaultHeaders(_ context.Context, tenantID string) ([]ClientVaultHeader, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.clientVaultHeaders == nil {
		return []ClientVaultHeader{}, nil
	}
	var out []ClientVaultHeader
	for _, h := range m.clientVaultHeaders {
		if h.TenantID == tenantID {
			out = append(out, h)
		}
	}
	return out, nil
}

func (m *MemStore) CreateClientVaultHeader(_ context.Context, h ClientVaultHeader) (ClientVaultHeader, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.clientVaultHeaders == nil {
		m.clientVaultHeaders = make(map[string]ClientVaultHeader)
	}
	if _, exists := m.clientVaultHeaders[h.ID]; exists {
		return ClientVaultHeader{}, ErrConflict
	}
	m.clientVaultHeaders[h.ID] = h
	return h, nil
}

func (m *MemStore) GetClientVaultHeader(_ context.Context, tenantID, vaultHeaderID string) (ClientVaultHeader, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.clientVaultHeaders == nil {
		return ClientVaultHeader{}, ErrNotFound
	}
	h, ok := m.clientVaultHeaders[vaultHeaderID]
	if !ok || h.TenantID != tenantID {
		return ClientVaultHeader{}, ErrNotFound
	}
	return h, nil
}

func (m *MemStore) GetClientVaultHeaderByID(_ context.Context, userID, vaultHeaderID string) (ClientVaultHeader, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.clientVaultHeaders == nil {
		return ClientVaultHeader{}, ErrNotFound
	}
	h, ok := m.clientVaultHeaders[vaultHeaderID]
	if !ok {
		return ClientVaultHeader{}, ErrNotFound
	}
	// Note: client vault access is checked via RLS in real store, MemStore just returns if exists
	return h, nil
}

// B-060 Password Vault (MemStore) - Items (shared)

func (m *MemStore) ListVaultItems(ctx context.Context, tenantID, vaultHeaderID, userID string) ([]VaultItem, error) {
	return m.ListVaultItemsAll(ctx, tenantID, vaultHeaderID, userID, false)
}

func (m *MemStore) ListVaultItemsAll(_ context.Context, tenantID, vaultHeaderID, userID string, includeDeleted bool) ([]VaultItem, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.vaultItems == nil || m.vaultItems[vaultHeaderID] == nil {
		return []VaultItem{}, nil
	}
	// Determine if this is a client vault
	isClientVault := false
	if m.clientVaultHeaders != nil {
		if h, ok := m.clientVaultHeaders[vaultHeaderID]; ok && h.TenantID == tenantID {
			isClientVault = true
		}
	}
	// Verify user owns the vault header (check both personal and client)
	var hasAccess bool
	if m.personalVaultHeaders != nil {
		if h, ok := m.personalVaultHeaders[vaultHeaderID]; ok && h.UserID == userID && h.TenantID == tenantID {
			hasAccess = true
		}
	}
	if !hasAccess && m.clientVaultHeaders != nil {
		if h, ok := m.clientVaultHeaders[vaultHeaderID]; ok && h.TenantID == tenantID {
			hasAccess = true
		}
	}
	if !hasAccess {
		return []VaultItem{}, ErrNotFound
	}
	var out []VaultItem
	for _, item := range m.vaultItems[vaultHeaderID] {
		if !includeDeleted && item.DeletedAt != nil {
			continue
		}
		if isClientVault {
			// For client vaults, all members can see all items
			if item.TenantID == tenantID {
				out = append(out, item)
			}
		} else {
			// For personal vaults, only the owner's items
			if item.UserID == userID && item.TenantID == tenantID {
				out = append(out, item)
			}
		}
	}
	return out, nil
}

func (m *MemStore) CreateVaultItem(_ context.Context, tenantID string, item VaultItem) (VaultItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.vaultItems == nil {
		m.vaultItems = make(map[string]map[string]VaultItem)
	}
	if m.vaultItems[item.VaultHeaderID] == nil {
		m.vaultItems[item.VaultHeaderID] = make(map[string]VaultItem)
	}
	if _, exists := m.vaultItems[item.VaultHeaderID][item.ID]; exists {
		return VaultItem{}, ErrConflict
	}
	item.TenantID = tenantID
	m.vaultItems[item.VaultHeaderID][item.ID] = item
	return item, nil
}

func (m *MemStore) UpdateVaultItem(_ context.Context, tenantID string, item VaultItem) (VaultItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.vaultItems == nil || m.vaultItems[item.VaultHeaderID] == nil {
		return VaultItem{}, ErrNotFound
	}
	existing, exists := m.vaultItems[item.VaultHeaderID][item.ID]
	if !exists || existing.UserID != item.UserID || existing.TenantID != tenantID {
		return VaultItem{}, ErrNotFound
	}
	item.TenantID = tenantID
	m.vaultItems[item.VaultHeaderID][item.ID] = item
	return item, nil
}

func (m *MemStore) DeleteVaultItem(_ context.Context, tenantID, vaultHeaderID, itemID, userID string) (VaultItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.vaultItems == nil || m.vaultItems[vaultHeaderID] == nil {
		return VaultItem{}, ErrNotFound
	}
	item, exists := m.vaultItems[vaultHeaderID][itemID]
	if !exists || item.UserID != userID || item.TenantID != tenantID {
		return VaultItem{}, ErrNotFound
	}
	now := time.Now().UTC()
	item.DeletedAt = &now
	item.UpdatedAt = now
	item.SyncVersion++
	m.vaultItems[vaultHeaderID][itemID] = item
	return item, nil
}

func (m *MemStore) PurgeVaultItem(_ context.Context, tenantID, vaultHeaderID, itemID, userID, vaultType string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.vaultItems == nil || m.vaultItems[vaultHeaderID] == nil {
		return ErrNotFound
	}
	item, exists := m.vaultItems[vaultHeaderID][itemID]
	if !exists || item.TenantID != tenantID || item.DeletedAt == nil {
		return ErrNotFound
	}
	if vaultType != "client" && item.UserID != userID {
		return ErrNotFound
	}
	delete(m.vaultItems[vaultHeaderID], itemID)
	return nil
}

func (m *MemStore) SyncVault(_ context.Context, tenantID, vaultHeaderID, userID string, vaultType string, sinceVersion int64, items []VaultItem, personalHeader *PersonalVaultHeader, clientHeader *ClientVaultHeader) ([]VaultItem, *PersonalVaultHeader, *ClientVaultHeader, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.vaultItems == nil {
		m.vaultItems = make(map[string]map[string]VaultItem)
	}

	var hPersonal *PersonalVaultHeader
	var hClient *ClientVaultHeader

	// Verify ownership based on vault type
	if vaultType == "personal" {
		if m.personalVaultHeaders == nil {
			m.personalVaultHeaders = make(map[string]PersonalVaultHeader)
		}
		h, ok := m.personalVaultHeaders[vaultHeaderID]
		if !ok || h.UserID != userID || h.TenantID != tenantID {
			return nil, nil, nil, 0, ErrNotFound
		}
		hPersonal = &h
	} else {
		if m.clientVaultHeaders == nil {
			m.clientVaultHeaders = make(map[string]ClientVaultHeader)
		}
		h, ok := m.clientVaultHeaders[vaultHeaderID]
		if !ok || h.TenantID != tenantID {
			return nil, nil, nil, 0, ErrNotFound
		}
		hClient = &h
	}

	// Also check legacy vaultHeaders for backward compatibility
	if m.vaultHeaders != nil {
		if h, ok := m.vaultHeaders[vaultHeaderID]; ok && h.UserID == userID && h.TenantID == tenantID {
			_ = h // Legacy vault header found but not used in new flow
		}
	}

	// Push items from client
	for _, item := range items {
		if m.vaultItems[item.VaultHeaderID] == nil {
			m.vaultItems[item.VaultHeaderID] = make(map[string]VaultItem)
		}
		existing, exists := m.vaultItems[item.VaultHeaderID][item.ID]
		if !exists {
			if item.VaultHeaderID != vaultHeaderID {
				return nil, nil, nil, 0, errors.New("vault item conflict: cannot create item for another vault")
			}
			if vaultType == "personal" && item.UserID != userID {
				return nil, nil, nil, 0, errors.New("vault item conflict: cannot create item for another user's vault")
			}
			item.TenantID = tenantID
			m.vaultItems[item.VaultHeaderID][item.ID] = item
		} else if item.SyncVersion > existing.SyncVersion {
			if existing.VaultHeaderID != vaultHeaderID {
				return nil, nil, nil, 0, errors.New("vault item conflict: cannot overwrite another vault's item")
			}
			if vaultType == "personal" && existing.UserID != userID {
				return nil, nil, nil, 0, errors.New("vault item conflict: cannot overwrite another user's item")
			}
			item.TenantID = tenantID
			m.vaultItems[item.VaultHeaderID][item.ID] = item
		}
	}

	// Update header if provided (with version check)
	var finalPersonalHeader *PersonalVaultHeader
	var finalClientHeader *ClientVaultHeader
	var serverVersion int64

	if vaultType == "personal" {
		if personalHeader != nil && personalHeader.ID == vaultHeaderID && personalHeader.SyncVersion == hPersonal.SyncVersion {
			*hPersonal = *personalHeader
			hPersonal.TenantID = tenantID
			m.personalVaultHeaders[vaultHeaderID] = *hPersonal
			finalPersonalHeader = hPersonal
			serverVersion = hPersonal.SyncVersion
		} else if personalHeader != nil && personalHeader.ID == vaultHeaderID && personalHeader.SyncVersion != hPersonal.SyncVersion {
			return nil, nil, nil, 0, errors.New("vault header modified concurrently, retry sync")
		} else {
			finalPersonalHeader = hPersonal
			serverVersion = hPersonal.SyncVersion
		}
	} else {
		if clientHeader != nil && clientHeader.ID == vaultHeaderID && clientHeader.SyncVersion == hClient.SyncVersion {
			*hClient = *clientHeader
			hClient.TenantID = tenantID
			m.clientVaultHeaders[vaultHeaderID] = *hClient
			finalClientHeader = hClient
			serverVersion = hClient.SyncVersion
		} else if clientHeader != nil && clientHeader.ID == vaultHeaderID && clientHeader.SyncVersion != hClient.SyncVersion {
			return nil, nil, nil, 0, errors.New("vault header modified concurrently, retry sync")
		} else {
			finalClientHeader = hClient
			serverVersion = hClient.SyncVersion
		}
	}

	// Pull items since client's version (including soft-deleted items for trash sync)
	var pulled []VaultItem
	if m.vaultItems[vaultHeaderID] != nil {
		for _, item := range m.vaultItems[vaultHeaderID] {
			if vaultType == "client" {
				if item.SyncVersion > sinceVersion && item.TenantID == tenantID {
					pulled = append(pulled, item)
				}
			} else {
				if item.SyncVersion > sinceVersion && item.UserID == userID && item.TenantID == tenantID {
					pulled = append(pulled, item)
				}
			}
		}
	}

	return pulled, finalPersonalHeader, finalClientHeader, serverVersion, nil
}

func (m *MemStore) AuditRecoveryUse(_ context.Context, tenantID, vaultHeaderID, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Check both personal and client vault headers
	found := false
	if m.personalVaultHeaders != nil {
		if h, ok := m.personalVaultHeaders[vaultHeaderID]; ok && h.UserID == userID && h.TenantID == tenantID {
			found = true
		}
	}
	if !found && m.clientVaultHeaders != nil {
		if h, ok := m.clientVaultHeaders[vaultHeaderID]; ok && h.TenantID == tenantID {
			found = true
		}
	}
	if !found && m.vaultHeaders != nil {
		if h, ok := m.vaultHeaders[vaultHeaderID]; ok && h.UserID == userID && h.TenantID == tenantID {
			found = true
		}
	}
	if !found {
		return ErrNotFound
	}
	return nil
}

func (m *MemStore) RotatePersonalVaultKeys(_ context.Context, tenantID, vaultHeaderID, userID string,
	newMasterKeySalt, newRecoverySalt, newVEKNonce, newWrappedVEK []byte,
	newRecoveryWrappedVEK, newWrappedX25519PrivKey, newX25519WrapNonce []byte,
	reencryptedItems []VaultItem) (*PersonalVaultHeader, []VaultItem, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.personalVaultHeaders == nil {
		return nil, nil, 0, ErrNotFound
	}
	h, ok := m.personalVaultHeaders[vaultHeaderID]
	if !ok || h.UserID != userID || h.TenantID != tenantID {
		return nil, nil, 0, ErrNotFound
	}

	// Update header
	h.MasterKeySalt = newMasterKeySalt
	h.RecoverySalt = newRecoverySalt
	h.VEKNonce = newVEKNonce
	h.WrappedVEK = newWrappedVEK
	if len(newRecoveryWrappedVEK) > 0 {
		h.RecoveryWrappedVEK = newRecoveryWrappedVEK
	}
	if len(newWrappedX25519PrivKey) > 0 {
		h.WrappedX25519PrivKey = newWrappedX25519PrivKey
	}
	if len(newX25519WrapNonce) > 0 {
		h.X25519WrapNonce = newX25519WrapNonce
	}
	h.SyncVersion++
	h.UpdatedAt = time.Now().UTC()
	m.personalVaultHeaders[vaultHeaderID] = h

	// Update items
	for _, item := range reencryptedItems {
		if m.vaultItems == nil {
			m.vaultItems = make(map[string]map[string]VaultItem)
		}
		if m.vaultItems[item.VaultHeaderID] == nil {
			m.vaultItems[item.VaultHeaderID] = make(map[string]VaultItem)
		}
		existing, exists := m.vaultItems[item.VaultHeaderID][item.ID]
		if !exists || existing.UserID != userID || existing.TenantID != tenantID {
			return nil, nil, 0, ErrNotFound
		}
		item.TenantID = tenantID
		m.vaultItems[item.VaultHeaderID][item.ID] = item
	}

	// Return updated items
	var pulled []VaultItem
	if m.vaultItems[vaultHeaderID] != nil {
		for _, item := range m.vaultItems[vaultHeaderID] {
			if item.UserID == userID && item.TenantID == tenantID && item.DeletedAt == nil {
				pulled = append(pulled, item)
			}
		}
	}

	return &h, pulled, h.SyncVersion, nil
}

func (m *MemStore) RotateClientVaultCVK(_ context.Context, tenantID, vaultHeaderID, userID string,
	newCVKNonce, newWrappedCVK []byte,
	newWrappedCVKs json.RawMessage,
	reencryptedItems []VaultItem) (*ClientVaultHeader, []VaultItem, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.clientVaultHeaders == nil {
		return nil, nil, 0, ErrNotFound
	}
	h, ok := m.clientVaultHeaders[vaultHeaderID]
	if !ok || h.TenantID != tenantID {
		return nil, nil, 0, ErrNotFound
	}

	// Update header
	h.CVKNonce = newCVKNonce
	h.WrappedCVK = newWrappedCVK
	h.WrappedCVKs = newWrappedCVKs
	h.SyncVersion++
	h.UpdatedAt = time.Now().UTC()
	m.clientVaultHeaders[vaultHeaderID] = h

	// Update items - for client vaults, allow updating any member's items
	for _, item := range reencryptedItems {
		if m.vaultItems == nil {
			m.vaultItems = make(map[string]map[string]VaultItem)
		}
		if m.vaultItems[item.VaultHeaderID] == nil {
			m.vaultItems[item.VaultHeaderID] = make(map[string]VaultItem)
		}
		existing, exists := m.vaultItems[item.VaultHeaderID][item.ID]
		if !exists || existing.TenantID != tenantID {
			return nil, nil, 0, ErrNotFound
		}
		item.TenantID = tenantID
		m.vaultItems[item.VaultHeaderID][item.ID] = item
	}

	var pulled []VaultItem
	if m.vaultItems[vaultHeaderID] != nil {
		for _, item := range m.vaultItems[vaultHeaderID] {
			if item.TenantID == tenantID && item.DeletedAt == nil {
				pulled = append(pulled, item)
			}
		}
	}

	return &h, pulled, h.SyncVersion, nil
}

func (m *MemStore) ListClientVaultMembers(_ context.Context, tenantID, clientVaultID string) ([]ClientVaultMember, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.clientVaultMembers == nil {
		return nil, nil
	}
	var members []ClientVaultMember
	for _, m := range m.clientVaultMembers {
		if m.ClientVaultID == clientVaultID && m.TenantID == tenantID && m.RemovedAt == nil {
			members = append(members, m)
		}
	}
	return members, nil
}

func (m *MemStore) AddClientVaultMember(_ context.Context, tenantID, clientVaultID, userID, addedBy string, x25519PubKey, wrappedCVK, cvkWrapNonce []byte) (ClientVaultMember, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.clientVaultMembers == nil {
		m.clientVaultMembers = make(map[string]ClientVaultMember)
	}
	key := clientVaultID + ":" + userID
	mem := ClientVaultMember{
		ID:            uuid.New().String(),
		TenantID:      tenantID,
		ClientVaultID: clientVaultID,
		UserID:        userID,
		X25519PubKey:  x25519PubKey,
		WrappedCVK:    wrappedCVK,
		CVKWrapNonce:  cvkWrapNonce,
		AddedBy:       addedBy,
		AddedAt:       time.Now().UTC(),
	}
	m.clientVaultMembers[key] = mem
	return mem, nil
}

func (m *MemStore) RemoveClientVaultMember(_ context.Context, tenantID, clientVaultID, userID, removedBy string) (ClientVaultMember, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.clientVaultMembers == nil {
		return ClientVaultMember{}, ErrNotFound
	}
	key := clientVaultID + ":" + userID
	mem, ok := m.clientVaultMembers[key]
	if !ok || mem.TenantID != tenantID || mem.RemovedAt != nil {
		return ClientVaultMember{}, ErrNotFound
	}
	now := time.Now().UTC()
	mem.RemovedAt = &now
	mem.RemovedBy = removedBy
	m.clientVaultMembers[key] = mem
	return mem, nil
}

func (m *MemStore) GetClientVaultMember(_ context.Context, tenantID, clientVaultID, userID string) (ClientVaultMember, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.clientVaultMembers == nil {
		return ClientVaultMember{}, ErrNotFound
	}
	key := clientVaultID + ":" + userID
	mem, ok := m.clientVaultMembers[key]
	if !ok || mem.TenantID != tenantID || mem.RemovedAt != nil {
		return ClientVaultMember{}, ErrNotFound
	}
	return mem, nil
}

func (m *MemStore) ListClientVaultCVKRotations(_ context.Context, tenantID, clientVaultID string) ([]ClientVaultCVKRotation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.clientVaultCVKRotations == nil {
		return nil, nil
	}
	var rotations []ClientVaultCVKRotation
	for _, r := range m.clientVaultCVKRotations {
		if r.ClientVaultID == clientVaultID && r.TenantID == tenantID {
			rotations = append(rotations, r)
		}
	}
	return rotations, nil
}

func (m *MemStore) CreateClientVaultCVKRotation(_ context.Context, r ClientVaultCVKRotation) (ClientVaultCVKRotation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.clientVaultCVKRotations == nil {
		m.clientVaultCVKRotations = make(map[string]ClientVaultCVKRotation)
	}
	m.clientVaultCVKRotations[r.ID] = r
	return r, nil
}

func (m *MemStore) UpdateClientVaultHeaderRotation(_ context.Context, tenantID, clientVaultID, userID string, rotatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.clientVaultHeaders == nil {
		return ErrNotFound
	}
	h, ok := m.clientVaultHeaders[clientVaultID]
	if !ok || h.TenantID != tenantID {
		return ErrNotFound
	}
	h.LastRotatedBy = userID
	h.LastRotatedAt = &rotatedAt
	h.UpdatedAt = rotatedAt
	m.clientVaultHeaders[clientVaultID] = h
	return nil
}

func (m *MemStore) UpdateUserX25519PubKey(_ context.Context, userID string, pubKey []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.userX25519PubKeys == nil {
		m.userX25519PubKeys = make(map[string][]byte)
	}
	m.userX25519PubKeys[userID] = pubKey
	return nil
}

func (m *MemStore) GetUserX25519PubKey(_ context.Context, userID string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.userX25519PubKeys == nil {
		return nil, ErrNotFound
	}
	pubKey, ok := m.userX25519PubKeys[userID]
	if !ok {
		return nil, ErrNotFound
	}
	return pubKey, nil
}

// --- Device monitoring and alerting (MemStore) ---

func (m *MemStore) ListMonitorTemplates(_ context.Context, _ []string) ([]MonitorTemplate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]MonitorTemplate, 0, len(m.monitorTemplates))
	for _, t := range m.monitorTemplates {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsBuiltin != out[j].IsBuiltin {
			return out[i].IsBuiltin
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (m *MemStore) GetMonitorTemplate(_ context.Context, _ []string, templateID string) (MonitorTemplate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.monitorTemplates[templateID]
	if !ok {
		return MonitorTemplate{}, ErrNotFound
	}
	return t, nil
}

func (m *MemStore) CreateMonitorTemplate(_ context.Context, t MonitorTemplate, createdBy string, createdByID string) (MonitorTemplate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return MonitorTemplate{}, err
		}
		t.ID = id
	}
	if _, exists := m.monitorTemplates[t.ID]; exists {
		return MonitorTemplate{}, ErrConflict
	}
	now := time.Now().UTC()
	t.CreatedBy = createdBy
	t.CreatedByID = createdByID
	t.CreatedAt = now
	t.UpdatedAt = now
	t.Version = 1
	m.monitorTemplates[t.ID] = t
	return t, nil
}

func (m *MemStore) UpdateMonitorTemplate(_ context.Context, t MonitorTemplate, updatedBy string) (MonitorTemplate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.monitorTemplates[t.ID]
	if !ok {
		return MonitorTemplate{}, ErrNotFound
	}
	if existing.IsBuiltin {
		return MonitorTemplate{}, fmt.Errorf("builtin templates are read-only")
	}
	now := time.Now().UTC()
	existing.Name = strings.TrimSpace(t.Name)
	existing.Description = strings.TrimSpace(t.Description)
	existing.UpdatedAt = now
	existing.Version++
	m.monitorTemplates[t.ID] = existing
	return existing, nil
}

func (m *MemStore) DeleteMonitorTemplate(_ context.Context, templateID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.monitorTemplates[templateID]
	if !ok {
		return ErrNotFound
	}
	if t.IsBuiltin {
		return fmt.Errorf("builtin templates cannot be deleted")
	}
	delete(m.monitorTemplates, templateID)
	delete(m.templateMonitors, templateID)
	return nil
}

func (m *MemStore) ListTemplateMonitors(_ context.Context, templateID string) ([]TemplateMonitor, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	monitors := m.templateMonitors[templateID]
	if monitors == nil {
		return []TemplateMonitor{}, nil
	}
	out := make([]TemplateMonitor, 0, len(monitors))
	for _, m := range monitors {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out, nil
}

func (m *MemStore) CreateTemplateMonitor(_ context.Context, mon TemplateMonitor) (TemplateMonitor, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if mon.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return TemplateMonitor{}, err
		}
		mon.ID = id
	}
	if m.templateMonitors[mon.TemplateID] == nil {
		m.templateMonitors[mon.TemplateID] = make(map[string]TemplateMonitor)
	}
	if _, exists := m.templateMonitors[mon.TemplateID][mon.ID]; exists {
		return TemplateMonitor{}, ErrConflict
	}
	now := time.Now().UTC()
	mon.CreatedAt = now
	mon.UpdatedAt = now
	mon.Version = 1
	m.templateMonitors[mon.TemplateID][mon.ID] = mon
	return mon, nil
}

func (m *MemStore) UpdateTemplateMonitor(_ context.Context, mon TemplateMonitor) (TemplateMonitor, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.templateMonitors[mon.TemplateID][mon.ID]
	if !ok {
		return TemplateMonitor{}, ErrNotFound
	}
	now := time.Now().UTC()
	existing.Label = strings.TrimSpace(mon.Label)
	existing.Kind = mon.Kind
	existing.OfflineMinutes = mon.OfflineMinutes
	existing.OfflineGraceMinutes = mon.OfflineGraceMinutes
	existing.DiskMount = mon.DiskMount
	existing.DiskFreePct = mon.DiskFreePct
	existing.CPUPct = mon.CPUPct
	existing.CPUDurationMin = mon.CPUDurationMin
	existing.MemoryPct = mon.MemoryPct
	existing.MemoryDurationMin = mon.MemoryDurationMin
	existing.ServiceName = mon.ServiceName
	existing.FailedSignInsCount = mon.FailedSignInsCount
	existing.FailedSignInsWindowM = mon.FailedSignInsWindowM
	existing.Severity = mon.Severity
	existing.Enabled = mon.Enabled
	existing.UpdatedAt = now
	existing.Version++
	m.templateMonitors[mon.TemplateID][mon.ID] = existing
	return existing, nil
}

func (m *MemStore) DeleteTemplateMonitor(_ context.Context, templateID, monitorID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.templateMonitors[templateID] == nil {
		return ErrNotFound
	}
	if _, ok := m.templateMonitors[templateID][monitorID]; !ok {
		return ErrNotFound
	}
	delete(m.templateMonitors[templateID], monitorID)
	return nil
}

func (m *MemStore) SeedBuiltinMonitorTemplates(_ context.Context, tenantID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	builtinTemplate := MonitorTemplate{
		ID:          "00000000-0000-4000-8000-000000000000",
		TenantID:    tenantID,
		Name:        "Ruru Default Monitors",
		Description: "Built-in monitors for offline, disk, CPU, memory, services, failed sign-ins, and Defender status.",
		IsBuiltin:   true,
		CreatedBy:   "system",
		CreatedAt:   now,
		UpdatedAt:   now,
		Version:     1,
	}
	m.monitorTemplates[builtinTemplate.ID] = builtinTemplate

	monitors := []TemplateMonitor{
		{
			ID:             "00000000-0000-4000-8000-000000000001",
			TenantID:       tenantID,
			TemplateID:     builtinTemplate.ID,
			Kind:           MonitorKindOffline,
			Label:          "Device offline",
			OfflineMinutes: intPtr(15),
			Severity:       "high",
			Enabled:        true,
			CreatedAt:      now,
			UpdatedAt:      now,
			Version:        1,
		},
		{
			ID:          "00000000-0000-4000-8000-000000000002",
			TenantID:    tenantID,
			TemplateID:  builtinTemplate.ID,
			Kind:        MonitorKindDisk,
			Label:       "Low disk space",
			DiskMount:   "C:",
			DiskFreePct: intPtr(10),
			Severity:    "medium",
			Enabled:     true,
			CreatedAt:   now,
			UpdatedAt:   now,
			Version:     1,
		},
		{
			ID:             "00000000-0000-4000-8000-000000000003",
			TenantID:       tenantID,
			TemplateID:     builtinTemplate.ID,
			Kind:           MonitorKindCPU,
			Label:          "High CPU usage",
			CPUPct:         intPtr(90),
			CPUDurationMin: intPtr(10),
			Severity:       "medium",
			Enabled:        true,
			CreatedAt:      now,
			UpdatedAt:      now,
			Version:        1,
		},
		{
			ID:                "00000000-0000-4000-8000-000000000004",
			TenantID:          tenantID,
			TemplateID:        builtinTemplate.ID,
			Kind:              MonitorKindMemory,
			Label:             "High memory usage",
			MemoryPct:         intPtr(90),
			MemoryDurationMin: intPtr(10),
			Severity:          "medium",
			Enabled:           true,
			CreatedAt:         now,
			UpdatedAt:         now,
			Version:           1,
		},
		{
			ID:          "00000000-0000-4000-8000-000000000005",
			TenantID:    tenantID,
			TemplateID:  builtinTemplate.ID,
			Kind:        MonitorKindService,
			Label:       "Critical service stopped",
			ServiceName: "wuauserv",
			Severity:    "high",
			Enabled:     true,
			CreatedAt:   now,
			UpdatedAt:   now,
			Version:     1,
		},
		{
			ID:                   "00000000-0000-4000-8000-000000000006",
			TenantID:             tenantID,
			TemplateID:           builtinTemplate.ID,
			Kind:                 MonitorKindFailedSignIns,
			Label:                "Many failed sign-ins",
			FailedSignInsCount:   intPtr(5),
			FailedSignInsWindowM: intPtr(15),
			Severity:             "high",
			Enabled:              true,
			CreatedAt:            now,
			UpdatedAt:            now,
			Version:              1,
		},
		{
			ID:         "00000000-0000-4000-8000-000000000007",
			TenantID:   tenantID,
			TemplateID: builtinTemplate.ID,
			Kind:       MonitorKindDefender,
			Label:      "Microsoft Defender disabled",
			Severity:   "critical",
			Enabled:    true,
			CreatedAt:  now,
			UpdatedAt:  now,
			Version:    1,
		},
	}
	for _, mon := range monitors {
		if m.templateMonitors[mon.TemplateID] == nil {
			m.templateMonitors[mon.TemplateID] = make(map[string]TemplateMonitor)
		}
		m.templateMonitors[mon.TemplateID][mon.ID] = mon
	}
	return nil
}

func intPtr(v int) *int { return &v }

func (m *MemStore) ListNotificationChannels(_ context.Context, clientID string) ([]NotificationChannel, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	channels := m.notificationChannels[clientID]
	if channels == nil {
		return []NotificationChannel{}, nil
	}
	out := make([]NotificationChannel, 0, len(channels))
	for _, c := range channels {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *MemStore) GetNotificationChannel(_ context.Context, clientID, channelID string) (NotificationChannel, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.notificationChannels[clientID] == nil {
		return NotificationChannel{}, ErrNotFound
	}
	c, ok := m.notificationChannels[clientID][channelID]
	if !ok {
		return NotificationChannel{}, ErrNotFound
	}
	return c, nil
}

func (m *MemStore) CountTestNotifications(_ context.Context, clientID string, since time.Time) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	count := 0
	for _, entry := range m.audit {
		if entry.ClientID == clientID && (entry.Action == "notification_channel.test_sent" || entry.Action == "notification_channel.test_failed") && entry.At.After(since) {
			count++
		}
	}
	return count, nil
}

func (m *MemStore) CreateNotificationChannel(_ context.Context, c NotificationChannel, createdBy string, createdByID string) (NotificationChannel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return NotificationChannel{}, err
		}
		c.ID = id
	}
	if m.notificationChannels[c.TenantID] == nil {
		m.notificationChannels[c.TenantID] = make(map[string]NotificationChannel)
	}
	if _, exists := m.notificationChannels[c.TenantID][c.ID]; exists {
		return NotificationChannel{}, ErrConflict
	}
	now := time.Now().UTC()
	c.CreatedBy = createdBy
	c.CreatedByID = createdByID
	c.CreatedAt = now
	c.UpdatedAt = now
	m.notificationChannels[c.TenantID][c.ID] = c
	return c, nil
}

func (m *MemStore) UpdateNotificationChannel(_ context.Context, c NotificationChannel, updatedBy string) (NotificationChannel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.notificationChannels[c.TenantID][c.ID]
	if !ok {
		return NotificationChannel{}, ErrNotFound
	}
	now := time.Now().UTC()
	existing.Name = strings.TrimSpace(c.Name)
	existing.ChannelType = c.ChannelType
	existing.WebhookURLEnc = c.WebhookURLEnc
	existing.PSAConfigEnc = c.PSAConfigEnc
	existing.HMACSecretEnc = c.HMACSecretEnc
	existing.Enabled = c.Enabled
	existing.UpdatedAt = now
	m.notificationChannels[c.TenantID][c.ID] = existing
	return existing, nil
}

func (m *MemStore) DeleteNotificationChannel(_ context.Context, clientID, channelID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.notificationChannels[clientID] == nil {
		return ErrNotFound
	}
	if _, ok := m.notificationChannels[clientID][channelID]; !ok {
		return ErrNotFound
	}
	delete(m.notificationChannels[clientID], channelID)
	return nil
}

func (m *MemStore) TestNotificationChannel(_ context.Context, clientID, channelID string) (bool, string, error) {
	return false, "", errors.New("TestNotificationChannel is deprecated; use GetNotificationChannel and handleTestNotificationChannel HTTP handler instead")
}

func (m *MemStore) ListEmailConnectors(_ context.Context, tenantID string) ([]EmailConnector, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	conns := m.emailConnectors[tenantID]
	if conns == nil {
		return []EmailConnector{}, nil
	}
	out := make([]EmailConnector, 0, len(conns))
	for _, c := range conns {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *MemStore) GetEmailConnector(_ context.Context, tenantID, connectorID string) (EmailConnector, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.emailConnectors[tenantID] == nil {
		return EmailConnector{}, ErrNotFound
	}
	c, ok := m.emailConnectors[tenantID][connectorID]
	if !ok {
		return EmailConnector{}, ErrNotFound
	}
	return c, nil
}

func (m *MemStore) CreateEmailConnector(_ context.Context, c EmailConnector) (EmailConnector, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return EmailConnector{}, err
		}
		c.ID = id
	}
	if m.emailConnectors[c.TenantID] == nil {
		m.emailConnectors[c.TenantID] = make(map[string]EmailConnector)
	}
	if _, exists := m.emailConnectors[c.TenantID][c.ID]; exists {
		return EmailConnector{}, ErrConflict
	}
	now := time.Now().UTC()
	c.CreatedAt = now
	c.UpdatedAt = now
	c.HasSecret = c.Secret != ""
	m.emailConnectors[c.TenantID][c.ID] = c
	return c, nil
}

func (m *MemStore) UpdateEmailConnector(_ context.Context, c EmailConnector) (EmailConnector, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.emailConnectors[c.TenantID][c.ID]
	if !ok {
		return EmailConnector{}, ErrNotFound
	}
	now := time.Now().UTC()
	existing.Name = strings.TrimSpace(c.Name)
	existing.ConnectorType = c.ConnectorType
	existing.AppID = strings.TrimSpace(c.AppID)
	existing.Config = c.Config
	existing.Enabled = c.Enabled
	if c.SecretEncrypted != nil {
		existing.SecretEncrypted = c.SecretEncrypted
		existing.SecretHMAC = c.SecretHMAC
	}
	existing.HasSecret = c.Secret != "" || existing.SecretEncrypted != nil
	existing.LastTestedAt = c.LastTestedAt
	existing.LastTestResult = c.LastTestResult
	existing.UpdatedAt = now
	m.emailConnectors[c.TenantID][c.ID] = existing
	return existing, nil
}

func (m *MemStore) DeleteEmailConnector(_ context.Context, tenantID, connectorID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.emailConnectors[tenantID] == nil {
		return ErrNotFound
	}
	if _, ok := m.emailConnectors[tenantID][connectorID]; !ok {
		return ErrNotFound
	}
	delete(m.emailConnectors[tenantID], connectorID)
	return nil
}

func (m *MemStore) SealEmailConnector(plain []byte) ([]byte, error) {
	return plain, nil
}

func (m *MemStore) OpenEmailConnector(sealed []byte) ([]byte, error) {
	return sealed, nil
}

func (m *MemStore) ListAlertRules(_ context.Context, clientID string) ([]AlertRule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rules := m.alertRules[clientID]
	if rules == nil {
		return []AlertRule{}, nil
	}
	out := make([]AlertRule, 0, len(rules))
	for _, r := range rules {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemStore) CreateAlertRule(_ context.Context, r AlertRule, createdBy string, createdByID string) (AlertRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return AlertRule{}, err
		}
		r.ID = id
	}
	if m.alertRules[r.TenantID] == nil {
		m.alertRules[r.TenantID] = make(map[string]AlertRule)
	}
	if _, exists := m.alertRules[r.TenantID][r.ID]; exists {
		return AlertRule{}, ErrConflict
	}
	now := time.Now().UTC()
	r.CreatedBy = createdBy
	r.CreatedByID = createdByID
	r.CreatedAt = now
	r.UpdatedAt = now
	if r.CooldownMinutes == 0 {
		r.CooldownMinutes = 60
	}
	m.alertRules[r.TenantID][r.ID] = r
	return r, nil
}

func (m *MemStore) UpdateAlertRule(_ context.Context, r AlertRule, updatedBy string) (AlertRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.alertRules[r.TenantID][r.ID]
	if !ok {
		return AlertRule{}, ErrNotFound
	}
	now := time.Now().UTC()
	existing.Name = strings.TrimSpace(r.Name)
	existing.Description = strings.TrimSpace(r.Description)
	existing.MonitorTemplateID = r.MonitorTemplateID
	existing.TemplateVersion = r.TemplateVersion
	existing.MonitorKinds = r.MonitorKinds
	existing.MinSeverity = r.MinSeverity
	existing.ChannelIDs = r.ChannelIDs
	existing.EmailRecipientIDs = r.EmailRecipientIDs
	existing.QuietStartUTC = r.QuietStartUTC
	existing.QuietEndUTC = r.QuietEndUTC
	existing.AutoResolveMinutes = r.AutoResolveMinutes
	existing.CooldownMinutes = r.CooldownMinutes
	existing.Enabled = r.Enabled
	existing.UpdatedAt = now
	m.alertRules[r.TenantID][r.ID] = existing
	return existing, nil
}

func (m *MemStore) DeleteAlertRule(_ context.Context, clientID, ruleID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.alertRules[clientID] == nil {
		return ErrNotFound
	}
	if _, ok := m.alertRules[clientID][ruleID]; !ok {
		return ErrNotFound
	}
	delete(m.alertRules[clientID], ruleID)
	return nil
}

func (m *MemStore) CreateAlertRuleMatch(_ context.Context, match AlertRuleMatch) (AlertRuleMatch, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if match.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return AlertRuleMatch{}, err
		}
		match.ID = id
	}
	if m.alertRuleMatches[match.TenantID] == nil {
		m.alertRuleMatches[match.TenantID] = make(map[string]AlertRuleMatch)
	}
	if _, exists := m.alertRuleMatches[match.TenantID][match.ID]; exists {
		return AlertRuleMatch{}, ErrConflict
	}
	now := time.Now().UTC()
	match.FirstFiredAt = now
	match.LastFiredAt = now
	match.FireCount = 1
	match.FlapCount = 0
	match.LastState = match.Status
	match.CreatedAt = now
	m.alertRuleMatches[match.TenantID][match.ID] = match
	return match, nil
}

func (m *MemStore) GetAlertRuleMatch(_ context.Context, clientID, ruleID, deviceID, fingerprint string) (AlertRuleMatch, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	matches := m.alertRuleMatches[clientID]
	if matches == nil {
		return AlertRuleMatch{}, ErrNotFound
	}
	for _, match := range matches {
		if match.AlertRuleID == ruleID && match.DeviceID == deviceID && match.Fingerprint == fingerprint {
			return match, nil
		}
	}
	return AlertRuleMatch{}, ErrNotFound
}

func (m *MemStore) UpdateAlertRuleMatch(_ context.Context, match AlertRuleMatch) (AlertRuleMatch, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.alertRuleMatches[match.TenantID][match.ID]
	if !ok {
		return AlertRuleMatch{}, ErrNotFound
	}
	existing.Status = match.Status
	existing.LastFiredAt = match.LastFiredAt
	existing.ResolvedAt = match.ResolvedAt
	existing.NotifiedAt = match.NotifiedAt
	existing.FireCount = match.FireCount
	existing.FlapCount = match.FlapCount
	existing.FlapWindowStart = match.FlapWindowStart
	existing.FlapSuppressedUntil = match.FlapSuppressedUntil
	existing.LastState = match.LastState
	m.alertRuleMatches[match.TenantID][match.ID] = existing
	return existing, nil
}

func (m *MemStore) ListAlertRuleMatches(_ context.Context, clientID string, status string, limit int) ([]AlertRuleMatch, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	matches := m.alertRuleMatches[clientID]
	if matches == nil {
		return []AlertRuleMatch{}, nil
	}
	out := make([]AlertRuleMatch, 0, len(matches))
	for _, match := range matches {
		if status != "" && match.Status != status {
			continue
		}
		out = append(out, match)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastFiredAt.After(out[j].LastFiredAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemStore) ListNotificationDeliveries(_ context.Context, clientID string, limit int) ([]NotificationDelivery, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	deliveries := m.notificationDeliveries[clientID]
	if deliveries == nil {
		return []NotificationDelivery{}, nil
	}
	out := make([]NotificationDelivery, 0, len(deliveries))
	for _, d := range deliveries {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SentAt.After(out[j].SentAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemStore) CreateNotificationDelivery(_ context.Context, d NotificationDelivery) (NotificationDelivery, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return NotificationDelivery{}, err
		}
		d.ID = id
	}
	if m.notificationDeliveries[d.TenantID] == nil {
		m.notificationDeliveries[d.TenantID] = make(map[string]NotificationDelivery)
	}
	if _, exists := m.notificationDeliveries[d.TenantID][d.ID]; exists {
		return NotificationDelivery{}, ErrConflict
	}
	d.SentAt = time.Now().UTC()
	m.notificationDeliveries[d.TenantID][d.ID] = d
	return d, nil
}

// Vulnerability management (MemStore)

func (m *MemStore) GetOSVSnapshot(_ context.Context, tenantID string) (*CVESnapshotInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return nil, nil
}

func (m *MemStore) StoreOSVSnapshot(_ context.Context, tenantID, snapshotVersion, snapshotSHA256 string, entryCount int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return nil
}

func (m *MemStore) GetDeviceCVEMatches(_ context.Context, tenantID, deviceID, severityFilter string, exploitedOnly bool) ([]DeviceCVEMatch, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return []DeviceCVEMatch{}, nil
}

func (m *MemStore) GetClientCVESummary(_ context.Context, tenantID, clientID, severityFilter string, exploitedOnly bool) ([]ClientCVESummary, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return []ClientCVESummary{}, nil
}

func (m *MemStore) GetFleetCVESummary(_ context.Context, tenantID string, severityFilter string, exploitedOnly bool, clientIDs []string) ([]ClientCVESummary, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return []ClientCVESummary{}, nil
}

func (m *MemStore) GetCVEAffectedDevices(_ context.Context, tenantID, clientID, cveID string) ([]DeviceCVEMatch, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return []DeviceCVEMatch{}, nil
}

// computeJSONDiff returns a simple diff between two JSON objects (added/changed keys).
func computeJSONDiff(old, new map[string]any) map[string]any {
	diff := make(map[string]any)
	for k, newV := range new {
		oldV, exists := old[k]
		if !exists {
			diff[k] = map[string]any{"added": newV}
			continue
		}
		if !reflect.DeepEqual(oldV, newV) {
			diff[k] = map[string]any{"old": oldV, "new": newV}
		}
	}
	for k := range old {
		if _, exists := new[k]; !exists {
			diff[k] = map[string]any{"removed": old[k]}
		}
	}
	return diff
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func newUUIDv4String() string {
	id, err := newUUIDv4()
	if err != nil {
		panic("newUUIDv4: " + err.Error())
	}
	return id
}

func ptrTime(t time.Time) *time.Time {
	return &t
}

// MemStoreNow returns the current time for MemStore (uses time.Now().UTC()).
func (m *MemStore) now() time.Time {
	return time.Now().UTC()
}

// --- B-065 Script library and remote shell (MemStore) ---

type memScriptLibrary struct {
	ScriptLibraryRecord
	Versions map[int]*memScriptVersion
}

type memScriptVersion struct {
	ScriptVersionRecord
}

type memScriptExecution struct {
	ScriptExecutionRecord
}

func (m *MemStore) ListScriptLibrary(_ context.Context) ([]ScriptLibraryRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []ScriptLibraryRecord
	for _, s := range m.scriptLibrary {
		out = append(out, s.ScriptLibraryRecord)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemStore) ListScriptLibraryForTenants(_ context.Context, tenantIDs []string) ([]ScriptLibraryRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	tenantSet := make(map[string]bool, len(tenantIDs))
	for _, id := range tenantIDs {
		tenantSet[id] = true
	}
	var out []ScriptLibraryRecord
	for _, s := range m.scriptLibrary {
		if tenantSet[s.TenantID] {
			out = append(out, s.ScriptLibraryRecord)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemStore) CreateScriptLibrary(_ context.Context, rec ScriptLibraryRecord) (ScriptLibraryRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.scriptLibrary == nil {
		m.scriptLibrary = make(map[string]*memScriptLibrary)
	}
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return ScriptLibraryRecord{}, err
		}
		rec.ID = id
	}
	if _, exists := m.scriptLibrary[rec.ID]; exists {
		return ScriptLibraryRecord{}, ErrConflict
	}
	m.scriptLibrary[rec.ID] = &memScriptLibrary{
		ScriptLibraryRecord: rec,
		Versions:            make(map[int]*memScriptVersion),
	}
	return rec, nil
}

func (m *MemStore) GetScriptLibrary(_ context.Context, scriptID string) (ScriptLibraryRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.scriptLibrary[scriptID]
	if !ok {
		return ScriptLibraryRecord{}, ErrNotFound
	}
	return s.ScriptLibraryRecord, nil
}

func (m *MemStore) UpdateScriptLibrary(_ context.Context, scriptID, name, description string) (ScriptLibraryRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.scriptLibrary[scriptID]
	if !ok {
		return ScriptLibraryRecord{}, ErrNotFound
	}
	if name != "" {
		s.Name = name
	}
	if description != "" {
		s.Description = description
	}
	return s.ScriptLibraryRecord, nil
}

func (m *MemStore) DeleteScriptLibrary(_ context.Context, scriptID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.scriptLibrary[scriptID]; !ok {
		return ErrNotFound
	}
	delete(m.scriptLibrary, scriptID)
	return nil
}

func (m *MemStore) ListScriptVersions(_ context.Context, scriptID string) ([]ScriptVersionRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.scriptLibrary[scriptID]
	if !ok {
		return []ScriptVersionRecord{}, nil
	}
	var out []ScriptVersionRecord
	for _, v := range s.Versions {
		out = append(out, v.ScriptVersionRecord)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version > out[j].Version })
	return out, nil
}

func (m *MemStore) ListScriptVersionsForTenant(_ context.Context, scriptID string, tenantID string) ([]ScriptVersionRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.scriptLibrary[scriptID]
	if !ok || s.TenantID != tenantID {
		return []ScriptVersionRecord{}, nil
	}
	var out []ScriptVersionRecord
	for _, v := range s.Versions {
		out = append(out, v.ScriptVersionRecord)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version > out[j].Version })
	return out, nil
}

func (m *MemStore) CreateScriptVersion(_ context.Context, rec ScriptVersionRecord) (ScriptVersionRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.scriptLibrary[rec.ScriptID]
	if !ok {
		return ScriptVersionRecord{}, ErrNotFound
	}
	if _, exists := s.Versions[rec.Version]; exists {
		return ScriptVersionRecord{}, ErrConflict
	}
	s.Versions[rec.Version] = &memScriptVersion{ScriptVersionRecord: rec}
	return rec, nil
}

func (m *MemStore) GetScriptVersion(_ context.Context, scriptID string, version int) (ScriptVersionRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.scriptLibrary[scriptID]
	if !ok {
		return ScriptVersionRecord{}, ErrNotFound
	}
	v, ok := s.Versions[version]
	if !ok {
		return ScriptVersionRecord{}, ErrNotFound
	}
	return v.ScriptVersionRecord, nil
}

func (m *MemStore) ListClientScriptLibrary(_ context.Context, clientID string) ([]ScriptLibraryRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []ScriptLibraryRecord
	for _, s := range m.scriptLibrary {
		if s.TenantID == clientID {
			out = append(out, s.ScriptLibraryRecord)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// T-098 Built-in script catalogue (installation-scoped, read-only)
func (m *MemStore) ListBuiltinScriptCatalogue(_ context.Context) ([]BuiltinScriptCatalogueRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.builtinScriptCatalogue == nil {
		return []BuiltinScriptCatalogueRecord{}, nil
	}
	var out []BuiltinScriptCatalogueRecord
	for _, c := range m.builtinScriptCatalogue {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemStore) GetBuiltinScriptCatalogue(_ context.Context, catalogueID string) (BuiltinScriptCatalogueRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.builtinScriptCatalogue[catalogueID]
	if !ok {
		return BuiltinScriptCatalogueRecord{}, ErrNotFound
	}
	return c, nil
}

func (m *MemStore) ListBuiltinScriptVersions(_ context.Context, catalogueID string) ([]BuiltinScriptVersionRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.builtinScriptVersions == nil {
		return []BuiltinScriptVersionRecord{}, nil
	}
	versions, ok := m.builtinScriptVersions[catalogueID]
	if !ok {
		return []BuiltinScriptVersionRecord{}, nil
	}
	var out []BuiltinScriptVersionRecord
	for _, v := range versions {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version > out[j].Version })
	return out, nil
}

func (m *MemStore) GetBuiltinScriptVersion(_ context.Context, catalogueID string, version int) (BuiltinScriptVersionRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.builtinScriptVersions == nil {
		return BuiltinScriptVersionRecord{}, ErrNotFound
	}
	versions, ok := m.builtinScriptVersions[catalogueID]
	if !ok {
		return BuiltinScriptVersionRecord{}, ErrNotFound
	}
	v, ok := versions[version]
	if !ok {
		return BuiltinScriptVersionRecord{}, ErrNotFound
	}
	return v, nil
}

func (m *MemStore) RecordScriptExecution(_ context.Context, rec ScriptExecutionRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.scriptExecutions == nil {
		m.scriptExecutions = make(map[string]*memScriptExecution)
	}
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return err
		}
		rec.ID = id
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	m.scriptExecutions[rec.ID] = &memScriptExecution{ScriptExecutionRecord: rec}
	return nil
}

func (m *MemStore) ListScriptExecutions(_ context.Context, clientID string, limit int) ([]ScriptExecutionRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.scriptExecutions == nil {
		return []ScriptExecutionRecord{}, nil
	}
	var out []ScriptExecutionRecord
	for _, e := range m.scriptExecutions {
		if e.TenantID == clientID {
			out = append(out, e.ScriptExecutionRecord)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemStore) ListDeviceScriptExecutions(_ context.Context, clientID, deviceID string, limit int) ([]ScriptExecutionRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.scriptExecutions == nil {
		return []ScriptExecutionRecord{}, nil
	}
	var out []ScriptExecutionRecord
	for _, e := range m.scriptExecutions {
		if e.TenantID == clientID && e.DeviceID == deviceID {
			out = append(out, e.ScriptExecutionRecord)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemStore) UpsertBitLockerDriveStatus(_ context.Context, rec BitLockerDriveStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.bitlockerDriveStatus == nil {
		m.bitlockerDriveStatus = make(map[string]BitLockerDriveStatus)
	}
	key := rec.ClientID + ":" + rec.DeviceID + ":" + rec.Mount
	m.bitlockerDriveStatus[key] = rec
	return nil
}

func (m *MemStore) ListBitLockerDriveStatus(_ context.Context, clientID, deviceID string) ([]BitLockerDriveStatus, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.bitlockerDriveStatus == nil {
		return []BitLockerDriveStatus{}, nil
	}
	var out []BitLockerDriveStatus
	prefix := clientID + ":" + deviceID + ":"
	for k, v := range m.bitlockerDriveStatus {
		if strings.HasPrefix(k, prefix) {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Mount < out[j].Mount })
	return out, nil
}

func (m *MemStore) CreateBitLockerRecoveryKey(_ context.Context, rec BitLockerRecoveryKey) (BitLockerRecoveryKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.bitlockerRecoveryKeys == nil {
		m.bitlockerRecoveryKeys = make(map[string]BitLockerRecoveryKey)
	}
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return BitLockerRecoveryKey{}, err
		}
		rec.ID = id
	}
	if rec.EscrowedAt.IsZero() {
		rec.EscrowedAt = time.Now().UTC()
	}
	key := rec.ClientID + ":" + rec.DeviceID + ":" + rec.Mount + ":" + rec.KeyID
	m.bitlockerRecoveryKeys[key] = rec
	return rec, nil
}

func (m *MemStore) GetBitLockerRecoveryKey(_ context.Context, clientID, keyID string) (BitLockerRecoveryKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.bitlockerRecoveryKeys == nil {
		return BitLockerRecoveryKey{}, ErrNotFound
	}
	for k, v := range m.bitlockerRecoveryKeys {
		if strings.HasPrefix(k, clientID+":") && v.ID == keyID {
			return v, nil
		}
	}
	return BitLockerRecoveryKey{}, ErrNotFound
}

func (m *MemStore) ListBitLockerRecoveryKeys(_ context.Context, clientID, deviceID string) ([]BitLockerRecoveryKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.bitlockerRecoveryKeys == nil {
		return []BitLockerRecoveryKey{}, nil
	}
	var out []BitLockerRecoveryKey
	prefix := clientID + ":" + deviceID + ":"
	for k, v := range m.bitlockerRecoveryKeys {
		if strings.HasPrefix(k, prefix) {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EscrowedAt.After(out[j].EscrowedAt) })
	return out, nil
}

func (m *MemStore) CreateBitLockerKeyAccessAudit(_ context.Context, rec BitLockerKeyAccessAudit) (BitLockerKeyAccessAudit, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.bitlockerKeyAccessAudit == nil {
		m.bitlockerKeyAccessAudit = make(map[string]BitLockerKeyAccessAudit)
	}
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return BitLockerKeyAccessAudit{}, err
		}
		rec.ID = id
	}
	if rec.AccessedAt.IsZero() {
		rec.AccessedAt = time.Now().UTC()
	}
	key := rec.ClientID + ":" + rec.KeyID + ":" + rec.ID
	m.bitlockerKeyAccessAudit[key] = rec
	return rec, nil
}

func (m *MemStore) ListBitLockerKeyAccessAudit(_ context.Context, clientID, keyID string) ([]BitLockerKeyAccessAudit, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.bitlockerKeyAccessAudit == nil {
		return []BitLockerKeyAccessAudit{}, nil
	}
	var out []BitLockerKeyAccessAudit
	prefix := clientID + ":" + keyID + ":"
	for k, v := range m.bitlockerKeyAccessAudit {
		if strings.HasPrefix(k, prefix) {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AccessedAt.After(out[j].AccessedAt) })
	return out, nil
}

// White label branding (MemStore) -----------------------------------------

func (m *MemStore) GetMSPBranding(_ context.Context) (MSPBranding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var b MSPBranding
	for _, c := range m.clients {
		if c.IsSelf {
			b.Name = c.MSPName
			b.Colour = c.MSPColour
			b.Logo = c.MSPLogo
			b.HasLogo = len(c.MSPLogo) > 0
			return b, nil
		}
	}
	return b, nil
}

func (m *MemStore) SaveMSPBranding(_ context.Context, b MSPBranding, updatedBy string) (MSPBranding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, c := range m.clients {
		if c.IsSelf {
			c.MSPLogo = b.Logo
			c.MSPName = b.Name
			c.MSPColour = b.Colour
			m.clients[id] = c
			b.HasLogo = len(b.Logo) > 0
			return b, nil
		}
	}
	return b, ErrNotFound
}

func (m *MemStore) GetClientBranding(_ context.Context, clientID string) (ClientBranding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.clients[clientID]
	if !ok {
		return ClientBranding{}, ErrNotFound
	}
	var b ClientBranding
	b.Logo = c.ClientLogo
	b.HasLogo = len(c.ClientLogo) > 0
	return b, nil
}

func (m *MemStore) SaveClientBranding(_ context.Context, clientID string, b ClientBranding, updatedBy string) (ClientBranding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[clientID]
	if !ok {
		return ClientBranding{}, ErrNotFound
	}
	c.ClientLogo = b.Logo
	m.clients[clientID] = c
	b.HasLogo = len(b.Logo) > 0
	return b, nil
}

func (m *MemStore) DeleteMSPLogo(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, c := range m.clients {
		if c.IsSelf {
			c.MSPLogo = nil
			m.clients[id] = c
			return nil
		}
	}
	return ErrNotFound
}

func (m *MemStore) DeleteClientLogo(_ context.Context, clientID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[clientID]
	if !ok {
		return ErrNotFound
	}
	c.ClientLogo = nil
	m.clients[clientID] = c
	return nil
}

// B-058 Shadow copy schedules and ransomware restore (MemStore) --------------------

func (m *MemStore) ListShadowCopySchedules(_ context.Context, clientID string) ([]ShadowCopyScheduleRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.shadowCopySchedules == nil {
		return []ShadowCopyScheduleRecord{}, nil
	}
	var out []ShadowCopyScheduleRecord
	prefix := clientID + ":"
	for k, v := range m.shadowCopySchedules {
		if strings.HasPrefix(k, prefix) {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemStore) CreateShadowCopySchedule(_ context.Context, clientID string, req ShadowCopyScheduleCreateRequest) (ShadowCopyScheduleRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.shadowCopySchedules == nil {
		m.shadowCopySchedules = make(map[string]ShadowCopyScheduleRecord)
	}
	id, err := newUUIDv4()
	if err != nil {
		return ShadowCopyScheduleRecord{}, err
	}
	now := time.Now().UTC()
	rec := ShadowCopyScheduleRecord{
		ID:            id,
		TenantID:      clientID,
		DeviceID:      req.DeviceID,
		VolumePath:    req.VolumePath,
		ScheduleCron:  req.ScheduleCron,
		Enabled:       true,
		MaxStoragePct: req.MaxStoragePct,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	key := clientID + ":" + id
	m.shadowCopySchedules[key] = rec
	return rec, nil
}

func (m *MemStore) GetShadowCopySchedule(_ context.Context, clientID, scheduleID string) (ShadowCopyScheduleRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.shadowCopySchedules == nil {
		return ShadowCopyScheduleRecord{}, ErrNotFound
	}
	key := clientID + ":" + scheduleID
	rec, ok := m.shadowCopySchedules[key]
	if !ok {
		return ShadowCopyScheduleRecord{}, ErrNotFound
	}
	return rec, nil
}

func (m *MemStore) UpdateShadowCopySchedule(_ context.Context, clientID, scheduleID string, req ShadowCopyScheduleUpdateRequest) (ShadowCopyScheduleRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.shadowCopySchedules == nil {
		return ShadowCopyScheduleRecord{}, ErrNotFound
	}
	key := clientID + ":" + scheduleID
	rec, ok := m.shadowCopySchedules[key]
	if !ok {
		return ShadowCopyScheduleRecord{}, ErrNotFound
	}
	if req.ScheduleCron != "" {
		rec.ScheduleCron = req.ScheduleCron
	}
	if req.Enabled != nil {
		rec.Enabled = *req.Enabled
	}
	if req.MaxStoragePct > 0 {
		rec.MaxStoragePct = req.MaxStoragePct
	}
	rec.UpdatedAt = time.Now().UTC()
	m.shadowCopySchedules[key] = rec
	return rec, nil
}

func (m *MemStore) DeleteShadowCopySchedule(_ context.Context, clientID, scheduleID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.shadowCopySchedules == nil {
		return ErrNotFound
	}
	key := clientID + ":" + scheduleID
	if _, ok := m.shadowCopySchedules[key]; !ok {
		return ErrNotFound
	}
	delete(m.shadowCopySchedules, key)
	return nil
}

func (m *MemStore) ListShadowCopies(_ context.Context, clientID, deviceID string, limit int) ([]ShadowCopyRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.shadowCopies == nil {
		return []ShadowCopyRecord{}, nil
	}
	var out []ShadowCopyRecord
	prefix := clientID + ":" + deviceID + ":"
	for k, v := range m.shadowCopies {
		if strings.HasPrefix(k, prefix) {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemStore) GetShadowCopy(_ context.Context, clientID, copyID string) (ShadowCopyRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.shadowCopies == nil {
		return ShadowCopyRecord{}, ErrNotFound
	}
	// Find by copyID across all devices for this client
	prefix := clientID + ":"
	for k, v := range m.shadowCopies {
		if strings.HasPrefix(k, prefix) && v.ID == copyID {
			return v, nil
		}
	}
	return ShadowCopyRecord{}, ErrNotFound
}

func (m *MemStore) CreateRansomwareRestoreRequest(_ context.Context, clientID string, req RansomwareRestoreCreateRequest, deviceID, requestedBy string) (RansomwareRestoreRequestRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ransomwareRestoreRequests == nil {
		m.ransomwareRestoreRequests = make(map[string]RansomwareRestoreRequestRecord)
	}
	id, err := newUUIDv4()
	if err != nil {
		return RansomwareRestoreRequestRecord{}, err
	}
	now := time.Now().UTC()
	filesJSON, err := json.Marshal(req.FilesToRestore)
	if err != nil {
		return RansomwareRestoreRequestRecord{}, err
	}
	rec := RansomwareRestoreRequestRecord{
		ID:             id,
		TenantID:       clientID,
		DeviceID:       deviceID,
		AlertID:        req.AlertID,
		ShadowCopyID:   req.ShadowCopyID,
		ProcessGUID:    req.ProcessGUID,
		ProcessName:    req.ProcessName,
		FilesToRestore: filesJSON,
		Status:         "pending_approval",
		RequestedBy:    requestedBy,
		ApprovedBy:     "",
		ApprovedAt:     nil,
		StartedAt:      nil,
		CompletedAt:    nil,
		ResultDetail:   "",
		CreatedAt:      now,
	}
	key := clientID + ":" + id
	m.ransomwareRestoreRequests[key] = rec
	return rec, nil
}

func (m *MemStore) ListRansomwareRestoreRequests(_ context.Context, clientID string, limit int) ([]RansomwareRestoreRequestRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.ransomwareRestoreRequests == nil {
		return []RansomwareRestoreRequestRecord{}, nil
	}
	var out []RansomwareRestoreRequestRecord
	prefix := clientID + ":"
	for k, v := range m.ransomwareRestoreRequests {
		if strings.HasPrefix(k, prefix) {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemStore) GetRansomwareRestoreRequest(_ context.Context, clientID, requestID string) (RansomwareRestoreRequestRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.ransomwareRestoreRequests == nil {
		return RansomwareRestoreRequestRecord{}, ErrNotFound
	}
	key := clientID + ":" + requestID
	rec, ok := m.ransomwareRestoreRequests[key]
	if !ok {
		return RansomwareRestoreRequestRecord{}, ErrNotFound
	}
	return rec, nil
}

func (m *MemStore) ApproveRansomwareRestoreRequest(_ context.Context, clientID, requestID, approvedBy string) (RansomwareRestoreRequestRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ransomwareRestoreRequests == nil {
		return RansomwareRestoreRequestRecord{}, ErrNotFound
	}
	key := clientID + ":" + requestID
	rec, ok := m.ransomwareRestoreRequests[key]
	if !ok {
		return RansomwareRestoreRequestRecord{}, ErrNotFound
	}
	if rec.Status != "pending_approval" {
		return RansomwareRestoreRequestRecord{}, ErrInvalidState
	}
	now := time.Now().UTC()
	rec.Status = "approved"
	rec.ApprovedBy = approvedBy
	rec.ApprovedAt = &now
	m.ransomwareRestoreRequests[key] = rec
	return rec, nil
}

func (m *MemStore) ListRansomwareRestoreResults(_ context.Context, clientID, requestID string) ([]RansomwareRestoreResultRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.ransomwareRestoreResults == nil {
		return []RansomwareRestoreResultRecord{}, nil
	}
	return m.ransomwareRestoreResults[requestID], nil
}

// SaveDiagBundle stores a diagnostic bundle in memory.
// After inserting, it prunes older bundles to retain at most maxDiagBundlesPerDevice per device.
func (m *MemStore) SaveDiagBundle(_ context.Context, tenantID, deviceID string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenantID + ":" + deviceID
	bundles := m.diagBundles[key]
	bundles = append(bundles, DiagBundle{
		TenantID:     tenantID,
		DeviceID:     deviceID,
		BundleData:   data,
		UploadedAt:   time.Now().UTC(),
		OriginalSize: len(data),
		StoredSize:   len(data),
	})
	// Retention: keep at most 5 most recent bundles per device.
	if len(bundles) > maxDiagBundlesPerDevice {
		// Sort by uploaded_at descending (newest first)
		sort.Slice(bundles, func(i, j int) bool {
			return bundles[i].UploadedAt.After(bundles[j].UploadedAt)
		})
		bundles = bundles[:maxDiagBundlesPerDevice]
	}
	m.diagBundles[key] = bundles
	return nil
}

// GetMigrationVersion returns a placeholder migration version for the memory store.
func (m *MemStore) GetMigrationVersion(_ context.Context) (string, error) {
	return "0056_diag_bundles.sql", nil
}

// SetDeviceRemoteOTP stores a SHA-256 hashed one-time password for attended remote access.
func (m *MemStore) SetDeviceRemoteOTP(_ context.Context, clientID, deviceID, otp string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	devs, ok := m.devices[clientID]
	if !ok {
		return ErrNotFound
	}
	if _, ok := devs[deviceID]; !ok {
		return ErrNotFound
	}
	if m.remoteOTPs == nil {
		m.remoteOTPs = make(map[string]memRemoteOTP)
	}
	m.remoteOTPs[clientID+":"+deviceID] = memRemoteOTP{
		hash:      sha256.Sum256([]byte(otp)),
		expiresAt: expiresAt,
	}
	return nil
}

// VerifyAndConsumeDeviceRemoteOTP verifies the device's one-time password and consumes it on match.
func (m *MemStore) VerifyAndConsumeDeviceRemoteOTP(_ context.Context, clientID, deviceID, otp string, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.remoteOTPs == nil {
		return false, nil
	}
	key := clientID + ":" + deviceID
	rec, ok := m.remoteOTPs[key]
	if !ok {
		return false, nil
	}
	if !rec.expiresAt.After(now) {
		delete(m.remoteOTPs, key)
		return false, nil
	}
	sum := sha256.Sum256([]byte(otp))
	if subtle.ConstantTimeCompare(sum[:], rec.hash[:]) != 1 {
		rec.failures++
		if rec.failures >= 5 {
			delete(m.remoteOTPs, key)
		} else {
			m.remoteOTPs[key] = rec
		}
		return false, nil
	}
	delete(m.remoteOTPs, key)
	return true, nil
}

// CreateRemoteSession inserts a new remote access session in memory.
func (m *MemStore) CreateRemoteSession(_ context.Context, sess RemoteSession) (RemoteSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[sess.TenantID]; !ok {
		return RemoteSession{}, ErrNotFound
	}
	devs, ok := m.devices[sess.TenantID]
	if !ok {
		return RemoteSession{}, ErrNotFound
	}
	if _, ok := devs[sess.DeviceID]; !ok {
		return RemoteSession{}, ErrNotFound
	}
	if sess.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return RemoteSession{}, err
		}
		sess.ID = id
	}
	if sess.StartedAt.IsZero() {
		sess.StartedAt = time.Now().UTC()
	}
	if m.remoteSessions == nil {
		m.remoteSessions = make(map[string]RemoteSession)
	}
	m.remoteSessions[sess.ID] = sess
	return sess, nil
}

// ListRemoteSessions lists remote access sessions for a client, optionally filtered by deviceID.
func (m *MemStore) ListRemoteSessions(_ context.Context, clientID, deviceID string, limit int) ([]RemoteSession, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	out := []RemoteSession{}
	for _, s := range m.remoteSessions {
		if s.TenantID != clientID {
			continue
		}
		if deviceID != "" && s.DeviceID != deviceID {
			continue
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// EndRemoteSession marks an active remote access session as ended.
func (m *MemStore) EndRemoteSession(_ context.Context, clientID, sessionID, endReason string, endedAt time.Time) (RemoteSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.remoteSessions == nil {
		return RemoteSession{}, ErrNotFound
	}
	s, ok := m.remoteSessions[sessionID]
	if !ok || s.TenantID != clientID {
		return RemoteSession{}, ErrNotFound
	}
	if s.EndedAt != nil {
		return RemoteSession{}, ErrConflict
	}
	if endedAt.IsZero() {
		endedAt = time.Now().UTC()
	}
	t := endedAt.UTC()
	s.EndedAt = &t
	s.EndReason = endReason
	m.remoteSessions[sessionID] = s
	return s, nil
}
