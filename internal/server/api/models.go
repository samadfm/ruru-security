// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"encoding/json"
	"net/netip"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
)

// DefaultRecommendedModules returns the ADR-034 opt-out module map where all
// safe core protection modules start enabled on new devices.
func DefaultRecommendedModules() map[string]bool {
	return map[string]bool{
		"posture":   true,
		"antivirus": true,
		"inventory": true,
		"health":    true,
		"settings":  true,
		"patching":  true,
	}
}

// Client represents a managed organisation (or the installing company itself
// when IsSelf is true per ADR-034 point 2).
type Client struct {
	ID                         string          `json:"id"`
	Name                       string          `json:"name"`
	LegalName                  string          `json:"legal_name"`
	Country                    string          `json:"country"`
	NZBN                       string          `json:"nzbn"`
	Industry                   string          `json:"industry"`
	Website                    string          `json:"website"`
	Address                    string          `json:"address"`
	Phone                      string          `json:"phone"`
	Timezone                   string          `json:"timezone"`
	Contacts                   ClientContacts  `json:"contacts"`
	ContactPerson              string          `json:"contact_person"`
	ContactEmail               string          `json:"contact_email"`
	SupportEmail               string          `json:"support_email"`
	AlertEmail                 string          `json:"alert_email"`
	IsSelf                     bool            `json:"is_self"`
	Plan                       string          `json:"plan"`
	DeviceLimit                int             `json:"device_limit"`
	StartDate                  string          `json:"start_date"`
	Tags                       []string        `json:"tags"`
	DefaultModules             map[string]bool `json:"default_modules"`
	DeviceCount                int             `json:"device_count"`
	OnlineCount                int             `json:"online_count"`
	PostureScore               int             `json:"posture_score"`
	MeasuredDeviceCount        int             `json:"measured_device_count"`
	CreatedAt                  time.Time       `json:"created_at"`
	ShortName                  string          `json:"short_name,omitempty"`
	Edition                    string          `json:"edition,omitempty"`
	SupportNotes               string          `json:"support_notes,omitempty"`
	LicenceStatus              string          `json:"licence_status,omitempty"`
	LicenceExpiresAt           *time.Time      `json:"licence_expires_at,omitempty"`
	SubscriptionProvider       string          `json:"subscription_provider,omitempty"`
	SubscriptionReference      string          `json:"subscription_reference,omitempty"`
	EmailVerified              bool            `json:"email_verified,omitempty"`
	EmailVerificationToken     string          `json:"-"` // never returned in API
	EmailVerificationExpiresAt *time.Time      `json:"-"` // never returned in API
	EmailVerificationSentAt    *time.Time      `json:"-"` // never returned in API

	// Home onboarding, privacy, retention
	PasswordHash             string     `json:"-"` // never returned in API
	TOTPSecretEnc            []byte     `json:"-"` // never returned in API
	TOTPLastStep             int        `json:"-"` // never returned in API
	PrivacyDataCollection    []byte     `json:"-"` // never returned in API
	PrivacyDataSharing       []byte     `json:"-"` // never returned in API
	PrivacyRetentionOverride []byte     `json:"-"` // never returned in API
	LastPrivacyReviewAt      *time.Time `json:"-"` // never returned in API

	// White label branding (only on IsSelf tenant for MSP, per Client for client logo)
	MSPLogo    []byte `json:"-"` // never returned directly, use /api/v1/branding/msp/logo
	MSPName    string `json:"msp_name,omitempty"`
	MSPColour  string `json:"msp_colour,omitempty"`
	ClientLogo []byte `json:"-"` // never returned directly, use /api/v1/clients/{id}/branding/logo

	// Remote access settings (B-100)
	RemoteUnattendedAllowed bool `json:"remote_unattended_allowed"`
}

// RemoteRelaySettings stores the self-hosted RustDesk OSS relay host and pinned
// public key for a Client.
type RemoteRelaySettings struct {
	TenantID       string    `json:"tenant_id"`
	RelayHost      string    `json:"relay_host"`
	RelayPublicKey string    `json:"relay_public_key"`
	Configured     bool      `json:"configured"`
	UpdatedBy      string    `json:"updated_by,omitempty"`
	UpdatedAt      time.Time `json:"updated_at,omitempty"`
}

// RemoteSession represents a remote access session record (B-100).
type RemoteSession struct {
	ID              string     `json:"id"`
	TenantID        string     `json:"tenant_id"`
	DeviceID        string     `json:"device_id"`
	AdminID         string     `json:"admin_id"`
	Mode            string     `json:"mode"`
	StartedAt       time.Time  `json:"started_at"`
	EndedAt         *time.Time `json:"ended_at,omitempty"`
	EndReason       string     `json:"end_reason,omitempty"`
	ViewerIP        string     `json:"viewer_ip,omitempty"`
	RemoteDesktopID string     `json:"remote_desktop_id,omitempty"`
	RelayHost       string     `json:"relay_host,omitempty"`
}

// HomeCustomer represents a Home edition tenant (family) with aggregated info for the Home section.
type HomeCustomer struct {
	ID                   string     `json:"id"`
	Name                 string     `json:"name"`
	Country              string     `json:"country"`
	ContactEmail         string     `json:"contact_email"`
	DeviceCount          int        `json:"device_count"`
	OnlineCount          int        `json:"online_count"`
	PostureScore         int        `json:"posture_score"`
	MeasuredDeviceCount  int        `json:"measured_device_count"`
	LastSeen             time.Time  `json:"last_seen"`
	LicenceStatus        string     `json:"licence_status"`
	LicenceExpiresAt     *time.Time `json:"licence_expires_at,omitempty"`
	SubscriptionProvider string     `json:"subscription_provider,omitempty"`
	SupportNotes         string     `json:"support_notes,omitempty"`
	Alerts               []Alert    `json:"alerts"`
	CreatedAt            time.Time  `json:"created_at"`
}

// HomeCustomerAuth stores authentication credentials for a Home edition tenant (family).
// This is separate from admin accounts (MSP/Client admins).
type HomeCustomerAuth struct {
	TenantID       string         `json:"-"`
	Email          string         `json:"email"`
	PasswordHash   string         `json:"-"` // Argon2id with pepper, never returned
	Passkeys       []approval.Key `json:"-"` // WebAuthn passkey credentials, never returned
	TOTPSecretEnc  []byte         `json:"-"` // Encrypted TOTP secret (AES-256-GCM), never returned
	TOTPLastStep   int            `json:"-"`
	SessionVersion int            `json:"-"`
	CreatedAt      time.Time      `json:"-"`
	UpdatedAt      time.Time      `json:"-"`
}

// HomeCustomerSession represents a server-side session for a Home customer.
type HomeCustomerSession struct {
	ID              string     `json:"-"`
	TenantID        string     `json:"-"`
	TokenHash       []byte     `json:"-"`
	CSRFSecret      []byte     `json:"-"`
	CreatedAt       time.Time  `json:"-"`
	LastSeenAt      time.Time  `json:"-"`
	ExpiresAt       time.Time  `json:"-"`
	FreshWebAuthnAt time.Time  `json:"-"`
	SourceIP        netip.Addr `json:"-"`
	Revoked         bool       `json:"-"`
}

// EnrollmentToken tracks a per-Client device join token (only hash stored).
type EnrollmentToken struct {
	ID              string    `json:"id"`
	IDPrefix        string    `json:"id_prefix"`
	TenantID        string    `json:"tenant_id"`
	SiteID          string    `json:"site_id,omitempty"`
	Label           string    `json:"label"`
	TokenHash       [32]byte  `json:"-"`
	MaxUses         int       `json:"max_uses"`
	Uses            int       `json:"uses"`
	RemainingUses   int       `json:"remaining_uses"`
	RequireApproval bool      `json:"require_approval"`
	Revoked         bool      `json:"revoked"`
	ExpiresAt       time.Time `json:"expires_at"`
	CreatedAt       time.Time `json:"created_at"`
}

func (t *EnrollmentToken) fillComputed() {
	if len(t.ID) >= 8 {
		t.IDPrefix = t.ID[:8]
	} else {
		t.IDPrefix = t.ID
	}
	rem := t.MaxUses - t.Uses
	if rem < 0 || t.Revoked {
		rem = 0
	}
	t.RemainingUses = rem
}

// DiskSummary holds per-drive storage details shown on the device page.
type DiskSummary struct {
	Mount               string   `json:"mount"`
	FileSystem          string   `json:"file_system"`
	SizeGB              int      `json:"size_gb"`
	FreeGB              int      `json:"free_gb"`
	FreePercent         int      `json:"free_percent"`
	BitLockerStatus     string   `json:"bitlocker_status,omitempty"`     // on, off, encrypting, decrypting, suspended, locked, unknown
	BitLockerType       string   `json:"bitlocker_type,omitempty"`       // fixed, removable, os
	BitLockerEncMethod  string   `json:"bitlocker_enc_method,omitempty"` // AES_128, AES_256, XTS_AES_128, XTS_AES_256, etc.
	BitLockerTPM        bool     `json:"bitlocker_tpm,omitempty"`
	BitLockerProtectors []string `json:"bitlocker_protectors,omitempty"`
}

// BitLockerDriveStatus holds the BitLocker status for a single drive.
type BitLockerDriveStatus struct {
	ID                string    `json:"id"`
	ClientID          string    `json:"client_id"`
	DeviceID          string    `json:"device_id"`
	Mount             string    `json:"mount"`
	DriveType         string    `json:"drive_type"`                  // fixed, removable, os
	ProtectionStatus  string    `json:"protection_status"`           // on, off, encrypting, decrypting, suspended, locked, unknown
	EncryptionMethod  string    `json:"encryption_method,omitempty"` // AES_128, AES_256, XTS_AES_128, XTS_AES_256, etc.
	ConversionStatus  string    `json:"conversion_status,omitempty"` // used, encrypting, decrypting, etc.
	TPMProtector      bool      `json:"tpm_protector,omitempty"`
	KeyProtectorTypes []string  `json:"key_protector_types,omitempty"` // password, tpk, tpk_pin, startup_key, recovery_password, etc.
	ReportedAt        time.Time `json:"reported_at"`
}

// BitLockerRecoveryKey holds an escrowed BitLocker recovery key (encrypted to Client public key).
type BitLockerRecoveryKey struct {
	ID              string     `json:"id"`
	ClientID        string     `json:"client_id"`
	DeviceID        string     `json:"device_id"`
	Mount           string     `json:"mount"`
	KeyID           string     `json:"key_id"`            // BitLocker numerical password ID or GUID
	Ciphertext      []byte     `json:"ciphertext"`        // XChaCha20Poly1305 encrypted key
	Nonce           []byte     `json:"nonce"`             // 12-byte nonce
	ClientPublicKey []byte     `json:"client_public_key"` // X25519 public key used for encryption
	EscrowedAt      time.Time  `json:"escrowed_at"`
	RotationDueAt   *time.Time `json:"rotation_due_at,omitempty"`
}

// BitLockerKeyAccessAudit records every decryption request for a recovery key.
type BitLockerKeyAccessAudit struct {
	ID             string    `json:"id"`
	ClientID       string    `json:"client_id"`
	KeyID          string    `json:"key_id"`
	DeviceID       string    `json:"device_id"`
	AdminID        string    `json:"admin_id"`
	AdminEmail     string    `json:"admin_email"`
	Reason         string    `json:"reason"`
	StepUpVerified bool      `json:"stepup_verified"`
	AccessedAt     time.Time `json:"accessed_at"`
	ClientIP       string    `json:"client_ip,omitempty"`
}

// SoftwareSummary holds an installed program entry on a device.
type SoftwareSummary struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Publisher string `json:"publisher"`
	// Architecture is sent by Linux agents (dpkg Architecture field).
	Architecture string `json:"architecture,omitempty"`
	// RegistryKey is the Windows HKLM Uninstall key path for this program.
	RegistryKey string `json:"registry_key,omitempty"`
	// MSIProductCode is the canonical braced MSI product code GUID, empty if not MSI.
	MSIProductCode string `json:"msi_product_code,omitempty"`
	// InstallSource is one of msi, winget, exe, or unknown.
	InstallSource string `json:"install_source,omitempty"`
	// SystemComponent is true when Windows marks the entry as SystemComponent=1.
	SystemComponent bool `json:"system_component,omitempty"`
}

// DefenderSummary holds read-only Microsoft Defender status on a Windows host.
type DefenderSummary struct {
	RealTimeProtection bool   `json:"real_time_protection"`
	TamperProtected    bool   `json:"tamper_protected"`
	SignatureAgeDays   int    `json:"signature_age_days"`
	LastQuickScan      string `json:"last_quick_scan,omitempty"`
	LastFullScan       string `json:"last_full_scan,omitempty"`
	LastCustomScan     string `json:"last_custom_scan,omitempty"`
}

// HardwareSummary holds read-only hardware and OS architecture details (A4).
type HardwareSummary struct {
	Arch          string `json:"arch,omitempty"`
	Edition       string `json:"edition,omitempty"`
	CPUCores      int    `json:"cpu_cores,omitempty"`
	TotalRAMMB    uint64 `json:"total_ram_mb,omitempty"`
	UptimeSeconds uint64 `json:"uptime_seconds,omitempty"`
}

// AgentHealthSummary reports endpoint memory load and Ruru agent budget health (A4, A5).
type AgentHealthSummary struct {
	MemoryLoadPct          uint32 `json:"memory_load_pct"`
	AvailRAMMB             uint64 `json:"avail_ram_mb"`
	AgentHeapMB            uint64 `json:"agent_heap_mb"`
	AgentGoroutines        int    `json:"agent_goroutines"`
	WithinBudget           bool   `json:"within_budget"`
	WithinWorkingSetBudget bool   `json:"within_working_set_budget"`
}

// PostureCheckSummary captures 1 deterministic security posture check and exact
// point deduction for the "Why is my score X?" breakdown (W1.b).
type PostureCheckSummary struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Group     string `json:"group"`
	State     string `json:"state"` // pass, fail, unknown, not_applicable
	Weight    int    `json:"weight"`
	Deduction int    `json:"deduction"` // exact points lost out of 100
	Reason    string `json:"reason,omitempty"`
}

// NetworkAdapterSummary captures 1 reported network interface ordered with the
// default-route physical adapter first and virtual interfaces tagged (B-004).
type NetworkAdapterSummary struct {
	Name      string   `json:"name"`
	MAC       string   `json:"mac,omitempty"`
	Up        bool     `json:"up"`
	Primary   bool     `json:"primary,omitempty"`
	Virtual   bool     `json:"virtual,omitempty"`
	PrimaryIP string   `json:"primary_ip,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
}

// PendingUpdateSummary describes 1 missing Windows Update reported by an endpoint.
type PendingUpdateSummary struct {
	KB          string `json:"kb"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	PublishedAt string `json:"published_at,omitempty"`
	AgeDays     int    `json:"age_days"`
}

// PatchReportItem is 1 flattened missing update row returned by the read-only Patches API.
type PatchReportItem struct {
	ClientID    string `json:"client_id"`
	ClientName  string `json:"client_name"`
	DeviceID    string `json:"device_id"`
	Hostname    string `json:"hostname"`
	OSName      string `json:"os_name"`
	OSVersion   string `json:"os_version"`
	Online      bool   `json:"online"`
	KB          string `json:"kb"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	PublishedAt string `json:"published_at,omitempty"`
	AgeDays     int    `json:"age_days"`
}

// ClientPatchTotals aggregates missing updates for 1 Client.
type ClientPatchTotals struct {
	ClientID              string `json:"client_id"`
	ClientName            string `json:"client_name"`
	DevicesTotal          int    `json:"devices_total"`
	DevicesNeedingPatches int    `json:"devices_needing_patches"`
	PendingUpdatesTotal   int    `json:"pending_updates_total"`
	CriticalCount         int    `json:"critical_count"`
	ImportantCount        int    `json:"important_count"`
	OldestAgeDays         int    `json:"oldest_age_days"`
}

// PatchSummaryTotals aggregates missing updates across the requested scope (Client or Fleet).
type PatchSummaryTotals struct {
	DevicesTotal          int `json:"devices_total"`
	DevicesNeedingPatches int `json:"devices_needing_patches"`
	PendingUpdatesTotal   int `json:"pending_updates_total"`
	CriticalCount         int `json:"critical_count"`
	ImportantCount        int `json:"important_count"`
	ModerateCount         int `json:"moderate_count"`
	LowCount              int `json:"low_count"`
	OldestAgeDays         int `json:"oldest_age_days"`
}

// PatchesResponse is returned by GET /api/v1/patches and GET /api/v1/clients/{clientID}/patches.
type PatchesResponse struct {
	Scope   string              `json:"scope"` // "client" or "fleet"
	Totals  PatchSummaryTotals  `json:"totals"`
	Clients []ClientPatchTotals `json:"clients"`
	Items   []PatchReportItem   `json:"items"`
}

// DetectionSummary is 1 Microsoft Defender threat detection reported by an agent.
type DetectionSummary struct {
	DetectedAt   string `json:"detected_at"`
	ThreatName   string `json:"threat_name"`
	ResourcePath string `json:"resource_path,omitempty"`
	ActionTaken  string `json:"action_taken"`
	Severity     string `json:"severity,omitempty"`
}

// DetectionReportItem is 1 flattened threat detection row returned by the Detections API.
type DetectionReportItem struct {
	ClientID     string `json:"client_id"`
	ClientName   string `json:"client_name"`
	DeviceID     string `json:"device_id"`
	Hostname     string `json:"hostname"`
	DetectedAt   string `json:"detected_at"`
	ThreatName   string `json:"threat_name"`
	ResourcePath string `json:"resource_path,omitempty"`
	ActionTaken  string `json:"action_taken"`
	Severity     string `json:"severity"`
}

// DetectionsResponse is returned by GET /api/v1/detections and GET /api/v1/clients/{clientID}/detections.
type DetectionsResponse struct {
	Scope string                `json:"scope"` // "client" or "fleet"
	Total int                   `json:"total"`
	Items []DetectionReportItem `json:"items"`
}

// Device represents an enrolled endpoint under a Client.
type Device struct {
	ID                      string                  `json:"id"`
	TenantID                string                  `json:"tenant_id"`
	SiteID                  string                  `json:"site_id,omitempty"`
	SiteName                string                  `json:"site_name,omitempty"`
	Hostname                string                  `json:"hostname"`
	OSName                  string                  `json:"os_name"`
	OSVersion               string                  `json:"os_version"`
	AgentVersion            string                  `json:"agent_version,omitempty"`
	PrimaryIP               string                  `json:"primary_ip,omitempty"`
	PrimaryEgressIP         string                  `json:"primary_egress_ip,omitempty"`
	PhysicalLANIPs          []string                `json:"physical_lan_ips,omitempty"`
	Network                 []NetworkAdapterSummary `json:"network,omitempty"`
	Status                  string                  `json:"status"` // active, pending, isolated
	Online                  bool                    `json:"online"`
	LastSeen                time.Time               `json:"last_seen"`
	PostureScore            int                     `json:"posture_score"`
	PostureMeasured         bool                    `json:"posture_measured"`
	Defender                DefenderSummary         `json:"defender"`
	Hardware                *HardwareSummary        `json:"hardware,omitempty"`
	Health                  *AgentHealthSummary     `json:"health,omitempty"`
	PostureChecks           []PostureCheckSummary   `json:"posture_checks,omitempty"`
	Disks                   []DiskSummary           `json:"disks,omitempty"`
	FixedDrives             []string                `json:"fixed_drives,omitempty"`
	RemoteDesktopID         string                  `json:"remote_desktop_id,omitempty"`
	Software                []SoftwareSummary       `json:"software,omitempty"`
	Modules                 map[string]bool         `json:"modules"`
	PendingUpdates          int                     `json:"pending_updates"`
	PendingUpdateItems      []PendingUpdateSummary  `json:"pending_update_items,omitempty"`
	Detections              []DetectionSummary      `json:"detections,omitempty"`
	CertSerial              string                  `json:"cert_serial,omitempty"`
	CertNotAfter            time.Time               `json:"cert_not_after,omitempty"`
	OwnerKeyApprovalPending bool                    `json:"owner_key_approval_pending,omitempty"`
}

// DiagBundle represents a diagnostic bundle uploaded by an agent.
type DiagBundle struct {
	ID           string    `json:"id"`
	TenantID     string    `json:"tenant_id"`
	DeviceID     string    `json:"device_id"`
	BundleData   []byte    `json:"bundle_data"`
	UploadedAt   time.Time `json:"uploaded_at"`
	BundleType   string    `json:"bundle_type"`
	OriginalSize int       `json:"original_size"`
	StoredSize   int       `json:"stored_size"`
}

// Policy represents a Client's desired-state protection policy.
type Policy struct {
	ID        string          `json:"id"`
	TenantID  string          `json:"tenant_id"`
	Name      string          `json:"name"`
	Template  string          `json:"template"` // recommended or strict
	Modules   map[string]bool `json:"modules"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// Alert represents a security, drift, or health alert scoped to 1 Client.
type Alert struct {
	ID           string    `json:"id"`
	TenantID     string    `json:"tenant_id"`
	DeviceID     string    `json:"device_id,omitempty"`
	DeviceName   string    `json:"device_name,omitempty"`
	Severity     string    `json:"severity"` // critical, high, medium, low
	Category     string    `json:"category"`
	Title        string    `json:"title"`
	Detail       string    `json:"detail"`
	Acknowledged bool      `json:"acknowledged"`
	CreatedAt    time.Time `json:"created_at"`
}

// ScoreHistoryPoint is 1 aggregated posture score bucket for dashboard trend charts (B13).
type ScoreHistoryPoint struct {
	RecordedAt   time.Time `json:"recorded_at"`
	AverageScore int       `json:"average_score"`
	DeviceCount  int       `json:"device_count"`
}

// InstallationDashboard summarizes health across all Clients for the MSP/Owner.
type InstallationDashboard struct {
	InstallationName     string         `json:"installation_name"`
	SetupDone            bool           `json:"setup_done"`
	TotalClients         int            `json:"total_clients"`
	TotalDevices         int            `json:"total_devices"`
	OnlineDevices        int            `json:"online_devices"`
	AveragePostureScore  int            `json:"average_posture_score"`
	OpenAlertsBySeverity map[string]int `json:"open_alerts_by_severity"`
	Clients              []Client       `json:"clients"`
}

// ClientDashboard summarizes health, Defender coverage, modules, and alerts for 1 Client.
type ClientDashboard struct {
	Client                 Client         `json:"client"`
	TotalDevices           int            `json:"total_devices"`
	OnlineDevices          int            `json:"online_devices"`
	AveragePostureScore    int            `json:"average_posture_score"`
	DefenderProtectedCount int            `json:"defender_protected_count"`
	OpenAlertsBySeverity   map[string]int `json:"open_alerts_by_severity"`
	ModuleCoverage         map[string]int `json:"module_coverage"`
	Devices                []Device       `json:"devices"`
}

// SMTPPreset describes an auto-filled provider preset (ADR-034 point 3).
type SMTPPreset struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	TLSMode string `json:"tls_mode"` // starttls or implicit_tls
	Notes   string `json:"notes"`
}

// SMTPSettings holds installation-level outbound mail settings (Clients never
// configure SMTP per ADR-034 point 3). Password is write-only and never returned.
type SMTPSettings struct {
	Preset      string `json:"preset"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	TLSMode     string `json:"tls_mode"`
	Username    string `json:"username"`
	Password    string `json:"password,omitempty"` // write-only input; cleared on read
	FromName    string `json:"from_name"`
	FromAddress string `json:"from_address"`
	Configured  bool   `json:"configured"`
	HasPassword bool   `json:"has_password"`
}

// PwnedPasswordSettings holds the configuration for pwned password checking
// at login and password set. Mode: "online" (default, k-anonymity via
// api.pwnedpasswords.com), "offline" (local filter file), or "off" (disabled).
// FilterPath is required when Mode == "offline".
type PwnedPasswordSettings struct {
	Mode       string `json:"mode"`        // "online", "offline", "off"
	FilterPath string `json:"filter_path"` // local filter file path (offline mode)
	UpdatedAt  string `json:"updated_at,omitempty"`
	UpdatedBy  string `json:"updated_by,omitempty"`
}

// OIDCProviderSettings holds an installation-level or per-Client OpenID Connect
// SSO provider configuration (B-016). ClientSecret is write-only and cleared on read.
type OIDCProviderSettings struct {
	ID                  string    `json:"id,omitempty"`
	Scope               string    `json:"scope"`                           // "installation" or "client"
	ClientID            string    `json:"client_id,omitempty"`             // Ruru Client UUID when Scope == "client"
	Preset              string    `json:"preset,omitempty"`                // "entra", "google", "okta", "generic"
	Name                string    `json:"name"`                            // Human-readable display label
	Issuer              string    `json:"issuer"`                          // HTTPS issuer URL
	ClientAppID         string    `json:"client_app_id"`                   // OIDC client_id registered at the IdP
	ClientSecret        string    `json:"client_secret,omitempty"`         // Write-only; cleared on read
	HasClientSecret     bool      `json:"has_client_secret"`               // True if an encrypted secret is stored
	Scopes              string    `json:"scopes"`                          // Default "openid email profile"
	AllowedEntraTenants []string  `json:"allowed_entra_tenants,omitempty"` // Pinned Entra tid list
	RequiredGoogleHD    string    `json:"required_google_hd,omitempty"`    // Pinned Google Workspace hd
	AllowLANHost        string    `json:"allow_lan_host,omitempty"`        // Optional LAN IdP hostname
	Enabled             bool      `json:"enabled"`
	Configured          bool      `json:"configured"`
	UpdatedAt           time.Time `json:"updated_at,omitempty"`
}

// PolicyTemplate represents a named, versioned set of settings owned by the installation (MSP).
type PolicyTemplate struct {
	ID          string          `json:"id"`
	TenantID    string          `json:"tenant_id"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	IsBuiltin   bool            `json:"is_builtin"`
	CreatedBy   string          `json:"created_by,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
	Version     int64           `json:"version"`            // latest version number
	Settings    json.RawMessage `json:"settings,omitempty"` // current settings (from latest version)
}

// PolicyTemplateVersion is one immutable version of a template with diff and change summary.
type PolicyTemplateVersion struct {
	ID            string          `json:"id"`
	TemplateID    string          `json:"template_id"`
	TenantID      string          `json:"tenant_id"`
	Version       int64           `json:"version"`
	Settings      json.RawMessage `json:"settings"`
	Diff          json.RawMessage `json:"diff,omitempty"`
	ChangeSummary string          `json:"change_summary"`
	CreatedBy     string          `json:"created_by,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
}

// ClientPolicyAssignment links a Client to a template version.
type ClientPolicyAssignment struct {
	ClientID        string    `json:"client_id"`
	TenantID        string    `json:"tenant_id"`
	TemplateID      string    `json:"template_id"`
	TemplateVersion int64     `json:"template_version"`
	AssignedBy      string    `json:"assigned_by,omitempty"`
	AssignedAt      time.Time `json:"assigned_at"`
}

// DevicePolicyOverride links a device to a template version (overrides Client assignment).
type DevicePolicyOverride struct {
	DeviceID        string    `json:"device_id"`
	TenantID        string    `json:"tenant_id"`
	TemplateID      string    `json:"template_id"`
	TemplateVersion int64     `json:"template_version"`
	AssignedBy      string    `json:"assigned_by,omitempty"`
	AssignedAt      time.Time `json:"assigned_at"`
}

// BuiltinPolicyTemplates returns the five built-in templates with fixed UUIDs.
func BuiltinPolicyTemplates() []PolicyTemplate {
	now := time.Now().UTC()
	return []PolicyTemplate{
		{
			ID:          "11111111-1111-4111-8111-111111111111",
			Name:        "Ruru Recommended",
			Description: "Balanced protection for most environments. Real-time protection on, PUA blocking, network protection on, ASR rules in audit mode for credential stealing and driver abuse, ransomware protection in audit mode.",
			IsBuiltin:   true,
			CreatedAt:   now,
			UpdatedAt:   now,
			Version:     1,
		},
		{
			ID:          "22222222-2222-4222-8222-222222222222",
			Name:        "Ruru Strict",
			Description: "High security posture. All Recommended settings plus ASR rules blocking after audit period, controlled folder access blocking, PUA blocking, zero tolerance cloud block level.",
			IsBuiltin:   true,
			CreatedAt:   now,
			UpdatedAt:   now,
			Version:     1,
		},
		{
			ID:          "33333333-3333-4333-8333-333333333333",
			Name:        "Monitor only",
			Description: "Read-only monitoring. No settings are enforced; agent reports state and drift without making changes. Useful for assessment before enforcement.",
			IsBuiltin:   true,
			CreatedAt:   now,
			UpdatedAt:   now,
			Version:     1,
		},
		{
			ID:          "44444444-4444-4444-8444-444444444444",
			Name:        "Low",
			Description: "Lightweight protection. Real-time protection on, cloud protection on, essential ASR rules in audit mode, ransomware protection off, firewall managed, USB read-only.",
			IsBuiltin:   true,
			CreatedAt:   now,
			UpdatedAt:   now,
			Version:     1,
		},
		{
			ID:          "55555555-5555-4555-8555-555555555555",
			Name:        "Medium",
			Description: "Standard protection. All Low settings plus PUA blocking, network protection on, SmartScreen on, controlled folder access in audit, more ASR rules in audit, USB block.",
			IsBuiltin:   true,
			CreatedAt:   now,
			UpdatedAt:   now,
			Version:     1,
		},
	}
}

// DefaultPolicyTemplateSettings returns the JSON settings for each built-in template.
func DefaultPolicyTemplateSettings(templateID string) json.RawMessage {
	switch templateID {
	case "11111111-1111-4111-8111-111111111111": // Ruru Recommended
		return json.RawMessage(`{
  "defender": {
    "managed": true,
    "real_time_protection": true,
    "behavior_monitoring": true,
    "pua_blocking": true,
    "network_protection": true,
    "cloud_block_level": "high",
    "exclusions": [],
    "scheduled_scan": {"type": "quick", "frequency": "daily", "time": "02:00"},
    "signature_update_interval_hours": 4,
    "controlled_folder_access": "audit"
  },
  "firewall": {
    "managed": true,
    "domain_enabled": true,
    "private_enabled": true,
    "public_enabled": true
  },
  "asr": {
    "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "block",
    "56a863a9-875e-4185-98a7-b882c64b5ce5": "block",
    "e6db77e5-3df2-4cf1-b95a-636979351e5b": "block",
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": "audit",
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a": "audit"
  },
  "exclusions": {
    "paths": [],
    "extensions": [],
    "processes": []
  },
  "agent": {
    "tray_visible": true,
    "scan_permissions": "admin_only",
    "update_channel": "stable"
  },
  "usb": {
    "managed": true,
    "mode": "read_only"
  }
}`)
	case "22222222-2222-4222-8222-222222222222": // Ruru Strict
		return json.RawMessage(`{
  "defender": {
    "managed": true,
    "real_time_protection": true,
    "behavior_monitoring": true,
    "pua_blocking": true,
    "network_protection": true,
    "cloud_block_level": "zero_tolerance",
    "exclusions": [],
    "scheduled_scan": {"type": "quick", "frequency": "daily", "time": "02:00"},
    "signature_update_interval_hours": 2,
    "controlled_folder_access": "block"
  },
  "firewall": {
    "managed": true,
    "domain_enabled": true,
    "private_enabled": true,
    "public_enabled": true
  },
  "asr": {
    "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "block",
    "56a863a9-875e-4185-98a7-b882c64b5ce5": "block",
    "e6db77e5-3df2-4cf1-b95a-636979351e5b": "block",
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": "block",
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a": "block"
  },
  "exclusions": {
    "paths": [],
    "extensions": [],
    "processes": []
  },
  "agent": {
    "tray_visible": true,
    "scan_permissions": "admin_only",
    "update_channel": "stable"
  },
  "usb": {
    "managed": true,
    "mode": "block"
  }
}`)
	case "33333333-3333-4333-8333-333333333333": // Monitor only
		return json.RawMessage(`{
  "defender": {
    "managed": false,
    "real_time_protection": true,
    "behavior_monitoring": true,
    "pua_blocking": false,
    "network_protection": false,
    "cloud_block_level": "default",
    "exclusions": [],
    "scheduled_scan": null,
    "signature_update_interval_hours": 0,
    "controlled_folder_access": "off"
  },
  "firewall": {
    "managed": false,
    "domain_enabled": true,
    "private_enabled": true,
    "public_enabled": true
  },
  "asr": {
    "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "off",
    "56a863a9-875e-4185-98a7-b882c64b5ce5": "off",
    "e6db77e5-3df2-4cf1-b95a-636979351e5b": "off",
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": "off",
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a": "off"
  },
  "exclusions": {
    "paths": [],
    "extensions": [],
    "processes": []
  },
  "agent": {
    "tray_visible": true,
    "scan_permissions": "admin_only",
    "update_channel": "stable"
  },
  "usb": {
    "managed": false,
    "mode": "allow"
  }
}`)
	case "44444444-4444-4444-8444-444444444444": // Low
		return json.RawMessage(`{
  "defender": {
    "managed": true,
    "real_time_protection": true,
    "behavior_monitoring": true,
    "pua_blocking": false,
    "network_protection": false,
    "cloud_block_level": "default",
    "exclusions": [],
    "scheduled_scan": {"type": "quick", "frequency": "weekly", "time": "02:00"},
    "signature_update_interval_hours": 8,
    "controlled_folder_access": "off"
  },
  "firewall": {
    "managed": true,
    "domain_enabled": true,
    "private_enabled": true,
    "public_enabled": true
  },
  "asr": {
    "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "audit",
    "56a863a9-875e-4185-98a7-b882c64b5ce5": "audit",
    "e6db77e5-3df2-4cf1-b95a-636979351e5b": "audit",
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": "off",
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a": "off"
  },
  "exclusions": {
    "paths": [],
    "extensions": [],
    "processes": []
  },
  "agent": {
    "tray_visible": true,
    "scan_permissions": "admin_only",
    "update_channel": "stable"
  },
  "usb": {
    "managed": true,
    "mode": "read_only"
  }
}`)
	case "55555555-5555-4555-8555-555555555555": // Medium
		return json.RawMessage(`{
  "defender": {
    "managed": true,
    "real_time_protection": true,
    "behavior_monitoring": true,
    "pua_blocking": true,
    "network_protection": true,
    "cloud_block_level": "high",
    "exclusions": [],
    "scheduled_scan": {"type": "quick", "frequency": "daily", "time": "02:00"},
    "signature_update_interval_hours": 4,
    "controlled_folder_access": "audit"
  },
  "firewall": {
    "managed": true,
    "domain_enabled": true,
    "private_enabled": true,
    "public_enabled": true
  },
  "asr": {
    "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "block",
    "56a863a9-875e-4185-98a7-b882c64b5ce5": "block",
    "e6db77e5-3df2-4cf1-b95a-636979351e5b": "audit",
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": "audit",
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a": "off"
  },
  "exclusions": {
    "paths": [],
    "extensions": [],
    "processes": []
  },
  "agent": {
    "tray_visible": true,
    "scan_permissions": "admin_only",
    "update_channel": "stable"
  },
  "usb": {
    "managed": true,
    "mode": "block"
  }
}`)
	default:
		return json.RawMessage(`{}`)
	}
}

// BuiltinSMTPPresets returns the supported one-click provider presets.
func BuiltinSMTPPresets() []SMTPPreset {
	return []SMTPPreset{
		{
			ID:      "microsoft365",
			Name:    "Microsoft 365",
			Host:    "smtp.office365.com",
			Port:    587,
			TLSMode: "starttls",
			Notes:   "Uses smtp.office365.com on port 587 with STARTTLS. Enable Authenticated SMTP on the sending mailbox or use an app password.",
		},
		{
			ID:      "google_workspace",
			Name:    "Google Workspace",
			Host:    "smtp.gmail.com",
			Port:    587,
			TLSMode: "starttls",
			Notes:   "Uses smtp.gmail.com on port 587 with STARTTLS and a Google Workspace app password.",
		},
		{
			ID:      "gmail_app_password",
			Name:    "Gmail with an app password",
			Host:    "smtp.gmail.com",
			Port:    587,
			TLSMode: "starttls",
			Notes:   "Uses smtp.gmail.com on port 587 with STARTTLS. Turn on 2 step verification in your Google account and create an app password.",
		},
		{
			ID:      "generic",
			Name:    "Other",
			Host:    "",
			Port:    587,
			TLSMode: "starttls",
			Notes:   "Supports STARTTLS on port 587 or implicit TLS on port 465. Unencrypted connections are never allowed.",
		},
	}
}

// UpdateApprovalRecord represents a Windows Update approval or decline decision per Client per KB.
type UpdateApprovalRecord struct {
	ID        string    `json:"id"`
	ClientID  string    `json:"client_id"`
	KB        string    `json:"kb"`
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	Decision  string    `json:"decision"` // pending, approved, declined
	DecidedBy string    `json:"decided_by,omitempty"`
	DecidedAt time.Time `json:"decided_at"`
}

// UpdateRingRecord represents a ring for staged Windows Update rollout.
type UpdateRingRecord struct {
	ID          string    `json:"id"`
	ClientID    string    `json:"client_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	OrderIndex  int       `json:"order_index"`
	SiteID      string    `json:"site_id,omitempty"`
	Tags        []string  `json:"tags"`
	DeviceIDs   []string  `json:"device_ids"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// MaintenanceWindowRecord represents a maintenance window for Windows Update installation.
type MaintenanceWindowRecord struct {
	ID                      string    `json:"id"`
	ClientID                string    `json:"client_id"`
	Name                    string    `json:"name"`
	Description             string    `json:"description"`
	ScheduleType            string    `json:"schedule_type"`    // weekly, cron
	WeeklyDays              []int     `json:"weekly_days"`      // 0=Sun .. 6=Sat
	WindowStartUTC          string    `json:"window_start_utc"` // HH:MM
	WindowEndUTC            string    `json:"window_end_utc"`   // HH:MM
	CronExpression          string    `json:"cron_expression,omitempty"`
	RebootPolicy            string    `json:"reboot_policy"` // never, if_required, always
	RebootNoticeMinutes     int       `json:"reboot_notice_minutes"`
	RebootForceAfterMinutes int       `json:"reboot_force_after_minutes"`
	DeadlineDays            int       `json:"deadline_days"`
	RingID                  string    `json:"ring_id,omitempty"`
	Enabled                 bool      `json:"enabled"`
	CreatedAt               time.Time `json:"created_at"`
	UpdatedAt               time.Time `json:"updated_at"`
}

// DeviceUpdateStatusRecord represents the status of a Windows Update on a specific device.
type DeviceUpdateStatusRecord struct {
	ID                string     `json:"id"`
	ClientID          string     `json:"client_id"`
	DeviceID          string     `json:"device_id"`
	KB                string     `json:"kb"`
	Title             string     `json:"title"`
	Severity          string     `json:"severity"`
	Status            string     `json:"status"` // pending_approval, approved, declined, scheduled, downloading, installing, installed, failed, reboot_pending, rebooting
	RingID            string     `json:"ring_id,omitempty"`
	WindowID          string     `json:"window_id,omitempty"`
	ScheduledAt       *time.Time `json:"scheduled_at,omitempty"`
	StartedAt         *time.Time `json:"started_at,omitempty"`
	CompletedAt       *time.Time `json:"completed_at,omitempty"`
	RebootRequestedAt *time.Time `json:"reboot_requested_at,omitempty"`
	RebootCompletedAt *time.Time `json:"reboot_completed_at,omitempty"`
	ErrorDetail       string     `json:"error_detail,omitempty"`
	ResultDetail      string     `json:"result_detail,omitempty"`
	LastReportedAt    time.Time  `json:"last_reported_at"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// DeviceUpdateStatusFilter for querying device update status.
type DeviceUpdateStatusFilter struct {
	DeviceID string
	KB       string
	Status   string
	RingID   string
	Limit    int
	Offset   int
}

// DeviceRingAssignmentRecord tracks which ring a device belongs to.
type DeviceRingAssignmentRecord struct {
	DeviceID   string    `json:"device_id"`
	ClientID   string    `json:"client_id"`
	RingID     string    `json:"ring_id,omitempty"`
	AssignedAt time.Time `json:"assigned_at"`
	AssignedBy string    `json:"assigned_by,omitempty"`
}

// SoftwareCatalogueEntry represents a vetted winget package in the catalogue.
type SoftwareCatalogueEntry struct {
	ID              string    `json:"id"`
	TenantID        string    `json:"tenant_id"`
	PackageID       string    `json:"package_id"`
	Source          string    `json:"source"` // "winget" or "msstore"
	Version         string    `json:"version"`
	InstallerSHA256 string    `json:"installer_sha256"` // SHA-256 of the installer
	DisplayName     string    `json:"display_name"`
	Publisher       string    `json:"publisher"`
	Description     string    `json:"description"`
	IsEnabled       bool      `json:"is_enabled"`
	CreatedBy       string    `json:"created_by,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// ClientSoftwareCatalogueEntry links a Client to allowed catalogue entries.
type ClientSoftwareCatalogueEntry struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"`
	ClientID    string    `json:"client_id"`
	CatalogueID string    `json:"catalogue_id"`
	AllowedBy   string    `json:"allowed_by,omitempty"`
	AllowedAt   time.Time `json:"allowed_at"`
}

// SoftwareCommandResult holds detailed results for software install/uninstall commands.
type SoftwareCommandResult struct {
	CommandID   string    `json:"command_id"`
	TenantID    string    `json:"tenant_id"`
	DeviceID    string    `json:"device_id"`
	PackageID   string    `json:"package_id"`
	Source      string    `json:"source"` // "winget", "msstore", or "installed"
	Version     string    `json:"version"`
	Operation   string    `json:"operation"` // "install" or "uninstall"
	ExitCode    int       `json:"exit_code"`
	Stdout      string    `json:"stdout,omitempty"`
	Stderr      string    `json:"stderr,omitempty"`
	StartedAt   time.Time `json:"started_at"`
	CompletedAt time.Time `json:"completed_at,omitempty"`
}

// DeviceCVEMatch represents a CVE match for a specific device and package.
type DeviceCVEMatch struct {
	ID                 string    `json:"id"`
	TenantID           string    `json:"tenant_id"`
	DeviceID           string    `json:"device_id"`
	PackageName        string    `json:"package_name"`
	PackageVersion     string    `json:"package_version"`
	PackagePublisher   string    `json:"package_publisher"`
	CVEID              string    `json:"cve_id"`
	OSVID              string    `json:"osv_id"`
	Severity           string    `json:"severity"` // Critical, High, Medium, Low, None
	CVSSScore          float64   `json:"cvss_score,omitempty"`
	CVSSVector         string    `json:"cvss_vector,omitempty"`
	Exploited          bool      `json:"exploited"`
	Summary            string    `json:"summary"`
	OSVSnapshotVersion string    `json:"osv_snapshot_version"`
	DetectedAt         time.Time `json:"detected_at"`
	LastMatchedAt      time.Time `json:"last_matched_at"`
	VersionAffected    bool      `json:"version_affected"`
}

// ClientCVESummary represents an aggregated CVE view per client.
type ClientCVESummary struct {
	ID                   string    `json:"id"`
	TenantID             string    `json:"tenant_id"`
	ClientID             string    `json:"client_id"`
	CVEID                string    `json:"cve_id"`
	OSVID                string    `json:"osv_id"`
	MaxSeverity          string    `json:"max_severity"`
	AnyExploited         bool      `json:"any_exploited"`
	AffectedDeviceCount  int       `json:"affected_device_count"`
	UpdatableDeviceCount int       `json:"updatable_device_count"`
	Summary              string    `json:"summary"`
	OSVSnapshotVersion   string    `json:"osv_snapshot_version"`
	UpdatedAt            time.Time `json:"updated_at"`
}

// CVESnapshotInfo represents OSV database snapshot metadata.
type CVESnapshotInfo struct {
	SnapshotVersion string    `json:"snapshot_version"`
	SnapshotSHA256  string    `json:"snapshot_sha256"`
	EntryCount      int       `json:"entry_count"`
	DownloadedAt    time.Time `json:"downloaded_at"`
	IsActive        bool      `json:"is_active"`
}

// CVEAffectedDevice represents a device affected by a specific CVE.
type CVEAffectedDevice struct {
	DeviceID         string `json:"device_id"`
	Hostname         string `json:"hostname"`
	PackageName      string `json:"package_name"`
	PackageVersion   string `json:"package_version"`
	PackagePublisher string `json:"package_publisher"`
	Severity         string `json:"severity"`
	Exploited        bool   `json:"exploited"`
	Updatable        bool   `json:"updatable"` // Whether the package is in the client's allowed catalogue
}

// ClientCVETotals aggregates CVE data for a client.
type ClientCVETotals struct {
	ClientID        string `json:"client_id"`
	ClientName      string `json:"client_name"`
	DevicesTotal    int    `json:"devices_total"`
	DevicesWithCVEs int    `json:"devices_with_cves"`
	TotalCVEMatches int    `json:"total_cve_matches"`
	CriticalCount   int    `json:"critical_count"`
	HighCount       int    `json:"high_count"`
	MediumCount     int    `json:"medium_count"`
	LowCount        int    `json:"low_count"`
	ExploitedCount  int    `json:"exploited_count"`
	UpdatableCount  int    `json:"updatable_count"`
}

// CVEFleetTotals aggregates CVE data across the fleet.
type CVEFleetTotals struct {
	DevicesTotal    int `json:"devices_total"`
	DevicesWithCVEs int `json:"devices_with_cves"`
	TotalCVEMatches int `json:"total_cve_matches"`
	CriticalCount   int `json:"critical_count"`
	HighCount       int `json:"high_count"`
	MediumCount     int `json:"medium_count"`
	LowCount        int `json:"low_count"`
	ExploitedCount  int `json:"exploited_count"`
	UpdatableCount  int `json:"updatable_count"`
	ClientsWithCVEs int `json:"clients_with_cves"`
}

// CVEDeviceReportItem is a flattened CVE match row for device-level reporting.
type CVEDeviceReportItem struct {
	ClientID         string  `json:"client_id"`
	ClientName       string  `json:"client_name"`
	DeviceID         string  `json:"device_id"`
	Hostname         string  `json:"hostname"`
	OSName           string  `json:"os_name"`
	OSVersion        string  `json:"os_version"`
	Online           bool    `json:"online"`
	PackageName      string  `json:"package_name"`
	PackageVersion   string  `json:"package_version"`
	PackagePublisher string  `json:"package_publisher"`
	CVEID            string  `json:"cve_id"`
	OSVID            string  `json:"osv_id"`
	Severity         string  `json:"severity"`
	CVSSScore        float64 `json:"cvss_score,omitempty"`
	Exploited        bool    `json:"exploited"`
	Summary          string  `json:"summary"`
	DetectedAt       string  `json:"detected_at"`
	Updatable        bool    `json:"updatable"`
}

// CVEClientReportItem is a flattened CVE summary row for client-level reporting.
type CVEClientReportItem struct {
	ClientID             string `json:"client_id"`
	ClientName           string `json:"client_name"`
	CVEID                string `json:"cve_id"`
	OSVID                string `json:"osv_id"`
	MaxSeverity          string `json:"max_severity"`
	AnyExploited         bool   `json:"any_exploited"`
	AffectedDeviceCount  int    `json:"affected_device_count"`
	UpdatableDeviceCount int    `json:"updatable_device_count"`
	Summary              string `json:"summary"`
}

// CVEDeviceTotals aggregates CVE data for a single device.
type CVEDeviceTotals struct {
	TotalCVEMatches int `json:"total_cve_matches"`
	CriticalCount   int `json:"critical_count"`
	HighCount       int `json:"high_count"`
	MediumCount     int `json:"medium_count"`
	LowCount        int `json:"low_count"`
	ExploitedCount  int `json:"exploited_count"`
	UpdatableCount  int `json:"updatable_count"`
}

// CVEDeviceResponse is returned by GET /api/v1/clients/{clientID}/devices/{deviceID}/cves.
type CVEDeviceResponse struct {
	DeviceID  string                `json:"device_id"`
	Hostname  string                `json:"hostname"`
	OSName    string                `json:"os_name"`
	OSVersion string                `json:"os_version"`
	Online    bool                  `json:"online"`
	Totals    CVEDeviceTotals       `json:"totals"`
	Items     []CVEDeviceReportItem `json:"items"`
	Snapshot  CVESnapshotInfo       `json:"snapshot"`
}

// CVEClientResponse is returned by GET /api/v1/clients/{clientID}/cves.
type CVEClientResponse struct {
	Scope    string                `json:"scope"` // "client" or "fleet"
	Totals   CVEClientTotals       `json:"totals"`
	Items    []CVEClientReportItem `json:"items"`
	Snapshot CVESnapshotInfo       `json:"snapshot"`
}

type CVEClientTotals struct {
	DevicesTotal    int `json:"devices_total"`
	DevicesWithCVEs int `json:"devices_with_cves"`
	TotalCVEMatches int `json:"total_cve_matches"`
	CriticalCount   int `json:"critical_count"`
	HighCount       int `json:"high_count"`
	MediumCount     int `json:"medium_count"`
	LowCount        int `json:"low_count"`
	ExploitedCount  int `json:"exploited_count"`
	UpdatableCount  int `json:"updatable_count"`
}

// CVEFleetResponse is returned by GET /api/v1/cves (fleet view).
type CVEFleetResponse struct {
	Scope    string                `json:"scope"` // "fleet"
	Totals   CVEFleetTotals        `json:"totals"`
	Items    []CVEClientReportItem `json:"items"`
	Snapshot CVESnapshotInfo       `json:"snapshot"`
}

// CVEAffectedDevicesResponse is returned by GET /api/v1/clients/{clientID}/cves/{cveID}/devices.
type CVEAffectedDevicesResponse struct {
	CVEID     string              `json:"cve_id"`
	OSVID     string              `json:"osv_id"`
	Severity  string              `json:"severity"`
	Exploited bool                `json:"exploited"`
	Summary   string              `json:"summary"`
	Devices   []CVEAffectedDevice `json:"devices"`
	Snapshot  CVESnapshotInfo     `json:"snapshot"`
}

// MSPBranding holds the white label branding for the installing MSP (IsSelf tenant).
type MSPBranding struct {
	Logo    []byte `json:"logo,omitempty"` // PNG/WebP, max 256 KB, re-encoded server side
	Name    string `json:"name"`           // Display name, max 128 chars
	Colour  string `json:"colour"`         // Hex colour #RRGGBB
	HasLogo bool   `json:"has_logo"`       // Whether a logo is set
}

// ClientBranding holds the white label branding for a Client (used in reports).
type ClientBranding struct {
	Logo    []byte `json:"logo,omitempty"` // PNG/WebP, max 256 KB, re-encoded server side
	HasLogo bool   `json:"has_logo"`       // Whether a logo is set
}

// ConsentRecord tracks when a family owner accepts terms/privacy policy versions.
type ConsentRecord struct {
	ID         string    `json:"id"`
	TenantID   string    `json:"tenant_id"`
	AdminID    string    `json:"admin_id,omitempty"`
	Version    string    `json:"version"` // e.g. "privacy-2026-12-01", "terms-2026-12-01"
	Kind       string    `json:"kind"`    // "privacy", "terms", "marketing", "dpa"
	AcceptedAt time.Time `json:"accepted_at"`
	IPAddress  string    `json:"ip_address,omitempty"`
	UserAgent  string    `json:"user_agent,omitempty"`
}

// KidsProfile represents per-Windows-user web filtering rules for Home edition.
// Kept as KidsProfile internally (table, Go struct, API routes) to avoid a
// migration; user-facing text says "Web filtering profiles".
type KidsProfile struct {
	ID              string    `json:"id"`
	TenantID        string    `json:"tenant_id"`
	DeviceID        string    `json:"device_id"`
	WindowsUser     string    `json:"windows_user"`
	DisplayName     string    `json:"display_name"`
	BirthYear       *int      `json:"birth_year,omitempty"`
	WebPolicyMode   string    `json:"web_policy_mode"`  // "off", "audit", "block"
	BlockCategories []string  `json:"block_categories"` // "adult", "gambling", "social_media", etc.
	AllowList       []string  `json:"allow_list"`
	BlockList       []string  `json:"block_list"`
	SafeSearch      bool      `json:"safe_search"`
	YouTubeRestrict bool      `json:"youtube_restrict"`
	CreatedBy       string    `json:"created_by,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// DataExportRequest tracks export-all-data requests by family owner.
type DataExportRequest struct {
	ID                string     `json:"id"`
	TenantID          string     `json:"tenant_id"`
	RequestedBy       string     `json:"requested_by"`
	Status            string     `json:"status"`                   // "pending", "ready", "downloaded", "expired", "failed"
	DownloadToken     string     `json:"download_token,omitempty"` // only returned on creation
	DownloadTokenHash []byte     `json:"-"`                        // SHA-256 of download_token
	ExpiresAt         time.Time  `json:"expires_at"`
	CreatedAt         time.Time  `json:"created_at"`
	CompletedAt       *time.Time `json:"completed_at,omitempty"`
	FileSizeBytes     *int64     `json:"file_size_bytes,omitempty"`
}

// AccountDeletionRequest tracks delete-account requests with 30-day grace period.
type AccountDeletionRequest struct {
	ID                    string     `json:"id"`
	TenantID              string     `json:"tenant_id"`
	RequestedBy           string     `json:"requested_by"`
	Status                string     `json:"status"`                       // "pending", "confirmed", "processing", "completed", "cancelled"
	ConfirmationToken     string     `json:"confirmation_token,omitempty"` // only returned on creation
	ConfirmationTokenHash []byte     `json:"-"`                            // SHA-256 of confirmation_token
	ScheduledErasureAt    time.Time  `json:"scheduled_erasure_at"`         // 30 days from confirmation
	CancelledAt           *time.Time `json:"cancelled_at,omitempty"`
	CompletedAt           *time.Time `json:"completed_at,omitempty"`
	CreatedAt             time.Time  `json:"created_at"`
}

// RetentionJobRun records when scheduled retention jobs run.
type RetentionJobRun struct {
	ID           string     `json:"id"`
	JobName      string     `json:"job_name"` // "web_blocks_30d", "deleted_accounts_30d", "deleted_accounts_backups_90d"
	StartedAt    time.Time  `json:"started_at"`
	CompletedAt  *time.Time `json:"completed_at,omitempty"`
	RowsAffected int64      `json:"rows_affected"`
	Status       string     `json:"status"` // "running", "completed", "failed"
	ErrorMessage string     `json:"error_message,omitempty"`
}

// TenantPrivacySettings holds privacy preferences for a Home edition tenant.
type TenantPrivacySettings struct {
	DataCollection    json.RawMessage `json:"data_collection"`    // what categories are collected
	DataSharing       json.RawMessage `json:"data_sharing"`       // third party sharing preferences
	RetentionOverride json.RawMessage `json:"retention_override"` // custom retention (admin only)
	LastReviewedAt    *time.Time      `json:"last_reviewed_at,omitempty"`
}

// FeatureFlags holds the installation-level feature flags for Preview and Beta features.
type FeatureFlags struct {
	Vault              bool      `json:"vault"`
	RansomwareRestore  bool      `json:"ransomware_restore"`
	SoftwareInstall    bool      `json:"software_install"`
	ApplicationControl bool      `json:"application_control"`
	MacAgentEnrollment bool      `json:"mac_agent_enrollment"`
	HomeSignup         bool      `json:"home_signup"`
	UpdatedAt          time.Time `json:"updated_at"`
	UpdatedBy          string    `json:"updated_by,omitempty"`
}

// FeatureFlagKey identifies a single feature flag.
type FeatureFlagKey string

const (
	FeatureFlagVault              FeatureFlagKey = "vault"
	FeatureFlagRansomwareRestore  FeatureFlagKey = "ransomware_restore"
	FeatureFlagSoftwareInstall    FeatureFlagKey = "software_install"
	FeatureFlagApplicationControl FeatureFlagKey = "application_control"
	FeatureFlagMacAgentEnrollment FeatureFlagKey = "mac_agent_enrollment"
	FeatureFlagHomeSignup         FeatureFlagKey = "home_signup"
)

// FeatureFlagInfo holds metadata about a feature flag for the console.
type FeatureFlagInfo struct {
	Key         FeatureFlagKey `json:"key"`
	Label       string         `json:"label"`
	Description string         `json:"description"`
	Status      string         `json:"status"` // "Preview" or "Beta"
	Warning     string         `json:"warning"`
	Enabled     bool           `json:"enabled"`
}

// FeatureFlagMetadata returns the static metadata for all feature flags.
func FeatureFlagMetadata() []FeatureFlagInfo {
	return []FeatureFlagInfo{
		{
			Key:         FeatureFlagVault,
			Label:       "Password Vault",
			Description: "End-to-end encrypted password manager with browser extension sync.",
			Status:      "Preview",
			Warning:     "Preview feature: the vault API and extension sync protocol may change. Data migration between versions is not guaranteed.",
			Enabled:     false,
		},
		{
			Key:         FeatureFlagRansomwareRestore,
			Label:       "Ransomware Restore",
			Description: "Automatic file restoration from shadow copies after ransomware detection.",
			Status:      "Preview",
			Warning:     "Preview feature: restore accuracy depends on shadow copy availability and may not recover all files. Test in a non-production environment first.",
			Enabled:     false,
		},
		{
			Key:         FeatureFlagSoftwareInstall,
			Label:       "Software Install",
			Description: "Install vetted winget packages on managed devices via signed commands.",
			Status:      "Preview",
			Warning:     "Preview feature: software installation runs code on devices. Verify packages in the catalogue before deploying to production.",
			Enabled:     false,
		},
		{
			Key:         FeatureFlagApplicationControl,
			Label:       "Application Control",
			Description: "WDAC supplemental policies to allow or block applications by publisher, path, or hash.",
			Status:      "Preview",
			Warning:     "Preview feature: application control can prevent legitimate software from running. Start in audit mode and verify before enforcing.",
			Enabled:     false,
		},
		{
			Key:         FeatureFlagMacAgentEnrollment,
			Label:       "macOS Agent Enrollment",
			Description: "Enroll and manage macOS endpoints with the Ruru agent.",
			Status:      "Beta",
			Warning:     "Beta feature: macOS agent has limited module support compared to Windows. Parity with Windows agent is not guaranteed in this release.",
			Enabled:     false,
		},
	}
}

// EmailConnectorType is the kind of mail platform a connector reads posture from.
type EmailConnectorType string

const (
	EmailConnectorM365   EmailConnectorType = "microsoft365"
	EmailConnectorCPanel EmailConnectorType = "cpanel"
)

// EmailConnector represents a read-only mail security connector for a Client tenant.
// Secrets are sealed at rest and never returned by any API.
type EmailConnector struct {
	ID            string             `json:"id"`
	TenantID      string             `json:"tenant_id"`
	ConnectorType EmailConnectorType `json:"connector_type"`
	Name          string             `json:"name"`
	AppID         string             `json:"app_id,omitempty"`
	// M365: Entra app (client) ID, not a secret.
	// cPanel: cPanel/WHM username or domain, not a secret.
	Config         map[string]any `json:"config,omitempty"`
	Enabled        bool           `json:"enabled"`
	LastTestedAt   *time.Time     `json:"last_tested_at,omitempty"`
	LastTestResult string         `json:"last_test_result,omitempty"`
	CreatedBy      string         `json:"created_by,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
	HasSecret      bool           `json:"has_secret"`
	SecretLast4    string         `json:"secret_last4,omitempty"`

	// Secret is the plaintext client secret (M365) or API token (cPanel) for create/update.
	// Write-only: accepted on write, sealed internally by PgStore, never returned.
	Secret string `json:"-"`

	// Internal fields for database storage (not exposed in API).
	SecretEncrypted []byte `json:"-"`
	SecretHMAC      []byte `json:"-"`
}
