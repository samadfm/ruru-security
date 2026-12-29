// SPDX-License-Identifier: AGPL-3.0-only
// Package res defines the Ruru Event Schema (RES) v0.1 data structures,
// field length limits, UTF-8 byte truncation, PowerShell encoded command
// decoding, deterministic process GUIDs, and secret redaction per schema/res.md.
package res

// Version is the current RES schema version implemented by this package.
const Version = "0.1"

// TagTruncated is added to Event.Tags whenever any field or list is truncated.
const TagTruncated = "truncated"

// TagRedacted is added to Event.Tags whenever a secret is redacted from an event.
const TagRedacted = "redacted"

// Field length limits (in UTF-8 bytes) and slice caps defined by schema/res.md v0.1 rev 2.
const (
	MaxRESVersionLen       = 8
	MaxEventIDLen          = 36
	MaxTimeLen             = 35
	MaxActionLen           = 32
	MaxTagsCount           = 16
	MaxTagLen              = 32
	MaxTenantIDLen         = 36
	MaxGroupIDLen          = 36
	MaxHostIDLen           = 36
	MaxHostNameLen         = 255
	MaxOSBuildLen          = 32
	MaxUserSIDLen          = 184
	MaxUserNameLen         = 256
	MaxUserDomainLen       = 256
	MaxCollectorLen        = 32
	MaxProviderLen         = 128
	MaxRawIDLen            = 32
	MaxGUIDLen             = 36
	MaxPathLen             = 1024
	MaxProcessNameLen      = 260
	MaxCommandLineLen      = 8192
	MaxCommandDecodedLen   = 8192
	MaxSHA256Len           = 64
	MaxSignerSubjectLen    = 256
	MaxFileExtensionLen    = 32
	MaxOriginURLLen        = 2048
	MaxIPLen               = 45
	MaxDNSQueryLen         = 253
	MaxDNSTypeLen          = 8
	MaxDNSAnswersCount     = 16
	MaxDNSAnswerLen        = 256
	MaxLogonIDLen          = 32
	MaxWorkstationLen      = 256
	MaxFailureReasonLen    = 128
	MaxGroupLen            = 256
	MaxPersistNameLen      = 256
	MaxPersistTargetLen    = 8192
	MaxThreatNameLen       = 256
	MaxThreatIDLen         = 32
	MaxActionTakenLen      = 64
	MaxDefenderSettingLen  = 128
	MaxDefenderValueLen    = 256
	MaxPostureCheckIDLen   = 32
	MaxPostureValueLen     = 256
	MaxRuruComponentLen    = 32
	MaxRuruDetailLen       = 1024
	MaxRuruCommandLen      = 64
	MaxAlertIDLen          = 36
	MaxRuleIDLen           = 32
	MaxAlertTitleLen       = 128
	MaxAlertExplanationLen = 2048
	MaxAttackTechniques    = 8
	MaxAttackTechniqueLen  = 32
	MaxAlertEvidence       = 64
	MaxSuggestedActions    = 8
	MaxSuggestedActionLen  = 64

	// MaxRawRedactInput caps raw string length before decoding and redaction
	// per schema/res.md section 6 step 1 (64 KiB).
	MaxRawRedactInput = 65536
)

// Category identifies the top level RES event category.
type Category string

// Supported RES v0.1 event categories.
const (
	CategoryProcess     Category = "process"
	CategoryFile        Category = "file"
	CategoryNetwork     Category = "network"
	CategoryDNS         Category = "dns"
	CategoryLogon       Category = "logon"
	CategoryPersistence Category = "persistence"
	CategoryDefender    Category = "defender"
	CategoryPosture     Category = "posture"
	CategoryRuru        Category = "ruru"
)

// Valid reports whether c is a recognised RES v0.1 category.
func (c Category) Valid() bool {
	switch c {
	case CategoryProcess, CategoryFile, CategoryNetwork, CategoryDNS,
		CategoryLogon, CategoryPersistence, CategoryDefender,
		CategoryPosture, CategoryRuru:
		return true
	default:
		return false
	}
}

// Outcome represents the result of an event action.
type Outcome string

// Supported Outcome values.
const (
	OutcomeSuccess Outcome = "success"
	OutcomeFailure Outcome = "failure"
	OutcomeUnknown Outcome = "unknown"
)

// Valid reports whether o is empty or a recognised Outcome value.
func (o Outcome) Valid() bool {
	switch o {
	case "", OutcomeSuccess, OutcomeFailure, OutcomeUnknown:
		return true
	default:
		return false
	}
}

// Integrity represents a Windows process integrity level.
type Integrity string

// Supported Integrity values.
const (
	IntegrityUntrusted Integrity = "untrusted"
	IntegrityLow       Integrity = "low"
	IntegrityMedium    Integrity = "medium"
	IntegrityHigh      Integrity = "high"
	IntegritySystem    Integrity = "system"
)

// SignerStatus represents the Authenticode verification state of a binary.
type SignerStatus string

// Supported SignerStatus values.
const (
	SignerValid    SignerStatus = "valid"
	SignerInvalid  SignerStatus = "invalid"
	SignerUnsigned SignerStatus = "unsigned"
	SignerUnknown  SignerStatus = "unknown"
)

// NetDirection represents network connection direction.
type NetDirection string

// Supported NetDirection values.
const (
	NetOutbound NetDirection = "outbound"
	NetInbound  NetDirection = "inbound"
)

// NetProtocol represents a transport layer protocol.
type NetProtocol string

// Supported NetProtocol values.
const (
	ProtocolTCP NetProtocol = "tcp"
	ProtocolUDP NetProtocol = "udp"
)

// LogonType represents a Windows logon classification.
type LogonType string

// Supported LogonType values.
const (
	LogonInteractive       LogonType = "interactive"
	LogonNetwork           LogonType = "network"
	LogonBatch             LogonType = "batch"
	LogonService           LogonType = "service"
	LogonUnlock            LogonType = "unlock"
	LogonRemoteInteractive LogonType = "remote_interactive"
	LogonCached            LogonType = "cached"
	LogonOther             LogonType = "other"
)

// PersistMechanism identifies the Windows persistence mechanism observed.
type PersistMechanism string

// Supported PersistMechanism values.
const (
	PersistRunKey          PersistMechanism = "run_key"
	PersistService         PersistMechanism = "service"
	PersistScheduledTask   PersistMechanism = "scheduled_task"
	PersistStartupFolder   PersistMechanism = "startup_folder"
	PersistWMISubscription PersistMechanism = "wmi_subscription"
	PersistWinlogon        PersistMechanism = "winlogon"
	PersistOther           PersistMechanism = "other"
)

// DefenderSeverity represents Microsoft Defender threat severity levels.
type DefenderSeverity string

// Supported DefenderSeverity values.
const (
	DefenderLow      DefenderSeverity = "low"
	DefenderModerate DefenderSeverity = "moderate"
	DefenderHigh     DefenderSeverity = "high"
	DefenderSevere   DefenderSeverity = "severe"
	DefenderUnknown  DefenderSeverity = "unknown"
)

// PostureState represents the outcome of a posture hardening check.
type PostureState string

// Supported PostureState values.
const (
	PosturePass          PostureState = "pass"
	PostureFail          PostureState = "fail"
	PostureUnknown       PostureState = "unknown"
	PostureNotApplicable PostureState = "not_applicable"
)

// AlertSeverity represents the severity level of an alert raised by ruru-mind.
type AlertSeverity string

// Supported AlertSeverity values.
const (
	SeverityInfo     AlertSeverity = "info"
	SeverityLow      AlertSeverity = "low"
	SeverityMedium   AlertSeverity = "medium"
	SeverityHigh     AlertSeverity = "high"
	SeverityCritical AlertSeverity = "critical"
)

// AlertStatus represents the triage lifecycle state of an alert.
type AlertStatus string

// Supported AlertStatus values.
const (
	AlertStatusNew           AlertStatus = "new"
	AlertStatusAcknowledged  AlertStatus = "acknowledged"
	AlertStatusResolved      AlertStatus = "resolved"
	AlertStatusFalsePositive AlertStatus = "false_positive"
)

// Event is the common RES v0.1 envelope carrying normalised telemetry.
type Event struct {
	RESVersion string   `json:"res_version"`
	EventID    string   `json:"event_id"`
	Time       string   `json:"time"`
	IngestTime string   `json:"ingest_time"`
	Category   Category `json:"category"`
	Action     string   `json:"action"`
	Outcome    Outcome  `json:"outcome,omitempty"`
	Host       Host     `json:"host"`
	User       *User    `json:"user,omitempty"`
	Process    *Process `json:"process,omitempty"`
	Source     Source   `json:"source"`
	Tags       []string `json:"tags,omitempty"`

	// Reserved optional Hub fields per ADR-014. Collectors never populate them.
	TenantID string `json:"tenant_id,omitempty"`
	GroupID  string `json:"group_id,omitempty"`

	// Category specific payloads. Unused fields are nil and omitted in JSON.
	ExitCode *int             `json:"exit_code,omitempty"`
	File     *FileInfo        `json:"file,omitempty"`
	Net      *NetworkInfo     `json:"net,omitempty"`
	DNS      *DNSInfo         `json:"dns,omitempty"`
	Logon    *LogonInfo       `json:"logon,omitempty"`
	Persist  *PersistenceInfo `json:"persist,omitempty"`
	Defender *DefenderInfo    `json:"defender,omitempty"`
	Posture  *PostureInfo     `json:"posture,omitempty"`
	Ruru     *RuruInfo        `json:"ruru,omitempty"`
}

// Host identifies the endpoint where an event originated.
type Host struct {
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`
	OSBuild string `json:"os_build,omitempty"`
}

// User identifies a Windows security principal.
type User struct {
	SID     string `json:"sid,omitempty"`
	Name    string `json:"name,omitempty"`
	Domain  string `json:"domain,omitempty"`
	IsAdmin bool   `json:"is_admin,omitempty"`
}

// Source records which Ruru collector and OS provider produced the event.
type Source struct {
	Collector string `json:"collector"`
	Provider  string `json:"provider,omitempty"`
	RawID     string `json:"raw_id,omitempty"`
}

// Signer describes the code signature status of a process image.
type Signer struct {
	Status  SignerStatus `json:"status"`
	Subject string       `json:"subject,omitempty"`
}

// ParentProcess captures identifying fields of a process parent.
type ParentProcess struct {
	GUID  string `json:"guid,omitempty"`
	PID   int    `json:"pid,omitempty"`
	Image string `json:"image,omitempty"`
	Name  string `json:"name,omitempty"`
}

// Process describes the subject or acting Windows process.
type Process struct {
	GUID           string         `json:"guid,omitempty"`
	PID            int            `json:"pid,omitempty"`
	StartTime      string         `json:"start_time,omitempty"`
	Image          string         `json:"image,omitempty"`
	ImageNorm      string         `json:"image_norm,omitempty"`
	Name           string         `json:"name,omitempty"`
	CommandLine    string         `json:"command_line,omitempty"`
	CommandDecoded string         `json:"command_decoded,omitempty"`
	Integrity      Integrity      `json:"integrity,omitempty"`
	Elevated       bool           `json:"elevated,omitempty"`
	SessionID      int            `json:"session_id,omitempty"`
	SHA256         string         `json:"sha256,omitempty"`
	Signer         *Signer        `json:"signer,omitempty"`
	Parent         *ParentProcess `json:"parent,omitempty"`
	User           *User          `json:"user,omitempty"`
}

// FileInfo holds fields for category "file" events.
type FileInfo struct {
	Path      string `json:"path,omitempty"`
	PathNorm  string `json:"path_norm,omitempty"`
	OldPath   string `json:"old_path,omitempty"`
	Size      *int64 `json:"size,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	Extension string `json:"extension,omitempty"`
	ZoneID    *int   `json:"zone_id,omitempty"`
	OriginURL string `json:"origin_url,omitempty"`
}

// NetworkInfo holds fields for category "network" events.
type NetworkInfo struct {
	Direction       NetDirection `json:"direction,omitempty"`
	Protocol        NetProtocol  `json:"protocol,omitempty"`
	LocalIP         string       `json:"local_ip,omitempty"`
	LocalPort       int          `json:"local_port,omitempty"`
	RemoteIP        string       `json:"remote_ip,omitempty"`
	RemotePort      int          `json:"remote_port,omitempty"`
	RemoteIsPrivate bool         `json:"remote_is_private,omitempty"`
}

// DNSInfo holds fields for category "dns" events.
type DNSInfo struct {
	Query   string   `json:"query,omitempty"`
	Type    string   `json:"type,omitempty"`
	Status  *int     `json:"status,omitempty"`
	Answers []string `json:"answers,omitempty"`
}

// LogonInfo holds fields for category "logon" events.
type LogonInfo struct {
	Type          LogonType `json:"type,omitempty"`
	ID            string    `json:"id,omitempty"`
	SourceIP      string    `json:"source_ip,omitempty"`
	Workstation   string    `json:"workstation,omitempty"`
	FailureReason string    `json:"failure_reason,omitempty"`
	TargetUser    *User     `json:"target_user,omitempty"`
	Group         string    `json:"group,omitempty"`
}

// PersistenceInfo holds fields for category "persistence" events.
type PersistenceInfo struct {
	Mechanism PersistMechanism `json:"mechanism,omitempty"`
	Location  string           `json:"location,omitempty"`
	Name      string           `json:"name,omitempty"`
	Target    string           `json:"target,omitempty"`
	OldTarget string           `json:"old_target,omitempty"`
}

// DefenderInfo holds fields for category "defender" events.
type DefenderInfo struct {
	ThreatName      string           `json:"threat_name,omitempty"`
	ThreatID        string           `json:"threat_id,omitempty"`
	Severity        DefenderSeverity `json:"severity,omitempty"`
	Path            string           `json:"path,omitempty"`
	ActionTaken     string           `json:"action_taken,omitempty"`
	Setting         string           `json:"setting,omitempty"`
	OldValue        string           `json:"old_value,omitempty"`
	NewValue        string           `json:"new_value,omitempty"`
	TamperProtected *bool            `json:"tamper_protected,omitempty"`
}

// PostureInfo holds fields for category "posture" events.
type PostureInfo struct {
	CheckID       string       `json:"check_id,omitempty"`
	State         PostureState `json:"state,omitempty"`
	PreviousState PostureState `json:"previous_state,omitempty"`
	Expected      string       `json:"expected,omitempty"`
	Actual        string       `json:"actual,omitempty"`
	Weight        int          `json:"weight,omitempty"`
}

// RuruInfo holds fields for category "ruru" self monitoring and audit events.
type RuruInfo struct {
	Component   string `json:"component,omitempty"`
	Detail      string `json:"detail,omitempty"`
	Command     string `json:"command,omitempty"`
	ClientPID   int    `json:"client_pid,omitempty"`
	ClientImage string `json:"client_image,omitempty"`
}

// Alert is produced by ruru-mind and references one or more RES events.
type Alert struct {
	AlertID          string        `json:"alert_id"`
	Time             string        `json:"time"`
	RuleID           string        `json:"rule_id"`
	RuleVersion      int           `json:"rule_version"`
	Severity         AlertSeverity `json:"severity"`
	Title            string        `json:"title"`
	Explanation      string        `json:"explanation"`
	AttackTechniques []string      `json:"attack_techniques,omitempty"`
	Evidence         []string      `json:"evidence,omitempty"`
	Status           AlertStatus   `json:"status"`
	SuggestedActions []string      `json:"suggested_actions,omitempty"`
}
