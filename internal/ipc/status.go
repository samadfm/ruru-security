// SPDX-License-Identifier: AGPL-3.0-only
package ipc

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultUserPipePath is the Windows Tier 0 read-only user pipe from docs/IPC.md.
	DefaultUserPipePath = `\\.\pipe\ruru-user`

	// DefaultUserPipeSDDL grants SYSTEM full control and Authenticated Users strictly
	// FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES (0x0012018b),
	// deliberately excluding FILE_CREATE_PIPE_INSTANCE (0x4), GENERIC_WRITE, and WRITE_DAC.
	DefaultUserPipeSDDL = "D:P(A;;GA;;;SY)(A;;0x0012018b;;;AU)"

	// MaxPipeInstances bounds simultaneous connections to the user pipe (docs/IPC.md section 1).
	MaxPipeInstances = 8

	// DefaultPipeTimeout bounds per-connection read/write operations on the Tier 0 pipe.
	DefaultPipeTimeout = 2 * time.Second

	// MaxTier0RequestBytes caps incoming Tier 0 pipe messages (smaller than the 1 MiB ceiling).
	MaxTier0RequestBytes = 64 << 10
)

// ProtectionState summarises endpoint health for the Windows tray icon colour.
type ProtectionState string

const (
	StateProtected    ProtectionState = "protected"
	StateScanning     ProtectionState = "scanning"
	StateActionNeeded ProtectionState = "action_needed"
	StateAttention    ProtectionState = "attention"
	StateAtRisk       ProtectionState = "at_risk"
	StateUnreachable  ProtectionState = "unreachable"
)

// ScanProgress describes an active Microsoft Defender scan or signature update.
type ScanProgress struct {
	ScanID    string `json:"scan_id"`
	ScanType  string `json:"scan_type"` // quick | full | custom | signature_update
	Target    string `json:"target,omitempty"`
	StartedAt string `json:"started_at"`
	Status    string `json:"status"`          // running | cancelling
	Phase     string `json:"phase,omitempty"` // human-readable active phase
}

// ScanResult records the outcome of a completed Microsoft Defender scan.
type ScanResult struct {
	ScanID       string            `json:"scan_id"`
	ScanType     string            `json:"scan_type"` // quick | full | custom | signature_update
	Target       string            `json:"target,omitempty"`
	StartedAt    string            `json:"started_at"`
	FinishedAt   string            `json:"finished_at"`
	DurationSec  int               `json:"duration_sec,omitempty"`
	Outcome      string            `json:"outcome"` // clean | threats_found | updated | cancelled | error
	ItemsScanned int               `json:"items_scanned,omitempty"`
	ItemsKnown   bool              `json:"items_known,omitempty"`
	ThreatsFound int               `json:"threats_found"`
	ActionTaken  string            `json:"action_taken,omitempty"`
	Summary      string            `json:"summary,omitempty"`
	Detections   []ThreatDetection `json:"detections,omitempty"`
}

// ThreatDetection represents a Microsoft Defender threat detection record.
type ThreatDetection struct {
	DetectedAt   string `json:"detected_at"`
	ThreatName   string `json:"threat_name"`
	ResourcePath string `json:"resource_path"`
	ActionTaken  string `json:"action_taken"`
	Severity     string `json:"severity,omitempty"`
}

// HistoryEvent represents a Defender scan or signature update record from the Operational log.
type HistoryEvent struct {
	Timestamp   string `json:"timestamp"`
	EventID     uint32 `json:"event_id"`
	Kind        string `json:"kind"` // scan | signature_update | threat
	ScanType    string `json:"scan_type,omitempty"`
	Outcome     string `json:"outcome"`
	DurationSec int    `json:"duration_sec,omitempty"`
	Summary     string `json:"summary"`
}

// ScanAck is returned immediately when a Tier 1 Defender scan or signature update starts, attaches, or cancels.
type ScanAck struct {
	ScanID   string `json:"scan_id"`
	ScanType string `json:"scan_type"`
	Target   string `json:"target,omitempty"`
	Message  string `json:"message"`
	Attached bool   `json:"attached,omitempty"`
}

// RebootNotice represents a pending reboot notification for the tray app.
type RebootNotice struct {
	NoticeMinutes     int    `json:"notice_minutes"`
	ForceAfterMinutes int    `json:"force_after_minutes"`
	Message           string `json:"message"`
	IssuedAt          string `json:"issued_at"`
}

// OwnerKeyApprovalPending tells the tray that the organisation owner has
// confirmed an owner-key approval in the console and is waiting for the user
// on this computer to click Approve. Keys are never placed in this struct.
type OwnerKeyApprovalPending struct {
	RequestID string `json:"request_id"`
	ExpiresAt string `json:"expires_at"`
}

// OwnerKeyAck is returned by owner_key.approve on the user pipe.
type OwnerKeyAck struct {
	Approved bool   `json:"approved"`
	Message  string `json:"message"`
}

// RemoteConsentRequest describes an attended remote desktop request waiting
// for the local user to Accept or Deny in the tray.
type RemoteConsentRequest struct {
	SessionID      string `json:"session_id"`
	TechnicianName string `json:"technician_name"`
	ClientName     string `json:"client_name"`
	RequestedAt    string `json:"requested_at"`
}

// RemoteActiveSession describes an active remote desktop session shown in the tray
// alongside the red Disconnect now button.
type RemoteActiveSession struct {
	SessionID      string `json:"session_id"`
	TechnicianName string `json:"technician_name"`
	ClientName     string `json:"client_name"`
	StartedAt      string `json:"started_at"`
}

// RemoteDesktopStatus is exposed strictly over the local user IPC pipe to the
// tray app. OneTimePassword is NEVER sent to the Ruru Server.
type RemoteDesktopStatus struct {
	Configured      bool                  `json:"configured"`
	RelayHost       string                `json:"relay_host,omitempty"`
	RemoteID        string                `json:"remote_id,omitempty"`
	OneTimePassword string                `json:"one_time_password,omitempty"`
	OTPExpiresAt    string                `json:"otp_expires_at,omitempty"`
	PendingConsent  *RemoteConsentRequest `json:"pending_consent,omitempty"`
	ActiveSession   *RemoteActiveSession  `json:"active_session,omitempty"`
}

// RemoteActionAck is returned by remote.consent_accept, remote.consent_deny,
// and remote.disconnect on the local user pipe.
type RemoteActionAck struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

// SystemStatus is the read-only Tier 0 payload returned by system.status for the tray app.
type SystemStatus struct {
	Version             string                   `json:"version"`
	Hostname            string                   `json:"hostname"`
	State               ProtectionState          `json:"state"`
	PostureScore        int                      `json:"posture_score"`
	HasPostureScore     bool                     `json:"has_posture_score"`
	LastCheckIn         string                   `json:"last_check_in,omitempty"`
	DefenderState       string                   `json:"defender_state"`
	DefenderRealTime    bool                     `json:"defender_real_time"`
	DefenderTamper      bool                     `json:"defender_tamper"`
	DefenderSigAge      int                      `json:"defender_signature_age_days"`
	EngineVersion       string                   `json:"engine_version,omitempty"`
	SignatureVersion    string                   `json:"signature_version,omitempty"`
	LastScan            *ScanResult              `json:"last_scan,omitempty"`
	ActiveScan          *ScanProgress            `json:"active_scan,omitempty"`
	Cooldowns           map[string]string        `json:"cooldowns,omitempty"`
	Threats             []ThreatDetection        `json:"threats,omitempty"`
	History             []HistoryEvent           `json:"history,omitempty"`
	ConsoleURL          string                   `json:"console_url,omitempty"`
	Enrolled            bool                     `json:"enrolled"`
	RestartRequired     bool                     `json:"restart_required,omitempty"`
	ManualStepsRequired bool                     `json:"manual_steps_required,omitempty"`
	IsolatedByIT        bool                     `json:"isolated_by_it,omitempty"`
	SupportName         string                   `json:"support_name,omitempty"`
	SupportPhone        string                   `json:"support_phone,omitempty"`
	SupportURL          string                   `json:"support_url,omitempty"`
	UpdatedAt           string                   `json:"updated_at"`
	RebootNotice        *RebootNotice            `json:"reboot_notice,omitempty"`
	OwnerKeyApproval    *OwnerKeyApprovalPending `json:"owner_key_approval,omitempty"`
	RemoteDesktop       *RemoteDesktopStatus     `json:"remote_desktop,omitempty"`

	// MSP branding for tray app About dialog
	MSPName       string `json:"msp_name,omitempty"`
	MSPColour     string `json:"msp_colour,omitempty"`
	MSPLogoBase64 string `json:"msp_logo_base64,omitempty"`
}

// ValidateConsoleURL accepts strictly https://host[:port] with no path, query,
// fragment, userinfo, or control characters so the tray app can never be tricked
// into opening file://, javascript:, UNC paths, or arbitrary commands.
func ValidateConsoleURL(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 260 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return "", false
		}
	}
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Opaque != "" {
		return "", false
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || len(host) > 253 {
		return "", false
	}
	if portStr := u.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != portStr {
			return "", false
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
			return "", false
		}
		if portStr := u.Port(); portStr != "" {
			if ip.Is6() {
				return fmt.Sprintf("https://[%s]:%s", ip.String(), portStr), true
			}
			return fmt.Sprintf("https://%s:%s", ip.String(), portStr), true
		}
		if ip.Is6() {
			return fmt.Sprintf("https://[%s]", ip.String()), true
		}
		return fmt.Sprintf("https://%s", ip.String()), true
	}
	if !isSafeConsoleHostname(host) {
		return "", false
	}
	if portStr := u.Port(); portStr != "" {
		return fmt.Sprintf("https://%s:%s", host, portStr), true
	}
	return fmt.Sprintf("https://%s", host), true
}

func isSafeConsoleHostname(h string) bool {
	if h == "" || len(h) > 253 || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// DeriveConsoleURLFromServer converts an agent server URL (https://host:8443)
// into the default console URL (https://host:9443).
func DeriveConsoleURLFromServer(serverAddr string) string {
	s := strings.TrimSpace(serverAddr)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	candidate := "https://" + host + ":9443"
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
		candidate = fmt.Sprintf("https://[%s]:9443", ip.Unmap().String())
	}
	clean, ok := ValidateConsoleURL(candidate)
	if !ok {
		return ""
	}
	return clean
}

// ComputeProtectionState derives the legacy posture protection state.
func ComputeProtectionState(hasScore bool, score int, defenderRealTime bool, defenderKnown bool, sigAgeDays int) ProtectionState {
	if defenderKnown && !defenderRealTime {
		return StateAtRisk
	}
	if hasScore && score < 50 {
		return StateAtRisk
	}
	if !defenderKnown {
		return StateAttention
	}
	if sigAgeDays > 3 {
		return StateAttention
	}
	if hasScore && score < 80 {
		return StateAttention
	}
	return StateProtected
}

// ComputeTrayState derives one of the 3 end-user tray states:
//   - StateActionNeeded (red): when the user must act (restart to finish threat removal,
//     pending manual remediation steps, device isolated by IT, or Microsoft Defender
//     real-time protection is turned off or unknown).
//   - StateScanning (blue): when a scan or signature update is actively running and
//     real-time protection is confirmed active.
//   - StateProtected (green): default healthy state, including when Defender already blocked a threat.
func ComputeTrayState(activeScan bool, restartRequired bool, manualStepsRequired bool, isolatedByIT bool, defenderKnown bool, defenderRealTime bool) ProtectionState {
	if restartRequired || manualStepsRequired || isolatedByIT || !defenderKnown || !defenderRealTime {
		return StateActionNeeded
	}
	if activeScan {
		return StateScanning
	}
	return StateProtected
}

// Tier1ScanActions handles the strictly scoped Tier 1 Defender scan & update
// commands allowed on the user pipe (docs/IPC.md, ADR-041).
// No Tier 2 actions are ever registered or accepted on this pipe.
type Tier1ScanActions interface {
	StartQuickScan() (ScanAck, *Error)
	StartFullScan() (ScanAck, *Error)
	StartCustomScan(path string) (ScanAck, *Error)
	UpdateSignatures() (ScanAck, *Error)
	CancelActiveScan() (ScanAck, *Error)
}

// OwnerKeyActions handles the local tray Approve button for a pending owner
// key approval request. The agent itself refuses to replace existing pinned roots.
type OwnerKeyActions interface {
	ApproveOwnerKey(requestID string) (OwnerKeyAck, *Error)
}

// RemoteDesktopActions handles local tray Accept, Deny, and Disconnect now
// actions for attended remote desktop sessions on the user pipe.
type RemoteDesktopActions interface {
	AcceptRemoteConsent(sessionID string) (RemoteActionAck, *Error)
	DenyRemoteConsent(sessionID string) (RemoteActionAck, *Error)
	DisconnectRemoteSession() (RemoteActionAck, *Error)
}

// Tier0Dispatcher handles Tier 0 read-only queries and (when ScanActions is wired)
// the rate-limited Tier 1 commands on the user pipe.
// Any Tier 2 or unenabled command is strictly rejected with E_UNKNOWN_CMD.
type Tier0Dispatcher struct {
	Registry             *Registry
	MaxRequestSize       int
	GetStatus            func() SystemStatus
	ScanActions          Tier1ScanActions
	OwnerKeyActions      OwnerKeyActions
	RemoteDesktopActions RemoteDesktopActions
}

// Handle decodes, validates, and dispatches a single raw JSON request message.
func (d *Tier0Dispatcher) Handle(raw []byte) Response {
	return d.HandleWithAccessCheck(raw, nil)
}

// HandleWithAccessCheck decodes, validates, and dispatches a single raw JSON
// request message, running checkClientRead before defender.scan_custom
// so an unprivileged pipe client can never probe paths it cannot read.
func (d *Tier0Dispatcher) HandleWithAccessCheck(raw []byte, checkClientRead func(path string) error) Response {
	maxBytes := d.MaxRequestSize
	if maxBytes <= 0 || maxBytes > MaxMessageSize {
		maxBytes = MaxTier0RequestBytes
	}
	if len(raw) > maxBytes {
		return Response{
			V:     ProtocolVersion,
			OK:    false,
			Error: newErr(ErrTooLarge, "message exceeds maximum allowed size"),
		}
	}
	req, decErr := DecodeRequest(raw)
	if decErr != nil {
		return Response{
			V:     ProtocolVersion,
			OK:    false,
			Error: decErr,
		}
	}
	reg := d.Registry
	if reg == nil {
		reg = NewRegistry()
	}
	cmd, args, resErr := reg.Resolve(UserPipe, req)
	if resErr != nil {
		return Response{
			V:     ProtocolVersion,
			ID:    req.ID,
			OK:    false,
			Error: resErr,
		}
	}

	// Never expose Tier 2 on the user pipe (ADR-041).
	if cmd.Tier == Tier2 {
		return Response{
			V:     ProtocolVersion,
			ID:    req.ID,
			OK:    false,
			Error: newErr(ErrUnknownCmd, "command not available on user pipe"),
		}
	}

	if cmd.Tier == Tier1 {
		if cmd.Name == "owner_key.approve" {
			if d.OwnerKeyActions == nil {
				return Response{
					V:     ProtocolVersion,
					ID:    req.ID,
					OK:    false,
					Error: newErr(ErrUnknownCmd, "owner key approval is not available"),
				}
			}
			approveArgs, _ := args.(*OwnerKeyApproveArgs)
			ack, actErr := d.OwnerKeyActions.ApproveOwnerKey(approveArgs.RequestID)
			if actErr != nil {
				return Response{
					V:     ProtocolVersion,
					ID:    req.ID,
					OK:    false,
					Error: actErr,
				}
			}
			payload, err := json.Marshal(ack)
			if err != nil {
				return Response{
					V:     ProtocolVersion,
					ID:    req.ID,
					OK:    false,
					Error: newErr(ErrInternal, "failed to encode owner key response"),
				}
			}
			return Response{
				V:      ProtocolVersion,
				ID:     req.ID,
				OK:     true,
				Result: payload,
			}
		}
		if cmd.Name == "remote.consent_accept" || cmd.Name == "remote.consent_deny" || cmd.Name == "remote.disconnect" {
			if d.RemoteDesktopActions == nil {
				return Response{
					V:     ProtocolVersion,
					ID:    req.ID,
					OK:    false,
					Error: newErr(ErrUnknownCmd, "remote desktop controls are not available"),
				}
			}
			var ack RemoteActionAck
			var actErr *Error
			switch cmd.Name {
			case "remote.consent_accept":
				a, _ := args.(*RemoteConsentArgs)
				ack, actErr = d.RemoteDesktopActions.AcceptRemoteConsent(a.SessionID)
			case "remote.consent_deny":
				a, _ := args.(*RemoteConsentArgs)
				ack, actErr = d.RemoteDesktopActions.DenyRemoteConsent(a.SessionID)
			case "remote.disconnect":
				ack, actErr = d.RemoteDesktopActions.DisconnectRemoteSession()
			}
			if actErr != nil {
				return Response{
					V:     ProtocolVersion,
					ID:    req.ID,
					OK:    false,
					Error: actErr,
				}
			}
			payload, err := json.Marshal(ack)
			if err != nil {
				return Response{
					V:     ProtocolVersion,
					ID:    req.ID,
					OK:    false,
					Error: newErr(ErrInternal, "failed to encode remote desktop response"),
				}
			}
			return Response{
				V:      ProtocolVersion,
				ID:     req.ID,
				OK:     true,
				Result: payload,
			}
		}
		if d.ScanActions == nil {
			return Response{
				V:     ProtocolVersion,
				ID:    req.ID,
				OK:    false,
				Error: newErr(ErrUnknownCmd, "command not available on read-only pipe"),
			}
		}
		var ack ScanAck
		var actErr *Error
		switch cmd.Name {
		case "defender.scan_quick":
			ack, actErr = d.ScanActions.StartQuickScan()
		case "defender.scan_full":
			ack, actErr = d.ScanActions.StartFullScan()
		case "defender.scan_custom":
			customArgs, _ := args.(*ScanCustomArgs)
			if checkClientRead != nil {
				if err := checkClientRead(customArgs.Path); err != nil {
					if ipcErr, ok := err.(*Error); ok {
						actErr = ipcErr
					} else {
						actErr = newErr(ErrAccess, "caller does not have read access to target path")
					}
					break
				}
			}
			ack, actErr = d.ScanActions.StartCustomScan(customArgs.Path)
		case "defender.update_signatures":
			ack, actErr = d.ScanActions.UpdateSignatures()
		case "defender.scan_cancel":
			ack, actErr = d.ScanActions.CancelActiveScan()
		default:
			return Response{
				V:     ProtocolVersion,
				ID:    req.ID,
				OK:    false,
				Error: newErr(ErrUnknownCmd, "command not enabled on this pipe"),
			}
		}
		if actErr != nil {
			return Response{
				V:     ProtocolVersion,
				ID:    req.ID,
				OK:    false,
				Error: actErr,
			}
		}
		payload, err := json.Marshal(ack)
		if err != nil {
			return Response{
				V:     ProtocolVersion,
				ID:    req.ID,
				OK:    false,
				Error: newErr(ErrInternal, "failed to encode scan response"),
			}
		}
		return Response{
			V:      ProtocolVersion,
			ID:     req.ID,
			OK:     true,
			Result: payload,
		}
	}

	switch cmd.Name {
	case "system.status":
		var st SystemStatus
		if d.GetStatus != nil {
			st = d.GetStatus()
		}
		if st.ConsoleURL != "" {
			if clean, ok := ValidateConsoleURL(st.ConsoleURL); ok {
				st.ConsoleURL = clean
			} else {
				st.ConsoleURL = ""
			}
		}
		payload, err := json.Marshal(st)
		if err != nil {
			return Response{
				V:     ProtocolVersion,
				ID:    req.ID,
				OK:    false,
				Error: newErr(ErrInternal, "failed to encode status"),
			}
		}
		return Response{
			V:      ProtocolVersion,
			ID:     req.ID,
			OK:     true,
			Result: payload,
		}
	default:
		return Response{
			V:     ProtocolVersion,
			ID:    req.ID,
			OK:    false,
			Error: newErr(ErrUnknownCmd, "command not enabled on this pipe"),
		}
	}
}

// NewRequestID generates a random lowercase UUID v4 string for IPC requests.
func NewRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
