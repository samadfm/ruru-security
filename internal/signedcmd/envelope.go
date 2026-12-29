// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
)

// Envelope schema limits (B-017 section 2).
const (
	EnvelopeVersion  = 1
	MaxActionTTL     = 15 * time.Minute
	MaxSignedDelay   = time.Hour
	MaxPolicyTTL     = 24 * time.Hour
	MaxTargets       = 1000
	MinNonceLen      = 16
	MaxNonceLen      = 128
	MaxEnvelopeBytes = 256 << 10
)

// Allowlisted B-017 remote actions.
const (
	ActionFirewallEnable       = "firewall.enable"
	ActionFirewallRules        = "firewall.rules"
	ActionDefenderQuickScan    = "defender.quick_scan"
	ActionDefenderFullScan     = "defender.full_scan"
	ActionDefenderQuarantine   = "defender.quarantine"
	ActionQuarantineRestore    = "quarantine.restore"
	ActionProcessKill          = "process.kill"
	ActionNetIsolate           = "net.isolate"
	ActionNetRelease           = "net.release"
	ActionPolicyApply          = "policy.apply"
	ActionScriptRun            = "script.run"
	ActionWindowsUpdateInstall = "windows_update.install"
	ActionSoftwareInstall      = "software.install"
	ActionSoftwareUninstall    = "software.uninstall"
	ActionSoftwareUpgrade      = "software.upgrade"
	ActionShadowCopyRestore    = "shadow_copy.restore"
	ActionDiagBundle           = "diag.bundle"
	// RMM remote background tools (B-100/B-101). Read-only tools (list, read,
	// browse) carry no step-up; destructive tools (kill, restart) require it.
	ActionProcessList    = "process.list"
	ActionServiceList    = "service.list"
	ActionServiceRestart = "service.restart"
	ActionEventLogRead   = "eventlog.read"
	ActionFileBrowse     = "file.browse"
	// ActionBitLockerEnable turns BitLocker on for one fixed or system drive. The agent
	// stores the recovery key on the server before encryption starts.
	ActionBitLockerEnable = "bitlocker.enable"
	// ActionBitLockerDisable turns BitLocker off for one fixed or system drive.
	ActionBitLockerDisable = "bitlocker.disable"
	// ActionRemoteSessionStart instructs an endpoint agent to join a server-relayed
	// remote desktop session using the session_id and 256-bit session_key.
	ActionRemoteSessionStart = "remote.session.start"
)

var allowedActions = map[string]bool{
	ActionFirewallEnable:       true,
	ActionFirewallRules:        true,
	ActionDefenderQuickScan:    true,
	ActionDefenderFullScan:     true,
	ActionDefenderQuarantine:   true,
	ActionQuarantineRestore:    true,
	ActionProcessKill:          true,
	ActionNetIsolate:           true,
	ActionNetRelease:           true,
	ActionPolicyApply:          true,
	ActionScriptRun:            true,
	ActionWindowsUpdateInstall: true,
	ActionSoftwareInstall:      true,
	ActionSoftwareUninstall:    true,
	ActionSoftwareUpgrade:      true,
	ActionShadowCopyRestore:    true,
	ActionDiagBundle:           true,
	ActionProcessList:          true,
	ActionServiceList:          true,
	ActionServiceRestart:       true,
	ActionEventLogRead:         true,
	ActionFileBrowse:           true,
	ActionBitLockerEnable:      true,
	ActionBitLockerDisable:     true,
	ActionRemoteSessionStart:   true,
}

// IsAllowedAction reports whether action is in the B-017 allowlist.
func IsAllowedAction(action string) bool {
	return allowedActions[action]
}

// Envelope is the signed command or policy payload (B-017 section 2).
type Envelope struct {
	V              int             `json:"v"`
	CommandID      string          `json:"command_id"`
	InstallationID string          `json:"installation_id"`
	ClientID       string          `json:"client_id"`
	Targets        []string        `json:"targets"`
	Action         string          `json:"action"`
	Params         json.RawMessage `json:"params"`
	BundleSHA256   string          `json:"bundle_sha256,omitempty"`
	IssuedAt       string          `json:"issued_at"`
	NotBefore      string          `json:"not_before"`
	ExpiresAt      string          `json:"expires_at"`
	Nonce          string          `json:"nonce"`
	PolicyVersion  uint64          `json:"policy_version,omitempty"`
	Signatures     []Signature     `json:"signatures,omitempty"`
}

// Signature carries a WebAuthn assertion signing the canonical Envelope (R2.2).
type Signature struct {
	KeyID             string            `json:"key_id"`
	AdminID           string            `json:"admin_id,omitempty"`
	Delegation        *DelegationRecord `json:"delegation,omitempty"`
	AuthenticatorData string            `json:"authenticator_data"`
	ClientDataJSON    string            `json:"client_data_json"`
	Signature         string            `json:"signature"`
}

// DelegationRecord binds an admin's WebAuthn signing key to allowed Clients,
// allowed actions, and an expiry (max 30 days), signed by a pinned root
// authenticator (B-017 R2.1).
type DelegationRecord struct {
	V              int        `json:"v"`
	DelegationID   string     `json:"delegation_id"`
	InstallationID string     `json:"installation_id"`
	AdminID        string     `json:"admin_id"`
	KeyID          string     `json:"key_id"`
	Algorithm      string     `json:"algorithm"`       // "ES256" or "Ed25519"
	PublicKeySPKI  string     `json:"public_key_spki"` // base64url-encoded PKIX SPKI
	AllowedClients []string   `json:"allowed_clients"` // explicit client UUIDs, never "*"
	AllowedActions []string   `json:"allowed_actions"` // explicit allowlisted actions
	IssuedAt       string     `json:"issued_at"`
	ExpiresAt      string     `json:"expires_at"`
	RootSignature  *Signature `json:"root_signature,omitempty"`
}

// unsignedEnvelope mirrors Envelope without Signatures for canonical hashing.
type unsignedEnvelope struct {
	V              int             `json:"v"`
	CommandID      string          `json:"command_id"`
	InstallationID string          `json:"installation_id"`
	ClientID       string          `json:"client_id"`
	Targets        []string        `json:"targets"`
	Action         string          `json:"action"`
	Params         json.RawMessage `json:"params"`
	BundleSHA256   string          `json:"bundle_sha256,omitempty"`
	IssuedAt       string          `json:"issued_at"`
	NotBefore      string          `json:"not_before"`
	ExpiresAt      string          `json:"expires_at"`
	Nonce          string          `json:"nonce"`
	PolicyVersion  uint64          `json:"policy_version,omitempty"`
}

// CanonicalSigningPayload returns the RFC 8785 JCS bytes of the envelope
// without the signatures array.
func (e Envelope) CanonicalSigningPayload() ([]byte, error) {
	params := e.Params
	if len(bytes.TrimSpace(params)) == 0 {
		params = json.RawMessage(`{}`)
	}
	u := unsignedEnvelope{
		V:              e.V,
		CommandID:      e.CommandID,
		InstallationID: e.InstallationID,
		ClientID:       e.ClientID,
		Targets:        e.Targets,
		Action:         e.Action,
		Params:         params,
		BundleSHA256:   e.BundleSHA256,
		IssuedAt:       e.IssuedAt,
		NotBefore:      e.NotBefore,
		ExpiresAt:      e.ExpiresAt,
		Nonce:          e.Nonce,
		PolicyVersion:  e.PolicyVersion,
	}
	return CanonicalizeValue(u)
}

// SigningChallenge returns SHA-256(CanonicalSigningPayload), which is passed as
// the WebAuthn challenge per B-017 R2.2.
func (e Envelope) SigningChallenge() ([32]byte, error) {
	jcs, err := e.CanonicalSigningPayload()
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(jcs), nil
}

// ParseEnvelopeTimestamps parses issued_at, not_before, and expires_at as RFC3339.
func (e Envelope) ParseEnvelopeTimestamps() (issuedAt, notBefore, expiresAt time.Time, err error) {
	issuedAt, err = time.Parse(time.RFC3339, e.IssuedAt)
	if err != nil {
		return time.Time{}, time.Time{}, time.Time{}, fmt.Errorf("invalid issued_at: %w", err)
	}
	notBefore, err = time.Parse(time.RFC3339, e.NotBefore)
	if err != nil {
		return time.Time{}, time.Time{}, time.Time{}, fmt.Errorf("invalid not_before: %w", err)
	}
	expiresAt, err = time.Parse(time.RFC3339, e.ExpiresAt)
	if err != nil {
		return time.Time{}, time.Time{}, time.Time{}, fmt.Errorf("invalid expires_at: %w", err)
	}
	return issuedAt.UTC(), notBefore.UTC(), expiresAt.UTC(), nil
}

// ValidateEnvelope checks structural and schema invariants on an Envelope
// before any signature or side-effect checks run.
func ValidateEnvelope(e Envelope) error {
	if e.V != EnvelopeVersion {
		return fmt.Errorf("unsupported envelope version %d", e.V)
	}
	if !isUUID(e.CommandID) {
		return errors.New("invalid command_id UUID")
	}
	if !isUUID(e.InstallationID) {
		return errors.New("invalid installation_id UUID")
	}
	if !isUUID(e.ClientID) {
		return errors.New("invalid client_id UUID")
	}
	if len(e.Targets) == 0 || len(e.Targets) > MaxTargets {
		return fmt.Errorf("targets count %d out of bounds (1..%d)", len(e.Targets), MaxTargets)
	}
	seenTargets := make(map[string]bool, len(e.Targets))
	for _, t := range e.Targets {
		if strings.Contains(t, "*") || !isUUID(t) {
			return fmt.Errorf("invalid target device UUID %q", t)
		}
		tl := strings.ToLower(t)
		if seenTargets[tl] {
			return fmt.Errorf("duplicate target device %q", t)
		}
		seenTargets[tl] = true
	}
	if !IsAllowedAction(e.Action) {
		return fmt.Errorf("action %q is not allowlisted", e.Action)
	}
	params := bytes.TrimSpace(e.Params)
	if len(params) == 0 {
		return errors.New("params JSON object is required")
	}
	var obj map[string]any
	if err := json.Unmarshal(params, &obj); err != nil || obj == nil {
		return errors.New("params must be a JSON object")
	}
	switch e.Action {
	case ActionSoftwareInstall:
		if _, ok := obj["package_id"].(string); !ok {
			return errors.New("software.install requires package_id string")
		}
		if _, ok := obj["source"].(string); !ok {
			return errors.New("software.install requires source string")
		}
		if _, ok := obj["version"].(string); !ok {
			return errors.New("software.install requires version string")
		}
		if _, ok := obj["installer_sha256"].(string); !ok {
			return errors.New("software.install requires installer_sha256 string")
		}
	case ActionSoftwareUninstall:
		if src, hasSource := obj["source"].(string); hasSource && strings.TrimSpace(src) != "" {
			if src != "msi" && src != "winget" {
				return errors.New("software.uninstall source must be msi or winget")
			}
			if _, ok := obj["display_name"].(string); !ok {
				return errors.New("software.uninstall requires display_name string")
			}
			if _, ok := obj["publisher"].(string); !ok {
				return errors.New("software.uninstall requires publisher string")
			}
			if _, ok := obj["version"].(string); !ok {
				return errors.New("software.uninstall requires version string")
			}
			if rawUninst, hasUninst := obj["uninstall_string"].(string); hasUninst && strings.TrimSpace(rawUninst) != "" {
				return errors.New("software.uninstall with source must not include uninstall_string")
			}
			if src == "msi" {
				if _, ok := obj["msi_product_code"].(string); !ok {
					return errors.New("software.uninstall with source=msi requires msi_product_code string")
				}
			} else {
				if _, ok := obj["package_id"].(string); !ok {
					return errors.New("software.uninstall with source=winget requires package_id string")
				}
			}
		} else {
			if _, ok := obj["package_id"].(string); !ok {
				return errors.New("software.uninstall requires package_id string")
			}
			if _, ok := obj["version"].(string); !ok {
				return errors.New("software.uninstall requires version string")
			}
			if _, ok := obj["uninstall_string"].(string); !ok {
				return errors.New("software.uninstall requires uninstall_string string")
			}
		}
	case ActionScriptRun:
		if _, ok := obj["script_id"].(string); !ok {
			return errors.New("script.run requires script_id string")
		}
		if _, ok := obj["version"].(float64); !ok {
			return errors.New("script.run requires version integer")
		}
		if _, ok := obj["params"].(map[string]any); !ok {
			return errors.New("script.run requires params object")
		}
	case ActionShadowCopyRestore:
		if _, ok := obj["shadow_copy_id"].(string); !ok {
			return errors.New("shadow_copy.restore requires shadow_copy_id string")
		}
		if _, ok := obj["process_guid"].(string); !ok {
			return errors.New("shadow_copy.restore requires process_guid string")
		}
		if _, ok := obj["process_name"].(string); !ok {
			return errors.New("shadow_copy.restore requires process_name string")
		}
		if _, ok := obj["files"].([]any); !ok {
			return errors.New("shadow_copy.restore requires files array")
		}
		if _, ok := obj["approved_at"].(string); !ok {
			return errors.New("shadow_copy.restore requires approved_at string")
		}
	case ActionDiagBundle:
		// diag.bundle takes optional params: upload (bool) - whether to upload to server
		if v, ok := obj["upload"].(bool); ok {
			_ = v // validated, no further constraints
		}
	case ActionBitLockerEnable:
		if err := validateBitLockerEnableParams(obj); err != nil {
			return err
		}
	case ActionBitLockerDisable:
		mount, ok := obj["mount"].(string)
		if !ok || !bitlockerMountRE.MatchString(mount) {
			return errors.New("bitlocker.disable requires mount as a drive letter such as C colon")
		}
	case ActionProcessKill:
		if _, ok := obj["process_name"].(string); !ok {
			return errors.New("process.kill requires process_name string")
		}
	case ActionServiceRestart:
		sn, ok := obj["service_name"].(string)
		if !ok {
			return errors.New("service.restart requires service_name string")
		}
		if strings.ContainsAny(sn, "*?[]/\\") || ServiceRestartDenylist[strings.ToLower(strings.TrimSpace(sn))] {
			return errors.New("service.restart service_name is not allowed")
		}
	case ActionProcessList:
		if v, ok := obj["process_name_filter"]; ok {
			if s, ok := v.(string); !ok || len(s) > 128 {
				return errors.New("process.list process_name_filter must be a string of at most 128 characters")
			}
		}
	case ActionServiceList:
		if v, ok := obj["service_name_filter"]; ok {
			if s, ok := v.(string); !ok || len(s) > 128 {
				return errors.New("service.list service_name_filter must be a string of at most 128 characters")
			}
		}
	case ActionEventLogRead:
		if _, ok := obj["log_name"].(string); !ok {
			return errors.New("eventlog.read requires log_name string")
		}
		if v, ok := obj["max_entries"]; ok {
			n, ok := v.(float64)
			if !ok || n < 1 || n > 1000 || n != math.Trunc(n) {
				return errors.New("eventlog.read max_entries must be an integer between 1 and 1000")
			}
		}
	case ActionFileBrowse:
		if _, ok := obj["path"].(string); !ok {
			return errors.New("file.browse requires path string")
		}
	case ActionRemoteSessionStart:
		if err := validateRemoteSessionStartParams(obj); err != nil {
			return err
		}
	}
	if e.BundleSHA256 != "" {
		if len(e.BundleSHA256) != 64 {
			return errors.New("bundle_sha256 must be 64 hex characters")
		}
		if _, err := hex.DecodeString(e.BundleSHA256); err != nil {
			return errors.New("bundle_sha256 must be valid hex")
		}
	}
	issuedAt, notBefore, expiresAt, err := e.ParseEnvelopeTimestamps()
	if err != nil {
		return err
	}
	if !expiresAt.After(notBefore) {
		return errors.New("expires_at must be after not_before")
	}
	maxTTL := MaxActionTTL
	if e.Action == ActionPolicyApply {
		maxTTL = MaxPolicyTTL
		if e.PolicyVersion == 0 {
			return errors.New("policy.apply requires policy_version > 0")
		}
	}
	// The usable window is measured from not_before, so a signed delay (single admin
	// safety window) does not eat into the time the command may run. The delay
	// itself is capped so a command cannot be parked far in the future.
	delay := notBefore.Sub(issuedAt)
	if delay < 0 || delay > MaxSignedDelay {
		return fmt.Errorf("not_before delay %s outside 0..%s", delay, MaxSignedDelay)
	}
	if expiresAt.Sub(notBefore) > maxTTL {
		return fmt.Errorf("command TTL %s exceeds maximum %s", expiresAt.Sub(notBefore), maxTTL)
	}
	if len(e.Nonce) < MinNonceLen || len(e.Nonce) > MaxNonceLen {
		return fmt.Errorf("nonce length %d out of bounds (%d..%d)", len(e.Nonce), MinNonceLen, MaxNonceLen)
	}
	return nil
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return s != "00000000-0000-0000-0000-000000000000"
}

var bitlockerMountRE = regexp.MustCompile("^[A-Za-z]:$")

var bitlockerEncryptionMethods = map[string]bool{
	"AES_128": true, "AES_256": true, "XTS_AES_128": true, "XTS_AES_256": true,
	"AES_128_DIFFUSER": true, "AES_256_DIFFUSER": true,
}

// validateBitLockerEnableParams checks the params of a bitlocker.enable command.
func validateBitLockerEnableParams(obj map[string]any) error {
	mount, ok := obj["mount"].(string)
	if !ok || !bitlockerMountRE.MatchString(mount) {
		return errors.New("bitlocker.enable requires mount as a drive letter such as C")
	}
	if v, ok := obj["encryption_method"]; ok {
		if s, ok := v.(string); !ok || (s != "" && !bitlockerEncryptionMethods[s]) {
			return errors.New("bitlocker.enable encryption_method is not supported")
		}
	}
	if v, ok := obj["tpm_required"]; ok {
		if _, ok := v.(bool); !ok {
			return errors.New("bitlocker.enable tpm_required must be true or false")
		}
	}
	if v, ok := obj["warning_days"]; ok {
		n, ok := v.(float64)
		if !ok || n < 0 || n > 30 || n != math.Trunc(n) {
			return errors.New("bitlocker.enable warning_days must be an integer between 0 and 30")
		}
	}
	// The recovery key is always stored on the server first, so it can never be turned off.
	if v, ok := obj["recovery_key_escrow"]; ok {
		if b, ok := v.(bool); !ok || !b {
			return errors.New("bitlocker.enable always stores the recovery key and cannot turn that off")
		}
	}
	return nil
}

// RemoteSessionStartParams holds the validated parameters for remote.session.start.
type RemoteSessionStartParams struct {
	SessionID      string `json:"session_id"`
	SessionKey     string `json:"session_key"`
	Mode           string `json:"mode,omitempty"`
	TechnicianName string `json:"technician_name,omitempty"`
	ClientName     string `json:"client_name,omitempty"`
}

func validateRemoteSessionStartParams(obj map[string]any) error {
	sid, ok := obj["session_id"].(string)
	if !ok || !isUUID(strings.TrimSpace(sid)) {
		return errors.New("remote.session.start requires a valid session_id UUID")
	}
	key, ok := obj["session_key"].(string)
	key = strings.TrimSpace(key)
	if !ok || len(key) < 32 || len(key) > 128 {
		return errors.New("remote.session.start requires session_key between 32 and 128 characters")
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return errors.New("remote.session.start session_key must be base64url")
		}
	}
	if v, ok := obj["mode"]; ok {
		mode, ok := v.(string)
		if !ok || (mode != "" && mode != "attended" && mode != "unattended") {
			return errors.New("remote.session.start mode must be attended or unattended")
		}
	}
	if v, ok := obj["technician_name"]; ok {
		if s, ok := v.(string); !ok || len(s) > 128 {
			return errors.New("remote.session.start technician_name must be a string of at most 128 characters")
		}
	}
	if v, ok := obj["client_name"]; ok {
		if s, ok := v.(string); !ok || len(s) > 128 {
			return errors.New("remote.session.start client_name must be a string of at most 128 characters")
		}
	}
	return nil
}
