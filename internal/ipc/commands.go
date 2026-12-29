// SPDX-License-Identifier: AGPL-3.0-only
package ipc

import (
	"regexp"
	"time"
)

var (
	reRuleID     = regexp.MustCompile(`^RURU-(PROC|FILE|NET|DNS|AUTH|PERS|DEF|RURU)-[0-9]{4}$`)
	rePostureID  = regexp.MustCompile(`^RURU-POS-[0-9]{4}$`)
	reRuruRuleID = regexp.MustCompile(`^Ruru:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// commandTable is the complete command list from docs/IPC.md v0.2 section 3.
// Anything not listed here does not exist.
func commandTable() []Command {
	none := func() Args { return &NoArgs{} }
	alertOnly := func() Args { return &AlertIDArgs{} }
	return []Command{
		// Tier 0: read only.
		{"system.status", Tier0, none},
		{"score.get", Tier0, none},
		{"posture.list", Tier0, func() Args { return &PostureListArgs{} }},
		{"alerts.list", Tier0, func() Args { return &AlertsListArgs{} }},
		{"alerts.get", Tier0, alertOnly},
		{"alerts.summary_for_ai", Tier0, alertOnly},
		{"events.query", Tier0, func() Args { return &EventsQueryArgs{} }},
		{"defender.status", Tier0, none},
		{"settings.get", Tier0, none},
		{"audit.list", Tier0, func() Args { return &PageArgs{} }},

		// Tier 1: safe actions.
		{"defender.scan_quick", Tier1, none},
		{"defender.scan_full", Tier1, none},
		{"defender.scan_custom", Tier1, func() Args { return &ScanCustomArgs{} }},
		{"defender.update_signatures", Tier1, none},
		{"defender.scan_cancel", Tier1, none},
		{"posture.rescan", Tier1, none},
		{"alerts.acknowledge", Tier1, alertOnly},
		{"vault.scan_start", Tier1, none},
		{"owner_key.approve", Tier1, func() Args { return &OwnerKeyApproveArgs{} }},
		{"remote.consent_accept", Tier1, func() Args { return &RemoteConsentArgs{} }},
		{"remote.consent_deny", Tier1, func() Args { return &RemoteConsentArgs{} }},
		{"remote.disconnect", Tier1, none},

		// Tier 2: privileged actions, admin pipe and elevated token only.
		{"guard.process_kill", Tier2, func() Args { return &ProcessKillArgs{} }},
		{"guard.file_quarantine", Tier2, func() Args { return &FileQuarantineArgs{} }},
		{"guard.file_restore", Tier2, func() Args { return &QuarantineIDArgs{} }},
		{"guard.firewall_block_ip", Tier2, func() Args { return &FirewallBlockIPArgs{} }},
		{"guard.firewall_block_program", Tier2, func() Args { return &FirewallBlockProgramArgs{} }},
		{"guard.firewall_unblock", Tier2, func() Args { return &FirewallUnblockArgs{} }},
		{"guard.persistence_disable", Tier2, func() Args { return &PersistIDArgs{} }},
		{"guard.persistence_restore", Tier2, func() Args { return &PersistIDArgs{} }},
		{"guard.isolate_enable", Tier2, func() Args { return &IsolateEnableArgs{} }},
		{"guard.isolate_disable", Tier2, none},
		{"defender.harden", Tier2, func() Args { return &DefenderHardenArgs{} }},
		{"posture.fix_apply", Tier2, func() Args { return &PostureFixArgs{} }},
		{"alerts.resolve", Tier2, func() Args { return &AlertResolveArgs{} }},
		{"alerts.mark_false_positive", Tier2, func() Args { return &AlertFalsePositiveArgs{} }},
		{"settings.set", Tier2, func() Args { return &SettingsSetArgs{} }},
	}
}

// NoArgs is for commands without arguments. Only an empty object is valid.
type NoArgs struct{}

// Validate implements Args.
func (*NoArgs) Validate() *Error { return nil }

// ScanCustomArgs specifies a local file, folder, or drive root for defender.scan_custom.
type ScanCustomArgs struct {
	Path string `json:"path"`
}

// Validate implements Args.
func (a *ScanCustomArgs) Validate() *Error {
	if !ValidateScanPathSyntax(a.Path) {
		return badRequest("path must be an existing local file, folder, or drive root")
	}
	return nil
}

// AlertIDArgs identifies 1 alert.
type AlertIDArgs struct {
	AlertID string `json:"alert_id"`
}

// OwnerKeyApproveArgs identifies 1 pending owner key approval request.
type OwnerKeyApproveArgs struct {
	RequestID string `json:"request_id"`
}

// Validate implements Args.
func (a *OwnerKeyApproveArgs) Validate() *Error {
	if !IsUUID(a.RequestID) {
		return badRequest("request_id must be a UUID")
	}
	return nil
}

// RemoteConsentArgs identifies 1 pending attended remote session consent request.
type RemoteConsentArgs struct {
	SessionID string `json:"session_id"`
}

// Validate implements Args.
func (a *RemoteConsentArgs) Validate() *Error {
	if !IsUUID(a.SessionID) {
		return badRequest("session_id must be a UUID")
	}
	return nil
}

// Validate implements Args.
func (a *AlertIDArgs) Validate() *Error {
	if !IsUUID(a.AlertID) {
		return badRequest("alert_id must be a UUID")
	}
	return nil
}

// PageArgs is a limit plus optional cursor. Limit 0 means the default.
type PageArgs struct {
	Limit  int    `json:"limit"`
	Cursor string `json:"cursor"`
}

// Validate implements Args.
func (a *PageArgs) Validate() *Error {
	if a.Limit < 0 || a.Limit > 500 {
		return badRequest("limit must be between 1 and 500")
	}
	if a.Cursor != "" && !IsCursor(a.Cursor) {
		return badRequest("cursor is malformed")
	}
	return nil
}

// PostureListArgs optionally filters by group.
type PostureListArgs struct {
	Group string `json:"group"`
}

var postureGroups = map[string]bool{
	"": true, "protection": true, "updates": true, "accounts": true,
	"network": true, "data": true, "backup": true,
}

// Validate implements Args.
func (a *PostureListArgs) Validate() *Error {
	if !postureGroups[a.Group] {
		return badRequest("group is not a known posture group")
	}
	return nil
}

// AlertsListArgs filters the alert list.
type AlertsListArgs struct {
	Status string `json:"status"`
	PageArgs
}

var alertStatuses = map[string]bool{
	"": true, "new": true, "acknowledged": true, "resolved": true, "false_positive": true,
}

// Validate implements Args.
func (a *AlertsListArgs) Validate() *Error {
	if !alertStatuses[a.Status] {
		return badRequest("status is not a known alert status")
	}
	return a.PageArgs.Validate()
}

// EventsQueryArgs queries RES events in a bounded window.
type EventsQueryArgs struct {
	Category string `json:"category"`
	From     string `json:"from"`
	To       string `json:"to"`
	Limit    int    `json:"limit"`
}

var eventCategories = map[string]bool{
	"process": true, "file": true, "network": true, "dns": true, "logon": true,
	"persistence": true, "defender": true, "posture": true, "ruru": true,
}

// MaxQueryWindow is the longest time range events.query accepts.
const MaxQueryWindow = 24 * time.Hour

// Validate implements Args.
func (a *EventsQueryArgs) Validate() *Error {
	if !eventCategories[a.Category] {
		return badRequest("category is not a known event category")
	}
	from, ok1 := ParseTime(a.From)
	to, ok2 := ParseTime(a.To)
	if !ok1 || !ok2 {
		return badRequest("from and to must be RFC 3339 times")
	}
	if !to.After(from) || to.Sub(from) > MaxQueryWindow {
		return badRequest("time window must be positive and at most 24 hours")
	}
	if a.Limit < 1 || a.Limit > 1000 {
		return badRequest("limit must be between 1 and 1000")
	}
	return nil
}

// ProcessKillArgs needs both pid and process_guid so a reused PID is never
// killed by mistake.
type ProcessKillArgs struct {
	PID         uint32 `json:"pid"`
	ProcessGUID string `json:"process_guid"`
}

// Validate implements Args.
func (a *ProcessKillArgs) Validate() *Error {
	if a.PID == 0 || a.PID == 4 {
		return newErr(ErrProtectedTarget, "this process is protected")
	}
	if !IsUUID(a.ProcessGUID) {
		return badRequest("process_guid must be a UUID")
	}
	return nil
}

// FileQuarantineArgs names a file and its expected hash.
type FileQuarantineArgs struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Validate implements Args.
func (a *FileQuarantineArgs) Validate() *Error {
	if !ValidatePathSyntax(a.Path) {
		return badRequest("path is not allowed")
	}
	if !IsSHA256(a.SHA256) {
		return badRequest("sha256 must be 64 lower case hex characters")
	}
	return nil
}

// QuarantineIDArgs identifies a quarantined item.
type QuarantineIDArgs struct {
	QuarantineID string `json:"quarantine_id"`
}

// Validate implements Args.
func (a *QuarantineIDArgs) Validate() *Error {
	if !IsUUID(a.QuarantineID) {
		return badRequest("quarantine_id must be a UUID")
	}
	return nil
}

// FirewallBlockIPArgs blocks 1 remote address.
type FirewallBlockIPArgs struct {
	RemoteIP     string `json:"remote_ip"`
	Direction    string `json:"direction"`
	ExpiresHours int    `json:"expires_hours"`
}

// Validate implements Args.
func (a *FirewallBlockIPArgs) Validate() *Error {
	if _, ok := ParseBlockableIP(a.RemoteIP); !ok {
		return badRequest("remote_ip is not a blockable address")
	}
	switch a.Direction {
	case "inbound", "outbound", "both":
	default:
		return badRequest("direction must be inbound, outbound or both")
	}
	if a.ExpiresHours < 0 || a.ExpiresHours > 720 {
		return badRequest("expires_hours must be between 0 and 720")
	}
	return nil
}

// FirewallBlockProgramArgs blocks 1 program from the network.
type FirewallBlockProgramArgs struct {
	ImagePath string `json:"image_path"`
}

// Validate implements Args.
func (a *FirewallBlockProgramArgs) Validate() *Error {
	if !ValidatePathSyntax(a.ImagePath) {
		return badRequest("image_path is not allowed")
	}
	return nil
}

// FirewallUnblockArgs removes a rule that Ruru created.
type FirewallUnblockArgs struct {
	RuleID string `json:"rule_id"`
}

// Validate implements Args.
func (a *FirewallUnblockArgs) Validate() *Error {
	if !reRuruRuleID.MatchString(a.RuleID) {
		return badRequest("rule_id must be a Ruru firewall rule")
	}
	return nil
}

// PersistIDArgs identifies a persistence entry Ruru has recorded.
type PersistIDArgs struct {
	PersistID string `json:"persist_id"`
}

// Validate implements Args.
func (a *PersistIDArgs) Validate() *Error {
	if !IsUUID(a.PersistID) {
		return badRequest("persist_id must be a UUID")
	}
	return nil
}

// IsolateEnableArgs requires an explicit confirmation.
type IsolateEnableArgs struct {
	Confirm bool `json:"confirm"`
}

// Validate implements Args.
func (a *IsolateEnableArgs) Validate() *Error {
	if !a.Confirm {
		return badRequest("confirm must be true")
	}
	return nil
}

// HardenSettings lists the only Defender changes Ruru may make. Every entry
// increases protection; there is deliberately no way to weaken Defender.
var HardenSettings = map[string]bool{
	"real_time_protection_on":          true,
	"cloud_protection_on":              true,
	"sample_submission_safe":           true,
	"pua_protection_on":                true,
	"network_protection_on":            true,
	"controlled_folder_access_on":      true,
	"asr_office_child_processes_block": true,
	"asr_credential_theft_lsass_block": true,
	"asr_email_executable_block":       true,
	"asr_obfuscated_scripts_block":     true,
}

// DefenderHardenArgs selects 1 allow listed hardening setting.
type DefenderHardenArgs struct {
	Setting string `json:"setting"`
}

// Validate implements Args.
func (a *DefenderHardenArgs) Validate() *Error {
	if !HardenSettings[a.Setting] {
		return badRequest("setting is not an allowed hardening change")
	}
	return nil
}

// PostureFixArgs names a posture check to fix.
type PostureFixArgs struct {
	CheckID string `json:"check_id"`
}

// Validate implements Args.
func (a *PostureFixArgs) Validate() *Error {
	if !rePostureID.MatchString(a.CheckID) {
		return badRequest("check_id must look like RURU-POS-0000")
	}
	return nil
}

// AlertResolveArgs resolves an alert with an optional note.
type AlertResolveArgs struct {
	AlertID string `json:"alert_id"`
	Note    string `json:"note"`
}

// Validate implements Args.
func (a *AlertResolveArgs) Validate() *Error {
	if !IsUUID(a.AlertID) {
		return badRequest("alert_id must be a UUID")
	}
	if !IsCleanText(a.Note, 0, 512) {
		return badRequest("note must be plain text up to 512 bytes")
	}
	return nil
}

// AlertFalsePositiveArgs marks an alert as safe, with a reason.
type AlertFalsePositiveArgs struct {
	AlertID string `json:"alert_id"`
	Reason  string `json:"reason"`
}

// Validate implements Args.
func (a *AlertFalsePositiveArgs) Validate() *Error {
	if !IsUUID(a.AlertID) {
		return badRequest("alert_id must be a UUID")
	}
	if !IsCleanText(a.Reason, 1, 512) {
		return badRequest("reason must be plain text, 1 to 512 bytes")
	}
	return nil
}

// SettingsSetArgs changes user settings. Pointer fields are optional; only
// fields that are present change.
type SettingsSetArgs struct {
	UIMode            *string   `json:"ui_mode"`
	AutoResponseRules *[]string `json:"auto_response_rules"`
}

// Validate implements Args.
func (a *SettingsSetArgs) Validate() *Error {
	if a.UIMode == nil && a.AutoResponseRules == nil {
		return badRequest("no settings given")
	}
	if a.UIMode != nil && *a.UIMode != "simple" && *a.UIMode != "expert" {
		return badRequest("ui_mode must be simple or expert")
	}
	if a.AutoResponseRules != nil {
		rules := *a.AutoResponseRules
		if len(rules) > 256 {
			return badRequest("too many auto_response_rules")
		}
		seen := make(map[string]bool, len(rules))
		for _, r := range rules {
			if !reRuleID.MatchString(r) || seen[r] {
				return badRequest("auto_response_rules contains an invalid or repeated rule id")
			}
			seen[r] = true
		}
	}
	return nil
}
