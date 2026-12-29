// SPDX-License-Identifier: AGPL-3.0-only
package settings

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
)

var reDriveRoot = regexp.MustCompile(`^[A-Za-z]:\\*$`)

// FloorViolation describes a setting in a policy that attempted to cross the
// hardcoded ADR-029 security floor without a valid agent-verified 2-admin timed approval.
type FloorViolation struct {
	Key    string `json:"key"`
	Area   string `json:"area"`
	Detail string `json:"detail"`
}

// IsDangerousExclusion reports whether an exclusion path targets a drive root,
// wildcard, or system-wide directory that violates the ADR-029 weakening floor.
func IsDangerousExclusion(raw string) bool {
	p := strings.TrimSpace(raw)
	if p == "" {
		return true
	}
	if strings.ContainsAny(p, "*?") {
		return true
	}
	norm := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	if norm == `\` || norm == `%systemdrive%` || norm == `%systemdrive%\` || norm == `%windir%` || norm == `%systemroot%` {
		return true
	}
	if reDriveRoot.MatchString(norm) {
		return true
	}
	cleaned := strings.ToLower(filepath.Clean(norm))
	if reDriveRoot.MatchString(cleaned) || cleaned == `\` || cleaned == `.` {
		return true
	}
	return false
}

// WeakeningCommandPayload produces the exact deterministic command bytes bound
// into each WebAuthn assertion challenge: device_id, setting_key, desired_value,
// issued_by, issued_at, and expires_at. An approval can therefore never be
// replayed for another device, another setting, a different value, or a longer window.
func WeakeningCommandPayload(a WeakeningApproval) ([]byte, error) {
	if strings.TrimSpace(a.DeviceID) == "" {
		return nil, fmt.Errorf("%w: missing device_id", ErrWeakeningRefused)
	}
	if strings.TrimSpace(a.SettingKey) == "" {
		return nil, fmt.Errorf("%w: missing setting_key", ErrWeakeningRefused)
	}
	if strings.TrimSpace(a.IssuedBy) == "" {
		return nil, fmt.Errorf("%w: missing issued_by", ErrWeakeningRefused)
	}
	if a.IssuedAt.IsZero() || a.ExpiresAt.IsZero() {
		return nil, fmt.Errorf("%w: issued_at and expires_at are required", ErrWeakeningRefused)
	}

	payload := struct {
		DeviceID     string `json:"device_id"`
		SettingKey   string `json:"setting_key"`
		DesiredValue any    `json:"desired_value"`
		IssuedBy     string `json:"issued_by"`
		IssuedAt     string `json:"issued_at"`
		ExpiresAt    string `json:"expires_at"`
	}{
		DeviceID:     strings.TrimSpace(a.DeviceID),
		SettingKey:   strings.TrimSpace(a.SettingKey),
		DesiredValue: a.DesiredValue,
		IssuedBy:     strings.TrimSpace(a.IssuedBy),
		IssuedAt:     a.IssuedAt.UTC().Format(time.RFC3339Nano),
		ExpiresAt:    a.ExpiresAt.UTC().Format(time.RFC3339Nano),
	}
	return json.Marshal(payload)
}

// VerifyWeakeningApproval cryptographically verifies a WeakeningApproval using
// internal/approval.VerifyQuorumAdmins against the agent's pinned Client
// manifest and relying party. It returns a new WeakeningApproval copy with
// unexported verified=true and verifiedAdmins populated ONLY when:
//   - a.DeviceID matches deviceID;
//   - IssuedAt and ExpiresAt form a valid window <= MaxWeakeningDuration;
//   - WebAuthn assertions verify for at least 2 distinct admins excluding IssuedBy.
func VerifyWeakeningApproval(raw WeakeningApproval, deviceID string, manifest *approval.Manifest, rp approval.RelyingParty) (*WeakeningApproval, error) {
	if manifest == nil {
		return nil, fmt.Errorf("%w: approval manifest not configured", ErrWeakeningRefused)
	}
	if strings.TrimSpace(deviceID) == "" || strings.TrimSpace(raw.DeviceID) != strings.TrimSpace(deviceID) {
		return nil, fmt.Errorf("%w: approval device_id %q does not match this device %q", ErrWeakeningRefused, raw.DeviceID, deviceID)
	}
	if raw.IssuedAt.IsZero() || raw.ExpiresAt.IsZero() || !raw.ExpiresAt.After(raw.IssuedAt) {
		return nil, fmt.Errorf("%w: invalid approval validity window", ErrWeakeningRefused)
	}
	if raw.ExpiresAt.Sub(raw.IssuedAt) > MaxWeakeningDuration {
		return nil, fmt.Errorf("%w: approval duration exceeds max %s", ErrWeakeningRefused, MaxWeakeningDuration)
	}

	cmdPayload, err := WeakeningCommandPayload(raw)
	if err != nil {
		return nil, err
	}

	// Verify assertions via internal/approval; request at least 2 distinct admins.
	admins, err := approval.VerifyQuorumAdmins(manifest, raw.Assertions, cmdPayload, rp, 2)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWeakeningRefused, err)
	}

	// Exclude issuer from approvers; still require 2 distinct non-issuer admins.
	issuer := strings.TrimSpace(raw.IssuedBy)
	nonIssuer := make([]string, 0, len(admins))
	for _, adm := range admins {
		if !strings.EqualFold(adm, issuer) {
			nonIssuer = append(nonIssuer, adm)
		}
	}
	if len(nonIssuer) < 2 {
		return nil, fmt.Errorf("%w: issuer %q cannot count toward the 2-admin quorum", ErrWeakeningRefused, issuer)
	}

	out := raw
	out.verified = true
	out.verifiedAdmins = nonIssuer
	return &out, nil
}

// approvalAllowsSetting reports whether a verified approval is currently active
// for the exact (deviceID, settingKey, desiredValue) at time now.
func approvalAllowsSetting(a *WeakeningApproval, deviceID, settingKey string, desiredValue any, now time.Time) (active bool, expired bool) {
	if a == nil || !a.verified || len(a.verifiedAdmins) < 2 {
		return false, false
	}
	if strings.TrimSpace(a.DeviceID) != strings.TrimSpace(deviceID) {
		return false, false
	}
	if strings.TrimSpace(a.SettingKey) != settingKey {
		return false, false
	}
	if !desiredValuesMatch(a.DesiredValue, desiredValue) {
		return false, false
	}
	if now.Before(a.IssuedAt) {
		return false, false
	}
	if !now.Before(a.ExpiresAt) {
		return false, true
	}
	return true, false
}

func desiredValuesMatch(a, b any) bool {
	ab, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return reflect.DeepEqual(a, b)
	}
	return string(ab) == string(bb)
}

// EnforceWeakeningFloor applies the hardcoded ADR-029 security floor to policy
// for deviceID. If policy.WeakeningApproval is present and not yet verified,
// it is cryptographically verified via manifest and rp; unverified or forged
// approvals are always refused.
func EnforceWeakeningFloor(policy DesiredPolicy, deviceID string, manifest *approval.Manifest, rp approval.RelyingParty, now time.Time) (effective DesiredPolicy, violations []FloorViolation, expired bool) {
	effective = policy
	if len(policy.Defender.Exclusions) > 0 {
		effective.Defender.Exclusions = append([]string(nil), policy.Defender.Exclusions...)
	}

	var verifiedApproval *WeakeningApproval
	var verifyErr error
	if policy.WeakeningApproval != nil {
		if policy.WeakeningApproval.IsVerified() {
			verifiedApproval = policy.WeakeningApproval
		} else {
			verifiedApproval, verifyErr = VerifyWeakeningApproval(*policy.WeakeningApproval, deviceID, manifest, rp)
		}
	}

	checkOverride := func(settingKey string, desiredVal any) (bool, string) {
		if verifiedApproval != nil {
			ok, exp := approvalAllowsSetting(verifiedApproval, deviceID, settingKey, desiredVal, now)
			if exp {
				expired = true
				return false, "2-admin weakening approval expired; automatically reverted to safe floor"
			}
			if ok {
				return true, ""
			}
			return false, fmt.Sprintf("approval is bound to (%s, %s), not (%s, %s)",
				verifiedApproval.DeviceID, verifiedApproval.SettingKey, deviceID, settingKey)
		}
		if verifyErr != nil {
			return false, verifyErr.Error()
		}
		return false, "requires agent-verified 2-admin WebAuthn timed approval"
	}

	// 1. Defender real-time protection floor.
	if effective.Defender.Managed && !effective.Defender.RealTimeProtection {
		if ok, reason := checkOverride("defender.real_time_protection", false); !ok {
			effective.Defender.RealTimeProtection = true
			violations = append(violations, FloorViolation{
				Key:    "defender.real_time_protection",
				Area:   "defender",
				Detail: "refused turning off Defender real-time protection: " + reason,
			})
		}
	}

	// 2. Drive-root / wildcard Defender exclusions floor.
	if effective.Defender.Managed && len(effective.Defender.Exclusions) > 0 {
		hasDangerous := false
		for _, ex := range effective.Defender.Exclusions {
			if IsDangerousExclusion(ex) {
				hasDangerous = true
				break
			}
		}
		if hasDangerous {
			if ok, reason := checkOverride("defender.exclusions", effective.Defender.Exclusions); !ok {
				safeExcl := make([]string, 0, len(effective.Defender.Exclusions))
				for _, ex := range effective.Defender.Exclusions {
					if IsDangerousExclusion(ex) {
						violations = append(violations, FloorViolation{
							Key:    "defender.exclusions",
							Area:   "defender",
							Detail: fmt.Sprintf("refused drive-root or wildcard exclusion %q: %s", ex, reason),
						})
						continue
					}
					safeExcl = append(safeExcl, ex)
				}
				effective.Defender.Exclusions = safeExcl
			}
		}
	}

	// 3. SMBv1 must stay disabled.
	if effective.SMBv1.Managed && !effective.SMBv1.Disabled {
		if ok, reason := checkOverride("smbv1.disabled", false); !ok {
			effective.SMBv1.Disabled = true
			violations = append(violations, FloorViolation{
				Key:    "smbv1.disabled",
				Area:   "smbv1",
				Detail: "refused enabling SMBv1: " + reason,
			})
		}
	}

	// 4. UAC cannot be disabled or set to never_notify.
	if effective.UAC.Managed && (effective.UAC.Level == "disabled" || effective.UAC.Level == "never_notify") {
		if ok, reason := checkOverride("uac.level", effective.UAC.Level); !ok {
			effective.UAC.Level = "prompting_secure_desktop"
			violations = append(violations, FloorViolation{
				Key:    "uac.level",
				Area:   "uac",
				Detail: "refused disabling UAC: " + reason,
			})
		}
	}

	// 5. All Windows Firewall profiles cannot be disabled together.
	if effective.Firewall.Managed && !effective.Firewall.Domain.Enabled && !effective.Firewall.Private.Enabled && !effective.Firewall.Public.Enabled {
		if ok, reason := checkOverride("firewall.profiles", false); !ok {
			effective.Firewall.Domain.Enabled = true
			effective.Firewall.Private.Enabled = true
			effective.Firewall.Public.Enabled = true
			violations = append(violations, FloorViolation{
				Key:    "firewall.profiles",
				Area:   "firewall",
				Detail: "refused disabling all Windows Firewall profiles: " + reason,
			})
		}
	}

	return effective, violations, expired
}

// EnforceWeakeningFloorV2 applies the hardcoded ADR-029 security floor to DesiredPolicyV2
// for deviceID. This extends EnforceWeakeningFloor to cover new V2 settings including
// CloudBlockLevel, ControlledFolderAccess, ASR rules, ScheduledScan, and SignatureUpdateIntervalHours.
func EnforceWeakeningFloorV2(policy DesiredPolicyV2, deviceID string, manifest *approval.Manifest, rp approval.RelyingParty, now time.Time) (effective DesiredPolicyV2, violations []FloorViolation, expired bool) {
	effective = policy

	var verifiedApproval *WeakeningApproval
	var verifyErr error
	if policy.WeakeningApproval != nil {
		if policy.WeakeningApproval.IsVerified() {
			verifiedApproval = policy.WeakeningApproval
		} else {
			verifiedApproval, verifyErr = VerifyWeakeningApproval(*policy.WeakeningApproval, deviceID, manifest, rp)
		}
	}

	checkOverride := func(settingKey string, desiredVal any) (bool, string) {
		if verifiedApproval != nil {
			ok, exp := approvalAllowsSetting(verifiedApproval, deviceID, settingKey, desiredVal, now)
			if exp {
				expired = true
				return false, "2-admin weakening approval expired; automatically reverted to safe floor"
			}
			if ok {
				return true, ""
			}
			return false, fmt.Sprintf("approval is bound to (%s, %s), not (%s, %s)",
				verifiedApproval.DeviceID, verifiedApproval.SettingKey, deviceID, settingKey)
		}
		if verifyErr != nil {
			return false, verifyErr.Error()
		}
		return false, "requires agent-verified 2-admin WebAuthn timed approval"
	}

	// 1. Defender real-time protection floor (also in legacy, but keep for V2).
	if effective.Defender.Managed && !effective.Defender.RealTimeProtection {
		if ok, reason := checkOverride("defender.real_time_protection", false); !ok {
			effective.Defender.RealTimeProtection = true
			violations = append(violations, FloorViolation{
				Key:    "defender.real_time_protection",
				Area:   "defender",
				Detail: "refused turning off Defender real-time protection: " + reason,
			})
		}
	}

	// 2. Cloud block level floor: must be at least "high".
	if effective.Defender.Managed && effective.Defender.CloudBlockLevel != "" {
		level := effective.Defender.CloudBlockLevel
		if level == CloudBlockDefault || level == CloudBlockHigh {
			// High is allowed, Default is not (must be at least High)
			if ok, reason := checkOverride("defender.cloud_block_level", level); !ok {
				effective.Defender.CloudBlockLevel = CloudBlockHigh
				violations = append(violations, FloorViolation{
					Key:    "defender.cloud_block_level",
					Area:   "defender",
					Detail: fmt.Sprintf("refused lowering cloud block level to %q: %s", level, reason),
				})
			}
		}
	}

	// 3. Controlled Folder Access floor: must not be "off" when managed.
	if effective.Defender.Managed && effective.Defender.ControlledFolderAccess == CFAOff {
		if ok, reason := checkOverride("defender.controlled_folder_access", CFAOff); !ok {
			effective.Defender.ControlledFolderAccess = CFAAudit
			violations = append(violations, FloorViolation{
				Key:    "defender.controlled_folder_access",
				Area:   "defender",
				Detail: "refused turning off Controlled Folder Access: " + reason,
			})
		}
	}

	// 4. ASR rules floor: critical rules must not be "off".
	if effective.Defender.Managed && len(effective.ASR) > 0 {
		criticalASRGuids := map[string]bool{
			ASRGuidLSASSCredentialTheft:    true,
			ASRGuidVulnerableSignedDrivers: true,
			ASRGuidWMIEventSubscription:    true,
		}
		for guid, state := range effective.ASR {
			if criticalASRGuids[guid] && state == ASROff {
				if ok, reason := checkOverride("asr."+guid, ASROff); !ok {
					effective.ASR[guid] = ASRAudit
					violations = append(violations, FloorViolation{
						Key:    "asr." + guid,
						Area:   "asr",
						Detail: fmt.Sprintf("refused turning off critical ASR rule %s: %s", guid, reason),
					})
				}
			}
		}
	}

	// 5. Scheduled scan floor: must not be disabled when managed.
	if effective.Defender.Managed && effective.Defender.ScheduledScan == nil {
		if ok, reason := checkOverride("defender.scheduled_scan", nil); !ok {
			effective.Defender.ScheduledScan = &ScanSchedule{
				Type:      "quick",
				Frequency: "daily",
				Time:      "02:00",
			}
			violations = append(violations, FloorViolation{
				Key:    "defender.scheduled_scan",
				Area:   "defender",
				Detail: "refused disabling scheduled scan: " + reason,
			})
		}
	}

	// 6. Signature update interval floor: must not exceed 24 hours.
	if effective.Defender.Managed && effective.Defender.SignatureUpdateIntervalHours > 24 {
		if ok, reason := checkOverride("defender.signature_update_interval", effective.Defender.SignatureUpdateIntervalHours); !ok {
			effective.Defender.SignatureUpdateIntervalHours = 24
			violations = append(violations, FloorViolation{
				Key:    "defender.signature_update_interval",
				Area:   "defender",
				Detail: fmt.Sprintf("refused signature update interval > 24 hours: %s", reason),
			})
		}
	}

	// 7. Drive-root / wildcard Defender exclusions floor.
	if effective.Defender.Managed && (len(effective.Exclusions.Paths) > 0 || len(effective.Exclusions.Extensions) > 0 || len(effective.Exclusions.Processes) > 0) {
		hasDangerous := false
		allExcl := make([]string, 0, len(effective.Exclusions.Paths)+len(effective.Exclusions.Extensions)+len(effective.Exclusions.Processes))
		for _, ex := range effective.Exclusions.Paths {
			allExcl = append(allExcl, ex.Value)
		}
		for _, ex := range effective.Exclusions.Extensions {
			allExcl = append(allExcl, ex.Value)
		}
		for _, ex := range effective.Exclusions.Processes {
			allExcl = append(allExcl, ex.Value)
		}
		for _, ex := range allExcl {
			if IsDangerousExclusion(ex) {
				hasDangerous = true
				break
			}
		}
		if hasDangerous {
			if ok, reason := checkOverride("defender.exclusions", allExcl); !ok {
				safePaths := make([]ExclusionEntry, 0, len(effective.Exclusions.Paths))
				for _, ex := range effective.Exclusions.Paths {
					if IsDangerousExclusion(ex.Value) {
						violations = append(violations, FloorViolation{
							Key:    "defender.exclusions",
							Area:   "defender",
							Detail: fmt.Sprintf("refused drive-root or wildcard exclusion %q: %s", ex.Value, reason),
						})
						continue
					}
					safePaths = append(safePaths, ex)
				}
				safeExts := make([]ExclusionEntry, 0, len(effective.Exclusions.Extensions))
				for _, ex := range effective.Exclusions.Extensions {
					if IsDangerousExclusion(ex.Value) {
						violations = append(violations, FloorViolation{
							Key:    "defender.exclusions",
							Area:   "defender",
							Detail: fmt.Sprintf("refused drive-root or wildcard exclusion %q: %s", ex.Value, reason),
						})
						continue
					}
					safeExts = append(safeExts, ex)
				}
				safeProcs := make([]ExclusionEntry, 0, len(effective.Exclusions.Processes))
				for _, ex := range effective.Exclusions.Processes {
					if IsDangerousExclusion(ex.Value) {
						violations = append(violations, FloorViolation{
							Key:    "defender.exclusions",
							Area:   "defender",
							Detail: fmt.Sprintf("refused drive-root or wildcard exclusion %q: %s", ex.Value, reason),
						})
						continue
					}
					safeProcs = append(safeProcs, ex)
				}
				effective.Exclusions.Paths = safePaths
				effective.Exclusions.Extensions = safeExts
				effective.Exclusions.Processes = safeProcs
			}
		}
	}

	// 8. All Windows Firewall profiles cannot be disabled together.
	if effective.Firewall.Managed && !effective.Firewall.Domain.Enabled && !effective.Firewall.Private.Enabled && !effective.Firewall.Public.Enabled {
		if ok, reason := checkOverride("firewall.profiles", false); !ok {
			effective.Firewall.Domain.Enabled = true
			effective.Firewall.Private.Enabled = true
			effective.Firewall.Public.Enabled = true
			violations = append(violations, FloorViolation{
				Key:    "firewall.profiles",
				Area:   "firewall",
				Detail: "refused disabling all Windows Firewall profiles: " + reason,
			})
		}
	}

	return effective, violations, expired
}
