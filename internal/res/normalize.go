// SPDX-License-Identifier: AGPL-3.0-only
package res

import (
	"crypto/sha1" // #nosec G505 -- RFC 9562 UUID v5 requires SHA-1; used for deterministic process correlation IDs only.
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// ProcessGUIDNamespace is the canonical Ruru UUID v5 namespace defined in
// schema/res.md section 3: db5d9671-6077-468e-a60f-9828b9afb494.
const ProcessGUIDNamespace = "db5d9671-6077-468e-a60f-9828b9afb494"

var processGUIDNamespaceBytes = [16]byte{
	0xdb, 0x5d, 0x96, 0x71, 0x60, 0x77, 0x46, 0x8e,
	0xa6, 0x0f, 0x98, 0x28, 0xb9, 0xaf, 0xb4, 0x94,
}

// ProcessGUID computes a deterministic RFC 9562 UUID v5 string per
// schema/res.md section 3 using namespace db5d9671-6077-468e-a60f-9828b9afb494
// and name "<host.id>:<pid in decimal>:<start time as Unix nanoseconds>".
func ProcessGUID(hostID string, pid int, startTime time.Time) string {
	name := fmt.Sprintf("%s:%d:%d", hostID, pid, startTime.UTC().UnixNano())
	h := sha1.New() // #nosec G401 -- RFC 9562 UUID v5 specification mandates SHA-1.
	h.Write(processGUIDNamespaceBytes[:])
	h.Write([]byte(name))
	sum := h.Sum(nil)

	var u [16]byte
	copy(u[:], sum[:16])
	u[6] = (u[6] & 0x0f) | 0x50 // version 5
	u[8] = (u[8] & 0x3f) | 0x80 // RFC 4122 / 9562 variant

	var buf [36]byte
	hex.Encode(buf[0:8], u[0:4])
	buf[8] = '-'
	hex.Encode(buf[9:13], u[4:6])
	buf[13] = '-'
	hex.Encode(buf[14:18], u[6:8])
	buf[18] = '-'
	hex.Encode(buf[19:23], u[8:10])
	buf[23] = '-'
	hex.Encode(buf[24:36], u[10:16])
	return string(buf[:])
}

// TruncateUTF8 shortens s to at most maxBytes UTF-8 bytes on a valid UTF-8
// character boundary so multi byte runes are never split. It reports whether
// truncation occurred.
func TruncateUTF8(s string, maxBytes int) (string, bool) {
	if maxBytes <= 0 {
		return "", len(s) > 0
	}
	if len(s) <= maxBytes {
		return s, false
	}

	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

// NormalizeEvent applies the fixed schema/res.md section 6 processing order:
// 1. Cap raw command/persistence strings at 64 KiB.
// 2. Decode PowerShell -EncodedCommand into process.command_decoded.
// 3. Redact command_line, command_decoded, persist.target and persist.old_target.
// 4. Truncate every string and slice to its UTF-8 byte or item limit.
// Also populates lower case *_norm path fields and sanitises file.origin_url.
func NormalizeEvent(e *Event) {
	if e == nil {
		return
	}

	if e.RESVersion == "" {
		e.RESVersion = Version
	}

	truncated := false
	redacted := false

	trunc := func(dst *string, maxLen int) {
		v, did := TruncateUTF8(*dst, maxLen)
		*dst = v
		if did {
			truncated = true
		}
	}

	truncUser := func(u *User) {
		if u == nil {
			return
		}
		trunc(&u.SID, MaxUserSIDLen)
		trunc(&u.Name, MaxUserNameLen)
		trunc(&u.Domain, MaxUserDomainLen)
	}

	// Common envelope.
	trunc(&e.RESVersion, MaxRESVersionLen)
	trunc(&e.EventID, MaxEventIDLen)
	trunc(&e.Time, MaxTimeLen)
	trunc(&e.IngestTime, MaxTimeLen)
	trunc(&e.Action, MaxActionLen)
	trunc(&e.TenantID, MaxTenantIDLen)
	trunc(&e.GroupID, MaxGroupIDLen)

	// Host.
	trunc(&e.Host.ID, MaxHostIDLen)
	trunc(&e.Host.Name, MaxHostNameLen)
	trunc(&e.Host.OSBuild, MaxOSBuildLen)

	// User.
	truncUser(e.User)

	// Source.
	trunc(&e.Source.Collector, MaxCollectorLen)
	trunc(&e.Source.Provider, MaxProviderLen)
	trunc(&e.Source.RawID, MaxRawIDLen)

	// Process: step 1 cap -> step 2 decode -> step 3 redact -> step 4 truncate.
	if p := e.Process; p != nil {
		if p.Image != "" && p.ImageNorm == "" {
			p.ImageNorm = strings.ToLower(p.Image)
		}
		if p.CommandLine != "" {
			if len(p.CommandLine) > MaxRawRedactInput {
				truncated = true
			}
			cappedCmd, _ := TruncateUTF8(p.CommandLine, MaxRawRedactInput)
			if p.CommandDecoded == "" {
				p.CommandDecoded = DecodePowerShellEncodedCommand(cappedCmd)
			}
			redactedCmd, didRedact := RedactCommandLine(cappedCmd)
			p.CommandLine = redactedCmd
			if didRedact {
				redacted = true
			}
		}
		if p.CommandDecoded != "" {
			if len(p.CommandDecoded) > MaxRawRedactInput {
				truncated = true
			}
			cappedDec, _ := TruncateUTF8(p.CommandDecoded, MaxRawRedactInput)
			redactedDec, didRedact := RedactCommandLine(cappedDec)
			p.CommandDecoded = redactedDec
			if didRedact {
				redacted = true
			}
		}
		trunc(&p.GUID, MaxGUIDLen)
		trunc(&p.StartTime, MaxTimeLen)
		trunc(&p.Image, MaxPathLen)
		trunc(&p.ImageNorm, MaxPathLen)
		trunc(&p.Name, MaxProcessNameLen)
		trunc(&p.CommandLine, MaxCommandLineLen)
		trunc(&p.CommandDecoded, MaxCommandDecodedLen)
		trunc(&p.SHA256, MaxSHA256Len)
		if p.Signer != nil {
			trunc(&p.Signer.Subject, MaxSignerSubjectLen)
		}
		if p.Parent != nil {
			trunc(&p.Parent.GUID, MaxGUIDLen)
			trunc(&p.Parent.Image, MaxPathLen)
			trunc(&p.Parent.Name, MaxProcessNameLen)
		}
		truncUser(p.User)
	}

	// File.
	if f := e.File; f != nil {
		if f.Path != "" && f.PathNorm == "" {
			f.PathNorm = strings.ToLower(f.Path)
		}
		if f.OriginURL != "" {
			f.OriginURL = SanitizeOriginURL(f.OriginURL)
		}
		trunc(&f.Path, MaxPathLen)
		trunc(&f.PathNorm, MaxPathLen)
		trunc(&f.OldPath, MaxPathLen)
		trunc(&f.SHA256, MaxSHA256Len)
		trunc(&f.Extension, MaxFileExtensionLen)
		trunc(&f.OriginURL, MaxOriginURLLen)
	}

	// Network.
	if n := e.Net; n != nil {
		trunc(&n.LocalIP, MaxIPLen)
		trunc(&n.RemoteIP, MaxIPLen)
	}

	// DNS.
	if d := e.DNS; d != nil {
		trunc(&d.Query, MaxDNSQueryLen)
		trunc(&d.Type, MaxDNSTypeLen)
		if len(d.Answers) > MaxDNSAnswersCount {
			d.Answers = d.Answers[:MaxDNSAnswersCount]
			truncated = true
		}
		for i := range d.Answers {
			trunc(&d.Answers[i], MaxDNSAnswerLen)
		}
	}

	// Logon.
	if l := e.Logon; l != nil {
		trunc(&l.ID, MaxLogonIDLen)
		trunc(&l.SourceIP, MaxIPLen)
		trunc(&l.Workstation, MaxWorkstationLen)
		trunc(&l.FailureReason, MaxFailureReasonLen)
		truncUser(l.TargetUser)
		trunc(&l.Group, MaxGroupLen)
	}

	// Persistence: step 1 cap -> step 3 redact -> step 4 truncate.
	if per := e.Persist; per != nil {
		if per.Target != "" {
			if len(per.Target) > MaxRawRedactInput {
				truncated = true
			}
			redactedTarget, didRedact := RedactCommandLine(per.Target)
			per.Target = redactedTarget
			if didRedact {
				redacted = true
			}
		}
		if per.OldTarget != "" {
			if len(per.OldTarget) > MaxRawRedactInput {
				truncated = true
			}
			redactedOld, didRedact := RedactCommandLine(per.OldTarget)
			per.OldTarget = redactedOld
			if didRedact {
				redacted = true
			}
		}
		trunc(&per.Location, MaxPathLen)
		trunc(&per.Name, MaxPersistNameLen)
		trunc(&per.Target, MaxPersistTargetLen)
		trunc(&per.OldTarget, MaxPersistTargetLen)
	}

	// Defender.
	if def := e.Defender; def != nil {
		trunc(&def.ThreatName, MaxThreatNameLen)
		trunc(&def.ThreatID, MaxThreatIDLen)
		trunc(&def.Path, MaxPathLen)
		trunc(&def.ActionTaken, MaxActionTakenLen)
		trunc(&def.Setting, MaxDefenderSettingLen)
		trunc(&def.OldValue, MaxDefenderValueLen)
		trunc(&def.NewValue, MaxDefenderValueLen)
	}

	// Posture.
	if pos := e.Posture; pos != nil {
		trunc(&pos.CheckID, MaxPostureCheckIDLen)
		trunc(&pos.Expected, MaxPostureValueLen)
		trunc(&pos.Actual, MaxPostureValueLen)
	}

	// Ruru self events.
	if r := e.Ruru; r != nil {
		trunc(&r.Component, MaxRuruComponentLen)
		trunc(&r.Detail, MaxRuruDetailLen)
		trunc(&r.Command, MaxRuruCommandLen)
		trunc(&r.ClientImage, MaxPathLen)
	}

	// Normalise existing tags first.
	if len(e.Tags) > MaxTagsCount {
		e.Tags = e.Tags[:MaxTagsCount]
		truncated = true
	}
	for i := range e.Tags {
		trunc(&e.Tags[i], MaxTagLen)
	}

	// Ensure system tags are always recorded within MaxTagsCount.
	if redacted {
		e.Tags = appendSystemTag(e.Tags, TagRedacted)
	}
	if truncated {
		e.Tags = appendSystemTag(e.Tags, TagTruncated)
	}
}

func appendSystemTag(tags []string, tag string) []string {
	for _, existing := range tags {
		if existing == tag {
			return tags
		}
	}
	if len(tags) < MaxTagsCount {
		return append(tags, tag)
	}
	for i := len(tags) - 1; i >= 0; i-- {
		if tags[i] != TagRedacted && tags[i] != TagTruncated {
			tags[i] = tag
			return tags
		}
	}
	return tags
}

// NormalizeAlert enforces all RES v0.1 string and list limits on an Alert.
func NormalizeAlert(a *Alert) {
	if a == nil {
		return
	}
	a.AlertID, _ = TruncateUTF8(a.AlertID, MaxAlertIDLen)
	a.Time, _ = TruncateUTF8(a.Time, MaxTimeLen)
	a.RuleID, _ = TruncateUTF8(a.RuleID, MaxRuleIDLen)
	a.Title, _ = TruncateUTF8(a.Title, MaxAlertTitleLen)
	a.Explanation, _ = TruncateUTF8(a.Explanation, MaxAlertExplanationLen)

	if len(a.AttackTechniques) > MaxAttackTechniques {
		a.AttackTechniques = a.AttackTechniques[:MaxAttackTechniques]
	}
	for i := range a.AttackTechniques {
		a.AttackTechniques[i], _ = TruncateUTF8(a.AttackTechniques[i], MaxAttackTechniqueLen)
	}

	if len(a.Evidence) > MaxAlertEvidence {
		a.Evidence = a.Evidence[:MaxAlertEvidence]
	}
	for i := range a.Evidence {
		a.Evidence[i], _ = TruncateUTF8(a.Evidence[i], MaxEventIDLen)
	}

	if len(a.SuggestedActions) > MaxSuggestedActions {
		a.SuggestedActions = a.SuggestedActions[:MaxSuggestedActions]
	}
	for i := range a.SuggestedActions {
		a.SuggestedActions[i], _ = TruncateUTF8(a.SuggestedActions[i], MaxSuggestedActionLen)
	}
}

// ValidateEvent verifies that required envelope fields and enum values conform
// to schema/res.md v0.1.
func ValidateEvent(e *Event) error {
	if e == nil {
		return errors.New("event is nil")
	}
	if e.RESVersion != Version {
		return fmt.Errorf("unsupported res_version %q", e.RESVersion)
	}
	if e.EventID == "" {
		return errors.New("event_id is required")
	}
	if e.Time == "" {
		return errors.New("time is required")
	}
	if e.IngestTime == "" {
		return errors.New("ingest_time is required")
	}
	if !e.Category.Valid() {
		return fmt.Errorf("invalid category %q", e.Category)
	}
	if e.Action == "" {
		return errors.New("action is required")
	}
	if !e.Outcome.Valid() {
		return fmt.Errorf("invalid outcome %q", e.Outcome)
	}
	if e.Host.ID == "" {
		return errors.New("host.id is required")
	}
	if e.Source.Collector == "" {
		return errors.New("source.collector is required")
	}
	if e.Posture != nil && e.Posture.Weight != 0 && (e.Posture.Weight < 1 || e.Posture.Weight > 10) {
		return fmt.Errorf("posture.weight %d out of range 1..10", e.Posture.Weight)
	}
	return nil
}
