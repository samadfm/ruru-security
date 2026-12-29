// SPDX-License-Identifier: AGPL-3.0-only
package posture

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Common probe errors returned by OS backends.
var (
	ErrNotFound            = errors.New("registry key or value not found")
	ErrUnsupportedPlatform = errors.New("windows posture probes are only supported on windows")
)

const (
	uacPolicyPath         = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	smbv1ClientPath       = `SYSTEM\CurrentControlSet\Services\mrxsmb10`
	smbv1ServerPath       = `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`
	rdpLocalPath          = `SYSTEM\CurrentControlSet\Control\Terminal Server`
	rdpStationPath        = `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`
	rdpPolicyPath         = `SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`
	wuLastInstallPath     = `SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install`
	defenderNamespace     = `ROOT\Microsoft\Windows\Defender`
	securityCenterNS      = `ROOT\SecurityCenter2`
	cimv2Namespace        = `ROOT\CIMV2`
	maxWMIRows            = 256
	wmiBitLockerNamespace = `ROOT\CIMV2\Security\MicrosoftVolumeEncryption`
)

// RegistryReader abstracts read only HKLM Windows Registry queries.
type RegistryReader interface {
	ReadValue(path, name string) (any, error)
}

type smartScreenRegistryReader interface {
	ReadSmartScreenValue(path, name string) (any, error)
}

// WMIQuerier abstracts read only WMI COM queries.
type WMIQuerier interface {
	QueryRows(namespace, wql string, columns []string) ([]map[string]any, error)
}

// HostInspector abstracts OS level probes that require native Windows APIs
// beyond plain HKLM registry or standard WQL reads.
type HostInspector interface {
	SystemDriveEncryption() (string, error)
	InteractiveUserIsAdmin() (bool, error)
}

// SystemProbeReader implements ProbeReader using injectable OS backends so
// every probe and builtin can be unit tested deterministically with fakes.
type SystemProbeReader struct {
	Registry RegistryReader
	WMI      WMIQuerier
	Host     HostInspector
	Now      func() time.Time
}

// NewSystemProbeReader builds a SystemProbeReader from explicit backends.
func NewSystemProbeReader(reg RegistryReader, wmi WMIQuerier, host HostInspector) *SystemProbeReader {
	return &SystemProbeReader{
		Registry: reg,
		WMI:      wmi,
		Host:     host,
		Now:      time.Now,
	}
}

// Read executes a declarative or builtin posture probe safely.
func (r *SystemProbeReader) Read(probe Probe) (any, error) {
	if err := validateProbe("probe", probe); err != nil {
		return nil, err
	}

	switch probe.Type {
	case ProbeWMIProperty:
		return r.readWMIProperty(probe)
	case ProbeWMIAll:
		return r.readWMIAll(probe)
	case ProbeRegistryValue:
		return r.readRegistryValue(probe)
	case ProbeBuiltin:
		return r.readBuiltin(probe.Name)
	default:
		return nil, fmt.Errorf("unsupported probe type %q", probe.Type)
	}
}

// CheckRequirement evaluates a check precondition from Check.Requires.
func (r *SystemProbeReader) CheckRequirement(name string) (bool, error) {
	switch name {
	case RequirementDefenderActive:
		return r.checkDefenderIsActiveAV()
	default:
		return false, fmt.Errorf("unknown requirement %q", name)
	}
}

// BuildWQLSelect constructs a safe, deterministic WQL SELECT query from
// validated identifiers and escaped equality predicates.
func BuildWQLSelect(class, property string, where map[string]string) (string, error) {
	if !reWQLIdent.MatchString(class) {
		return "", fmt.Errorf("invalid WMI class %q", class)
	}
	if !reWQLIdent.MatchString(property) {
		return "", fmt.Errorf("invalid WMI property %q", property)
	}
	var b strings.Builder
	b.WriteString("SELECT ")
	b.WriteString(property)
	b.WriteString(" FROM ")
	b.WriteString(class)
	if len(where) > 0 {
		keys := make([]string, 0, len(where))
		for k := range where {
			if !reWQLIdent.MatchString(k) {
				return "", fmt.Errorf("invalid WMI where key %q", k)
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString(" WHERE ")
		for i, k := range keys {
			if i > 0 {
				b.WriteString(" AND ")
			}
			b.WriteString(k)
			b.WriteString(" = '")
			b.WriteString(EscapeWQLString(where[k]))
			b.WriteByte('\'')
		}
	}
	return b.String(), nil
}

func (r *SystemProbeReader) readWMIProperty(probe Probe) (any, error) {
	if r.WMI == nil {
		return nil, errors.New("WMI backend is nil")
	}
	wql, err := BuildWQLSelect(probe.Class, probe.Property, probe.Where)
	if err != nil {
		return nil, err
	}
	rows, err := r.WMI.QueryRows(probe.Namespace, wql, []string{probe.Property})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("WMI query returned 0 instances for %s.%s", probe.Class, probe.Property)
	}
	val, ok := rows[0][probe.Property]
	if !ok {
		return nil, fmt.Errorf("WMI property %s missing in result", probe.Property)
	}
	return val, nil
}

func (r *SystemProbeReader) readWMIAll(probe Probe) (any, error) {
	if r.WMI == nil {
		return nil, errors.New("WMI backend is nil")
	}
	wql, err := BuildWQLSelect(probe.Class, probe.Property, probe.Where)
	if err != nil {
		return nil, err
	}
	rows, err := r.WMI.QueryRows(probe.Namespace, wql, []string{probe.Property})
	if err != nil {
		return nil, err
	}
	values := make([]any, 0, len(rows))
	for _, row := range rows {
		values = append(values, row[probe.Property])
	}
	return values, nil
}

func (r *SystemProbeReader) readRegistryValue(probe Probe) (any, error) {
	if r.Registry == nil {
		return nil, errors.New("registry backend is nil")
	}
	if probe.Hive != "HKLM" {
		return nil, fmt.Errorf("unsupported registry hive %q", probe.Hive)
	}
	val, err := r.Registry.ReadValue(probe.Path, probe.Name)
	if errors.Is(err, ErrNotFound) {
		return Missing, nil
	}
	if err != nil {
		return nil, err
	}
	return val, nil
}

func (r *SystemProbeReader) readBuiltin(name string) (any, error) {
	switch name {
	case "uac_state":
		return r.evalUACState()
	case "smbv1_state":
		return r.evalSMBv1State()
	case "remote_desktop_state":
		return r.evalRemoteDesktopState()
	case "days_since_last_quality_update":
		return r.evalDaysSinceLastQualityUpdate()
	case "system_drive_encryption":
		return r.evalSystemDriveEncryption()
	case "interactive_user_is_admin":
		return r.evalInteractiveUserIsAdmin()
	case "defender_network_protection":
		return r.evalDefenderNetworkProtection()
	case "smartscreen_enabled":
		return r.evalSmartScreenEnabled()
	default:
		return nil, fmt.Errorf("unknown builtin probe %q", name)
	}
}

const (
	networkProtectionClass  = "MSFT_MpPreference"
	networkProtectionProp   = "EnableNetworkProtection"
	smartScreenPolicyPath   = `SOFTWARE\Policies\Microsoft\Windows\System`
	smartScreenExplorerPath = `SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer`
)

func (r *SystemProbeReader) evalDefenderNetworkProtection() (int64, error) {
	if r.WMI == nil {
		return 0, errors.New("WMI backend is nil")
	}
	wql, err := BuildWQLSelect(networkProtectionClass, networkProtectionProp, nil)
	if err != nil {
		return 0, err
	}
	rows, err := r.WMI.QueryRows(defenderNamespace, wql, []string{networkProtectionProp})
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, errors.New("defender network protection value is missing")
	}
	n, ok := toUint64(rows[0][networkProtectionProp])
	if !ok || n > 2 {
		return 0, fmt.Errorf("invalid Defender network protection value (%T)", rows[0][networkProtectionProp])
	}
	return int64(n), nil
}

func (r *SystemProbeReader) evalSmartScreenEnabled() (bool, error) {
	if r.Registry == nil {
		return false, errors.New("registry backend is nil")
	}
	read := r.Registry.ReadValue
	if specific, ok := r.Registry.(smartScreenRegistryReader); ok {
		read = specific.ReadSmartScreenValue
	}
	value, err := read(smartScreenPolicyPath, "EnableSmartScreen")
	if err == nil {
		n, ok := toUint64(value)
		if !ok || n > 1 {
			return false, fmt.Errorf("invalid SmartScreen policy value (%T)", value)
		}
		return n == 1, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return false, err
	}
	value, err = read(smartScreenExplorerPath, "SmartScreenEnabled")
	if errors.Is(err, ErrNotFound) {
		// No policy and no local choice: Windows keeps SmartScreen on by
		// default, and turning it off in Windows Security writes Off here.
		return true, nil
	}
	if err != nil {
		return false, err
	}
	mode, ok := value.(string)
	if !ok {
		return false, fmt.Errorf("invalid SmartScreen setting value (%T)", value)
	}
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "requireadmin", "warn":
		return true, nil
	case "off":
		return false, nil
	default:
		return false, fmt.Errorf("unknown SmartScreen setting")
	}
}

// evalUACState reads HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
// and returns disabled, never_notify, prompting, or prompting_secure_desktop.
func (r *SystemProbeReader) evalUACState() (string, error) {
	if r.Registry == nil {
		return "", errors.New("registry backend is nil")
	}
	enableLUA, found, err := r.readUint32(uacPolicyPath, "EnableLUA")
	if err != nil {
		return "", fmt.Errorf("read EnableLUA: %w", err)
	}
	if !found {
		return "", errors.New("EnableLUA value is missing")
	}
	if enableLUA == 0 {
		return "disabled", nil
	}

	consentAdmin, found, err := r.readUint32(uacPolicyPath, "ConsentPromptBehaviorAdmin")
	if err != nil {
		return "", fmt.Errorf("read ConsentPromptBehaviorAdmin: %w", err)
	}
	if !found {
		return "", errors.New("ConsentPromptBehaviorAdmin value is missing")
	}
	if consentAdmin == 0 {
		return "never_notify", nil
	}

	secureDesktop, found, err := r.readUint32(uacPolicyPath, "PromptOnSecureDesktop")
	if err != nil {
		return "", fmt.Errorf("read PromptOnSecureDesktop: %w", err)
	}
	if found && secureDesktop == 1 {
		return "prompting_secure_desktop", nil
	}
	return "prompting", nil
}

// evalSMBv1State uses fast registry reads for mrxsmb10 (client) and
// LanmanServer\Parameters\SMB1 (server). Missing keys mean not installed.
func (r *SystemProbeReader) evalSMBv1State() (string, error) {
	if r.Registry == nil {
		return "", errors.New("registry backend is nil")
	}

	clientEnabled := false
	startVal, found, err := r.readUint32(smbv1ClientPath, "Start")
	if err != nil {
		return "", fmt.Errorf("read mrxsmb10 Start: %w", err)
	}
	// Windows service start type 4 is SERVICE_DISABLED.
	if found && startVal != 4 {
		clientEnabled = true
	}

	serverEnabled := false
	smb1Val, found, err := r.readUint32(smbv1ServerPath, "SMB1")
	if err != nil {
		return "", fmt.Errorf("read LanmanServer SMB1: %w", err)
	}
	if found && smb1Val != 0 {
		serverEnabled = true
	}

	switch {
	case clientEnabled && serverEnabled:
		return "both_enabled", nil
	case clientEnabled:
		return "client_enabled", nil
	case serverEnabled:
		return "server_enabled", nil
	default:
		return "disabled", nil
	}
}

// evalRemoteDesktopState reads Terminal Server policy and local settings and
// returns disabled, enabled_with_nla, or enabled_without_nla.
func (r *SystemProbeReader) evalRemoteDesktopState() (string, error) {
	if r.Registry == nil {
		return "", errors.New("registry backend is nil")
	}

	// Group Policy overrides the local fDenyTSConnections setting when present.
	deny, found, err := r.readUint32(rdpPolicyPath, "fDenyTSConnections")
	if err != nil {
		return "", fmt.Errorf("read RDP policy fDenyTSConnections: %w", err)
	}
	if !found {
		deny, found, err = r.readUint32(rdpLocalPath, "fDenyTSConnections")
		if err != nil {
			return "", fmt.Errorf("read fDenyTSConnections: %w", err)
		}
		if !found {
			return "disabled", nil
		}
	}
	if deny != 0 {
		return "disabled", nil
	}

	nla, found, err := r.readUint32(rdpPolicyPath, "UserAuthentication")
	if err != nil {
		return "", fmt.Errorf("read RDP policy UserAuthentication: %w", err)
	}
	if !found {
		nla, found, err = r.readUint32(rdpStationPath, "UserAuthentication")
		if err != nil {
			return "", fmt.Errorf("read RDP-Tcp UserAuthentication: %w", err)
		}
	}
	if found && nla == 1 {
		return "enabled_with_nla", nil
	}
	return "enabled_without_nla", nil
}

// evalDaysSinceLastQualityUpdate determines the number of whole days since the
// most recent Windows OS quality update using Win32_QuickFixEngineering, with a
// fallback to WindowsUpdate\Auto Update\Results\Install\LastSuccessTime when no
// hotfix dates are present.
func (r *SystemProbeReader) evalDaysSinceLastQualityUpdate() (int, error) {
	nowFn := r.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	var latest time.Time
	var haveDate bool

	if r.WMI != nil {
		rows, err := r.WMI.QueryRows(
			cimv2Namespace,
			"SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering",
			[]string{"HotFixID", "InstalledOn"},
		)
		if err == nil {
			for _, row := range rows {
				raw, _ := row["InstalledOn"].(string)
				if ts, ok := parseUpdateDate(raw); ok {
					if !haveDate || ts.After(latest) {
						latest = ts
						haveDate = true
					}
				}
			}
		}
	}

	// Fallback only when QuickFixEngineering had no parseable install dates.
	if !haveDate && r.Registry != nil {
		val, err := r.Registry.ReadValue(wuLastInstallPath, "LastSuccessTime")
		if err == nil {
			if raw, ok := val.(string); ok {
				if ts, ok := parseUpdateDate(raw); ok {
					latest = ts
					haveDate = true
				}
			}
		} else if !errors.Is(err, ErrNotFound) {
			return 0, fmt.Errorf("read LastSuccessTime: %w", err)
		}
	}

	if !haveDate {
		return 0, errors.New("no Windows quality update install date found")
	}

	days := int(now.Sub(latest.UTC()).Hours() / 24)
	if days < 0 {
		days = 0
	}
	return days, nil
}

func (r *SystemProbeReader) evalSystemDriveEncryption() (string, error) {
	if r.Host == nil {
		return "", errors.New("host inspector backend is nil")
	}
	return r.Host.SystemDriveEncryption()
}

func (r *SystemProbeReader) evalInteractiveUserIsAdmin() (bool, error) {
	if r.Host == nil {
		return false, errors.New("host inspector backend is nil")
	}
	return r.Host.InteractiveUserIsAdmin()
}

// checkDefenderIsActiveAV returns false only when a third party antivirus
// product is actively enabled in ROOT\SecurityCenter2 while Defender is not
// active. If Defender is turned off with no replacement AV installed, this
// returns true so Defender checks run and report fail rather than not_applicable.
func (r *SystemProbeReader) checkDefenderIsActiveAV() (bool, error) {
	if r.WMI == nil {
		return false, errors.New("WMI backend is nil")
	}

	rows, err := r.WMI.QueryRows(
		securityCenterNS,
		"SELECT displayName, productState FROM AntiVirusProduct",
		[]string{"displayName", "productState"},
	)
	if err != nil {
		// Windows Server editions omit ROOT\SecurityCenter2; check whether
		// Defender WMI itself is present before giving up.
		defRows, defErr := r.WMI.QueryRows(
			defenderNamespace,
			"SELECT AMServiceEnabled FROM MSFT_MpComputerStatus",
			[]string{"AMServiceEnabled"},
		)
		if defErr == nil && len(defRows) > 0 {
			return true, nil
		}
		return false, fmt.Errorf("query AntiVirusProduct: %w", err)
	}

	var defenderActive bool
	var thirdPartyActive bool

	for _, row := range rows {
		name, _ := row["displayName"].(string)
		state, ok := toUint64(row["productState"])
		if !ok {
			continue
		}
		// Bits 12..15 of WSC productState encode scanner state (0x1 = enabled).
		scannerEnabled := ((state >> 12) & 0x0F) == 0x01
		if isMicrosoftDefenderName(name) {
			if scannerEnabled {
				defenderActive = true
			}
			continue
		}
		if scannerEnabled {
			thirdPartyActive = true
		}
	}

	if thirdPartyActive && !defenderActive {
		return false, nil
	}
	return true, nil
}

func isMicrosoftDefenderName(displayName string) bool {
	n := strings.ToLower(strings.TrimSpace(displayName))
	return n == "windows defender" || n == "microsoft defender antivirus"
}

func (r *SystemProbeReader) readUint32(path, name string) (uint32, bool, error) {
	val, err := r.Registry.ReadValue(path, name)
	if errors.Is(err, ErrNotFound) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	n, ok := toUint64(val)
	if !ok || n > 0xFFFFFFFF {
		return 0, false, fmt.Errorf("registry value %s\\%s is not a valid uint32 (%T)", path, name, val)
	}
	return uint32(n), true, nil
}

func toUint64(v any) (uint64, bool) {
	switch n := v.(type) {
	case uint:
		return uint64(n), true
	case uint8:
		return uint64(n), true
	case uint16:
		return uint64(n), true
	case uint32:
		return uint64(n), true
	case uint64:
		return n, true
	case int:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case int8:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case int16:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case int32:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case int64:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	default:
		return 0, false
	}
}

// parseUpdateDate parses date formats emitted by Win32_QuickFixEngineering
// (M/D/YYYY, YYYY-MM-DD, 16-hex Windows FILETIME) and Windows Update Registry
// timestamps (YYYY-MM-DD HH:MM:SS).
func parseUpdateDate(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}

	layouts := []string{
		"1/2/2006",
		"2006-01-02",
		"2006-01-02 15:04:05",
		time.RFC3339,
	}
	for _, layout := range layouts {
		if ts, err := time.Parse(layout, s); err == nil {
			return ts.UTC(), true
		}
	}

	// Some Windows hotfixes store InstalledOn as a 16-char hex Windows FILETIME
	// (100-nanosecond intervals since 1601-01-01 00:00:00 UTC).
	if len(s) == 16 {
		if ticks, err := strconv.ParseUint(s, 16, 64); err == nil && ticks > 0 {
			const epochDiff100ns = 116444736000000000
			if ticks > epochDiff100ns {
				unix100ns := ticks - epochDiff100ns
				sec := unix100ns / 10000000
				nsec := (unix100ns % 10000000) * 100
				if sec <= 1<<62 {
					return time.Unix(int64(sec), int64(nsec)).UTC(), true
				}
			}
		}
	}

	return time.Time{}, false
}
