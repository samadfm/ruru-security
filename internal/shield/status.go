// SPDX-License-Identifier: AGPL-3.0-only
package shield

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ErrUnsupportedPlatform is returned when WMI Defender queries run on non Windows hosts.
var ErrUnsupportedPlatform = errors.New("shield: Microsoft Defender WMI status is only supported on Windows")

// ErrNoDefenderStatus is returned when MSFT_MpComputerStatus yields no instances.
var ErrNoDefenderStatus = errors.New("shield: MSFT_MpComputerStatus returned no instances")

// MaxSignatureAgeDays is the default freshness threshold for Defender signatures.
const MaxSignatureAgeDays = 3

// DefenderStatus holds read only status fields from ROOT\Microsoft\Windows\Defender
// class MSFT_MpComputerStatus.
type DefenderStatus struct {
	AMServiceEnabled              bool      `json:"am_service_enabled"`
	AntivirusEnabled              bool      `json:"antivirus_enabled"`
	AntispywareEnabled            bool      `json:"antispyware_enabled"`
	RealTimeProtectionEnabled     bool      `json:"real_time_protection_enabled"`
	BehaviorMonitorEnabled        bool      `json:"behavior_monitor_enabled"`
	IOAVProtectionEnabled         bool      `json:"ioav_protection_enabled"`
	NISEnabled                    bool      `json:"nis_enabled"`
	OnAccessProtectionEnabled     bool      `json:"on_access_protection_enabled"`
	IsTamperProtected             bool      `json:"is_tamper_protected"`
	TamperProtectionSource        string    `json:"tamper_protection_source,omitempty"`
	AMProductVersion              string    `json:"am_product_version,omitempty"`
	AMEngineVersion               string    `json:"am_engine_version,omitempty"`
	AntivirusSignatureVersion     string    `json:"antivirus_signature_version,omitempty"`
	AntivirusSignatureAge         uint32    `json:"antivirus_signature_age"`
	AntivirusSignatureLastUpdated time.Time `json:"antivirus_signature_last_updated,omitzero"`
	QuickScanAge                  uint32    `json:"quick_scan_age"`
	FullScanAge                   uint32    `json:"full_scan_age"`
	ComputerState                 uint32    `json:"computer_state"`
}

// HealthReport summarises whether Defender is active, up to date and tamper protected.
type HealthReport struct {
	Healthy  bool           `json:"healthy"`
	Issues   []string       `json:"issues,omitempty"`
	Status   DefenderStatus `json:"status"`
	ReadTime time.Time      `json:"read_time"`
}

// StatusReader reads current Microsoft Defender status. Implementations exist
// for Windows WMI COM and for unit test fakes.
type StatusReader interface {
	ReadStatus(ctx context.Context) (DefenderStatus, error)
}

// Service wraps a StatusReader and evaluates Defender health without making
// any configuration changes.
type Service struct {
	reader StatusReader
	now    func() time.Time
}

// NewService creates a read only Defender status service backed by reader.
func NewService(reader StatusReader) *Service {
	return &Service{
		reader: reader,
		now:    func() time.Time { return time.Now().UTC() },
	}
}

// Status reads the raw DefenderStatus through the configured reader.
func (s *Service) Status(ctx context.Context) (DefenderStatus, error) {
	if s == nil || s.reader == nil {
		return DefenderStatus{}, errors.New("shield: status reader is nil")
	}
	return s.reader.ReadStatus(ctx)
}

// CheckHealth reads Defender status and produces a plain language health summary.
func (s *Service) CheckHealth(ctx context.Context) (HealthReport, error) {
	st, err := s.Status(ctx)
	if err != nil {
		return HealthReport{}, err
	}
	var issues []string
	if !st.AMServiceEnabled {
		issues = append(issues, "Microsoft Defender antimalware service is not running")
	}
	if !st.AntivirusEnabled {
		issues = append(issues, "Microsoft Defender antivirus is disabled")
	}
	if !st.RealTimeProtectionEnabled {
		issues = append(issues, "Real time protection is turned off")
	}
	if !st.IsTamperProtected {
		issues = append(issues, "Tamper Protection is turned off")
	}
	if st.AntivirusSignatureAge > MaxSignatureAgeDays {
		issues = append(issues, fmt.Sprintf("Virus definitions are %d days old (limit %d days)", st.AntivirusSignatureAge, MaxSignatureAgeDays))
	}

	return HealthReport{
		Healthy:  len(issues) == 0,
		Issues:   issues,
		Status:   st,
		ReadTime: s.now(),
	}, nil
}

// ParseCIMDateTime parses a WMI CIM_DATETIME string (YYYYMMDDHHMMSS.mmmmmm±UUU)
// into a UTC time.Time. Returns zero time if the input is empty or malformed.
func ParseCIMDateTime(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if len(s) != 25 || s[14] != '.' {
		return time.Time{}, fmt.Errorf("invalid CIM datetime %q", raw)
	}
	sign := s[21]
	if sign != '+' && sign != '-' {
		return time.Time{}, fmt.Errorf("invalid CIM timezone sign in %q", raw)
	}

	year, err1 := strconv.Atoi(s[0:4])
	month, err2 := strconv.Atoi(s[4:6])
	day, err3 := strconv.Atoi(s[6:8])
	hour, err4 := strconv.Atoi(s[8:10])
	minute, err5 := strconv.Atoi(s[10:12])
	sec, err6 := strconv.Atoi(s[12:14])
	usec, err7 := strconv.Atoi(s[15:21])
	offsetMin, err8 := strconv.Atoi(s[22:25])
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil ||
		err5 != nil || err6 != nil || err7 != nil || err8 != nil {
		return time.Time{}, fmt.Errorf("invalid CIM datetime digits in %q", raw)
	}
	if sign == '-' {
		offsetMin = -offsetMin
	}
	loc := time.FixedZone("CIM", offsetMin*60)
	t := time.Date(year, time.Month(month), day, hour, minute, sec, usec*1000, loc)
	return t.UTC(), nil
}
