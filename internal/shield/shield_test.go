// SPDX-License-Identifier: AGPL-3.0-only
package shield

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

type fakeStatusReader struct {
	status DefenderStatus
	err    error
}

func (f *fakeStatusReader) ReadStatus(context.Context) (DefenderStatus, error) {
	if f.err != nil {
		return DefenderStatus{}, f.err
	}
	return f.status, nil
}

func TestServiceCheckHealthHealthy(t *testing.T) {
	t.Parallel()

	svc := NewService(&fakeStatusReader{
		status: DefenderStatus{
			AMServiceEnabled:          true,
			AntivirusEnabled:          true,
			AntispywareEnabled:        true,
			RealTimeProtectionEnabled: true,
			BehaviorMonitorEnabled:    true,
			IsTamperProtected:         true,
			AntivirusSignatureAge:     1,
			AntivirusSignatureVersion: "1.421.123.0",
		},
	})

	report, err := svc.CheckHealth(context.Background())
	if err != nil {
		t.Fatalf("CheckHealth failed: %v", err)
	}
	if !report.Healthy {
		t.Fatalf("expected healthy report, got issues: %v", report.Issues)
	}
	if len(report.Issues) != 0 {
		t.Fatalf("expected 0 issues, got %v", report.Issues)
	}
}

func TestServiceCheckHealthDetectsProblems(t *testing.T) {
	t.Parallel()

	svc := NewService(&fakeStatusReader{
		status: DefenderStatus{
			AMServiceEnabled:          true,
			AntivirusEnabled:          true,
			RealTimeProtectionEnabled: false,
			IsTamperProtected:         false,
			AntivirusSignatureAge:     9,
		},
	})

	report, err := svc.CheckHealth(context.Background())
	if err != nil {
		t.Fatalf("CheckHealth failed: %v", err)
	}
	if report.Healthy {
		t.Fatalf("expected unhealthy report")
	}
	if len(report.Issues) != 3 {
		t.Fatalf("expected 3 issues, got %d: %v", len(report.Issues), report.Issues)
	}
	joined := strings.Join(report.Issues, "; ")
	for _, want := range []string{"Real time protection", "Tamper Protection", "9 days old"} {
		if !strings.Contains(joined, want) {
			t.Errorf("issues %q missing expected phrase %q", joined, want)
		}
	}
}

func TestServicePropagatesReaderError(t *testing.T) {
	t.Parallel()

	svc := NewService(&fakeStatusReader{err: errors.New("wmi failed")})
	if _, err := svc.CheckHealth(context.Background()); err == nil {
		t.Fatalf("expected error from reader")
	}

	var nilSvc *Service
	if _, err := nilSvc.Status(context.Background()); err == nil {
		t.Fatalf("expected error from nil service")
	}
}

func TestParseCIMDateTime(t *testing.T) {
	t.Parallel()

	// 2026-12-01 16:30:15.123456 UTC+13 (+780 minutes) -> 2026-12-01 03:30:15.123456Z
	got, err := ParseCIMDateTime("20261201163015.123456+780")
	if err != nil {
		t.Fatalf("ParseCIMDateTime failed: %v", err)
	}
	want := time.Date(2026, 12, 1, 3, 30, 15, 123456000, time.UTC)
	if !got.Equal(want) {
		t.Fatalf("ParseCIMDateTime = %v, want %v", got, want)
	}

	// Negative offset UTC-5 (-300 minutes).
	gotNeg, err := ParseCIMDateTime("20261201100000.000000-300")
	if err != nil {
		t.Fatalf("ParseCIMDateTime negative offset failed: %v", err)
	}
	wantNeg := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	if !gotNeg.Equal(wantNeg) {
		t.Fatalf("ParseCIMDateTime neg = %v, want %v", gotNeg, wantNeg)
	}

	for _, bad := range []string{"", "2026", "20261201163015.123456*000", "abcdefghijklmn.123456+000"} {
		if _, err := ParseCIMDateTime(bad); err == nil {
			t.Errorf("expected error for malformed CIM datetime %q", bad)
		}
	}
}

// TestLiveDefenderStatus queries the real local Microsoft Defender WMI class
// when RURU_LIVE_DEFENDER=1 is set on Windows, printing the JSON status for
// manual verification (T-028 acceptance criterion).
func TestLiveDefenderStatus(t *testing.T) {
	if os.Getenv("RURU_LIVE_DEFENDER") != "1" || runtime.GOOS != "windows" {
		t.Skip("set RURU_LIVE_DEFENDER=1 on Windows to query live Microsoft Defender WMI")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	svc := NewService(NewWMIStatusReader())
	report, err := svc.CheckHealth(ctx)
	if err != nil {
		t.Fatalf("live WMI Defender query failed: %v", err)
	}

	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	t.Logf("Live Microsoft Defender status:\n%s", string(raw))
}
