// SPDX-License-Identifier: AGPL-3.0-only
package shield

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/ipc"
)

func TestBuildMpCmdRunArgs(t *testing.T) {
	cases := []struct {
		name    string
		kind    ScanKind
		path    string
		want    []string
		wantErr bool
	}{
		{"quick", ScanQuick, "", []string{"-Scan", "-ScanType", "1"}, false},
		{"full", ScanFull, "", []string{"-Scan", "-ScanType", "2"}, false},
		{"custom file", ScanCustom, `C:\Users\Sam\Downloads\doc.pdf`, []string{"-Scan", "-ScanType", "3", "-File", `C:\Users\Sam\Downloads\doc.pdf`}, false},
		{"custom drive root", ScanCustom, `E:\`, []string{"-Scan", "-ScanType", "3", "-File", `E:\`}, false},
		{"update signatures", ScanUpdateSignatures, "", []string{"-SignatureUpdate"}, false},
		{"custom rejects UNC", ScanCustom, `\\evil\share\a.exe`, nil, true},
		{"custom rejects device path", ScanCustom, `\\?\C:\Windows`, nil, true},
		{"custom rejects dotdot", ScanCustom, `C:\Temp\..\Windows`, nil, true},
		{"custom rejects shell chars", ScanCustom, `C:\Temp\a.txt & calc.exe`, []string{"-Scan", "-ScanType", "3", "-File", `C:\Temp\a.txt & calc.exe`}, false}, // passed strictly as argv, never shell
		{"custom rejects ADS", ScanCustom, `C:\Temp\a.txt:hidden`, nil, true},
		{"custom rejects very long path", ScanCustom, `C:\` + strings.Repeat("a", 1030), nil, true},
	}
	for _, tc := range cases {
		got, err := BuildMpCmdRunArgs(tc.kind, tc.path)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: err=%v wantErr=%v", tc.name, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestScanRateLimits(t *testing.T) {
	now := time.Date(2026, 12, 2, 14, 0, 0, 0, time.UTC)
	lim := NewScanRateLimiter(func() time.Time { return now })

	// Quick scan: 1 per 10 min.
	if !lim.Allow(ScanQuick) {
		t.Fatal("1st quick scan denied")
	}
	if lim.Allow(ScanQuick) {
		t.Fatal("2nd quick scan within 10m allowed")
	}
	now = now.Add(10*time.Minute + time.Second)
	if !lim.Allow(ScanQuick) {
		t.Fatal("quick scan after 10m window denied")
	}

	// Full scan: 1 per 6 hours.
	if !lim.Allow(ScanFull) {
		t.Fatal("1st full scan denied")
	}
	if lim.Allow(ScanFull) {
		t.Fatal("2nd full scan within 6h allowed")
	}

	// Signature update: 1 per 30 min.
	if !lim.Allow(ScanUpdateSignatures) {
		t.Fatal("1st sig update denied")
	}
	if lim.Allow(ScanUpdateSignatures) {
		t.Fatal("2nd sig update within 30m allowed")
	}

	// Custom scan: 6 per 10 min.
	for i := 0; i < 6; i++ {
		if !lim.Allow(ScanCustom) {
			t.Fatalf("custom scan #%d denied", i+1)
		}
	}
	if lim.Allow(ScanCustom) {
		t.Fatal("7th custom scan within 10m allowed (limit is 6)")
	}
}

func TestScanManagerEndToEndAndBusyGuard(t *testing.T) {
	now := time.Date(2026, 12, 2, 14, 0, 0, 0, time.UTC)
	started := make(chan []string, 1)
	release := make(chan struct{})
	completed := make(chan ipc.ScanResult, 1)

	mgr := &ScanManager{
		ParentCtx:     context.Background(),
		Now:           func() time.Time { return now },
		ResolveBinary: func() (string, error) { return `C:\Program Files\Windows Defender\MpCmdRun.exe`, nil },
		ValidatePath:  func(p string) (string, error) { return p, nil },
		Limiter:       NewScanRateLimiter(func() time.Time { return now }),
		RunCommand: func(_ context.Context, _ string, args []string) (int, string, error) {
			started <- args
			<-release
			return 2, "Scan finished. Scanned 42 files. Found 1 threat (Quarantined).", nil
		},
		OnComplete: func(res ipc.ScanResult, _ []ipc.ThreatDetection) {
			completed <- res
		},
	}

	ack, ipcErr := mgr.StartCustomScan(`E:\`)
	if ipcErr != nil || ack.ScanType != "custom" || ack.Target != `E:\` {
		t.Fatalf("StartCustomScan: ack=%+v err=%v", ack, ipcErr)
	}
	gotArgs := <-started
	wantArgs := []string{"-Scan", "-ScanType", "3", "-File", `E:\`}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("MpCmdRun argv = %v, want %v", gotArgs, wantArgs)
	}

	// Item 2: repeat click while a scan is active attaches instead of erroring.
	attachAck, attachErr := mgr.StartQuickScan()
	if attachErr != nil {
		t.Fatalf("repeat click while running should attach, got error: %v", attachErr)
	}
	if !attachAck.Attached || attachAck.ScanID != ack.ScanID {
		t.Fatalf("expected attached ack for %s, got %+v", ack.ScanID, attachAck)
	}
	// A custom scan is one of six allowed in its window, so it is recorded at
	// start without yet appearing as a cooldown.
	if cds := mgr.Cooldowns(); len(cds) != 0 {
		t.Fatalf("one custom scan should not exhaust its allowance, got %v", cds)
	}

	close(release)
	res := <-completed
	mgr.Wait()
	if res.Outcome != "threats_found" || !res.ItemsKnown || res.ItemsScanned != 42 || res.ThreatsFound != 1 {
		t.Fatalf("unexpected scan result: %+v", res)
	}
}

func TestScanManagerCancelAndHonestCounts(t *testing.T) {
	now := time.Date(2026, 12, 2, 14, 0, 0, 0, time.UTC)
	started := make(chan struct{}, 1)
	completed := make(chan ipc.ScanResult, 1)

	mgr := &ScanManager{
		ParentCtx:     context.Background(),
		Now:           func() time.Time { return now },
		ResolveBinary: func() (string, error) { return `C:\Program Files\Windows Defender\MpCmdRun.exe`, nil },
		Limiter:       NewScanRateLimiter(func() time.Time { return now }),
		RunCommand: func(ctx context.Context, _ string, _ []string) (int, string, error) {
			started <- struct{}{}
			<-ctx.Done()
			return -1, "", ctx.Err()
		},
		OnComplete: func(res ipc.ScanResult, _ []ipc.ThreatDetection) {
			completed <- res
		},
	}

	if _, err := mgr.StartQuickScan(); err != nil {
		t.Fatalf("StartQuickScan: %v", err)
	}
	<-started

	cancelAck, cancelErr := mgr.CancelActiveScan()
	if cancelErr != nil || cancelAck.Message == "" {
		t.Fatalf("CancelActiveScan: ack=%+v err=%v", cancelAck, cancelErr)
	}
	res := <-completed
	mgr.Wait()
	if res.Outcome != "cancelled" {
		t.Fatalf("expected cancelled outcome, got %+v", res)
	}
	if res.ItemsKnown {
		t.Fatalf("expected ItemsKnown=false when cancelled")
	}
	// Cancelling does not clear the cooldown started with the scan.
	if cds := mgr.Cooldowns(); len(cds) != 1 {
		t.Fatalf("cancelled scan must retain its start cooldown, got %v", cds)
	}
	if _, err := mgr.StartQuickScan(); err == nil || err.Code != ipc.ErrRateLimit {
		t.Fatalf("quick scan immediately after cancellation should be rate limited, got %v", err)
	}
	now = now.Add(QuickScanWindow)
	if _, err := mgr.StartQuickScan(); err != nil {
		t.Fatalf("quick scan should be allowed after cooldown: %v", err)
	}
	_, _ = mgr.CancelActiveScan()
	mgr.Wait()
	select {
	case <-completed:
	default:
	}

	// Verify ParseMpCmdRunOutput sets ItemsKnown=false when Defender omits a count.
	outcome, items, known, threats, _, _ := ParseMpCmdRunOutput(ScanQuick, 0, "Scan finished. No threats found.")
	if outcome != "clean" || items != 0 || known || threats != 0 {
		t.Fatalf("unexpected parse when count omitted: outcome=%s items=%d known=%v threats=%d", outcome, items, known, threats)
	}
}
