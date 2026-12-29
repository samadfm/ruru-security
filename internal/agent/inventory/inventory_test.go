// SPDX-License-Identifier: AGPL-3.0-only
package inventory

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ruru-security/ruru/internal/agent/modules"
	"github.com/ruru-security/ruru/internal/res"
)

type fakeProvider struct {
	mu     sync.Mutex
	snap   Snapshot
	health HealthSummary
}

func (f *fakeProvider) CollectSnapshot() (Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snap, nil
}

func (f *fakeProvider) CollectHealth() (HealthSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.health, nil
}

func TestDeltaTrackerFullNoOpAndMinimalDelta(t *testing.T) {
	t.Parallel()

	var tr DeltaTracker
	base := Snapshot{
		CollectedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		System:      SystemInfo{Hostname: "PC-01", OSName: "Windows 11 Pro", OSBuild: "26100", UptimeSeconds: 100},
		Hardware:    HardwareInfo{Manufacturer: "Lenovo", Model: "ThinkPad", CPUCores: 8, TotalRAMMB: 16384},
		Disks:       []DiskInfo{{Mount: "C:", FileSystem: "NTFS", SizeBytes: 500e9, FreeBytes: 250e9, FreePercent: 50}},
		Network:     []AdapterInfo{{Name: "Ethernet", Up: true, Addresses: []string{"192.168.1.10/24"}}},
		Software: []SoftwareItem{
			{Name: "Git", Version: "2.53.0", Publisher: "Git"},
			{Name: "7-Zip", Version: "24.09", Publisher: "Igor Pavlov"},
		},
	}

	// 1. First snapshot must emit a full report.
	rep1, ok := tr.Compute(base)
	if !ok || rep1.Mode != "full" || rep1.Sequence != 1 || len(rep1.Software) != 2 {
		t.Fatalf("unexpected first report: ok=%v rep=%+v", ok, rep1)
	}

	// 2. Identical snapshot (even with higher uptime) must emit NO delta.
	same := base
	same.System.UptimeSeconds = 9999
	same.CollectedAt = base.CollectedAt.Add(time.Hour)
	if rep2, changed := tr.Compute(same); changed {
		t.Fatalf("expected no delta for unchanged inventory, got %+v", rep2)
	}

	// 3. Change only 1 disk + add 1 app + remove 1 app -> minimal delta only.
	next := same
	next.Disks = []DiskInfo{{Mount: "C:", FileSystem: "NTFS", SizeBytes: 500e9, FreeBytes: 200e9, FreePercent: 40}}
	next.Software = []SoftwareItem{
		{Name: "Git", Version: "2.53.0", Publisher: "Git"},
		{Name: "Firefox", Version: "135.0", Publisher: "Mozilla"},
	}
	rep3, changed := tr.Compute(next)
	if !changed || rep3.Mode != "delta" || rep3.Sequence != 2 {
		t.Fatalf("unexpected delta report: changed=%v rep=%+v", changed, rep3)
	}
	if rep3.System != nil || rep3.Hardware != nil || rep3.Network != nil {
		t.Fatalf("unchanged sections should be nil in delta: %+v", rep3)
	}
	if len(rep3.Disks) != 1 || rep3.Disks[0].FreePercent != 40 {
		t.Fatalf("expected changed disk in delta: %+v", rep3.Disks)
	}
	if rep3.SoftDelta == nil || len(rep3.SoftDelta.Added) != 1 || rep3.SoftDelta.Added[0].Name != "Firefox" ||
		len(rep3.SoftDelta.Removed) != 1 || rep3.SoftDelta.Removed[0].Name != "7-Zip" {
		t.Fatalf("unexpected software delta: %+v", rep3.SoftDelta)
	}
}

func TestInventoryAndHealthModulesInManager(t *testing.T) {
	t.Parallel()

	prov := &fakeProvider{
		snap: Snapshot{
			CollectedAt: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC),
			System:      SystemInfo{Hostname: "LAB-01", OSName: "Windows 11"},
			Software:    []SoftwareItem{{Name: "Go", Version: "1.27.4"}},
		},
		health: HealthSummary{
			CollectedAt:     "2026-12-01T12:00:00Z",
			Hostname:        "LAB-01",
			MemoryLoadPct:   35,
			TotalRAMMB:      8192,
			AvailRAMMB:      5324,
			AgentHeapBytes:  12 << 20,
			AgentGoroutines: 8,
			WithinBudget:    true,
		},
	}

	mgr := modules.NewManager(nil)
	if err := mgr.Register(NewInventoryModule(prov, "dev-001", "0.1.0")); err != nil {
		t.Fatalf("Register inventory: %v", err)
	}
	if err := mgr.Register(NewHealthModule(prov, "dev-001", "Windows 11", "0.1.0")); err != nil {
		t.Fatalf("Register health: %v", err)
	}

	invCh, unsubInv := mgr.Bus().Subscribe("inventory.report", 4)
	defer unsubInv()
	hCh, unsubH := mgr.Bus().Subscribe("health.summary", 4)
	defer unsubH()

	ctx := context.Background()
	rep := mgr.Reconcile(ctx, map[string]json.RawMessage{
		InventoryModuleName: json.RawMessage(`{"interval_seconds":600}`),
		HealthModuleName:    json.RawMessage(`{"interval_seconds":600}`),
	})
	if len(rep.Errors) != 0 {
		t.Fatalf("Reconcile errors: %+v", rep.Errors)
	}

	select {
	case ev := <-invCh:
		env, ok := ev.Payload.(InventoryEnvelope)
		if !ok || env.Report.Mode != "full" || env.Event.Category != res.CategoryRuru {
			t.Fatalf("unexpected inventory envelope: %+v", ev.Payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for inventory.report")
	}

	select {
	case ev := <-hCh:
		env, ok := ev.Payload.(HealthEnvelope)
		if !ok || !env.Summary.WithinBudget || env.Event.Action != "health.summary" {
			t.Fatalf("unexpected health envelope: %+v", ev.Payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for health.summary")
	}

	mgr.StopAll(ctx)
}

func TestOSProviderCollectsSnapshotAndHealthWithinBudget(t *testing.T) {
	t.Parallel()

	p := NewOSProvider()
	snap, err := p.CollectSnapshot()
	if err != nil {
		t.Fatalf("CollectSnapshot: %v", err)
	}
	if snap.System.Hostname == "" || snap.Hardware.CPUCores < 1 {
		t.Fatalf("unexpected OS snapshot: %+v", snap.System)
	}

	health, err := p.CollectHealth()
	if err != nil {
		t.Fatalf("CollectHealth: %v", err)
	}
	if !health.WithinBudget {
		t.Fatalf("agent heap exceeded ADR-026 budget during inventory collection: %+v", health)
	}
}

func TestSanitizeSnapshotAndTrojanSourceBidi(t *testing.T) {
	t.Parallel()

	longName := strings.Repeat("A", 400)
	longVersion := strings.Repeat("9", 120)
	longPub := strings.Repeat("é", 200) // 400 UTF-8 bytes

	snap := Snapshot{
		CollectedAt: time.Date(2026, 12, 1, 13, 0, 0, 0, time.UTC),
		System: SystemInfo{
			Hostname: "HOST\x00\x1b[31m\u202EEVIL\u202C",
			OSName:   "Windows 11\r\nPro\u200B",
		},
		Network: []AdapterInfo{
			{Name: "Eth\u202E0\x07", Addresses: []string{"10.0.0.1\x00/24"}},
		},
		Software: []SoftwareItem{
			{
				Name:        "Safe\u202EApp\x00\x7f" + string([]byte{0xff, 0xfe}),
				Version:     longVersion,
				Publisher:   "Microsoft\u2066Corp\u2069",
				InstallDate: "20261201\r\n" + strings.Repeat("0", 50),
			},
			{
				Name:      longName,
				Publisher: longPub,
			},
			{
				Name: "\x00\u202E\t\n", // collapses to empty -> dropped
			},
		},
	}

	var tr DeltaTracker
	rep, ok := tr.Compute(snap)
	if !ok {
		t.Fatal("expected full report")
	}
	if rep.System.Hostname != "HOST[31mEVIL" {
		t.Fatalf("hostname not sanitized: %q", rep.System.Hostname)
	}
	if rep.System.OSName != "Windows 11Pro" {
		t.Fatalf("os_name not sanitized: %q", rep.System.OSName)
	}
	if len(rep.Network) != 1 || rep.Network[0].Name != "Eth0" || rep.Network[0].Addresses[0] != "10.0.0.1/24" {
		t.Fatalf("network not sanitized: %+v", rep.Network)
	}
	if len(rep.Software) != 2 {
		t.Fatalf("expected control-only software item dropped, got %d items: %+v", len(rep.Software), rep.Software)
	}
	sw0 := rep.Software[0]
	if sw0.Name != "SafeApp" {
		t.Fatalf("software[0].Name=%q want SafeApp", sw0.Name)
	}
	if len(sw0.Version) != MaxVersionBytes {
		t.Fatalf("software[0].Version len=%d want %d", len(sw0.Version), MaxVersionBytes)
	}
	if sw0.Publisher != "MicrosoftCorp" {
		t.Fatalf("software[0].Publisher=%q want MicrosoftCorp", sw0.Publisher)
	}
	if len(sw0.InstallDate) != MaxInstallDateBytes {
		t.Fatalf("software[0].InstallDate len=%d want %d", len(sw0.InstallDate), MaxInstallDateBytes)
	}
	sw1 := rep.Software[1]
	if len(sw1.Name) != MaxNameBytes {
		t.Fatalf("software[1].Name len=%d want %d", len(sw1.Name), MaxNameBytes)
	}
	if len(sw1.Publisher) > MaxPublisherBytes || !utf8.ValidString(sw1.Publisher) {
		t.Fatalf("software[1].Publisher invalid UTF-8 or over cap: len=%d valid=%v", len(sw1.Publisher), utf8.ValidString(sw1.Publisher))
	}
}

func FuzzSanitizeString(f *testing.F) {
	f.Add("normal app 1.0", 256)
	f.Add("Trojan\u202ESource\u2066\u2069\x00\x1b", 64)
	f.Add(string([]byte{0xff, 0xfe, 'a', 0xc3, 0x28, 'b'}), 16)
	f.Add(strings.Repeat("é", 200), 256)
	f.Fuzz(func(t *testing.T, raw string, maxBytes int) {
		if maxBytes < 0 {
			maxBytes = 0
		}
		if maxBytes > 1024 {
			maxBytes = 1024
		}
		got := SanitizeString(raw, maxBytes)
		if len(got) > maxBytes {
			t.Fatalf("len(got)=%d exceeds maxBytes=%d", len(got), maxBytes)
		}
		if !utf8.ValidString(got) {
			t.Fatalf("output is not valid UTF-8: %x", []byte(got))
		}
		for _, r := range got {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				t.Fatalf("disallowed rune U+%04X survived sanitization", r)
			}
		}
	})
}
