// SPDX-License-Identifier: AGPL-3.0-only
package metrics

import (
	"math"
	"sync"
	"testing"
	"time"
)

type fakeProvider struct {
	mu      sync.Mutex
	samples []Sample
	idx     int
	err     error
}

func (f *fakeProvider) Sample(now time.Time) (Sample, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return Sample{}, f.err
	}
	if len(f.samples) == 0 {
		return Sample{SampledAt: now.UTC(), CPUPct: 12.5}, nil
	}
	s := f.samples[f.idx%len(f.samples)]
	f.idx++
	if s.SampledAt.IsZero() {
		s.SampledAt = now.UTC()
	}
	return s, nil
}

func TestRingBufferCapacityAndAck(t *testing.T) {
	t.Parallel()
	rb := NewRingBuffer(DefaultBufferCapacity)
	base := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

	// Push 135 samples into a 120-sample ring buffer; oldest 15 must be evicted.
	for i := 0; i < 135; i++ {
		rb.Push(Sample{
			SampledAt: base.Add(time.Duration(i) * 30 * time.Second),
			CPUPct:    float64(i % 100),
		})
	}
	if got := rb.Len(); got != DefaultBufferCapacity {
		t.Fatalf("Len() = %d, want %d", got, DefaultBufferCapacity)
	}
	snap := rb.Snapshot()
	if len(snap) != DefaultBufferCapacity {
		t.Fatalf("Snapshot len = %d, want %d", len(snap), DefaultBufferCapacity)
	}
	wantFirst := base.Add(15 * 30 * time.Second)
	if !snap[0].SampledAt.Equal(wantFirst) {
		t.Fatalf("oldest sample = %v, want %v", snap[0].SampledAt, wantFirst)
	}

	// Ack 20 samples and confirm 100 remain in chronological order.
	rb.Ack(20)
	if got := rb.Len(); got != 100 {
		t.Fatalf("Len() after Ack(20) = %d, want 100", got)
	}
	snap2 := rb.Snapshot()
	wantNext := base.Add(35 * 30 * time.Second)
	if !snap2[0].SampledAt.Equal(wantNext) {
		t.Fatalf("next oldest sample = %v, want %v", snap2[0].SampledAt, wantNext)
	}
}

func TestSamplerLiveModeExpiry(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	mu := sync.Mutex{}
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	s := NewSampler(SamplerConfig{
		Provider:        &fakeProvider{},
		DefaultInterval: 30 * time.Second,
		Now:             clock,
	})

	if got := s.CurrentInterval(clock()); got != 30*time.Second {
		t.Fatalf("default interval = %v, want 30s", got)
	}
	if s.IsLive(clock()) {
		t.Fatalf("expected IsLive=false initially")
	}

	// Enable 5s live mode for 5 minutes.
	expires := now.Add(5 * time.Minute)
	s.SetLiveMode(5, expires)
	if got := s.CurrentInterval(clock()); got != 5*time.Second {
		t.Fatalf("live interval = %v, want 5s", got)
	}
	if !s.IsLive(clock()) {
		t.Fatalf("expected IsLive=true during live window")
	}

	// Advance past expiry -> automatically returns to 30s.
	mu.Lock()
	now = expires.Add(time.Second)
	mu.Unlock()
	if got := s.CurrentInterval(clock()); got != 30*time.Second {
		t.Fatalf("post-expiry interval = %v, want 30s", got)
	}
	if s.IsLive(clock()) {
		t.Fatalf("expected IsLive=false after expiry")
	}
}

func TestSanitizeSampleAndProcesses(t *testing.T) {
	t.Parallel()
	dirty := Sample{
		CPUPct:        math.NaN(),
		RAMUsedBytes:  500,
		RAMTotalBytes: 400,
		Disks: []DiskUsage{
			{Mount: "C:\x00\u202e", UsedBytes: 900, TotalBytes: 800},
		},
		TopCPUProcesses: []ProcessStat{
			{Name: "chrome\r\n\u202e.exe", PID: 101},
			{Name: "a", PID: 1},
			{Name: "b", PID: 2},
			{Name: "c", PID: 3},
			{Name: "d", PID: 4},
			{Name: "overflow", PID: 5},
		},
	}
	clean := SanitizeSample(dirty)
	if clean.CPUPct != 0 {
		t.Fatalf("CPUPct = %v, want 0", clean.CPUPct)
	}
	if clean.RAMUsedBytes != 400 {
		t.Fatalf("RAMUsedBytes = %d, want clamped 400", clean.RAMUsedBytes)
	}
	if len(clean.Disks) != 1 || clean.Disks[0].Mount != "C:" || clean.Disks[0].UsedBytes != 800 {
		t.Fatalf("unexpected disks: %+v", clean.Disks)
	}
	if len(clean.TopCPUProcesses) != MaxTopProcesses {
		t.Fatalf("TopCPUProcesses len = %d, want %d", len(clean.TopCPUProcesses), MaxTopProcesses)
	}
	if clean.TopCPUProcesses[0].Name != "chrome.exe" {
		t.Fatalf("sanitised name = %q, want chrome.exe", clean.TopCPUProcesses[0].Name)
	}
}

func TestSelectTopProcessesOrdering(t *testing.T) {
	t.Parallel()
	ranked := []RankedProcess{
		{Name: "low.exe", PID: 10, Score: 100},
		{Name: "high.exe", PID: 20, Score: 900},
		{Name: "tieB.exe", PID: 30, Score: 500},
		{Name: "tieA.exe", PID: 15, Score: 500},
		{Name: "mid.exe", PID: 40, Score: 300},
		{Name: "extra.exe", PID: 50, Score: 50},
	}
	top := SelectTopProcesses(ranked, 5)
	if len(top) != 5 {
		t.Fatalf("len = %d, want 5", len(top))
	}
	wantPIDs := []uint32{20, 15, 30, 40, 10}
	for i, want := range wantPIDs {
		if top[i].PID != want {
			t.Fatalf("top[%d].PID = %d, want %d", i, top[i].PID, want)
		}
	}
}
