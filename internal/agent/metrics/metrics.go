// SPDX-License-Identifier: AGPL-3.0-only

// Package metrics samples lightweight host performance telemetry on the agent
// every 30 seconds (or every 5 seconds during a server-requested live window)
// and keeps a bounded 120-sample ring buffer for delivery inside the agent
// report heartbeat.
package metrics

import (
	"context"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// DefaultSampleInterval is the normal background sampling cadence.
	DefaultSampleInterval = 30 * time.Second
	// LiveSampleInterval is the high-frequency cadence during a live view session.
	LiveSampleInterval = 5 * time.Second
	// DefaultBufferCapacity is the maximum number of samples retained in memory (1 hour at 30 s).
	DefaultBufferCapacity = 120
	// MaxTopProcesses is the number of top CPU and top memory processes kept per sample.
	MaxTopProcesses = 5
	// MaxDisksPerSample bounds per-disk entries per sample.
	MaxDisksPerSample = 32
	// MaxProcessNameRunes caps sanitised process names.
	MaxProcessNameRunes = 64
	// MaxMountNameRunes caps sanitised mount names.
	MaxMountNameRunes = 32
)

// DiskUsage records used and total bytes for 1 fixed volume.
type DiskUsage struct {
	Mount      string `json:"mount"`
	UsedBytes  uint64 `json:"used_bytes"`
	TotalBytes uint64 `json:"total_bytes"`
}

// ProcessStat identifies 1 top process by name and PID only.
type ProcessStat struct {
	Name string `json:"name"`
	PID  uint32 `json:"pid"`
}

// Sample is 1 point-in-time performance measurement collected on the endpoint.
type Sample struct {
	SampledAt       time.Time     `json:"sampled_at"`
	CPUPct          float64       `json:"cpu_pct"`
	RAMUsedBytes    uint64        `json:"ram_used_bytes"`
	RAMTotalBytes   uint64        `json:"ram_total_bytes"`
	Disks           []DiskUsage   `json:"disks,omitempty"`
	DiskReadBPS     uint64        `json:"disk_read_bps"`
	DiskWriteBPS    uint64        `json:"disk_write_bps"`
	NetInBPS        uint64        `json:"net_in_bps"`
	NetOutBPS       uint64        `json:"net_out_bps"`
	UptimeSeconds   uint64        `json:"uptime_seconds"`
	TopCPUProcesses []ProcessStat `json:"top_cpu_processes,omitempty"`
	TopMemProcesses []ProcessStat `json:"top_mem_processes,omitempty"`
}

// Provider reads raw host performance counters without spawning child processes.
type Provider interface {
	Sample(now time.Time) (Sample, error)
}

// SanitizeText removes control characters, bidirectional overrides, and
// zero-width characters from untrusted endpoint text (such as process names)
// and caps the result to maxRunes valid UTF-8 runes.
func SanitizeText(s string, maxRunes int) string {
	if s == "" || maxRunes <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	count := 0
	for _, r := range s {
		if r == utf8.RuneError {
			continue
		}
		if isDisallowedRune(r) {
			continue
		}
		if count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

func isDisallowedRune(r rune) bool {
	if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
		return true
	}
	// Bidirectional overrides and isolates (Trojan Source defense).
	if (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c {
		return true
	}
	// Zero-width formatters and BOM.
	if r == 0x200b || r == 0x200c || r == 0x200d || r == 0xfeff {
		return true
	}
	return unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r)
}

// SanitizeSample clamps numeric ranges and sanitises all text fields in s.
func SanitizeSample(s Sample) Sample {
	if math.IsNaN(s.CPUPct) || math.IsInf(s.CPUPct, 0) || s.CPUPct < 0 {
		s.CPUPct = 0
	} else if s.CPUPct > 100 {
		s.CPUPct = 100
	}
	s.CPUPct = math.Round(s.CPUPct*10) / 10

	if s.RAMTotalBytes > 0 && s.RAMUsedBytes > s.RAMTotalBytes {
		s.RAMUsedBytes = s.RAMTotalBytes
	}

	if len(s.Disks) > MaxDisksPerSample {
		s.Disks = s.Disks[:MaxDisksPerSample]
	}
	cleanDisks := make([]DiskUsage, 0, len(s.Disks))
	for _, d := range s.Disks {
		m := SanitizeText(d.Mount, MaxMountNameRunes)
		if m == "" {
			continue
		}
		used := d.UsedBytes
		if d.TotalBytes > 0 && used > d.TotalBytes {
			used = d.TotalBytes
		}
		cleanDisks = append(cleanDisks, DiskUsage{
			Mount:      m,
			UsedBytes:  used,
			TotalBytes: d.TotalBytes,
		})
	}
	s.Disks = cleanDisks

	s.TopCPUProcesses = sanitizeProcesses(s.TopCPUProcesses)
	s.TopMemProcesses = sanitizeProcesses(s.TopMemProcesses)
	return s
}

func sanitizeProcesses(in []ProcessStat) []ProcessStat {
	if len(in) == 0 {
		return nil
	}
	if len(in) > MaxTopProcesses {
		in = in[:MaxTopProcesses]
	}
	out := make([]ProcessStat, 0, len(in))
	for _, p := range in {
		name := SanitizeText(p.Name, MaxProcessNameRunes)
		if name == "" {
			continue
		}
		out = append(out, ProcessStat{
			Name: name,
			PID:  p.PID,
		})
	}
	return out
}

// RingBuffer is a fixed-capacity FIFO buffer of metric samples. When full,
// pushing a new sample overwrites the oldest unread sample.
type RingBuffer struct {
	mu    sync.Mutex
	buf   []Sample
	head  int
	count int
}

// NewRingBuffer creates a RingBuffer with the given capacity (default 120).
func NewRingBuffer(capacity int) *RingBuffer {
	if capacity <= 0 {
		capacity = DefaultBufferCapacity
	}
	return &RingBuffer{
		buf: make([]Sample, capacity),
	}
}

// Push appends s to the buffer, evicting the oldest entry if full.
func (r *RingBuffer) Push(s Sample) {
	r.mu.Lock()
	defer r.mu.Unlock()
	capN := len(r.buf)
	if r.count < capN {
		idx := (r.head + r.count) % capN
		r.buf[idx] = s
		r.count++
		return
	}
	r.buf[r.head] = s
	r.head = (r.head + 1) % capN
}

// Snapshot returns a chronological copy of all buffered samples without removing them.
func (r *RingBuffer) Snapshot() []Sample {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.count == 0 {
		return nil
	}
	out := make([]Sample, r.count)
	capN := len(r.buf)
	for i := 0; i < r.count; i++ {
		out[i] = r.buf[(r.head+i)%capN]
	}
	return out
}

// Ack removes up to n oldest samples after they have been accepted by the server.
func (r *RingBuffer) Ack(n int) {
	if n <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if n >= r.count {
		r.head = 0
		r.count = 0
		return
	}
	r.head = (r.head + n) % len(r.buf)
	r.count -= n
}

// Len returns the number of buffered samples.
func (r *RingBuffer) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.count
}

// Sampler periodically collects metrics via a Provider and stores them in a
// RingBuffer. Live mode temporarily lowers the sampling interval until expiry.
type Sampler struct {
	provider        Provider
	buffer          *RingBuffer
	now             func() time.Time
	defaultInterval time.Duration
	onError         func(error)

	mu           sync.Mutex
	liveInterval time.Duration
	liveUntil    time.Time
	wakeCh       chan struct{}
}

// SamplerConfig configures a Sampler.
type SamplerConfig struct {
	Provider        Provider
	Capacity        int
	DefaultInterval time.Duration
	Now             func() time.Time
	OnError         func(error)
}

// NewSampler creates a Sampler ready to run in the background.
func NewSampler(cfg SamplerConfig) *Sampler {
	if cfg.DefaultInterval <= 0 {
		cfg.DefaultInterval = DefaultSampleInterval
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Sampler{
		provider:        cfg.Provider,
		buffer:          NewRingBuffer(cfg.Capacity),
		now:             cfg.Now,
		defaultInterval: cfg.DefaultInterval,
		onError:         cfg.OnError,
		wakeCh:          make(chan struct{}, 1),
	}
}

// SetLiveMode updates the live sampling cadence from a server policy response.
// If intervalSeconds is <= 0 or expiresAt is not in the future, live mode is cleared.
func (s *Sampler) SetLiveMode(intervalSeconds int, expiresAt time.Time) {
	s.mu.Lock()
	now := s.now().UTC()
	if intervalSeconds > 0 && expiresAt.After(now) {
		iv := time.Duration(intervalSeconds) * time.Second
		if iv < LiveSampleInterval {
			iv = LiveSampleInterval
		}
		if iv > s.defaultInterval {
			iv = s.defaultInterval
		}
		s.liveInterval = iv
		s.liveUntil = expiresAt.UTC()
	} else {
		s.liveInterval = 0
		s.liveUntil = time.Time{}
	}
	s.mu.Unlock()

	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

// CurrentInterval returns the active sampling interval at time t.
func (s *Sampler) CurrentInterval(t time.Time) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.liveInterval > 0 && t.UTC().Before(s.liveUntil) {
		return s.liveInterval
	}
	return s.defaultInterval
}

// IsLive reports whether live mode is active at time t.
func (s *Sampler) IsLive(t time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.liveInterval > 0 && t.UTC().Before(s.liveUntil)
}

// SampleOnce collects 1 sample immediately and pushes it into the ring buffer.
func (s *Sampler) SampleOnce() error {
	if s.provider == nil {
		return nil
	}
	now := s.now().UTC()
	sample, err := s.provider.Sample(now)
	if err != nil {
		if s.onError != nil {
			s.onError(err)
		}
		return err
	}
	if sample.SampledAt.IsZero() {
		sample.SampledAt = now
	}
	s.buffer.Push(SanitizeSample(sample))
	return nil
}

// Pending returns all buffered samples ready to attach to the next heartbeat report.
func (s *Sampler) Pending() []Sample {
	return s.buffer.Snapshot()
}

// Ack clears n delivered samples from the ring buffer after a 2xx server response.
func (s *Sampler) Ack(n int) {
	s.buffer.Ack(n)
}

// Run collects samples in a loop until ctx is cancelled.
func (s *Sampler) Run(ctx context.Context) {
	_ = s.SampleOnce()
	for {
		iv := s.CurrentInterval(s.now())
		timer := time.NewTimer(iv)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.wakeCh:
			timer.Stop()
			continue
		case <-timer.C:
			_ = s.SampleOnce()
		}
	}
}

// RankedProcess is used by OS providers to sort and select top processes.
type RankedProcess struct {
	Name  string
	PID   uint32
	Score uint64
}

// SelectTopProcesses returns up to limit processes ordered by descending Score
// (breaking ties by ascending PID) with sanitised names.
func SelectTopProcesses(items []RankedProcess, limit int) []ProcessStat {
	if len(items) == 0 || limit <= 0 {
		return nil
	}
	copied := make([]RankedProcess, len(items))
	copy(copied, items)
	sort.Slice(copied, func(i, j int) bool {
		if copied[i].Score != copied[j].Score {
			return copied[i].Score > copied[j].Score
		}
		return copied[i].PID < copied[j].PID
	})
	out := make([]ProcessStat, 0, limit)
	for _, it := range copied {
		if len(out) >= limit {
			break
		}
		name := SanitizeText(it.Name, MaxProcessNameRunes)
		if name == "" {
			continue
		}
		out = append(out, ProcessStat{
			Name: name,
			PID:  it.PID,
		})
	}
	return out
}
