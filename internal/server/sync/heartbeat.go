// SPDX-License-Identifier: AGPL-3.0-only
package sync

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Defaults for in-memory heartbeat storage and batched PostgreSQL persistence.
const (
	DefaultFlushInterval  = 5 * time.Minute
	DefaultJitterFraction = 0.20
	DefaultMaxBatchSize   = 500
	DefaultMaxDevices     = 100000
)

// Sentinel errors for heartbeat storage.
var (
	ErrInvalidHeartbeat   = errors.New("sync: heartbeat requires valid tenant_id and device_id UUIDs")
	ErrHeartbeatCapFilled = errors.New("sync: in-memory heartbeat table reached capacity")
)

// Heartbeat is the latest liveness snapshot received from an authenticated agent.
type Heartbeat struct {
	TenantID      string    `json:"tenant_id"`
	DeviceID      string    `json:"device_id"`
	AgentVersion  string    `json:"agent_version,omitempty"`
	PolicyVersion string    `json:"policy_version,omitempty"`
	PostureScore  int       `json:"posture_score,omitempty"`
	LastSeen      time.Time `json:"last_seen"`
	RemoteAddr    string    `json:"remote_addr,omitempty"`
}

// BatchWriter persists dirty heartbeats in chunks (backed by PostgreSQL in production).
type BatchWriter interface {
	WriteHeartbeatBatch(ctx context.Context, batch []Heartbeat) error
}

type deviceKey struct {
	tenantID string
	deviceID string
}

// HeartbeatConfig tunes in-memory heartbeat storage and batched DB flushes.
type HeartbeatConfig struct {
	FlushInterval  time.Duration
	JitterFraction float64
	MaxBatchSize   int
	MaxDevices     int
	Now            func() time.Time
}

// HeartbeatStore keeps the latest heartbeat of every online device in memory
// and flushes changed entries in batches every 5 minutes with +/- 20 percent
// cryptographic jitter (T-056).
type HeartbeatStore struct {
	writer         BatchWriter
	flushInterval  time.Duration
	jitterFraction float64
	maxBatchSize   int
	maxDevices     int
	now            func() time.Time

	mu      sync.RWMutex
	records map[deviceKey]Heartbeat
	dirty   map[deviceKey]struct{}

	stopOnce sync.Once
	stopCh   chan struct{}
	doneCh   chan struct{}
	running  bool
}

// NewHeartbeatStore constructs a HeartbeatStore backed by writer.
func NewHeartbeatStore(writer BatchWriter, cfg HeartbeatConfig) *HeartbeatStore {
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = DefaultFlushInterval
	}
	if cfg.JitterFraction <= 0 || cfg.JitterFraction >= 1 {
		cfg.JitterFraction = DefaultJitterFraction
	}
	if cfg.MaxBatchSize <= 0 {
		cfg.MaxBatchSize = DefaultMaxBatchSize
	}
	if cfg.MaxDevices <= 0 {
		cfg.MaxDevices = DefaultMaxDevices
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &HeartbeatStore{
		writer:         writer,
		flushInterval:  cfg.FlushInterval,
		jitterFraction: cfg.JitterFraction,
		maxBatchSize:   cfg.MaxBatchSize,
		maxDevices:     cfg.MaxDevices,
		now:            cfg.Now,
		records:        make(map[deviceKey]Heartbeat),
		dirty:          make(map[deviceKey]struct{}),
		stopCh:         make(chan struct{}),
		doneCh:         make(chan struct{}),
	}
}

// Record stores hb in memory and marks it dirty for the next batched DB flush.
// It never performs synchronous database I/O on the agent heartbeat hot path.
func (s *HeartbeatStore) Record(hb Heartbeat) error {
	tenantID := strings.ToLower(strings.TrimSpace(hb.TenantID))
	deviceID := strings.ToLower(strings.TrimSpace(hb.DeviceID))
	if !IsValidUUID(tenantID) || !IsValidUUID(deviceID) {
		return ErrInvalidHeartbeat
	}
	hb.TenantID = tenantID
	hb.DeviceID = deviceID
	if hb.LastSeen.IsZero() {
		hb.LastSeen = s.now().UTC()
	} else {
		hb.LastSeen = hb.LastSeen.UTC()
	}

	key := deviceKey{tenantID: tenantID, deviceID: deviceID}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.records[key]; !exists && len(s.records) >= s.maxDevices {
		return ErrHeartbeatCapFilled
	}
	s.records[key] = hb
	s.dirty[key] = struct{}{}
	return nil
}

// Get returns the latest in-memory heartbeat for (tenantID, deviceID).
// Both identifiers must match so cross-tenant reads are impossible.
func (s *HeartbeatStore) Get(tenantID, deviceID string) (Heartbeat, bool) {
	key := deviceKey{
		tenantID: strings.ToLower(strings.TrimSpace(tenantID)),
		deviceID: strings.ToLower(strings.TrimSpace(deviceID)),
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	hb, ok := s.records[key]
	return hb, ok
}

// ListByTenant returns all known heartbeats strictly for tenantID, sorted by device_id.
func (s *HeartbeatStore) ListByTenant(tenantID string) []Heartbeat {
	want := strings.ToLower(strings.TrimSpace(tenantID))
	s.mu.RLock()
	var out []Heartbeat
	for k, hb := range s.records {
		if k.tenantID == want {
			out = append(out, hb)
		}
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].DeviceID < out[j].DeviceID })
	return out
}

// Count returns the total number of devices tracked in memory.
func (s *HeartbeatStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.records)
}

// DirtyCount returns the number of devices pending database persistence.
func (s *HeartbeatStore) DirtyCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.dirty)
}

// FlushNow writes all dirty heartbeats to the configured BatchWriter in chunks
// of at most MaxBatchSize. If a chunk fails, remaining dirty keys are preserved
// so no heartbeat update is lost.
func (s *HeartbeatStore) FlushNow(ctx context.Context) (int, error) {
	if s.writer == nil {
		return 0, nil
	}

	s.mu.Lock()
	if len(s.dirty) == 0 {
		s.mu.Unlock()
		return 0, nil
	}
	pending := make([]Heartbeat, 0, len(s.dirty))
	for k := range s.dirty {
		if hb, ok := s.records[k]; ok {
			pending = append(pending, hb)
		}
		delete(s.dirty, k)
	}
	s.mu.Unlock()

	sort.Slice(pending, func(i, j int) bool {
		if pending[i].TenantID != pending[j].TenantID {
			return pending[i].TenantID < pending[j].TenantID
		}
		return pending[i].DeviceID < pending[j].DeviceID
	})

	flushed := 0
	for start := 0; start < len(pending); start += s.maxBatchSize {
		end := min(start+s.maxBatchSize, len(pending))
		chunk := pending[start:end]
		if err := s.writer.WriteHeartbeatBatch(ctx, chunk); err != nil {
			// Restore failed and unsent items to dirty set.
			s.mu.Lock()
			for _, hb := range pending[start:] {
				s.dirty[deviceKey{tenantID: hb.TenantID, deviceID: hb.DeviceID}] = struct{}{}
			}
			s.mu.Unlock()
			return flushed, fmt.Errorf("flush heartbeat batch: %w", err)
		}
		flushed += len(chunk)
	}
	return flushed, nil
}

// StartFlusher launches the background periodic batch flusher with jitter.
func (s *HeartbeatStore) StartFlusher(ctx context.Context) {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	s.running = true
	s.mu.Unlock()

	go func() {
		defer close(s.doneCh)
		timer := time.NewTimer(NextJitteredInterval(s.flushInterval, s.jitterFraction))
		defer timer.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-s.stopCh:
				return
			case <-timer.C:
				_, _ = s.FlushNow(ctx)
				timer.Reset(NextJitteredInterval(s.flushInterval, s.jitterFraction))
			}
		}
	}()
}

// Close stops the background flusher if running and waits for it to exit.
func (s *HeartbeatStore) Close() {
	s.mu.RLock()
	running := s.running
	s.mu.RUnlock()
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
	if running {
		<-s.doneCh
	}
}

// NextJitteredInterval returns base +/- (base * fraction) using crypto/rand so
// thousands of agents or flush loops spread evenly without weak PRNGs.
func NextJitteredInterval(base time.Duration, fraction float64) time.Duration {
	if base <= 0 {
		return 0
	}
	if fraction <= 0 {
		return base
	}
	if fraction > 0.9 {
		fraction = 0.9
	}
	u := cryptoRandUnitFloat() // [0, 1)
	delta := (u*2 - 1) * fraction
	d := time.Duration(float64(base) * (1 + delta))
	if d < time.Millisecond {
		return time.Millisecond
	}
	return d
}

func cryptoRandUnitFloat() float64 {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0.5
	}
	// Use top 53 bits for uniform IEEE-754 float64 in [0, 1).
	v := binary.BigEndian.Uint64(buf[:]) >> 11
	return float64(v) / float64(uint64(1)<<53)
}
