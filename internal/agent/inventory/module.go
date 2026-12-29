// SPDX-License-Identifier: AGPL-3.0-only
package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/ruru-security/ruru/internal/agent/modules"
	"github.com/ruru-security/ruru/internal/res"
)

const (
	defaultInventoryInterval = time.Hour
	defaultHealthInterval    = 5 * time.Minute
	minIntervalMS            = 10
)

// InventoryEnvelope is published on EventBus topic "inventory.report".
type InventoryEnvelope struct {
	Report Report    `json:"report"`
	Event  res.Event `json:"event"`
}

// HealthEnvelope is published on EventBus topic "health.summary".
type HealthEnvelope struct {
	Summary HealthSummary `json:"summary"`
	Event   res.Event     `json:"event"`
}

// InventoryModule implements modules.Module for full + delta host inventory.
type InventoryModule struct {
	provider     Provider
	hostID       string
	agentVersion string

	mu          sync.Mutex
	running     bool
	cancel      context.CancelFunc
	done        chan struct{}
	resetTicker chan time.Duration
	tracker     DeltaTracker
	lastUpdated time.Time
	lastErr     string
}

// NewInventoryModule constructs an InventoryModule backed by provider.
func NewInventoryModule(provider Provider, hostID, agentVersion string) *InventoryModule {
	if provider == nil {
		provider = NewOSProvider()
	}
	return &InventoryModule{
		provider:     provider,
		hostID:       hostID,
		agentVersion: agentVersion,
	}
}

// Name returns "inventory".
func (*InventoryModule) Name() string { return InventoryModuleName }

// Start begins periodic inventory collection with delta tracking.
func (m *InventoryModule) Start(ctx context.Context, policy json.RawMessage, deps modules.Deps) error {
	interval, err := parseInterval(policy, defaultInventoryInterval)
	if err != nil {
		return fmt.Errorf("parse inventory policy: %w", err)
	}

	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return m.Apply(policy)
	}
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	resetCh := make(chan time.Duration, 1)

	m.running = true
	m.cancel = cancel
	m.done = done
	m.resetTicker = resetCh
	m.lastErr = ""
	m.mu.Unlock()

	go m.loop(runCtx, interval, resetCh, deps, done)
	return nil
}

// Apply updates the collection interval live.
func (m *InventoryModule) Apply(policy json.RawMessage) error {
	interval, err := parseInterval(policy, defaultInventoryInterval)
	if err != nil {
		return fmt.Errorf("parse inventory policy: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running {
		return nil
	}
	select {
	case m.resetTicker <- interval:
	default:
	}
	return nil
}

// Stop terminates background collection and releases tracked delta caches.
func (m *InventoryModule) Stop(ctx context.Context) error {
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return nil
	}
	cancel := m.cancel
	done := m.done
	m.running = false
	m.cancel = nil
	m.done = nil
	m.resetTicker = nil
	m.tracker.Reset()
	m.mu.Unlock()

	cancel()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Health reports the module health status.
func (m *InventoryModule) Health() modules.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := modules.StateOff
	if m.running {
		st = modules.StateOn
		if m.lastErr != "" {
			st = modules.StateNeedsAttention
		}
	}
	return modules.Health{
		Name:        InventoryModuleName,
		State:       st,
		Message:     m.lastErr,
		LastUpdated: m.lastUpdated,
	}
}

func (m *InventoryModule) loop(ctx context.Context, interval time.Duration, resetCh <-chan time.Duration, deps modules.Deps, done chan struct{}) {
	defer close(done)
	m.collectOnce(deps)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case next := <-resetCh:
			ticker.Reset(next)
		case <-ticker.C:
			m.collectOnce(deps)
		}
	}
}

func (m *InventoryModule) collectOnce(deps modules.Deps) {
	snap, err := m.provider.CollectSnapshot()
	now := time.Now().UTC()
	if deps.Now != nil {
		now = deps.Now().UTC()
	}
	if snap.CollectedAt.IsZero() {
		snap.CollectedAt = now
	}

	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return
	}
	m.lastUpdated = now
	if err != nil {
		m.lastErr = err.Error()
		m.mu.Unlock()
		return
	}
	m.lastErr = ""
	snap = SanitizeSnapshot(snap)
	rep, changed := m.tracker.Compute(snap)
	m.mu.Unlock()

	if changed && deps.Bus != nil {
		ev := ToRESEvent(m.hostID, snap.System.Hostname, snap.System.OSBuild, rep)
		deps.Bus.Publish(modules.Event{
			Topic:     "inventory.report",
			Source:    InventoryModuleName,
			Timestamp: now,
			Payload: InventoryEnvelope{
				Report: rep,
				Event:  ev,
			},
		})
	}
}

// HealthModule implements modules.Module for 5-minute lightweight performance
// and agent resource budget summaries.
type HealthModule struct {
	provider     Provider
	hostID       string
	osName       string
	agentVersion string

	mu          sync.Mutex
	running     bool
	cancel      context.CancelFunc
	done        chan struct{}
	resetTicker chan time.Duration
	lastUpdated time.Time
	lastErr     string
}

// NewHealthModule constructs a HealthModule backed by provider.
func NewHealthModule(provider Provider, hostID, osName, agentVersion string) *HealthModule {
	if provider == nil {
		provider = NewOSProvider()
	}
	return &HealthModule{
		provider:     provider,
		hostID:       hostID,
		osName:       osName,
		agentVersion: agentVersion,
	}
}

// Name returns "health".
func (*HealthModule) Name() string { return HealthModuleName }

// Start launches periodic health reporting.
func (h *HealthModule) Start(ctx context.Context, policy json.RawMessage, deps modules.Deps) error {
	interval, err := parseInterval(policy, defaultHealthInterval)
	if err != nil {
		return fmt.Errorf("parse health policy: %w", err)
	}

	h.mu.Lock()
	if h.running {
		h.mu.Unlock()
		return h.Apply(policy)
	}
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	resetCh := make(chan time.Duration, 1)

	h.running = true
	h.cancel = cancel
	h.done = done
	h.resetTicker = resetCh
	h.lastErr = ""
	h.mu.Unlock()

	go h.loop(runCtx, interval, resetCh, deps, done)
	return nil
}

// Apply updates the health reporting interval live.
func (h *HealthModule) Apply(policy json.RawMessage) error {
	interval, err := parseInterval(policy, defaultHealthInterval)
	if err != nil {
		return fmt.Errorf("parse health policy: %w", err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.running {
		return nil
	}
	select {
	case h.resetTicker <- interval:
	default:
	}
	return nil
}

// Stop terminates background health collection.
func (h *HealthModule) Stop(ctx context.Context) error {
	h.mu.Lock()
	if !h.running {
		h.mu.Unlock()
		return nil
	}
	cancel := h.cancel
	done := h.done
	h.running = false
	h.cancel = nil
	h.done = nil
	h.resetTicker = nil
	h.mu.Unlock()

	cancel()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Health reports the current HealthModule status.
func (h *HealthModule) Health() modules.Health {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := modules.StateOff
	if h.running {
		st = modules.StateOn
		if h.lastErr != "" {
			st = modules.StateNeedsAttention
		}
	}
	return modules.Health{
		Name:        HealthModuleName,
		State:       st,
		Message:     h.lastErr,
		LastUpdated: h.lastUpdated,
	}
}

func (h *HealthModule) loop(ctx context.Context, interval time.Duration, resetCh <-chan time.Duration, deps modules.Deps, done chan struct{}) {
	defer close(done)
	h.collectOnce(deps)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case next := <-resetCh:
			ticker.Reset(next)
		case <-ticker.C:
			h.collectOnce(deps)
		}
	}
}

func (h *HealthModule) collectOnce(deps modules.Deps) {
	summary, err := h.provider.CollectHealth()
	now := time.Now().UTC()
	if deps.Now != nil {
		now = deps.Now().UTC()
	}
	if summary.CollectedAt == "" {
		summary.CollectedAt = now.Format(time.RFC3339)
	}

	h.mu.Lock()
	if !h.running {
		h.mu.Unlock()
		return
	}
	h.lastUpdated = now
	if err != nil {
		h.lastErr = err.Error()
		h.mu.Unlock()
		return
	}
	h.lastErr = ""
	h.mu.Unlock()

	summary = SanitizeHealth(summary)

	if deps.Bus != nil {
		ev := HealthToRESEvent(h.hostID, h.osName, summary)
		deps.Bus.Publish(modules.Event{
			Topic:     "health.summary",
			Source:    HealthModuleName,
			Timestamp: now,
			Payload: HealthEnvelope{
				Summary: summary,
				Event:   ev,
			},
		})
	}
}

func parseInterval(policy json.RawMessage, fallback time.Duration) (time.Duration, error) {
	if len(policy) == 0 {
		return fallback, nil
	}
	var cfg struct {
		IntervalSeconds int `json:"interval_seconds"`
		IntervalMillis  int `json:"interval_ms"`
	}
	if err := json.Unmarshal(policy, &cfg); err != nil {
		return 0, err
	}
	if cfg.IntervalMillis > 0 {
		if cfg.IntervalMillis < minIntervalMS {
			return 0, fmt.Errorf("interval_ms %d below minimum %d", cfg.IntervalMillis, minIntervalMS)
		}
		return time.Duration(cfg.IntervalMillis) * time.Millisecond, nil
	}
	if cfg.IntervalSeconds > 0 {
		return time.Duration(cfg.IntervalSeconds) * time.Second, nil
	}
	return fallback, nil
}
