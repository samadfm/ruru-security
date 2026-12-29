// SPDX-License-Identifier: AGPL-3.0-only
package settings

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/ruru-security/ruru/internal/agent/modules"
	"github.com/ruru-security/ruru/internal/res"
)

const defaultReconcileInterval = 5 * time.Minute

// DriftEnvelope is published on EventBus topic "settings.drift".
type DriftEnvelope struct {
	Alert DriftAlert `json:"alert"`
	Event res.Event  `json:"event"`
}

// ModulePolicy wraps DesiredPolicy with an optional check interval.
type ModulePolicy struct {
	IntervalSeconds int             `json:"interval_seconds,omitempty"`
	Desired         DesiredPolicyV2 `json:"desired"`
}

// SettingsModule runs the desired-state settings engine as a lifecycle-managed
// internal/agent/modules.Module.
type SettingsModule struct {
	engine *Engine
	hostID string

	mu                 sync.Mutex
	running            bool
	policy             DesiredPolicyV2
	cancel             context.CancelFunc
	done               chan struct{}
	trigger            chan struct{}
	lastUpdated        time.Time
	lastErr            string
	lastUSBEnforcement []USBEnforcementEvent
}

// NewSettingsModule creates a SettingsModule backed by engine.
func NewSettingsModule(engine *Engine, hostID string) *SettingsModule {
	if engine == nil {
		engine = NewEngine(nil, nil)
	}
	return &SettingsModule{engine: engine, hostID: hostID}
}

// Name returns "settings".
func (*SettingsModule) Name() string { return ModuleName }

// Start begins desired-state enforcement and drift repair.
func (m *SettingsModule) Start(ctx context.Context, rawPolicy json.RawMessage, deps modules.Deps) error {
	mp, interval, err := parseModulePolicy(rawPolicy)
	if err != nil {
		return err
	}

	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return m.Apply(rawPolicy)
	}

	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	trig := make(chan struct{}, 1)

	m.running = true
	m.policy = mp.Desired
	m.cancel = cancel
	m.done = done
	m.trigger = trig
	m.lastErr = ""
	m.mu.Unlock()

	go m.loop(runCtx, interval, trig, deps, done)
	return nil
}

// Apply updates the desired policy live and triggers an immediate reconciliation.
func (m *SettingsModule) Apply(rawPolicy json.RawMessage) error {
	mp, _, err := parseModulePolicy(rawPolicy)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running {
		return nil
	}
	m.policy = mp.Desired
	select {
	case m.trigger <- struct{}{}:
	default:
	}
	return nil
}

// Stop halts background drift reconciliation and releases resources.
func (m *SettingsModule) Stop(ctx context.Context) error {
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
	m.trigger = nil
	m.mu.Unlock()

	cancel()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Health returns the current health status of the settings module.
func (m *SettingsModule) Health() modules.Health {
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
		Name:        ModuleName,
		State:       st,
		Message:     m.lastErr,
		LastUpdated: m.lastUpdated,
	}
}

// GetUSBEnforcementEvents returns the USB enforcement events from the last reconciliation.
func (m *SettingsModule) GetUSBEnforcementEvents() []USBEnforcementEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]USBEnforcementEvent(nil), m.lastUSBEnforcement...)
}

func (m *SettingsModule) loop(ctx context.Context, interval time.Duration, trig <-chan struct{}, deps modules.Deps, done chan struct{}) {
	defer close(done)
	m.runOnce(ctx, deps)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-trig:
			m.runOnce(ctx, deps)
		case <-ticker.C:
			m.runOnce(ctx, deps)
		}
	}
}

func (m *SettingsModule) runOnce(ctx context.Context, deps modules.Deps) {
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return
	}
	pol := m.policy
	m.mu.Unlock()

	_, alerts, expired, usbEvents, err := m.engine.ReconcileV2(ctx, pol)
	if err != nil {
		m.mu.Lock()
		m.lastErr = err.Error()
		m.mu.Unlock()
		return
	}
	resOut := ReconcileResult{
		CheckedAt:            time.Now().UTC(),
		OverrideExpired:      expired,
		Statuses:             nil, // Not used by module
		Alerts:               alerts,
		USBEnforcementEvents: usbEvents,
	}
	host, _ := os.Hostname()

	m.mu.Lock()
	if m.running {
		m.lastUpdated = resOut.CheckedAt
		m.lastUSBEnforcement = resOut.USBEnforcementEvents
	}
	m.mu.Unlock()

	if deps.Bus != nil {
		for _, alert := range resOut.Alerts {
			deps.Bus.Publish(modules.Event{
				Topic:     "settings.drift",
				Source:    ModuleName,
				Timestamp: alert.Timestamp,
				Payload: DriftEnvelope{
					Alert: alert,
					Event: DriftAlertToRES(m.hostID, host, alert),
				},
			})
		}
	}
}

func parseModulePolicy(raw json.RawMessage) (ModulePolicy, time.Duration, error) {
	var mp ModulePolicy
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &mp); err != nil {
			return mp, 0, fmt.Errorf("parse settings policy: %w", err)
		}
	}
	interval := defaultReconcileInterval
	if mp.IntervalSeconds > 0 {
		interval = time.Duration(mp.IntervalSeconds) * time.Second
	}
	return mp, interval, nil
}
