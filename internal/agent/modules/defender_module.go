// SPDX-License-Identifier: AGPL-3.0-only
package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/ruru-security/ruru/internal/shield"
)

const (
	// DefenderModuleName is the canonical module id for Antivirus / Defender monitoring.
	DefenderModuleName      = "antivirus"
	defaultDefenderInterval = 15 * time.Minute
	defenderReadTimeout     = 15 * time.Second
)

// DefenderModule wraps internal/shield as a lifecycle-managed agent module.
// When stopped it releases its goroutine, timer, and cached status struct.
type DefenderModule struct {
	reader shield.StatusReader

	mu          sync.Mutex
	running     bool
	interval    time.Duration
	cancel      context.CancelFunc
	done        chan struct{}
	resetTicker chan time.Duration
	lastStatus  *shield.DefenderStatus
	lastUpdated time.Time
	lastErr     string
}

// NewDefenderModule creates a DefenderModule backed by reader (defaults to
// shield.NewWMIStatusReader() when nil).
func NewDefenderModule(reader shield.StatusReader) *DefenderModule {
	if reader == nil {
		reader = shield.NewWMIStatusReader()
	}
	return &DefenderModule{reader: reader}
}

// Name returns the module identifier ("antivirus").
func (*DefenderModule) Name() string {
	return DefenderModuleName
}

// Start starts periodic read-only Microsoft Defender status polling.
func (d *DefenderModule) Start(ctx context.Context, policy json.RawMessage, deps Deps) error {
	interval, err := parseInterval(policy, defaultDefenderInterval)
	if err != nil {
		return fmt.Errorf("parse antivirus policy: %w", err)
	}

	d.mu.Lock()
	if d.running {
		d.mu.Unlock()
		return d.Apply(policy)
	}

	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	resetCh := make(chan time.Duration, 1)

	d.running = true
	d.interval = interval
	d.cancel = cancel
	d.done = done
	d.resetTicker = resetCh
	d.lastErr = ""
	d.mu.Unlock()

	go d.loop(runCtx, interval, resetCh, deps, done)
	return nil
}

// Apply updates the Defender polling interval live.
func (d *DefenderModule) Apply(policy json.RawMessage) error {
	interval, err := parseInterval(policy, defaultDefenderInterval)
	if err != nil {
		return fmt.Errorf("parse antivirus policy: %w", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.running {
		return nil
	}
	d.interval = interval
	select {
	case d.resetTicker <- interval:
	default:
	}
	return nil
}

// Stop terminates the polling loop and clears cached state.
func (d *DefenderModule) Stop(ctx context.Context) error {
	d.mu.Lock()
	if !d.running {
		d.mu.Unlock()
		return nil
	}
	cancel := d.cancel
	done := d.done
	d.running = false
	d.cancel = nil
	d.done = nil
	d.resetTicker = nil
	d.lastStatus = nil
	d.mu.Unlock()

	cancel()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Health returns the current health status of the antivirus module.
func (d *DefenderModule) Health() Health {
	d.mu.Lock()
	defer d.mu.Unlock()

	st := StateOff
	if d.running {
		st = StateOn
		if d.lastErr != "" {
			st = StateNeedsAttention
		}
	}
	return Health{
		Name:        DefenderModuleName,
		State:       st,
		Message:     d.lastErr,
		LastUpdated: d.lastUpdated,
	}
}

func (d *DefenderModule) loop(ctx context.Context, interval time.Duration, resetCh <-chan time.Duration, deps Deps, done chan struct{}) {
	defer close(done)

	d.pollAndPublish(ctx, deps)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case nextInterval := <-resetCh:
			ticker.Reset(nextInterval)
		case <-ticker.C:
			d.pollAndPublish(ctx, deps)
		}
	}
}

func (d *DefenderModule) pollAndPublish(ctx context.Context, deps Deps) {
	qCtx, cancel := context.WithTimeout(ctx, defenderReadTimeout)
	st, err := d.reader.ReadStatus(qCtx)
	cancel()

	now := time.Now().UTC()
	if deps.Now != nil {
		now = deps.Now().UTC()
	}

	d.mu.Lock()
	if !d.running {
		d.mu.Unlock()
		return
	}
	d.lastUpdated = now
	if err != nil {
		d.lastErr = err.Error()
		d.mu.Unlock()
		return
	}
	copySt := st
	d.lastStatus = &copySt
	d.lastErr = ""
	d.mu.Unlock()

	if deps.Bus != nil {
		deps.Bus.Publish(Event{
			Topic:     "defender.status",
			Source:    DefenderModuleName,
			Timestamp: now,
			Payload:   st,
		})
	}
}
