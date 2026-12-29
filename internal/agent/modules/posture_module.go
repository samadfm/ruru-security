// SPDX-License-Identifier: AGPL-3.0-only
package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/ruru-security/ruru/internal/posture"
)

const (
	// PostureModuleName is the canonical module id for security score / posture.
	PostureModuleName       = "posture"
	defaultPostureInterval  = 15 * time.Minute
	minModuleIntervalMillis = 10
)

// PosturePolicy configures the posture module when enabled.
type PosturePolicy struct {
	IntervalSeconds int `json:"interval_seconds"`
}

// PostureReport is the payload published on topic "posture.report".
type PostureReport struct {
	Score   posture.ScoreSummary `json:"score"`
	Results []posture.Result     `json:"results"`
}

// PostureModule wraps internal/posture as a lifecycle-managed agent module.
// When stopped it releases its goroutine, timer, loaded check slice, and results.
type PostureModule struct {
	reader posture.ProbeReader

	mu          sync.Mutex
	running     bool
	interval    time.Duration
	cancel      context.CancelFunc
	done        chan struct{}
	resetTicker chan time.Duration
	checks      []posture.Check
	lastScore   *posture.ScoreSummary
	lastUpdated time.Time
	lastErr     string
}

// NewPostureModule creates a PostureModule backed by reader (defaults to
// posture.NewPlatformProbeReader() when nil).
func NewPostureModule(reader posture.ProbeReader) *PostureModule {
	if reader == nil {
		reader = posture.NewPlatformProbeReader()
	}
	return &PostureModule{reader: reader}
}

// Name returns the module identifier ("posture").
func (*PostureModule) Name() string {
	return PostureModuleName
}

// Start loads embedded posture checks and starts periodic posture evaluation.
// Start is idempotent when already running.
func (p *PostureModule) Start(ctx context.Context, policy json.RawMessage, deps Deps) error {
	interval, err := parseInterval(policy, defaultPostureInterval)
	if err != nil {
		return fmt.Errorf("parse posture policy: %w", err)
	}

	p.mu.Lock()
	if p.running {
		p.mu.Unlock()
		return p.Apply(policy)
	}

	checks, err := posture.LoadEmbeddedChecks()
	if err != nil {
		p.mu.Unlock()
		return fmt.Errorf("load posture checks: %w", err)
	}

	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	resetCh := make(chan time.Duration, 1)

	p.running = true
	p.interval = interval
	p.cancel = cancel
	p.done = done
	p.resetTicker = resetCh
	p.checks = checks
	p.lastErr = ""
	p.mu.Unlock()

	go p.loop(runCtx, interval, resetCh, deps, done)
	return nil
}

// Apply updates the posture check interval live without restarting the goroutine.
func (p *PostureModule) Apply(policy json.RawMessage) error {
	interval, err := parseInterval(policy, defaultPostureInterval)
	if err != nil {
		return fmt.Errorf("parse posture policy: %w", err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.running {
		return nil
	}
	p.interval = interval
	select {
	case p.resetTicker <- interval:
	default:
	}
	return nil
}

// Stop terminates the background loop and releases all loaded checks and caches.
func (p *PostureModule) Stop(ctx context.Context) error {
	p.mu.Lock()
	if !p.running {
		p.mu.Unlock()
		return nil
	}
	cancel := p.cancel
	done := p.done
	p.running = false
	p.cancel = nil
	p.done = nil
	p.resetTicker = nil
	p.checks = nil
	p.lastScore = nil
	p.mu.Unlock()

	cancel()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Health returns the current health status of the posture module.
func (p *PostureModule) Health() Health {
	p.mu.Lock()
	defer p.mu.Unlock()

	st := StateOff
	if p.running {
		st = StateOn
		if p.lastErr != "" {
			st = StateNeedsAttention
		}
	}
	return Health{
		Name:        PostureModuleName,
		State:       st,
		Message:     p.lastErr,
		LastUpdated: p.lastUpdated,
	}
}

func (p *PostureModule) loop(ctx context.Context, interval time.Duration, resetCh <-chan time.Duration, deps Deps, done chan struct{}) {
	defer close(done)

	p.evaluateAndPublish(deps)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case nextInterval := <-resetCh:
			ticker.Reset(nextInterval)
		case <-ticker.C:
			p.evaluateAndPublish(deps)
		}
	}
}

func (p *PostureModule) evaluateAndPublish(deps Deps) {
	p.mu.Lock()
	if !p.running || len(p.checks) == 0 {
		p.mu.Unlock()
		return
	}
	checks := p.checks
	p.mu.Unlock()

	results := posture.EvaluateChecks(checks, p.reader)
	score := posture.CalculateScore(results)
	now := time.Now().UTC()
	if deps.Now != nil {
		now = deps.Now().UTC()
	}

	p.mu.Lock()
	if p.running {
		s := score
		p.lastScore = &s
		p.lastUpdated = now
		p.lastErr = ""
	}
	p.mu.Unlock()

	if deps.Bus != nil {
		deps.Bus.Publish(Event{
			Topic:     "posture.report",
			Source:    PostureModuleName,
			Timestamp: now,
			Payload: PostureReport{
				Score:   score,
				Results: results,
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
		if cfg.IntervalMillis < minModuleIntervalMillis {
			return 0, fmt.Errorf("interval_ms %d below minimum %d", cfg.IntervalMillis, minModuleIntervalMillis)
		}
		return time.Duration(cfg.IntervalMillis) * time.Millisecond, nil
	}
	if cfg.IntervalSeconds > 0 {
		return time.Duration(cfg.IntervalSeconds) * time.Second, nil
	}
	return fallback, nil
}
