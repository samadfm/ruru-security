// SPDX-License-Identifier: AGPL-3.0-only
package modules

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"sync"
	"time"
)

// State matches the module status icons shown in the Ruru console
// (docs/ONBOARDING_AND_MODULES.md sections 1 and 6).
type State string

// Supported module states.
const (
	StateOff            State = "off"
	StateTurningOn      State = "turning_on"
	StateOn             State = "on"
	StateNeedsAttention State = "needs_attention"
)

const (
	// DefaultMaxConsecutiveFailures is the threshold at which a repeatedly failing
	// module is quarantined to StateNeedsAttention so all other modules stay up.
	DefaultMaxConsecutiveFailures = 3

	// DefaultCallTimeout bounds every individual module Start or Stop call so one
	// stalled module cannot block Reconcile indefinitely.
	DefaultCallTimeout = 30 * time.Second
)

var reModuleName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)

// Health summarises the live operational status of a module.
type Health struct {
	Name        string    `json:"name"`
	State       State     `json:"state"`
	Message     string    `json:"message,omitempty"`
	LastUpdated time.Time `json:"last_updated,omitempty"`
	Failures    int       `json:"failures,omitempty"`
}

// Deps holds shared agent services injected when a module starts.
type Deps struct {
	Bus *EventBus
	Now func() time.Time
}

// Module is the lifecycle interface implemented by every agent security module
// per docs/ONBOARDING_AND_MODULES.md section 5.
type Module interface {
	Name() string
	Start(ctx context.Context, policy json.RawMessage, deps Deps) error
	Apply(policy json.RawMessage) error
	Stop(ctx context.Context) error
	Health() Health
}

// DependentModule is optionally implemented by modules that require other
// modules to be started first (for example EDR depending on telemetry core).
type DependentModule interface {
	Dependencies() []string
}

// ReconcileReport summarises what a Manager.Reconcile pass changed.
type ReconcileReport struct {
	Started []string
	Applied []string
	Stopped []string
	Errors  map[string]error
}

type managedModule struct {
	mod       Module
	dependsOn []string
	running   bool
	policy    json.RawMessage
	state     State
	lastErr   string
	failures  int
	updatedAt time.Time
}

// Manager owns the lifecycle of all registered agent modules, reconciling
// running modules against the effective policy while isolating faults.
//
// Locking discipline:
//   - lifecycleMu serialises Register, Reconcile, and StopAll.
//   - stateMu protects the modules map and per-module metadata only, and is
//     never held while invoking module Start, Apply, Stop, or Health callbacks.
//   - Lock order when both are acquired is strictly lifecycleMu -> stateMu.
type Manager struct {
	lifecycleMu            sync.Mutex
	stateMu                sync.RWMutex
	deps                   Deps
	maxConsecutiveFailures int
	callTimeout            time.Duration
	modules                map[string]*managedModule
}

// NewManager creates a module Manager wired to bus (creating a new EventBus if nil).
func NewManager(bus *EventBus) *Manager {
	if bus == nil {
		bus = NewEventBus()
	}
	return &Manager{
		deps: Deps{
			Bus: bus,
			Now: time.Now,
		},
		maxConsecutiveFailures: DefaultMaxConsecutiveFailures,
		callTimeout:            DefaultCallTimeout,
		modules:                make(map[string]*managedModule),
	}
}

// SetCallTimeout overrides the per-call Start/Stop timeout (default 30s).
// Non-positive durations are ignored.
func (m *Manager) SetCallTimeout(d time.Duration) {
	if d <= 0 {
		return
	}
	m.stateMu.Lock()
	m.callTimeout = d
	m.stateMu.Unlock()
}

func (m *Manager) getCallTimeout() time.Duration {
	m.stateMu.RLock()
	d := m.callTimeout
	m.stateMu.RUnlock()
	if d <= 0 {
		return DefaultCallTimeout
	}
	return d
}

// Bus returns the internal event bus shared across managed modules.
func (m *Manager) Bus() *EventBus {
	return m.deps.Bus
}

// Register adds mod to the manager. It rejects invalid or duplicate names and
// dependency cycles.
func (m *Manager) Register(mod Module, dependsOn ...string) error {
	if mod == nil {
		return errors.New("module is nil")
	}
	name := mod.Name()
	if !reModuleName.MatchString(name) {
		return fmt.Errorf("invalid module name %q", name)
	}

	var deps []string
	if dm, ok := mod.(DependentModule); ok {
		deps = append(deps, dm.Dependencies()...)
	}
	deps = append(deps, dependsOn...)
	deps = uniqueSorted(deps)
	for _, d := range deps {
		if d == name {
			return fmt.Errorf("module %q cannot depend on itself", name)
		}
		if !reModuleName.MatchString(d) {
			return fmt.Errorf("module %q has invalid dependency name %q", name, d)
		}
	}

	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.stateMu.Lock()
	defer m.stateMu.Unlock()

	if _, exists := m.modules[name]; exists {
		return fmt.Errorf("module %q already registered", name)
	}

	entry := &managedModule{
		mod:       mod,
		dependsOn: deps,
		state:     StateOff,
	}
	m.modules[name] = entry

	if err := m.detectCyclesLocked(); err != nil {
		delete(m.modules, name)
		return err
	}
	return nil
}

// Reconcile compares desired (map of enabled module name -> raw JSON policy)
// against the currently running set: stops unticked modules in reverse
// dependency order, starts newly ticked modules in dependency order, and
// applies live policy updates to already running modules whose policy changed.
//
// Each module Start and Stop call runs outside stateMu with a bounded child
// timeout context so Status() never blocks on a slow module transition.
func (m *Manager) Reconcile(ctx context.Context, desired map[string]json.RawMessage) ReconcileReport {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	report := ReconcileReport{
		Errors: make(map[string]error),
	}

	m.stateMu.RLock()
	order, err := m.topoOrderLocked()
	m.stateMu.RUnlock()
	if err != nil {
		report.Errors["_manager"] = err
		return report
	}

	timeout := m.getCallTimeout()

	// 1. Stop unticked modules in reverse dependency order.
	for i := len(order) - 1; i >= 0; i-- {
		name := order[i]
		if _, wanted := desired[name]; wanted {
			continue
		}

		m.stateMu.Lock()
		entry := m.modules[name]
		if !entry.running {
			entry.state = StateOff
			entry.policy = nil
			entry.failures = 0
			entry.lastErr = ""
			m.stateMu.Unlock()
			continue
		}
		mod := entry.mod
		m.stateMu.Unlock()

		stopErr := callWithTimeout(ctx, timeout, func(c context.Context) error {
			return mod.Stop(c)
		})

		m.stateMu.Lock()
		if stopErr != nil {
			m.recordFailureLocked(entry, stopErr)
			report.Errors[name] = stopErr
			m.stateMu.Unlock()
			continue
		}
		entry.running = false
		entry.policy = nil
		entry.state = StateOff
		entry.failures = 0
		entry.lastErr = ""
		entry.updatedAt = m.now()
		m.stateMu.Unlock()
		report.Stopped = append(report.Stopped, name)
	}

	// 2. Start newly ticked modules or Apply changed policies in dependency order.
	for _, name := range order {
		rawPolicy, wanted := desired[name]
		if !wanted {
			continue
		}

		m.stateMu.Lock()
		entry := m.modules[name]

		// Verify every declared dependency is running before starting.
		var missingDep string
		for _, dep := range entry.dependsOn {
			depEntry, ok := m.modules[dep]
			if !ok || !depEntry.running {
				missingDep = dep
				break
			}
		}
		if missingDep != "" {
			err := fmt.Errorf("dependency %q is not running", missingDep)
			m.recordFailureLocked(entry, err)
			report.Errors[name] = err
			m.stateMu.Unlock()
			continue
		}

		mod := entry.mod
		isRunning := entry.running
		policyChanged := !bytes.Equal(entry.policy, rawPolicy)

		if !isRunning {
			entry.state = StateTurningOn
			entry.updatedAt = m.now()
			m.stateMu.Unlock()

			policyCopy := cloneBytes(rawPolicy)
			startErr := callWithTimeout(ctx, timeout, func(c context.Context) error {
				return mod.Start(c, policyCopy, m.deps)
			})

			m.stateMu.Lock()
			if startErr != nil {
				m.recordFailureLocked(entry, startErr)
				report.Errors[name] = startErr
				m.stateMu.Unlock()
				continue
			}
			entry.running = true
			entry.policy = policyCopy
			entry.state = StateOn
			entry.failures = 0
			entry.lastErr = ""
			entry.updatedAt = m.now()
			m.stateMu.Unlock()
			report.Started = append(report.Started, name)
			continue
		}

		if !policyChanged {
			m.stateMu.Unlock()
			continue
		}
		m.stateMu.Unlock()

		policyCopy := cloneBytes(rawPolicy)
		applyErr := safeCall(func() error { return mod.Apply(policyCopy) })
		if applyErr != nil {
			m.stateMu.Lock()
			m.recordFailureLocked(entry, applyErr)
			shouldStop := entry.failures >= m.maxConsecutiveFailures
			m.stateMu.Unlock()

			if shouldStop {
				_ = callWithTimeout(ctx, timeout, func(c context.Context) error {
					return mod.Stop(c)
				})
				m.stateMu.Lock()
				entry.running = false
				entry.policy = nil
				m.stateMu.Unlock()
			}
			report.Errors[name] = applyErr
			continue
		}

		m.stateMu.Lock()
		entry.policy = policyCopy
		entry.failures = 0
		entry.lastErr = ""
		entry.state = StateOn
		entry.updatedAt = m.now()
		m.stateMu.Unlock()
		report.Applied = append(report.Applied, name)
	}

	// Report any requested module names that are not registered.
	m.stateMu.RLock()
	for name := range desired {
		if _, exists := m.modules[name]; !exists {
			report.Errors[name] = fmt.Errorf("unknown module %q", name)
		}
	}
	m.stateMu.RUnlock()

	return report
}

// StopAll cleanly stops every running module in reverse dependency order.
func (m *Manager) StopAll(ctx context.Context) ReconcileReport {
	return m.Reconcile(ctx, map[string]json.RawMessage{})
}

type statusSnapshot struct {
	name      string
	mod       Module
	running   bool
	state     State
	lastErr   string
	updatedAt time.Time
	failures  int
}

// Status returns the current health summary of every registered module without
// blocking on an in-flight Reconcile Start, Apply, or Stop call.
func (m *Manager) Status() map[string]Health {
	m.stateMu.RLock()
	snaps := make([]statusSnapshot, 0, len(m.modules))
	for name, entry := range m.modules {
		snaps = append(snaps, statusSnapshot{
			name:      name,
			mod:       entry.mod,
			running:   entry.running,
			state:     entry.state,
			lastErr:   entry.lastErr,
			updatedAt: entry.updatedAt,
			failures:  entry.failures,
		})
	}
	m.stateMu.RUnlock()

	out := make(map[string]Health, len(snaps))
	for _, s := range snaps {
		if s.running {
			h := safeHealth(s.mod, s.name)
			if h.Name == "" {
				h.Name = s.name
			}
			if h.State == "" {
				h.State = s.state
			}
			if s.failures > 0 {
				h.Failures = s.failures
			}
			out[s.name] = h
		} else {
			out[s.name] = Health{
				Name:        s.name,
				State:       s.state,
				Message:     s.lastErr,
				LastUpdated: s.updatedAt,
				Failures:    s.failures,
			}
		}
	}
	return out
}

func (m *Manager) recordFailureLocked(entry *managedModule, err error) {
	entry.failures++
	entry.lastErr = err.Error()
	entry.state = StateNeedsAttention
	entry.updatedAt = m.now()
}

// GetModule returns a module by name, or nil if not found.
func (m *Manager) GetModule(name string) Module {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	if entry, ok := m.modules[name]; ok {
		return entry.mod
	}
	return nil
}

func (m *Manager) now() time.Time {
	if m.deps.Now != nil {
		return m.deps.Now().UTC()
	}
	return time.Now().UTC()
}

func (m *Manager) detectCyclesLocked() error {
	_, err := m.topoOrderLocked()
	return err
}

func (m *Manager) topoOrderLocked() ([]string, error) {
	names := make([]string, 0, len(m.modules))
	for name := range m.modules {
		names = append(names, name)
	}
	sort.Strings(names)

	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	marks := make(map[string]int, len(names))
	order := make([]string, 0, len(names))

	var visit func(string) error
	visit = func(name string) error {
		switch marks[name] {
		case visiting:
			return fmt.Errorf("module dependency cycle involving %q", name)
		case visited:
			return nil
		}
		marks[name] = visiting
		if entry, ok := m.modules[name]; ok {
			for _, dep := range entry.dependsOn {
				if _, exists := m.modules[dep]; exists {
					if err := visit(dep); err != nil {
						return err
					}
				}
			}
		}
		marks[name] = visited
		order = append(order, name)
		return nil
	}

	for _, name := range names {
		if err := visit(name); err != nil {
			return nil, err
		}
	}
	return order, nil
}

func callWithTimeout(ctx context.Context, timeout time.Duration, fn func(context.Context) error) error {
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return safeCall(func() error {
		return fn(callCtx)
	})
}

func safeCall(fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("module panic: %v", r)
		}
	}()
	return fn()
}

func safeHealth(mod Module, name string) (h Health) {
	defer func() {
		if r := recover(); r != nil {
			h = Health{
				Name:    name,
				State:   StateNeedsAttention,
				Message: fmt.Sprintf("health panic: %v", r),
			}
		}
	}()
	return mod.Health()
}

func uniqueSorted(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(items))
	for _, s := range items {
		set[s] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func cloneBytes(b json.RawMessage) json.RawMessage {
	if len(b) == 0 {
		return nil
	}
	c := make(json.RawMessage, len(b))
	copy(c, b)
	return c
}
