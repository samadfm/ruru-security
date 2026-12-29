// SPDX-License-Identifier: AGPL-3.0-only
package modules

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"runtime/debug"
	"sync"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/posture"
	"github.com/ruru-security/ruru/internal/shield"
)

type fakeProbeReader struct{}

func (fakeProbeReader) Read(p posture.Probe) (any, error) {
	switch p.Type {
	case posture.ProbeWMIProperty:
		switch p.Property {
		case "RealTimeProtectionEnabled", "IsTamperProtected":
			return true, nil
		case "AntivirusSignatureAge":
			return uint64(0), nil
		}
	case posture.ProbeWMIAll:
		return []any{uint64(1), uint64(1), uint64(1)}, nil
	case posture.ProbeBuiltin:
		switch p.Name {
		case "system_drive_encryption":
			return "bitlocker_on", nil
		case "uac_state":
			return "prompting_secure_desktop", nil
		case "interactive_user_is_admin":
			return false, nil
		case "days_since_last_quality_update":
			return 5, nil
		case "smbv1_state":
			return "disabled", nil
		case "remote_desktop_state":
			return "disabled", nil
		}
	}
	return nil, errors.New("unexpected probe")
}

func (fakeProbeReader) CheckRequirement(string) (bool, error) { return true, nil }

type fakeShieldReader struct{}

func (fakeShieldReader) ReadStatus(context.Context) (shield.DefenderStatus, error) {
	return shield.DefenderStatus{
		AMServiceEnabled:          true,
		AntivirusEnabled:          true,
		RealTimeProtectionEnabled: true,
		IsTamperProtected:         true,
	}, nil
}

type recordingModule struct {
	name      string
	mu        sync.Mutex
	order     *[]string
	failApply bool
	panicRun  bool
	running   bool
	policy    json.RawMessage
}

func (r *recordingModule) Name() string { return r.name }
func (r *recordingModule) Start(_ context.Context, p json.RawMessage, _ Deps) error {
	if r.panicRun {
		panic("simulated crash")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.running = true
	r.policy = cloneBytes(p)
	*r.order = append(*r.order, "start:"+r.name)
	return nil
}
func (r *recordingModule) Apply(p json.RawMessage) error {
	if r.failApply {
		return errors.New("apply failed")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.policy = cloneBytes(p)
	*r.order = append(*r.order, "apply:"+r.name)
	return nil
}
func (r *recordingModule) Stop(_ context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.running = false
	*r.order = append(*r.order, "stop:"+r.name)
	return nil
}
func (r *recordingModule) Health() Health {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := StateOff
	if r.running {
		st = StateOn
	}
	return Health{Name: r.name, State: st}
}

func TestManagerDependencyOrderReconcileAndFaultIsolation(t *testing.T) {
	t.Parallel()

	var order []string
	core := &recordingModule{name: "telemetry", order: &order}
	edr := &recordingModule{name: "edr", order: &order}
	bad := &recordingModule{name: "badmod", order: &order, panicRun: true}

	mgr := NewManager(nil)
	if err := mgr.Register(core); err != nil {
		t.Fatalf("Register core: %v", err)
	}
	if err := mgr.Register(edr, "telemetry"); err != nil {
		t.Fatalf("Register edr: %v", err)
	}
	if err := mgr.Register(bad); err != nil {
		t.Fatalf("Register bad: %v", err)
	}

	// Cycle detection must fail.
	cyc := &recordingModule{name: "cycle", order: &order}
	if err := mgr.Register(cyc, "cycle"); err == nil {
		t.Fatal("expected self-cycle registration error")
	}

	ctx := context.Background()
	rep := mgr.Reconcile(ctx, map[string]json.RawMessage{
		"edr":       json.RawMessage(`{"level":"strict"}`),
		"telemetry": json.RawMessage(`{"ring":1024}`),
		"badmod":    json.RawMessage(`{}`),
	})

	// badmod panics -> isolated to NeedsAttention while core + edr start in order.
	if rep.Errors["badmod"] == nil {
		t.Fatal("expected panic error for badmod")
	}
	if len(order) != 2 || order[0] != "start:telemetry" || order[1] != "start:edr" {
		t.Fatalf("unexpected start order: %v", order)
	}
	status := mgr.Status()
	if status["badmod"].State != StateNeedsAttention {
		t.Fatalf("badmod state=%s, want needs_attention", status["badmod"].State)
	}
	if status["edr"].State != StateOn || status["telemetry"].State != StateOn {
		t.Fatalf("healthy modules should be on: %+v", status)
	}

	// Reconcile with unchanged policy -> no Apply calls.
	rep2 := mgr.Reconcile(ctx, map[string]json.RawMessage{
		"edr":       json.RawMessage(`{"level":"strict"}`),
		"telemetry": json.RawMessage(`{"ring":1024}`),
	})
	if len(rep2.Applied) != 0 || len(rep2.Started) != 0 {
		t.Fatalf("expected no-op reconcile, got %+v", rep2)
	}

	// Update edr policy -> Apply called only for edr.
	rep3 := mgr.Reconcile(ctx, map[string]json.RawMessage{
		"edr":       json.RawMessage(`{"level":"recommended"}`),
		"telemetry": json.RawMessage(`{"ring":1024}`),
	})
	if len(rep3.Applied) != 1 || rep3.Applied[0] != "edr" {
		t.Fatalf("expected edr apply, got %+v", rep3)
	}

	// StopAll -> stops in reverse dependency order (edr before telemetry).
	order = nil
	mgr.StopAll(ctx)
	if len(order) != 2 || order[0] != "stop:edr" || order[1] != "stop:telemetry" {
		t.Fatalf("unexpected stop order: %v", order)
	}
}

func TestPostureAndDefenderModulesPublishEvents(t *testing.T) {
	t.Parallel()

	mgr := NewManager(nil)
	if err := mgr.Register(NewPostureModule(fakeProbeReader{})); err != nil {
		t.Fatalf("Register posture: %v", err)
	}
	if err := mgr.Register(NewDefenderModule(fakeShieldReader{})); err != nil {
		t.Fatalf("Register antivirus: %v", err)
	}

	posCh, unsubPos := mgr.Bus().Subscribe("posture.report", 4)
	defer unsubPos()
	defCh, unsubDef := mgr.Bus().Subscribe("defender.status", 4)
	defer unsubDef()

	ctx := context.Background()
	rep := mgr.Reconcile(ctx, map[string]json.RawMessage{
		PostureModuleName:  json.RawMessage(`{"interval_seconds":600}`),
		DefenderModuleName: json.RawMessage(`{"interval_seconds":600}`),
	})
	if len(rep.Errors) != 0 {
		t.Fatalf("unexpected errors: %+v", rep.Errors)
	}

	select {
	case ev := <-posCh:
		pr, ok := ev.Payload.(PostureReport)
		if !ok || pr.Score.TotalScore != 100 {
			t.Fatalf("unexpected posture event payload: %+v", ev.Payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for posture.report event")
	}

	select {
	case ev := <-defCh:
		st, ok := ev.Payload.(shield.DefenderStatus)
		if !ok || !st.RealTimeProtectionEnabled {
			t.Fatalf("unexpected defender event payload: %+v", ev.Payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for defender.status event")
	}

	mgr.StopAll(ctx)
	for name, h := range mgr.Status() {
		if h.State != StateOff {
			t.Fatalf("module %s state=%s after StopAll, want off", name, h.State)
		}
	}
}

// TestStartStop100CyclesReturnsMemoryToBaseline verifies ADR-025/ADR-026:
// starting and stopping modules 100 times leaks zero goroutines and returns
// heap memory to baseline.
func TestStartStop100CyclesReturnsMemoryToBaseline(t *testing.T) {
	mgr := NewManager(nil)
	if err := mgr.Register(NewPostureModule(fakeProbeReader{})); err != nil {
		t.Fatalf("Register posture: %v", err)
	}
	if err := mgr.Register(NewDefenderModule(fakeShieldReader{})); err != nil {
		t.Fatalf("Register antivirus: %v", err)
	}

	ctx := context.Background()
	desired := map[string]json.RawMessage{
		PostureModuleName:  json.RawMessage(`{"interval_seconds":600}`),
		DefenderModuleName: json.RawMessage(`{"interval_seconds":600}`),
	}

	// Warm up 1 cycle so one-time runtime/embed init is included in baseline.
	mgr.Reconcile(ctx, desired)
	mgr.StopAll(ctx)

	runtime.GC()
	debug.FreeOSMemory()
	time.Sleep(20 * time.Millisecond)

	baseGoroutines := runtime.NumGoroutine()
	var baseMem runtime.MemStats
	runtime.ReadMemStats(&baseMem)

	for i := 0; i < 100; i++ {
		rep := mgr.Reconcile(ctx, desired)
		if len(rep.Errors) != 0 {
			t.Fatalf("cycle %d start errors: %+v", i, rep.Errors)
		}
		stopRep := mgr.StopAll(ctx)
		if len(stopRep.Errors) != 0 {
			t.Fatalf("cycle %d stop errors: %+v", i, stopRep.Errors)
		}
	}

	runtime.GC()
	debug.FreeOSMemory()
	time.Sleep(30 * time.Millisecond)
	runtime.GC()

	endGoroutines := runtime.NumGoroutine()
	var endMem runtime.MemStats
	runtime.ReadMemStats(&endMem)

	if endGoroutines > baseGoroutines+2 {
		t.Fatalf("goroutine leak after 100 start/stop cycles: baseline=%d end=%d", baseGoroutines, endGoroutines)
	}

	const maxAllowedDeltaBytes = 2 << 20 // 2 MiB tolerance for runtime noise
	if endMem.HeapAlloc > baseMem.HeapAlloc+maxAllowedDeltaBytes {
		t.Fatalf("heap did not return to baseline after 100 cycles: base=%d end=%d delta=%d",
			baseMem.HeapAlloc, endMem.HeapAlloc, endMem.HeapAlloc-baseMem.HeapAlloc)
	}
	if mgr.Bus().SubscriberCount() != 0 {
		t.Fatalf("expected 0 bus subscribers after StopAll, got %d", mgr.Bus().SubscriberCount())
	}
}

type blockingStartModule struct {
	name    string
	started chan struct{}
	mgr     *Manager
}

func (b *blockingStartModule) Name() string { return b.name }
func (b *blockingStartModule) Start(ctx context.Context, _ json.RawMessage, _ Deps) error {
	// Verify calling Status() from inside Start() cannot deadlock.
	_ = b.mgr.Status()
	close(b.started)
	<-ctx.Done()
	return ctx.Err()
}
func (b *blockingStartModule) Apply(json.RawMessage) error { return nil }
func (b *blockingStartModule) Stop(context.Context) error  { return nil }
func (b *blockingStartModule) Health() Health              { return Health{Name: b.name, State: StateOff} }

func TestManagerStatusDoesNotBlockOnSlowStartAndTimesOut(t *testing.T) {
	t.Parallel()

	mgr := NewManager(nil)
	mgr.SetCallTimeout(200 * time.Millisecond)

	slow := &blockingStartModule{
		name:    "slowmod",
		started: make(chan struct{}),
		mgr:     mgr,
	}
	if err := mgr.Register(slow); err != nil {
		t.Fatalf("Register slowmod: %v", err)
	}

	done := make(chan ReconcileReport, 1)
	go func() {
		done <- mgr.Reconcile(context.Background(), map[string]json.RawMessage{
			"slowmod": json.RawMessage(`{}`),
		})
	}()

	select {
	case <-slow.started:
	case <-time.After(time.Second):
		t.Fatal("slowmod Start did not begin")
	}

	// Status() must return immediately while Start() is still blocked.
	statusDone := make(chan map[string]Health, 1)
	go func() {
		statusDone <- mgr.Status()
	}()
	select {
	case st := <-statusDone:
		if st["slowmod"].State != StateTurningOn {
			t.Fatalf("expected StateTurningOn while Start is blocked, got %s", st["slowmod"].State)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("Status() blocked waiting on slow Start()")
	}

	// Per-call timeout must cancel Start() cleanly and mark module NeedsAttention.
	select {
	case rep := <-done:
		if !errors.Is(rep.Errors["slowmod"], context.DeadlineExceeded) {
			t.Fatalf("expected DeadlineExceeded error, got %v", rep.Errors["slowmod"])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Reconcile did not enforce per-call timeout")
	}

	st := mgr.Status()
	if st["slowmod"].State != StateNeedsAttention {
		t.Fatalf("expected StateNeedsAttention after Start timeout, got %s", st["slowmod"].State)
	}
}
