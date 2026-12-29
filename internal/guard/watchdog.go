//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package guard

import (
	"context"
	"log/slog"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ProtectionWatchdog monitors critical protection features and ensures they
// remain active (fail-safe: keeps protection on instead of failing open).
type ProtectionWatchdog struct {
	isolator      atomic.Pointer[Isolator]
	defenderMgr   atomic.Pointer[DefenderManager]
	checkInterval time.Duration
	stopCh        chan struct{}
	wg            sync.WaitGroup
}

// DefenderManager interface for checking and enforcing Defender protection.
type DefenderManager interface {
	IsRealTimeProtectionEnabled(ctx context.Context) (bool, error)
	EnableRealTimeProtection(ctx context.Context) error
	IsTamperProtectionEnabled(ctx context.Context) (bool, error)
}

// NewProtectionWatchdog creates a watchdog that periodically checks protection state.
// The isolator and defenderMgr can be nil; setters allow updating them at runtime.
func NewProtectionWatchdog(isolator *Isolator, defenderMgr DefenderManager, checkInterval time.Duration) *ProtectionWatchdog {
	if checkInterval <= 0 {
		checkInterval = 5 * time.Minute
	}
	w := &ProtectionWatchdog{
		checkInterval: checkInterval,
		stopCh:        make(chan struct{}),
	}
	if isolator != nil {
		w.isolator.Store(isolator)
	}
	if defenderMgr != nil {
		dm := defenderMgr
		w.defenderMgr.Store(&dm)
	}
	return w
}

// Start begins the watchdog monitoring loop.
func (w *ProtectionWatchdog) Start(ctx context.Context) {
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		ticker := time.NewTicker(w.checkInterval)
		defer ticker.Stop()

		// Initial check
		w.checkAndEnforce(ctx)

		for {
			select {
			case <-ctx.Done():
				return
			case <-w.stopCh:
				return
			case <-ticker.C:
				w.checkAndEnforce(ctx)
			}
		}
	}()
}

// Stop signals the watchdog to stop and waits for it to finish.
func (w *ProtectionWatchdog) Stop() {
	close(w.stopCh)
	w.wg.Wait()
}

// SetIsolator updates the isolator at runtime.
func (w *ProtectionWatchdog) SetIsolator(isolator *Isolator) {
	if isolator != nil {
		w.isolator.Store(isolator)
	}
}

// SetDefenderManager updates the defender manager at runtime.
func (w *ProtectionWatchdog) SetDefenderManager(defenderMgr DefenderManager) {
	if defenderMgr != nil {
		dm := defenderMgr
		w.defenderMgr.Store(&dm)
	}
}

// checkAndEnforce verifies critical protection features and restores them if disabled.
// This is fail-safe: it only ADDS protection, never removes it.
func (w *ProtectionWatchdog) checkAndEnforce(ctx context.Context) {
	isolator := w.isolator.Load()
	defenderMgrPtr := w.defenderMgr.Load()

	// Check isolation status - if we were isolated, ensure isolation is still active.
	if isolator != nil {
		status := isolator.Status()
		if status.Isolated {
			// Verify the backend still has the filters applied.
			if backend, ok := isolator.backend.(interface{ VerifyFilters() error }); ok {
				if err := backend.VerifyFilters(); err != nil {
					slog.Warn("protection watchdog: isolation filters missing, re-applying", "error", err)
					// Re-apply isolation with the same parameters
					req := IsolateRequest{
						ServerEndpoints: status.AllowedSrv,
						AgentBinaryPath: status.AgentBinaryPath,
						AllowDHCP:       false,
						CriticalAsset:   false,
						HumanApproved:   true,
					}
					_, err := isolator.Isolate(req)
					if err != nil {
						slog.Error("protection watchdog: failed to re-apply isolation", "error", err)
					}
				}
			}
		}
	}

	// Check Defender real-time protection - ensure it's ON (fail-safe: only enable, never disable).
	if defenderMgrPtr != nil {
		defenderMgr := *defenderMgrPtr
		enabled, err := defenderMgr.IsRealTimeProtectionEnabled(ctx)
		if err != nil {
			slog.Error("protection watchdog: failed to check Defender real-time protection", "error", err)
		} else if !enabled {
			slog.Warn("protection watchdog: Defender real-time protection is OFF, enabling")
			if err := defenderMgr.EnableRealTimeProtection(ctx); err != nil {
				slog.Error("protection watchdog: failed to enable Defender real-time protection", "error", err)
			}
		}

		// Check tamper protection - ensure it's ON.
		tamperEnabled, err := defenderMgr.IsTamperProtectionEnabled(ctx)
		if err != nil {
			slog.Error("protection watchdog: failed to check Defender tamper protection", "error", err)
		} else if !tamperEnabled {
			slog.Warn("protection watchdog: Defender tamper protection is OFF (cannot auto-enable)")
			// Tamper protection cannot be programmatically enabled by design (requires user/admin).
			// Log an alert so the admin is notified.
		}
	}
}

// MemoryWatchdog monitors process memory and triggers GC/cleanup if approaching limits.
// This prevents OOM from event floods.
type MemoryWatchdog struct {
	limitBytes       uint64
	warningThreshold float64 // fraction of limit (e.g., 0.8 = 80%)
	checkInterval    time.Duration
	mu               sync.Mutex
	stopCh           chan struct{}
	wg               sync.WaitGroup
	onPressure       func() // callback when memory pressure detected
}

// NewMemoryWatchdog creates a memory watchdog.
func NewMemoryWatchdog(limitBytes uint64, warningThreshold float64, checkInterval time.Duration) *MemoryWatchdog {
	if checkInterval <= 0 {
		checkInterval = 30 * time.Second
	}
	if warningThreshold <= 0 || warningThreshold >= 1 {
		warningThreshold = 0.8
	}
	return &MemoryWatchdog{
		limitBytes:       limitBytes,
		warningThreshold: warningThreshold,
		checkInterval:    checkInterval,
		stopCh:           make(chan struct{}),
	}
}

// SetPressureCallback sets a callback to invoke when memory pressure is detected.
func (w *MemoryWatchdog) SetPressureCallback(cb func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.onPressure = cb
}

// Start begins the memory monitoring loop.
func (w *MemoryWatchdog) Start(ctx context.Context) {
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		ticker := time.NewTicker(w.checkInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-w.stopCh:
				return
			case <-ticker.C:
				w.checkMemory()
			}
		}
	}()
}

// Stop signals the watchdog to stop and waits for it to finish.
func (w *MemoryWatchdog) Stop() {
	select {
	case <-w.stopCh:
		// Already stopped
	default:
		close(w.stopCh)
	}
	w.wg.Wait()
}

var (
	modPsapi              = windows.NewLazySystemDLL("psapi.dll")
	procGetProcessMemInfo = modPsapi.NewProc("GetProcessMemoryInfo")
)

type processMemoryCounters struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uint64
	WorkingSetSize             uint64
	QuotaPeakPagedPoolUsage    uint64
	QuotaPagedPoolUsage        uint64
	QuotaPeakNonPagedPoolUsage uint64
	QuotaNonPagedPoolUsage     uint64
	PagefileUsage              uint64
	PeakPagefileUsage          uint64
}

// checkMemory checks current memory usage against limits.
func (w *MemoryWatchdog) checkMemory() {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	// Check Go heap allocation
	heapAlloc := uint64(m.HeapAlloc)
	threshold := uint64(float64(w.limitBytes) * w.warningThreshold)

	// Also check process working set on Windows
	var pmc processMemoryCounters
	pmc.CB = uint32(unsafe.Sizeof(pmc))
	handle := windows.CurrentProcess()
	// #nosec G103 -- passing process handle and struct pointer to GetProcessMemoryInfo.
	r1, _, _ := procGetProcessMemInfo.Call(
		uintptr(handle),
		uintptr(unsafe.Pointer(&pmc)),
		uintptr(unsafe.Sizeof(pmc)),
	)
	workingSet := pmc.WorkingSetSize
	if r1 == 0 {
		workingSet = 0
	}

	// Use the higher of heapAlloc and workingSet for pressure detection
	currentUsage := heapAlloc
	if workingSet > currentUsage {
		currentUsage = workingSet
	}

	if currentUsage > threshold {
		w.mu.Lock()
		cb := w.onPressure
		w.mu.Unlock()
		if cb != nil {
			cb()
		}
	}
}
