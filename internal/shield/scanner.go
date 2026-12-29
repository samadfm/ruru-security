// SPDX-License-Identifier: AGPL-3.0-only
package shield

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ruru-security/ruru/internal/ipc"
)

// ScanKind identifies a Tier 1 Microsoft Defender scan or signature update action.
type ScanKind string

const (
	ScanQuick            ScanKind = "quick"
	ScanFull             ScanKind = "full"
	ScanCustom           ScanKind = "custom"
	ScanUpdateSignatures ScanKind = "signature_update"
)

// Rate limits from docs/IPC.md section 3 Tier 1 &.
const (
	QuickScanWindow    = 10 * time.Minute
	QuickScanLimit     = 1
	FullScanWindow     = 6 * time.Hour
	FullScanLimit      = 1
	SigUpdateWindow    = 30 * time.Minute
	SigUpdateLimit     = 1
	CustomScanWindow   = 10 * time.Minute
	CustomScanLimit    = 6
	MaxScanRunDuration = 4 * time.Hour
)

// BuildMpCmdRunArgs builds the exact argv slice for MpCmdRun.exe (never a shell
// command string). Custom scan paths are syntax-validated before inclusion.
func BuildMpCmdRunArgs(kind ScanKind, validatedPath string) ([]string, error) {
	switch kind {
	case ScanQuick:
		return []string{"-Scan", "-ScanType", "1"}, nil
	case ScanFull:
		return []string{"-Scan", "-ScanType", "2"}, nil
	case ScanCustom:
		if !ipc.ValidateScanPathSyntax(validatedPath) {
			return nil, errors.New("shield: invalid custom scan path")
		}
		return []string{"-Scan", "-ScanType", "3", "-File", validatedPath}, nil
	case ScanUpdateSignatures:
		return []string{"-SignatureUpdate"}, nil
	default:
		return nil, fmt.Errorf("shield: unsupported scan kind %q", kind)
	}
}

var (
	reScannedFiles = regexp.MustCompile(`(?i)scanned\s+([0-9]+)\s+(?:file|item)`)
	reThreatsFound = regexp.MustCompile(`(?i)found\s+([0-9]+)\s+threat`)
)

// ParseMpCmdRunOutput extracts items scanned (with itemsKnown indicating whether
// Defender actually reported a count), threats found, and outcome from
// MpCmdRun.exe exit code and stdout/stderr output.
// MpCmdRun.exe exit codes: 0 = no threats / updated, 2 = threats found.
func ParseMpCmdRunOutput(kind ScanKind, exitCode int, output string) (outcome string, items int, itemsKnown bool, threats int, action string, summary string) {
	if m := reScannedFiles.FindStringSubmatch(output); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n >= 0 {
			items = n
			itemsKnown = true
		}
	}
	if m := reThreatsFound.FindStringSubmatch(output); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n >= 0 {
			threats = n
		}
	}
	lower := strings.ToLower(output)

	if kind == ScanUpdateSignatures {
		if exitCode == 0 {
			return "updated", 0, false, 0, "Definitions updated", "Security intelligence updated."
		}
		return "error", 0, false, 0, "Update failed", "Signature update did not complete."
	}

	switch exitCode {
	case 0:
		if threats > 0 {
			return "threats_found", items, itemsKnown, threats, "Blocked and remediated", fmt.Sprintf("Found %d threat(s).", threats)
		}
		return "clean", items, itemsKnown, 0, "No threats found", "Scan completed with no threats found."
	case 2:
		if threats == 0 {
			threats = 1
		}
		act := "Threat blocked"
		if strings.Contains(lower, "quarantin") {
			act = "Quarantined"
		} else if strings.Contains(lower, "remov") {
			act = "Removed"
		}
		return "threats_found", items, itemsKnown, threats, act, fmt.Sprintf("Found %d threat(s).", threats)
	default:
		return "error", items, itemsKnown, threats, "Scan incomplete", fmt.Sprintf("Scan exited with code %d.", exitCode)
	}
}

// ScanRateLimiter enforces per-action sliding-window rate limits for Tier 1 Defender commands.
type ScanRateLimiter struct {
	mu     sync.Mutex
	events map[ScanKind][]time.Time
	now    func() time.Time
}

// NewScanRateLimiter returns a rate limiter using nowFn (defaulting to time.Now).
func NewScanRateLimiter(nowFn func() time.Time) *ScanRateLimiter {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &ScanRateLimiter{
		events: make(map[ScanKind][]time.Time),
		now:    nowFn,
	}
}

func rateLimitForKind(kind ScanKind) (int, time.Duration) {
	switch kind {
	case ScanQuick:
		return QuickScanLimit, QuickScanWindow
	case ScanFull:
		return FullScanLimit, FullScanWindow
	case ScanCustom:
		return CustomScanLimit, CustomScanWindow
	case ScanUpdateSignatures:
		return SigUpdateLimit, SigUpdateWindow
	default:
		return 0, time.Hour
	}
}

// Allow checks and records 1 invocation of kind. Returns false if rate-limited.
func (l *ScanRateLimiter) Allow(kind ScanKind) bool {
	if !l.CanAllow(kind) {
		return false
	}
	l.Record(kind)
	return true
}

// CanAllow reports whether kind can run right now without recording a completion.
func (l *ScanRateLimiter) CanAllow(kind ScanKind) bool {
	limit, window := rateLimitForKind(kind)
	if limit <= 0 {
		return false
	}
	now := l.now()
	cutoff := now.Add(-window)

	l.mu.Lock()
	defer l.mu.Unlock()
	prev := l.events[kind]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	l.events[kind] = kept
	return len(kept) < limit
}

// Record records a completed invocation of kind for cooldown enforcement.
func (l *ScanRateLimiter) Record(kind ScanKind) {
	limit, window := rateLimitForKind(kind)
	if limit <= 0 {
		return
	}
	now := l.now()
	cutoff := now.Add(-window)

	l.mu.Lock()
	defer l.mu.Unlock()
	prev := l.events[kind]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	l.events[kind] = kept
}

// NextAllowed returns when kind is next permitted, or zero if currently allowed.
func (l *ScanRateLimiter) NextAllowed(kind ScanKind) time.Time {
	limit, window := rateLimitForKind(kind)
	if limit <= 0 {
		return time.Time{}
	}
	now := l.now()
	cutoff := now.Add(-window)

	l.mu.Lock()
	defer l.mu.Unlock()
	prev := l.events[kind]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	l.events[kind] = kept
	if len(kept) < limit {
		return time.Time{}
	}
	return kept[0].Add(window).UTC()
}

// Cooldowns returns a map of scan kind -> RFC3339 next-allowed timestamp for any
// action currently in post-completion cooldown.
func (l *ScanRateLimiter) Cooldowns() map[string]string {
	if l == nil {
		return nil
	}
	out := make(map[string]string)
	for _, k := range []ScanKind{ScanQuick, ScanFull, ScanCustom, ScanUpdateSignatures} {
		if next := l.NextAllowed(k); !next.IsZero() {
			out[string(k)] = next.Format(time.RFC3339)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ScanRunnerFunc executes MpCmdRun.exe (or a test fake) with argv only and returns exit code + output.
type ScanRunnerFunc func(ctx context.Context, mpCmdRunPath string, args []string) (int, string, error)

// ScanManager executes rate-limited Tier 1 Microsoft Defender scans & signature
// updates for ruru-agent, tracking active progress, last result, and detections.
type ScanManager struct {
	ParentCtx          context.Context
	Now                func() time.Time
	ResolveBinary      func() (string, error)
	ValidatePath       func(string) (string, error)
	RunCommand         ScanRunnerFunc
	ReadThreats        func(ctx context.Context) ([]ipc.ThreatDetection, error)
	ReadOperationalLog func(ctx context.Context) (DefenderLogSnapshot, error)
	OnProgress         func(*ipc.ScanProgress)
	OnComplete         func(ipc.ScanResult, []ipc.ThreatDetection)
	OnLogSnapshot      func(DefenderLogSnapshot)
	Limiter            *ScanRateLimiter

	mu           sync.Mutex
	active       *ipc.ScanProgress
	activeCancel context.CancelFunc
	cancelReq    bool
	lastResult   *ipc.ScanResult
	wg           sync.WaitGroup
}

// NewScanManager creates a production ScanManager bound to parentCtx (so agent
// service stop cancels any running MpCmdRun.exe immediately).
func NewScanManager(parentCtx context.Context) *ScanManager {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	return &ScanManager{
		ParentCtx:          parentCtx,
		Now:                func() time.Time { return time.Now().UTC() },
		ResolveBinary:      ResolveMpCmdRunPath,
		ValidatePath:       ValidateCustomScanPath,
		RunCommand:         defaultRunMpCmdRun,
		ReadThreats:        ReadDefenderThreats,
		ReadOperationalLog: ReadDefenderOperationalLog,
		Limiter:            NewScanRateLimiter(nil),
	}
}

func defaultRunMpCmdRun(ctx context.Context, mpCmdRunPath string, args []string) (int, string, error) {
	// #nosec G204 -- mpCmdRunPath is resolved strictly from Windows Defender registry/ProgramData/ProgramFiles (never PATH) and args are fixed argv slices from BuildMpCmdRunArgs.
	cmd := exec.CommandContext(ctx, mpCmdRunPath, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), string(out), nil
		}
		return -1, string(out), err
	}
	return 0, string(out), nil
}

// Wait waits for any background scan goroutine to finish (used in tests).
func (m *ScanManager) Wait() {
	m.wg.Wait()
}

// ActiveScan returns a copy of the currently running scan progress, or nil.
func (m *ScanManager) ActiveScan() *ipc.ScanProgress {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active == nil {
		return nil
	}
	cp := *m.active
	return &cp
}

// LastResult returns a copy of the most recent completed scan result, or nil.
func (m *ScanManager) LastResult() *ipc.ScanResult {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lastResult == nil {
		return nil
	}
	cp := *m.lastResult
	return &cp
}

// StartQuickScan implements ipc.Tier1ScanActions.
func (m *ScanManager) StartQuickScan() (ipc.ScanAck, *ipc.Error) {
	return m.start(ScanQuick, "")
}

// StartFullScan implements ipc.Tier1ScanActions.
func (m *ScanManager) StartFullScan() (ipc.ScanAck, *ipc.Error) {
	return m.start(ScanFull, "")
}

// StartCustomScan implements ipc.Tier1ScanActions.
func (m *ScanManager) StartCustomScan(path string) (ipc.ScanAck, *ipc.Error) {
	return m.start(ScanCustom, path)
}

// UpdateSignatures implements ipc.Tier1ScanActions.
func (m *ScanManager) UpdateSignatures() (ipc.ScanAck, *ipc.Error) {
	return m.start(ScanUpdateSignatures, "")
}

// CancelActiveScan implements ipc.Tier1ScanActions by cancelling the active
// MpCmdRun.exe context immediately.
func (m *ScanManager) CancelActiveScan() (ipc.ScanAck, *ipc.Error) {
	m.mu.Lock()
	if m.active == nil {
		m.mu.Unlock()
		return ipc.ScanAck{Message: "No scan is currently running."}, nil
	}
	m.cancelReq = true
	m.active.Status = "cancelling"
	m.active.Phase = "Stopping scan..."
	cp := *m.active
	cancelFn := m.activeCancel
	m.mu.Unlock()

	if m.OnProgress != nil {
		m.OnProgress(&cp)
	}
	if cancelFn != nil {
		cancelFn()
	}
	return ipc.ScanAck{
		ScanID:   cp.ScanID,
		ScanType: cp.ScanType,
		Target:   cp.Target,
		Message:  "Stopping scan...",
	}, nil
}

// Cooldowns returns any active post-completion rate-limit cooldowns.
func (m *ScanManager) Cooldowns() map[string]string {
	if m == nil || m.Limiter == nil {
		return nil
	}
	return m.Limiter.Cooldowns()
}

func phaseForKind(kind ScanKind) string {
	switch kind {
	case ScanUpdateSignatures:
		return "Checking for signature updates..."
	case ScanFull:
		return "Scanning all files..."
	case ScanCustom:
		return "Scanning selected item..."
	default:
		return "Scanning common locations..."
	}
}

func (m *ScanManager) start(kind ScanKind, rawPath string) (ipc.ScanAck, *ipc.Error) {
	nowFn := m.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	limiter := m.Limiter
	if limiter == nil {
		limiter = NewScanRateLimiter(nowFn)
		m.Limiter = limiter
	}

	targetPath := ""
	if kind == ScanCustom {
		valFn := m.ValidatePath
		if valFn == nil {
			valFn = ValidateCustomScanPath
		}
		cleanPath, err := valFn(rawPath)
		if err != nil {
			return ipc.ScanAck{}, ipc.NewError(ipc.ErrBadRequest, "path is not a valid existing local target")
		}
		targetPath = cleanPath
	}

	args, err := BuildMpCmdRunArgs(kind, targetPath)
	if err != nil {
		return ipc.ScanAck{}, ipc.NewError(ipc.ErrBadRequest, "invalid scan parameters")
	}

	resolveFn := m.ResolveBinary
	if resolveFn == nil {
		resolveFn = ResolveMpCmdRunPath
	}
	binPath, err := resolveFn()
	if err != nil {
		return ipc.ScanAck{}, ipc.NewError(ipc.ErrInternal, "Microsoft Defender scanner is unavailable")
	}

	parent := m.ParentCtx
	if parent == nil {
		parent = context.Background()
	}

	m.mu.Lock()
	// Item 2: repeat click attaches to the already-running scan instead of erroring.
	if m.active != nil {
		active := *m.active
		m.mu.Unlock()
		return ipc.ScanAck{
			ScanID:   active.ScanID,
			ScanType: active.ScanType,
			Target:   active.Target,
			Attached: true,
			Message:  fmt.Sprintf("Attached to running %s scan.", active.ScanType),
		}, nil
	}
	if !limiter.CanAllow(kind) {
		next := limiter.NextAllowed(kind)
		m.mu.Unlock()
		rem := time.Until(next).Round(time.Second)
		if rem < time.Second {
			rem = time.Second
		}
		return ipc.ScanAck{}, ipc.NewError(ipc.ErrRateLimit, fmt.Sprintf("Next %s available in %s.", kind, formatShortDuration(int(rem.Seconds()))))
	}

	scanID := ipc.NewRequestID()
	startedAt := nowFn().UTC()
	scanCtx, cancel := context.WithTimeout(parent, MaxScanRunDuration)
	prog := &ipc.ScanProgress{
		ScanID:    scanID,
		ScanType:  string(kind),
		Target:    targetPath,
		StartedAt: startedAt.Format(time.RFC3339),
		Status:    "running",
		Phase:     phaseForKind(kind),
	}
	m.active = prog
	m.activeCancel = cancel
	m.cancelReq = false
	// User initiated cooldowns start immediately, so cancelling cannot be used
	// to bypass the rate limit by repeatedly starting scans from the tray.
	limiter.Record(kind)
	m.mu.Unlock()

	if m.OnProgress != nil {
		cp := *prog
		m.OnProgress(&cp)
	}

	runFn := m.RunCommand
	if runFn == nil {
		runFn = defaultRunMpCmdRun
	}

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer cancel()

		exitCode, output, runErr := runFn(scanCtx, binPath, args)
		finishedAt := nowFn().UTC()
		durSec := int(finishedAt.Sub(startedAt).Seconds())
		if durSec < 0 {
			durSec = 0
		}

		m.mu.Lock()
		wasCancelled := m.cancelReq || (runErr != nil && errors.Is(scanCtx.Err(), context.Canceled))
		m.mu.Unlock()

		var outcome, action, summary string
		var items, threats int
		var itemsKnown bool
		if wasCancelled {
			outcome = "cancelled"
			action = "Cancelled by user"
			summary = "Scan cancelled by user."
		} else if runErr != nil {
			outcome = "error"
			action = "Scan failed"
			summary = "Scan did not finish."
		} else {
			outcome, items, itemsKnown, threats, action, summary = ParseMpCmdRunOutput(kind, exitCode, output)
		}

		var detections []ipc.ThreatDetection
		if m.ReadOperationalLog != nil && parent.Err() == nil {
			lCtx, lCancel := context.WithTimeout(parent, 5*time.Second)
			if logSnap, err := m.ReadOperationalLog(lCtx); err == nil {
				detections = logSnap.Detections
				if m.OnLogSnapshot != nil {
					m.OnLogSnapshot(logSnap)
				}
			}
			lCancel()
		}
		if len(detections) == 0 && m.ReadThreats != nil && parent.Err() == nil {
			tCtx, tCancel := context.WithTimeout(parent, 10*time.Second)
			if list, err := m.ReadThreats(tCtx); err == nil {
				detections = list
			}
			tCancel()
		}

		// Attach detections found since scan start to the ScanResult.
		var scanDets []ipc.ThreatDetection
		for _, d := range detections {
			if ts, err := time.Parse(time.RFC3339, d.DetectedAt); err == nil && !ts.Before(startedAt.Add(-5*time.Second)) {
				scanDets = append(scanDets, d)
			}
		}
		if len(scanDets) > threats {
			threats = len(scanDets)
			if outcome == "clean" {
				outcome = "threats_found"
				action = scanDets[0].ActionTaken
				summary = fmt.Sprintf("Found %d threat(s).", threats)
			}
		}

		res := ipc.ScanResult{
			ScanID:       scanID,
			ScanType:     string(kind),
			Target:       targetPath,
			StartedAt:    startedAt.Format(time.RFC3339),
			FinishedAt:   finishedAt.Format(time.RFC3339),
			DurationSec:  durSec,
			Outcome:      outcome,
			ItemsScanned: items,
			ItemsKnown:   itemsKnown,
			ThreatsFound: threats,
			ActionTaken:  action,
			Summary:      summary,
			Detections:   scanDets,
		}

		m.mu.Lock()
		m.active = nil
		m.activeCancel = nil
		m.cancelReq = false
		resCopy := res
		m.lastResult = &resCopy
		m.mu.Unlock()

		if m.OnProgress != nil {
			m.OnProgress(nil)
		}
		if m.OnComplete != nil {
			m.OnComplete(res, detections)
		}
	}()

	msg := fmt.Sprintf("Started %s scan.", kind)
	if kind == ScanUpdateSignatures {
		msg = "Checking for signature updates..."
	}
	return ipc.ScanAck{
		ScanID:   scanID,
		ScanType: string(kind),
		Target:   targetPath,
		Message:  msg,
	}, nil
}
