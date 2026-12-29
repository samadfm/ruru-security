// SPDX-License-Identifier: AGPL-3.0-only
package guard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/res"
)

type fakeIsolationBackend struct {
	isolated bool
	lastSpec IsolateRequest
}

func (f *fakeIsolationBackend) ApplyIsolation(spec IsolateRequest) ([]uint64, error) {
	f.isolated = true
	f.lastSpec = spec
	return []uint64{101, 102, 103}, nil
}

func (f *fakeIsolationBackend) ClearIsolation() error {
	f.isolated = false
	return nil
}

func (f *fakeIsolationBackend) IsIsolated() (bool, error) {
	return f.isolated, nil
}

func TestIsolatorPersistsKeepsServerChannelAndSupportsOfflineRelease(t *testing.T) {
	t.Parallel()

	backend := &fakeIsolationBackend{}
	iso := NewIsolator(backend)
	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	iso.now = func() time.Time { return now }

	// 1. Pre-isolation Server DNS resolution produces concrete IPs so DNS can be blocked.
	resolved, err := ResolveServerEndpoints(context.Background(), []string{
		"server.ruru.example:8443",
		"192.168.10.5:8443",
	}, func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "server.ruru.example" {
			return nil, errors.New("unexpected host")
		}
		return []netip.Addr{
			netip.MustParseAddr("192.168.10.5"), // dup of literal
			netip.MustParseAddr("203.0.113.10"),
			netip.MustParseAddr("0.0.0.0"),   // unspecified -> dropped
			netip.MustParseAddr("224.0.0.1"), // multicast -> dropped
		}, nil
	})
	if err != nil || len(resolved) != 2 {
		t.Fatalf("ResolveServerEndpoints got %+v err=%v", resolved, err)
	}

	// 2. Refuses isolation with no Server endpoint or relative AgentBinaryPath.
	if _, err := iso.Isolate(IsolateRequest{AllowDHCP: true}); !errors.Is(err, ErrNoServerEndpoint) {
		t.Fatalf("expected ErrNoServerEndpoint, got %v", err)
	}
	if _, err := iso.Isolate(IsolateRequest{
		ServerEndpoints: resolved,
		AgentBinaryPath: "relative\\ruru-agent.exe",
	}); !errors.Is(err, ErrAgentBinaryRequired) {
		t.Fatalf("expected ErrAgentBinaryRequired for relative path, got %v", err)
	}

	// 3. Refuses automatic isolation on critical asset devices.
	if _, err := iso.Isolate(IsolateRequest{
		ServerEndpoints: resolved,
		CriticalAsset:   true,
		HumanApproved:   false,
	}); !errors.Is(err, ErrCriticalAssetIsolation) {
		t.Fatalf("expected ErrCriticalAssetIsolation, got %v", err)
	}

	// 4. Weak offline code (< 128 bits entropy) MUST be rejected.
	if _, err := HashOfflineReleaseCode("SHORT-1234"); !errors.Is(err, ErrWeakOfflineCode) {
		t.Fatalf("expected ErrWeakOfflineCode for short code, got %v", err)
	}

	// 5. Generate >= 128-bit offline release code and isolate.
	recoveryCode, recoveryHash, err := GenerateOfflineReleaseCode()
	if err != nil {
		t.Fatalf("GenerateOfflineReleaseCode: %v", err)
	}
	st, err := iso.Isolate(IsolateRequest{
		ServerEndpoints:        resolved,
		AllowDHCP:              true,
		OfflineReleaseCodeHash: recoveryHash,
	})
	if err != nil || !st.Isolated || len(st.FilterIDs) != 3 {
		t.Fatalf("Isolate failed: st=%+v err=%v", st, err)
	}
	if !backend.isolated || len(backend.lastSpec.ServerEndpoints) != 2 || !filepath.IsAbs(backend.lastSpec.AgentBinaryPath) {
		t.Fatalf("backend spec did not preserve Server endpoints + abs agent path: %+v", backend.lastSpec)
	}

	// 6. RefreshServerEndpoints updates allowed Server IPs via agent channel without DNS.
	refreshed := []ServerEndpoint{{IP: netip.MustParseAddr("198.51.100.7"), Port: 8443}}
	if st2, err := iso.RefreshServerEndpoints(refreshed); err != nil || len(st2.AllowedSrv) != 1 || st2.AllowedSrv[0].IP != refreshed[0].IP {
		t.Fatalf("RefreshServerEndpoints failed: st=%+v err=%v", st2, err)
	}

	// 7. Wrong offline codes are rate-limited after DefaultOfflineMaxFailures attempts.
	wrongCode, _, err := GenerateOfflineReleaseCode()
	if err != nil {
		t.Fatalf("GenerateOfflineReleaseCode wrong: %v", err)
	}
	for attempt := 0; attempt < DefaultOfflineMaxFailures; attempt++ {
		if _, err := iso.ReleaseWithOfflineCode(wrongCode); !errors.Is(err, ErrInvalidOfflineCode) {
			t.Fatalf("attempt %d err=%v, want ErrInvalidOfflineCode", attempt, err)
		}
	}
	// 6th attempt (even with the real code!) must be blocked by rate limit until window passes.
	if _, err := iso.ReleaseWithOfflineCode(recoveryCode); !errors.Is(err, ErrOfflineCodeRateLimited) {
		t.Fatalf("expected ErrOfflineCodeRateLimited, got %v", err)
	}
	if !iso.Status().Isolated {
		t.Fatal("isolation must remain active while rate limited")
	}

	// 8. After lockout window elapses, correct 128-bit offline code releases isolation.
	now = now.Add(DefaultOfflineLockoutWindow + time.Second)
	rel, err := iso.ReleaseWithOfflineCode(recoveryCode)
	if err != nil || rel.Isolated || backend.isolated {
		t.Fatalf("offline release failed: rel=%+v err=%v backend=%v", rel, err, backend.isolated)
	}

	// 9. Single-use: reusing the same code after release MUST fail.
	if _, err := iso.ReleaseWithOfflineCode(recoveryCode); !errors.Is(err, ErrInvalidOfflineCode) {
		t.Fatalf("expected ErrInvalidOfflineCode on single-use replay, got %v", err)
	}
}

type fakeProcHandle struct {
	startTime  time.Time
	imagePath  string
	terminated bool
}

func (f *fakeProcHandle) StartTime() (time.Time, error) { return f.startTime, nil }
func (f *fakeProcHandle) ImagePath() (string, error)    { return f.imagePath, nil }
func (f *fakeProcHandle) Terminate() error              { f.terminated = true; return nil }
func (f *fakeProcHandle) Close() error                  { return nil }

type fakeProcOpener struct {
	handles map[uint32]*fakeProcHandle
	hashes  map[string]string
}

func (f *fakeProcOpener) OpenProcess(pid uint32) (ProcessHandle, error) {
	h, ok := f.handles[pid]
	if !ok {
		return nil, errors.New("process not found")
	}
	return h, nil
}

func (f *fakeProcOpener) HashFileNoReparse(path string) (string, error) {
	h, ok := f.hashes[path]
	if !ok {
		return "", errors.New("file not found")
	}
	return h, nil
}

func TestKillerVerifiesGUIDAndSHA256AndProtectsSystemProcesses(t *testing.T) {
	t.Parallel()

	hostID := "host-001"
	start := time.Date(2026, 12, 1, 15, 0, 0, 123456, time.UTC)
	goodHash := strings.Repeat("a", 64)
	otherHash := strings.Repeat("b", 64)
	goodGUID := res.ProcessGUID(hostID, 4242, start)

	malware := &fakeProcHandle{startTime: start, imagePath: `C:\Users\Public\evil.exe`}
	lsass := &fakeProcHandle{startTime: start, imagePath: `C:\Windows\System32\lsass.exe`}

	opener := &fakeProcOpener{
		handles: map[uint32]*fakeProcHandle{
			4242: malware,
			600:  lsass,
		},
		hashes: map[string]string{
			`C:\Users\Public\evil.exe`:      goodHash,
			`C:\Windows\System32\lsass.exe`: goodHash,
		},
	}
	killer := NewKiller(opener)

	// 1. Reused PID (wrong start time -> wrong GUID) MUST NOT terminate.
	wrongGUID := res.ProcessGUID(hostID, 4242, start.Add(time.Second))
	if _, err := killer.Kill(KillRequest{
		HostID: hostID, PID: 4242, ProcessGUID: wrongGUID, ExpectedImageSHA256: goodHash,
	}); !errors.Is(err, ErrProcessIdentityMismatch) || malware.terminated {
		t.Fatalf("wrong GUID should refuse kill: err=%v terminated=%v", err, malware.terminated)
	}

	// 2. Replaced binary (wrong SHA-256) MUST NOT terminate.
	if _, err := killer.Kill(KillRequest{
		HostID: hostID, PID: 4242, ProcessGUID: goodGUID, ExpectedImageSHA256: otherHash,
	}); !errors.Is(err, ErrProcessImageMismatch) || malware.terminated {
		t.Fatalf("wrong SHA-256 should refuse kill: err=%v terminated=%v", err, malware.terminated)
	}

	// 3. Protected system process (lsass.exe) MUST NOT terminate even with valid GUID + hash.
	lsassGUID := res.ProcessGUID(hostID, 600, start)
	if _, err := killer.Kill(KillRequest{
		HostID: hostID, PID: 600, ProcessGUID: lsassGUID, ExpectedImageSHA256: goodHash,
	}); !errors.Is(err, ErrProtectedProcess) || lsass.terminated {
		t.Fatalf("lsass.exe should be protected: err=%v terminated=%v", err, lsass.terminated)
	}

	// 4. Exact PID + GUID + SHA-256 succeeds.
	kRes, err := killer.Kill(KillRequest{
		HostID: hostID, PID: 4242, ProcessGUID: goodGUID, ExpectedImageSHA256: goodHash,
	})
	if err != nil || !kRes.Terminated || !malware.terminated {
		t.Fatalf("verified kill failed: res=%+v err=%v", kRes, err)
	}
}

func TestQuarantineAndRestoreRoundTripAndNeuteredStorage(t *testing.T) {
	t.Parallel()

	workDir := t.TempDir()
	vaultDir := filepath.Join(workDir, "quarantine")
	srcPath := filepath.Join(workDir, "suspect.bin")
	originalBytes := []byte("MZ-synthetic-test-payload-for-ruru-quarantine-1234567890")
	if err := os.WriteFile(srcPath, originalBytes, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	wantSum := sha256.Sum256(originalBytes)
	wantHex := hex.EncodeToString(wantSum[:])

	vault := NewQuarantineVault(vaultDir, false)
	rec, err := vault.Quarantine(srcPath)
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	if rec.SHA256 != wantHex || rec.SizeBytes != int64(len(originalBytes)) {
		t.Fatalf("unexpected quarantine record: %+v", rec)
	}
	// Original file must be gone.
	if _, err := os.Stat(srcPath); !os.IsNotExist(err) {
		t.Fatalf("original file still exists after quarantine: %v", err)
	}
	// Stored quarantine bytes must be neutered (not equal to raw original bytes).
	stored, err := os.ReadFile(filepath.Join(vaultDir, rec.ID+".bin"))
	if err != nil {
		t.Fatalf("read stored quarantine bin: %v", err)
	}
	if bytes.Equal(stored, originalBytes) {
		t.Fatal("quarantined bytes were stored un-neutered")
	}

	// Restore brings exact original bytes back and verifies SHA-256.
	restored, err := vault.Restore(rec.ID)
	if err != nil || !restored.Restored {
		t.Fatalf("Restore failed: rec=%+v err=%v", restored, err)
	}
	gotBytes, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatalf("read restored file: %v", err)
	}
	if !bytes.Equal(gotBytes, originalBytes) {
		t.Fatalf("restored bytes mismatch")
	}

	// Second restore while target file exists MUST refuse to overwrite.
	if _, err := vault.Restore(rec.ID); !errors.Is(err, ErrRestoreTargetExists) {
		t.Fatalf("expected ErrRestoreTargetExists, got %v", err)
	}
}

func TestWDACPolicyBuilderAddRemoveAndRenderXML(t *testing.T) {
	t.Parallel()

	b := NewWDACPolicyBuilder()
	if err := b.AddHashBlock("not-a-sha256", "bad"); !errors.Is(err, ErrInvalidHashBlock) {
		t.Fatalf("expected ErrInvalidHashBlock, got %v", err)
	}

	h1 := strings.Repeat("1", 64)
	h2 := strings.Repeat("2", 64)
	if err := b.AddHashBlock(h1, "Blocked tool 1"); err != nil {
		t.Fatalf("AddHashBlock h1: %v", err)
	}
	if err := b.AddHashBlock(h2, "Blocked tool 2"); err != nil {
		t.Fatalf("AddHashBlock h2: %v", err)
	}

	xmlBytes, err := b.RenderXML(false)
	if err != nil {
		t.Fatalf("RenderXML: %v", err)
	}
	xmlStr := string(xmlBytes)
	if !strings.Contains(xmlStr, `PolicyType="Supplemental Policy"`) ||
		!strings.Contains(xmlStr, strings.ToUpper(h1)) ||
		!strings.Contains(xmlStr, strings.ToUpper(h2)) {
		t.Fatalf("unexpected WDAC XML:\n%s", xmlStr)
	}

	if !b.RemoveHashBlock(h1) || b.HashCount() != 1 {
		t.Fatalf("RemoveHashBlock failed, count=%d", b.HashCount())
	}
}
